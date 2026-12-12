"""Reconstruct a finite FIFO reservation and its completion dependence from one private journal."""
import json
import re

from io_wait_study import liveness, sample_status
from lock_wait_graph import LIMIT, tick, unique, validate_participants
from owned_module_benchmark import check, decimal, encoded, fields, sha, uint
from saved_etl_comparison import digest


SCHEMA = "kn.queue_wait_journal.v1"
GRAPH = "kn.queue_wait_graph.v1"
SCENARIOS = ("queue-one", "queue-all", "queue-spare", "queue-busy", "queue-cancel")
COMMON = "kind seq run request_id qpc "
DETAILS = {
    "plan": ("schema scenario process actors controller boot_id qpc_hz worker_limit fifo_instance "
             "completion_event initial_probe manual_reset initial_jobs timeout_ms"),
    "start": "worker tid job dequeue_qpc depth",
    "submit": "depth occupied",
    "wait": "worker tid timeout_ms completion_event begin_qpc end_qpc result",
    "sample": "worker call begin_qpc depth occupied observation",
    "advance": "tid depth occupied",
    "finish": "worker tid job",
    "cancel": "cancel_qpc depth",
    "signal": "worker tid completion_event signal_qpc result",
    "end": "depth occupied retired final_probe event_close",
}


def key(*parts):
    return sha(encoded([GRAPH, *parts]))


def validate_plan(plan):
    check(plan["schema"] == SCHEMA and plan["scenario"] in SCENARIOS, "unknown worker journal")
    validate_participants(plan, 1, 2)
    token = plan["request_id"]
    check(type(token) is str and re.fullmatch("[0-9a-f]{32}", token) and int(token, 16), "invalid request")
    check(uint(plan["worker_limit"]) == len(plan["actors"]) and decimal(plan["fifo_instance"]) and
          decimal(plan["completion_event"]) and plan["manual_reset"] is True and uint(plan["initial_probe"]) == 258,
          "unverified queue or completion instance")
    controller = plan["controller"]
    fields(controller, "tid thread_created", "controller")
    check(uint(controller["tid"], 0xffffffff) and decimal(controller["thread_created"]) and
          all(a["tid"] != controller["tid"] for a in plan["actors"]), "invalid controller")
    check(plan["initial_jobs"] in (["client"], ["client", "client"], ["client", "independent"]) and
          len(plan["initial_jobs"]) <= len(plan["actors"]) and uint(plan["timeout_ms"]) in (1800, 9000),
          "unsupported FIFO workload")


class History:
    def __init__(self, raw):
        check(0 < len(raw) <= LIMIT, "invalid journal size")
        *chunks, tail = raw.split(b"\n")
        check(1 <= len(chunks) <= 96 and len(tail) <= 8192, "invalid journal extent")
        self.lines, self.pin, self.tail = [], sha(raw), len(tail)
        self.busy, self.initial, self.ends, self.calls = {}, {}, {}, {}
        self.samples, self.previous_ms = [], 0
        self.submit = self.dispatch = self.cancel = self.signal = self.end = self.advance = None
        self.clean = False
        offset = previous = 0
        for index, chunk in enumerate(chunks):
            check(0 < len(chunk) <= 8192 and self.end is None, "invalid or late record")
            row = json.loads(chunk.decode("utf-8"), object_pairs_hook=unique)
            check(type(row) is dict and type(row.get("kind")) is str and row["kind"] in DETAILS, "unknown queue record")
            kind = row["kind"]
            fields(row, COMMON+DETAILS[kind], "queue "+kind)
            now = tick(row["qpc"])
            check(uint(row["seq"]) == index and previous <= now and (kind == "plan") == (index == 0),
                  "queue order changed")
            if not index:
                self.plan = row
                validate_plan(row)
                self.pending = len(row["initial_jobs"])
                self.scope = key("scope", self.pin, row["run"], row["process"], row["boot_id"], row["request_id"])
            else:
                check(row["run"] == self.plan["run"] and row["request_id"] == self.plan["request_id"], "foreign request")
                self.accept(row, previous, now)
            line = sha(chunk+b"\n")
            self.lines.append(dict(evidence_id=key("record", self.scope, index, line), source_sha256=self.pin,
                                   record_sha256=line, byte_offset=offset, byte_length=len(chunk)+1,
                                   line=index+1, kind=kind))
            offset += len(chunk)+1
            previous = now

    def accept(self, row, previous, now):
        kind, w = row["kind"], row.get("worker")
        actors = self.plan["actors"]
        if "worker" in row:
            if kind == "signal" and self.cancel:
                check(w is None and uint(row["tid"]) == self.plan["controller"]["tid"],
                      "unexpected cancellation source")
            else:
                actor = actors[uint(w, len(actors)-1)]
                if "tid" in row:
                    check(uint(row["tid"]) == actor["tid"], "worker changed")
        if "completion_event" in row:
            check(row["completion_event"] == self.plan["completion_event"], "completion object changed")
        for name in ("dequeue_qpc", "cancel_qpc", "signal_qpc"):
            if name in row:
                check(previous <= tick(row[name]) <= now, "transition outside its serialized interval")

        if kind == "start":
            check(w not in self.busy, "worker already busy")
            if not self.submit:
                check(self.pending and row["job"] == self.plan["initial_jobs"][len(self.initial)], "initial FIFO changed")
                self.initial[w] = row
            else:
                check(row["job"] == "completion" and self.pending == 1, "dispatch without pending request")
                self.dispatch = row
            self.busy[w] = row
            self.pending -= 1
        elif kind == "submit":
            check(not self.submit and self.pending == 0 and self.clients(), "invalid submission")
            self.submit, self.pending = row, 1
        elif kind == "wait":
            check(self.submit and not self.samples and not self.signal and not self.cancel and
                  w in self.busy and self.busy[w]["job"] == "client" and w not in self.calls, "wait outside client job")
            check(now <= tick(row["begin_qpc"]) < tick(row["end_qpc"]) and
                  uint(row["timeout_ms"]) == self.plan["timeout_ms"] and uint(row["result"]) in (0, 258), "invalid event wait")
            self.calls[w] = row
        elif kind == "sample":
            check(self.calls.keys() == self.clients() and not self.ends and not self.advance and not self.cancel and
                  w in self.calls and uint(row["call"]) == self.calls[w]["seq"], "sample outside client cohort")
            check(previous <= tick(row["begin_qpc"]) <= now, "unordered queue sample")
            sample = row["observation"]
            self.previous_ms, status = sample_status(sample, len(self.samples), actor["binding"], self.previous_ms, False)
            check(liveness(sample["before"]) == liveness(sample["after"]) == 258, "worker lifetime unavailable")
            row["waiting"] = status == "observed" and sample["thread_row"]["thread_state"] == 5
            self.samples.append(row)
        elif kind == "advance":
            check(self.submit and not self.cancel and not self.advance and self.calls.keys() == self.clients() and
                  uint(row["tid"]) == self.plan["controller"]["tid"], "unexpected controller release")
            self.advance = row
        elif kind == "cancel":
            check(self.submit and self.pending == 1 and not self.advance and not self.ends and self.calls.keys() == self.clients(),
                  "cancellation outside pending lifetime")
            self.cancel, self.pending = row, 0
        elif kind == "signal":
            check(not self.signal and uint(row["result"]) == 1 and self.calls.keys() == self.clients() and
                  (self.cancel or (self.advance and self.dispatch and self.busy.get(w) is self.dispatch)), "unattributed signal")
            self.signal = row
        elif kind == "finish":
            check(self.submit and self.calls.keys() == self.clients() and w in self.busy and
                  self.busy[w]["job"] == row["job"], "mismatched worker release")
            if row["job"] == "completion":
                check(self.signal, "completion left without signal")
            elif row["job"] == "independent":
                check(self.advance, "independent worker finished before release")
                self.ends[w] = row
            else:
                self.ends[w] = row
                call = self.calls[w]
                check(tick(call["end_qpc"]) <= now, "wait outlived worker job")
                if call["result"] == 0:
                    check(self.signal and tick(call["end_qpc"]) >= tick(self.signal["signal_qpc"]),
                          "satisfied before signal")
                else:
                    check(not self.advance and not self.cancel, "unexpected timeout after wake")
            del self.busy[w]
        else:
            check(not self.tail and self.signal and not self.busy and self.pending == 0, "unfinished queue")
            retired = row["retired"]
            check(type(retired) is list and len(retired) == len(actors), "invalid retirement roster")
            self.end = row
            self.clean = ([liveness(v) for v in retired], uint(row["final_probe"]), uint(row["event_close"])) == (
                [0]*len(actors), 0, 1)
        if "depth" in row:
            check(uint(row["depth"]) == self.pending, "wrong FIFO depth")
        if "occupied" in row:
            check(type(row["occupied"]) is list and [uint(v) for v in row["occupied"]] == sorted(self.busy),
                  "occupancy disagrees with worker calls")

    def clients(self):
        return {w for w, start in self.initial.items() if start["job"] == "client"}

    def node(self, name):
        return key("node", self.scope, name)

    def ref(self, row, *pointers):
        return dict(evidence_id=self.lines[row["seq"]]["evidence_id"], json_pointers=list(pointers or ("",)))

    def nodes(self):
        for w, actor in enumerate(self.plan["actors"]):
            yield dict(node_id=self.node(w), kind="thread", worker=w, tid=actor["tid"],
                       thread_created=actor["thread_created"], evidence=[self.ref(self.plan, f"/actors/{w}", "/process")])
        for kind, name in (("worker_queue", "fifo_instance"), ("request", "request_id"), ("wait_object", "completion_event")):
            yield dict(node_id=self.node(kind), kind=kind, instance=self.plan[name], evidence=[self.ref(self.plan, "/"+name)])


def observed_windows(h, gaps):
    """Only the final consecutive rounds can authorize the controller to advance."""
    order = sorted(h.calls)
    suffix = []
    if not order or len(h.samples) % len(order):
        gaps.add("incomplete_observation_round")
        return {}
    for i in range(0, len(h.samples), len(order)):
        group = h.samples[i:i+len(order)]
        check([s["worker"] for s in group] == order, "wrong observation order")
        qualified = True
        for w, s in zip(order, group):
            call = h.calls[w]
            check(tick(s["qpc"]) < tick(call["end_qpc"]), "observation after return")
            qualified &= s["waiting"] and tick(s["begin_qpc"]) > tick(call["begin_qpc"])+1
        if qualified:
            suffix.append(group)
        else:
            suffix.clear()
    if len(suffix) < 2:
        gaps.add("repeated_wait_unconfirmed")
        return {}
    return {w: [group[i] for group in suffix] for i, w in enumerate(order)}


def derive(h, gaps):
    edges, cycles = [], []
    if not h.clean:
        gaps.add("cleanup_unconfirmed")
        return edges, cycles
    plan, submit = h.plan, h.submit
    removal = h.cancel or h.dispatch
    cut = tick(removal["cancel_qpc" if h.cancel else "dequeue_qpc"])
    signal = tick(h.signal["signal_qpc"])
    windows = observed_windows(h, gaps)

    def edge(relation, source, target, lo, hi, semantics, records, timeout=None):
        # Exclude one tick at each transition. Retain half-open bounds for point queries.
        if lo+1 >= hi-1:
            gaps.add("short_"+relation)
            return
        cancellation = "unavailable_after_dispatch" if h.dispatch and lo >= cut else "controller_before_dispatch"
        edges.append(dict(edge_id=key("edge", h.scope, relation, source, target), relation=relation,
                          source_node=h.node(source), target_node=h.node(target), valid_qpc=[str(lo+1), str(hi-1)],
                          owner_semantics=semantics, timeout_ms=timeout, cancellation=cancellation,
                          evidence=[h.ref(plan), *[h.ref(r) for r in records]]))

    admitted = tick(submit["qpc"])
    edge("scheduled_on", "request", "worker_queue", admitted, cut, "fifo_pending",
         [submit, removal])
    edge("requires_completion", "wait_object", "request", admitted, cut if h.cancel else signal,
         "manual_reset_completion_or_cancellation", [submit, removal, h.signal])
    full = len(h.initial) == plan["worker_limit"]
    if full:
        until = min(cut, *(tick(row["qpc"]) for row in h.ends.values()))
        proof = [*h.initial.values(), submit, *h.ends.values(), removal]
        if h.advance:
            proof.append(h.advance)
        for w in sorted(h.initial):
            edge("blocked_by_policy", "worker_queue", w, admitted, until, "all_fixed_workers_occupied", proof)
    for w, samples in windows.items():
        call = h.calls[w]
        edge("waits_for", w, "wait_object", tick(samples[0]["qpc"]), tick(samples[-1]["begin_qpc"]),
             "repeated_waiting_inside_event_call", [h.initial[w], call, *samples, h.ends[w]], call["timeout_ms"])

    # Capacity is an AND condition. A worker on an unrelated task can still dispatch this request.
    if full and not gaps and windows.keys() == h.initial.keys():
        lo = max(tick(e["valid_qpc"][0]) for e in edges)
        hi = min(tick(e["valid_qpc"][1]) for e in edges)
        if lo < hi:
            cycles.append(dict(cycle_id=key("cycle", h.scope), classification="potential_wait_cycle",
                               valid_qpc=[str(lo), str(hi)], edge_ids=[e["edge_id"] for e in edges],
                               required_workers=[h.node(w) for w in sorted(windows)], condition="all_workers_waiting",
                               resolution="cancelled" if h.cancel else "finite_timeout"))
        else:
            gaps.add("no_common_interval")
    return edges, cycles


def control(h, cycles):
    if not h.clean:
        return False
    # Check the requested control separately. Scenario names never supply an edge.
    actors = h.plan["worker_limit"]
    workers, clients = len(h.initial), len(h.calls)
    early = h.dispatch is not None and h.dispatch["seq"] < min(r["seq"] for r in h.calls.values())
    timeout = all(row["result"] == 258 for row in h.calls.values())
    if h.plan["timeout_ms"] != (1800 if timeout else 9000) or (not timeout and any(row["result"] != 0 for row in h.calls.values())):
        return False
    observed = (actors, workers, clients, early, timeout, bool(h.cancel), bool(cycles))
    return observed == {
        "queue-one":    (1, 1, 1, False, True,  False, True),
        "queue-all":    (2, 2, 2, False, True,  False, True),
        "queue-spare":  (2, 1, 1, True,  False, False, False),
        "queue-busy":   (2, 2, 1, False, False, False, False),
        "queue-cancel": (1, 1, 1, False, False, True,  True),
    }[h.plan["scenario"]]


def graph(raw, at=None, expected_process=None, expected_run=None):
    h = History(raw)
    p = h.plan
    if expected_process is not None or expected_run is not None:
        check(p["process"] == expected_process and p["run"] == expected_run, "child identity changed")
    gaps = set()
    if not h.end:
        gaps.add("missing_terminal_record")
    if h.tail:
        gaps.add("trailing_fragment")
    edges, cycles = derive(h, gaps)
    verified = not gaps and control(h, cycles)
    if not verified:
        gaps.add("workload_unconfirmed")
    point = None
    if at is not None:
        selected = tick(at)

        def active(row):
            return tick(row["valid_qpc"][0]) <= selected < tick(row["valid_qpc"][1])

        point = dict(qpc=at, active_edge_ids=[e["edge_id"] for e in edges if active(e)],
                     cycle_ids=[c["cycle_id"] for c in cycles if active(c)])
        if not point["active_edge_ids"]:
            gaps.add("point_outside_supported_intervals")
    resolution = None
    if h.clean:
        resolution = dict(request_id=p["request_id"], outcome="cancelled" if h.cancel else "dispatched",
                          decision=h.ref(h.cancel or h.dispatch), notification=h.ref(h.signal),
                          wait_results=[dict(worker=w, timeout_ms=r["timeout_ms"], result=r["result"],
                                             evidence=h.ref(r)) for w, r in sorted(h.calls.items())])
    report = dict(schema=GRAPH, graph_scope=h.scope, journal_sha256=h.pin, scenario=p["scenario"],
                  run=p["run"], boot_id=p["boot_id"], qpc_hz=p["qpc_hz"], process=p["process"],
                  worker_limit=p["worker_limit"], status="partial" if gaps else "evaluated", control_verified=verified,
                  scope_gaps=sorted(gaps), nodes=list(h.nodes()), edges=edges, cycles=cycles, point=point,
                  resolution=resolution, cleanup_confirmed=h.clean, cleanup_evidence=h.ref(h.end) if h.end else None,
                  source_records=h.lines, trailing_bytes=h.tail, continuous_scheduler_blocking_established=False,
                  deadlock_established=False, deadlock_excluded=False, provider_authenticated=False)
    check(len(encoded(report)) <= LIMIT, "queue graph exceeds limit")
    return report


def render(raw, at, expected):
    report = graph(raw, at)
    ok = report["status"] == "evaluated"
    if expected is None:
        return report, int(not ok)
    actual = sha(encoded(report))
    match = digest(expected) == actual
    return (dict(schema="kn.queue_wait_graph_check.v1", graph_scope=report["graph_scope"],
                 status=report["status"], graph_sha256=actual, matched=match), int(not (ok and match)))
