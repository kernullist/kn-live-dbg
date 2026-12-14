"""Evidence for one pair of lower READs on the cooperative fixture's single FIFO worker."""

import hashlib
import json
import re


def encode(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def digest(value):
    return hashlib.sha256(encode(value).encode("ascii")).hexdigest()


def intersect(*spans):
    """Return a half-open intersection. An empty interval differs from unavailable evidence."""
    if any(s is None for s in spans):
        return None
    start = max(s[0] for s in spans)
    return [start, max(start, min(s[1] for s in spans))]


def length(span):
    return None if span is None else span[1] - span[0]


def majority(bounds, total):
    if not total or bounds is None:
        return "unresolved"
    if 2 * bounds[0] > total:
        return "consistent"
    return "contradicted" if 2 * bounds[1] <= total else "unresolved"


class Batch:
    """Only consume replay_callers output after all three streams and the caller have been checked."""

    def __init__(self, replay):
        self.replay = replay
        self.record = replay["trace_caller_record"]
        self.sources = dict(capture_epoch=replay["capture_epoch"], trace_caller_pages=self.record["trace_caller_pages"],
                            trace_caller_record_sha256=replay["trace_caller_record_sha256"])
        self.scope = digest(self.sources)
        self.nodes = []
        self.edges = []
        self.gaps = set()
        self.queue = self.node("worker_queue", "fifo", [r["events"][3]["sequence"] for r in replay["requests"][-2:]],
                               worker_limit=1, discipline="fifo")

    def node(self, kind, key, sequences, *, pointers=(), **fields):
        uid = digest([self.scope, kind, key])
        self.nodes.append(dict(node_id=uid, kind=kind, sequences=sequences, caller_pointers=list(pointers), **fields))
        return uid

    def edge(self, source, target, relation, span, meaning, sequences, *, pointers=(),
             cancellation="separate_read_cancellation", timeout="no_independent_deadline"):
        if not length(span):
            return None
        uid = digest([self.scope, source, target, relation])
        self.edges.append(dict(edge_id=uid, source_node=source, target_node=target, relation=relation,
                               valid_qpc=span, owner_semantics=meaning, cancellation=cancellation, timeout=timeout,
                               sequences=sequences, caller_pointers=list(pointers)))
        return uid

    def issuer(self, slot, request, held, evidence):
        # A PID/TID or a reply order alone cannot supply a thread generation.
        samples = self.replay.get("trace_wait_evidence")
        if not samples or samples["trace_wait_clock_issue"]:
            self.gaps.add(samples["trace_wait_clock_issue"] if samples else "issuer_generation_unobserved")
            return None
        binding = self.replay["trace_caller_bindings"][slot]
        link = samples["trace_sample_links"][2 + slot]
        if link["request"] != binding["request"] or link["trace_in_shared_hold"] is not True:
            self.gaps.add("issuer_sample_unqualified")
            return None
        worker = self.record["trace_wait_capture"]["trace_worker_bindings"][slot]
        index = binding["trace_caller_reply_index"]
        refs = [f"/trace_wait_capture/trace_worker_bindings/{slot}",
                f"/trace_wait_capture/trace_worker_samples/{2 + slot}", f"/trace_caller_replies/{index}"]
        thread = self.node("thread", slot, evidence, pointers=refs, generation=worker["trace_worker_plan"],
                           trace_sample_index=2 + slot, trace_caller_slot=slot)
        reply = self.record["trace_caller_replies"][index]
        api = reply["trace_read_api"]
        # ReadFile can itself still be running. Only the bWait=TRUE call
        # brackets an explicit request for a terminal result.
        submission = intersect(held, api["trace_submit_qpc"])
        self.edge(thread, request, "submits", submission, "inside_read_file_bracket", evidence, pointers=refs)
        result = intersect(held, api["trace_result_qpc"])
        edge = self.edge(thread, request, "requires_completion", result, "inside_get_overlapped_result_bracket",
                         evidence, pointers=refs, timeout="no_api_timeout")
        return dict(thread=thread, trace_result_overlap_qpc=result, edge_id=edge,
                    trace_caller_reply_index=index, trace_sample=link, caller_pointers=refs)

    def completion_event(self, slot, node, held, evidence):
        observed = self.replay["trace_event_evidence"]["reads"][slot]
        event = edge = None
        if observed["gap"]:
            self.gaps.add(observed["gap"])
        else:
            refs = observed["caller_pointers"]
            event = self.node("completion_event", observed["trace_event_key"], evidence, pointers=refs,
                              reset="manual", trace_event_round=observed["trace_event_round"])
            edge = self.edge(node, event, "uses_completion_event", held, "overlapped_event_during_lower_hold",
                             evidence, pointers=refs)
        return dict(trace_completion_event=observed, trace_event_node=event, trace_event_edge=edge)

    def signal(self, slot, request, condition):
        signal = request["trace_first_signal"]
        if signal is None:
            return dict(trace_first_signal=None, trace_signal_node=None, trace_signal_edge=None)
        refs = []
        timed = self.replay.get("trace_read_timing")
        if (signal["trace_signal_source"] == "resume_command" and timed and
                not timed["trace_timed_reads"][slot]["trace_read_clock_issue"]):
            refs.append("/trace_control_clock/trace_resume_qpc")
        seq = signal["trace_signal_sequences"]
        node = self.node("signal_call", request["request"], seq, pointers=refs,
                         trace_signal_source=signal["trace_signal_source"], trace_signal_span=signal["trace_signal_span"])
        edge = self.edge(node, condition, "sets_event", signal["trace_signal_span"],
                         "first_notification_call_bracket", seq, pointers=refs)
        return dict(trace_first_signal=signal, trace_signal_node=node, trace_signal_edge=edge)

    def read(self, slot, instances):
        request = self.replay["requests"][-2 + slot]
        binding = self.replay["trace_caller_bindings"][slot]
        events = request["events"]
        pending = events[3]
        choice = next(e for e in events[4:] if e["layer"] == "lower" and
                      e["kind"] in ("pre_complete_selected", "pre_forward_selected"))
        held = [pending["qpc"], choice["qpc"]]
        evidence = [pending["sequence"], choice["sequence"]]
        node = self.node("request", request["request"], [events[0]["sequence"], *evidence],
                         request=request["request"], topology=pending["topology"])
        upper = next(e for e in events if e["layer"] == "upper" and e["kind"] in ("post_observed", "draining"))
        self.edge(node, instances["upper"], "observed_at", [events[0]["qpc"], upper["qpc"]],
                  "upper_dispatch_to_" + upper["kind"], [events[0]["sequence"], upper["sequence"]])
        self.edge(node, instances["lower"], "held_by", held, "lower_pending_until_disposition", evidence)
        if binding["trace_caller_lower"]["comparison"] != "agrees":
            self.gaps.add("lower_result_unconfirmed")
        if request["upper_status"] is not None and binding["trace_caller_upper"]["comparison"] != "agrees":
            self.gaps.add("upper_result_unconfirmed")
        issuer = self.issuer(slot, node, held, evidence)
        detail = request.get("trace_lower_wait")
        service = condition = None
        queue = request.get("trace_queue")
        bounds = [held[0], detail["trace_wait_span"][0] if detail else held[1]]
        extra = {}
        if "trace_event_evidence" in self.replay:
            extra.update(self.completion_event(slot, node, held, evidence))
        if queue:
            removed = queue["trace_queue_span"][1]
            bounds = [removed, removed]
            queued = self.edge(node, self.queue, "queued_on", queue["trace_queue_span"],
                               "pending_until_observed_dequeue",
                               [queue["trace_enqueue_sequence"], queue["trace_dequeue_sequence"]])
            extra.update(trace_queue=queue, trace_queued_edge=queued)
        if detail:
            span = detail["trace_wait_span"]
            seq = detail["trace_wait_sequences"]
            condition_node = self.node("wait_condition", request["request"], seq[1:3],
                                       condition="resume_event_or_cancel_or_deadline")
            if "trace_first_signal" in request:
                extra.update(self.signal(slot, request, condition_node))
            if queue:
                service = self.edge(self.queue, node, "servicing", [removed, held[1]],
                                    "sole_worker_from_dequeue_through_choice",
                                    [queue["trace_dequeue_sequence"], seq[-1]])
            else:
                service = self.edge(self.queue, node, "servicing", [span[0], held[1]],
                                    "sole_worker_from_wait_entry_through_choice", seq)
            condition = self.edge(node, condition_node, "checks_condition", span, "inside_wait_pre_bracket", seq[1:3],
                                  cancellation="cooperative_and_polled", timeout="finite_wait_pre_deadline")
        else:
            self.gaps.add("lower_wait_not_recorded")
        return dict(node_id=node, request=request["request"], trace_pending_span=held, trace_lower_wait=detail,
                    trace_queue_end_bounds=bounds, **extra,
                    trace_service_edge=service, trace_condition_edge=condition, trace_issuer=issuer,
                    trace_caller_bindings=binding, upper_status=request["upper_status"], sequences=evidence)

    def path(self, first, second):
        # InsertTailList and PrePending share the lock. Only this worker
        # removes from the head and it chooses the earlier disposition
        # before it can take the next item. Keep this prefix distinct
        # from the additional time observed on v3 until actual removal.
        start, end = second["trace_pending_span"]
        earliest = first["trace_pending_span"][1]
        latest = second["trace_queue_end_bounds"][1]
        if not start <= earliest <= latest <= end or first["sequences"][1] >= second["sequences"][1]:
            raise ValueError("inconsistent lower READ queue order")
        known = [start, earliest]
        evidence = [*first["sequences"], *second["sequences"]]
        extra = {}
        if "trace_queue" in second:
            queued = second["trace_queued_edge"]
            evidence.append(second["trace_queue"]["trace_dequeue_sequence"])
            extra.update(trace_queue_span=second["trace_queue"]["trace_queue_span"],
                         trace_choice_to_dequeue_qpc=[earliest, latest])
        else:
            second["trace_queue_end_bounds"][0] = earliest
            queued = self.edge(second["node_id"], self.queue, "queued_on", known,
                               "earlier_disposition_still_outstanding", evidence)
        wait = first["trace_lower_wait"]
        during = intersect(known, wait["trace_wait_span"] if wait else None)
        issuer = second["trace_issuer"]
        overlap = intersect(during, issuer["trace_result_overlap_qpc"] if issuer else None)
        path = []
        if length(overlap):
            path = [issuer["edge_id"], queued, first["trace_service_edge"], first["trace_condition_edge"]]
        bounds = [tick - start for tick in second["trace_queue_end_bounds"]]
        if second["trace_lower_wait"]:
            evidence = [*evidence, second["trace_lower_wait"]["trace_wait_sequences"][1]]
        return dict(trace_fifo_qpc=known, trace_queue_ticks=bounds, trace_fifo_wait_qpc=during,
                    trace_chain_qpc=overlap, trace_chain_edges=path, trace_queued_edge=queued,
                    trace_queue_majority=majority(bounds, end - start), sequences=evidence, **extra)


def build(replay, at=None):
    batch = Batch(replay)
    pair = replay["requests"][-2:]
    events = sorted((e for r in pair for e in r["events"]), key=lambda e: e["sequence"])
    if any(a["qpc"] > b["qpc"] for a, b in zip(events, events[1:])):
        raise ValueError("reversed provider clock in READ graph")
    instances = {}
    for layer, index in (("upper", 0), ("lower", 2)):
        first, second = [r["events"][index] for r in pair]
        instances[layer] = batch.node("filter_instance", first["instance"], [first["sequence"], second["sequence"]],
                                      instance=first["instance"], topology=first["topology"], layer=layer)
    reads = [batch.read(slot, instances) for slot in range(2)]
    path = batch.path(*reads)
    point = None
    if at is not None:
        if not re.fullmatch(r"0|[1-9][0-9]{0,19}", at) or int(at) >= 1 << 64:
            raise ValueError("invalid graph QPC tick")
        active = [e["edge_id"] for e in batch.edges if e["valid_qpc"][0] <= int(at) < e["valid_qpc"][1]]
        if not active:
            batch.gaps.add("point_outside_supported_intervals")
        point = dict(qpc=at, active_edge_ids=active)
    schema = "kn.pending_io_graph.v2" if "trace_queue_span" in path else "kn.pending_io_graph.v1"
    if "trace_first_signal" in reads[0]:
        schema = "kn.pending_io_graph.v3"
    if "trace_event_evidence" in replay:
        schema = "kn.pending_io_graph.v4"
    return dict(schema=schema, graph_scope=batch.scope, **batch.sources,
                qpc_frequency=replay["qpc_frequency"], trace_wire_version=replay.get("trace_wire_version", 1),
                status="partial" if batch.gaps else "evaluated", scope_gaps=sorted(batch.gaps),
                nodes=batch.nodes, edges=batch.edges, events=events, reads=reads, point=point,
                trace_queue_path=path, provider_authenticated=False, continuous_scheduler_blocking_established=False,
                wait_cause_established=False, deadlock_established=False, deadlock_excluded=False)


def render(replay, at, expected):
    graph = build(replay, at)
    body = encode(graph)
    if len(body) > 256 * 1024:
        raise ValueError("pending READ graph exceeds limit")
    ok = graph["status"] == "evaluated"
    if expected is None:
        return body, int(not ok)
    if not re.fullmatch("[a-fA-F0-9]{64}", expected):
        raise ValueError("invalid graph SHA-256")
    actual = digest(graph)
    matched = actual == expected.lower()
    schema = graph["schema"].replace("pending_io_graph.", "pending_io_graph_check.")
    receipt = dict(schema=schema, graph_scope=graph["graph_scope"],
                   graph_sha256=actual, matched=matched, status=graph["status"])
    return encode(receipt) + "\n", int(not (ok and matched))
