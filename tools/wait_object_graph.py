"""Build a bounded graph of one recorded event/semaphore observation. Never open a target."""
from owned_module_benchmark import check, decimal, encoded, sha
from saved_etl_comparison import digest


SCHEMA = "kn.wait_object_graph.v1"
LIMIT = 512 << 10


def identity(*parts):
    return sha(encoded([SCHEMA, *parts]))


class Sources:
    """Index only the continuous native prefix and any validated operation chain."""

    def __init__(self, raw, pin, rows, records):
        self.entries = []
        self.native = {}
        self.checkpoints = {}
        offset = 0
        for line, row in enumerate(rows, 1):
            stop = raw.index(b"\n", offset)+1
            key = self.add("journal", pin, line, row["kind"], raw[offset:stop], offset)
            self.native[line] = key
            offset = stop
        for number, checkpoint in enumerate(records):
            self.checkpoints[number] = self.add("checkpoint", sha(records[-1]), number, "checkpoint", checkpoint, 0)

    def add(self, source, pin, number, kind, data, offset):
        record = sha(data)
        key = identity("source", source, pin, number, record)
        self.entries.append(dict(evidence_id=key, source=source, source_sha256=pin, position=number, kind=kind,
                                 byte_offset=offset, byte_length=len(data), record_sha256=record))
        return key

    def line(self, line, *pointers):
        return dict(evidence_id=self.native[line], json_pointers=list(pointers))

    def checkpoint(self, number, *pointers):
        return dict(evidence_id=self.checkpoints[number], json_pointers=list(pointers))


def object_groups(view):
    # A name, a repeated selector or equal snapshot contents never bind two slots.
    groups = [{i} for i in range(len(view["selectors"]))]
    for pair in view["comparisons"]:
        if pair["relation"] == "same":
            a, b = pair["slots"]
            union = groups[a] | groups[b]
            for i in union:
                groups[i] = union
    disputed = {c["slot"] for c in view["property_conflicts"]}
    disputed.update(i for c in view["alias_conflicts"] for i in c["slots"])
    for index, group in enumerate(groups):
        if index == min(group):
            yield sorted(group), bool(group & disputed)


def objects(view, refs, scope):
    nodes, unresolved, by_slot = [], [], {}
    for slots, disputed in object_groups(view):
        observations, evidence, usable = [], [], []
        for index in slots:
            admitted = view["admissions"] and view["admissions"][index]["status"] == "opened"
            seen = any(s["slots"][index]["status"] == "observed" for s in view["snapshots"])
            if disputed or not admitted or not seen:
                reason = "identity_conflict" if disputed else "handle_unconfirmed" if not admitted else "type_unobserved"
                unresolved.append(dict(slot=index, reason=reason))
                continue
            usable.append(index)
            evidence.append(refs.line(1, f"/selectors/{index}"))
            evidence.append(refs.line(2, f"/admissions/{index}", "/comparisons"))
            for sample in view["snapshots"]:
                state = sample["slots"][index]
                observations.append(dict(slot=index, phase=sample["phase"], status=state["status"], state=state["state"],
                                         begin_qpc=sample["begin_qpc"], end_qpc=sample["end_qpc"],
                                         evidence=refs.line(sample["evidence_line"], f"/objects/{index}",
                                                            "/begin_qpc", "/end_qpc")))
        if not usable:
            continue
        key = identity("retained_object", scope, usable)
        for index in usable:
            by_slot[index] = key
        nodes.append(dict(node_id=key, kind=view["selectors"][usable[0]]["type"], member_slots=usable,
                          identity_scope="retained_handles_in_one_journal", owner_semantics="no_exclusive_owner",
                          observations=observations, evidence=evidence))
    return nodes, unresolved, by_slot


def wait_edges(view, rows, refs, scope, issuer, targets):
    wait = view["wait"]
    if wait is None:
        return None, [], "passive_capture"
    if wait["status"] not in ("satisfied", "timeout"):
        return None, [], wait["status"]
    # Keep the whole boolean condition or none of it. Dropping a member
    # changes the meaning of both an AND and an OR expression.
    if len(targets) != len(wait["slots"]) or len(set(targets.values())) != len(targets):
        return None, [], "operands_unconfirmed"
    before = view["snapshots"][0]
    intent, returned = wait["intent_line"], wait["return_line"]
    if (not view["issuer"]["boot_id"] or not all(row["qpc"] and decimal(row["qpc"]) for row in rows[:returned])
            or not all(wait[k] and decimal(wait[k]) for k in ("begin_qpc", "end_qpc"))
            or not decimal(before["begin_qpc"])):
        return None, [], "clock_unconfirmed"
    expression = identity("condition", scope, intent, returned)
    condition = dict(condition_id=expression, mode=wait["mode"], member_slots=wait["slots"],
                     required_count=len(wait["slots"]) if wait["mode"] == "all" else 1,
                     wait_status=wait["status"], result=wait["result"], timeout_ms=wait["timeout_ms"])
    # Bind the first observation to the actual call. The handles row
    # starts BEFORE Open(), so its own timestamp is not a lifetime bound.
    window = dict(begin_qpc=wait["begin_qpc"], end_qpc=wait["end_qpc"])
    retention = dict(from_qpc=before["begin_qpc"], through_qpc=wait["end_qpc"],
                     witness="child_retained_handles")
    effects = {entry["slot"]: entry["action"] for entry in wait["effects"]}
    edges = []
    for slot in wait["slots"]:
        evidence = [refs.line(1, f"/selectors/{slot}", "/mode", "/timeout_ms", "/boot_id", "/qpc_hz"),
                    refs.line(2, f"/admissions/{slot}", "/comparisons"),
                    refs.line(before["evidence_line"], f"/objects/{slot}", "/begin_qpc", "/end_qpc")]
        if "lab" in view:
            evidence.extend([refs.line(view["lab"]["offer_line"], f"/possible_effects/{slot}"),
                             refs.line(view["lab"]["decision_line"], "/status")])
        evidence.extend([refs.line(intent, f"/slots/{slot}", "/wait_all", "/timeout_ms"),
                         refs.line(returned, "/begin_qpc", "/end_qpc", "/result", "/win32")])
        selected = slot in wait["native_satisfied_slots"] if wait["status"] == "satisfied" else None
        edges.append(dict(edge_id=identity("waits_for", expression, slot), relation="waits_for",
                          source_node=issuer, target_node=targets[slot], condition_id=expression, slot=slot,
                          selected_by_wait=selected, observed_effect=effects.get(slot), call_interval=window,
                          object_lifetime=retention, owner_semantics="no_exclusive_owner", timeout_ms=wait["timeout_ms"],
                          cancellation="no_cancellation_parameter", evidence=evidence))
    return condition, edges, "observed_call"


def parent_edge(report, refs, targets, condition, nodes, edges):
    parent = report["parent"]
    signal = report.get("parent_signal")
    outcome = None if not signal else signal["outcome"]
    operation = dict(operation=report["scope"]["operation"], request_sha256=report["request_sha256"],
                     head_sha256=report["head_sha256"], state=report["state"], effect_verified=report["effect_verified"],
                     signal_outcome=outcome, linked_parent_call=False)
    if not (condition and report["effect_verified"] and signal and signal["qualified"]):
        return operation
    slot, call = signal["slot"], signal["call"]
    # The operation reader has already verified the approval, matching
    # child journal, duplicate, live thread samples and post-exit probes.
    key = identity("caller", report["head_sha256"], parent)
    nodes.append(dict(node_id=key, kind="thread", role="parent", generation=parent,
                      evidence=[refs.checkpoint(1, "/payload/parent"), refs.checkpoint(4, "/payload/signal/call/caller")]))
    evidence = [refs.checkpoint(0, "/payload/signal", "/payload/objects"),
                refs.checkpoint(1, "/payload/approval_sha256", "/payload/parent"),
                refs.checkpoint(2, "/payload/child", "/payload/image_binding"),
                refs.checkpoint(3, "/payload/journal_sha256"),
                refs.checkpoint(4, "/payload/journal_sha256", "/payload/signal"),
                refs.checkpoint(5, f"/payload/probe_results/{slot}", "/payload/probe_win32", "/payload/close_win32")]
    member = edges[slot]
    edges.append(dict(edge_id=identity("signals", report["head_sha256"], member["edge_id"]), relation="signals",
                      source_node=key, target_node=targets[slot], slot=slot, action=call["action"],
                      wait_edge_id=member["edge_id"], call_interval=dict(begin_qpc=call["begin_qpc"], end_qpc=call["end_qpc"]),
                      object_lifetime=dict(from_qpc=call["begin_qpc"], through_qpc=call["end_qpc"],
                                           witness="parent_duplicate_compared_before_and_after"),
                      owner_semantics="no_exclusive_owner", timeout_ms=None, cancellation="not_applicable",
                      waiting_sample=signal["waiting_samples"][-1], wait_return_delta_ticks=signal["wait_return_delta_ticks"],
                      evidence=evidence))
    operation["linked_parent_call"] = True
    return operation


def build(raw, view, rows, *, operation=None, records=()):
    """Consume only the validated prefix and, for a local graph, the matching reopened operation."""
    pin, actor = view["receipt_sha256"], view["issuer"]
    check(pin == sha(raw) and len(rows) == view["qualified_prefix_lines"], "different graph source")
    if operation is not None:
        check(records and operation["head_sha256"] == sha(records[-1]) and operation["journal_sha256"] == pin,
              "foreign operation or journal")
    refs = Sources(raw, pin, rows, records)
    scope = identity("journal", pin, actor)
    issuer = identity("issuer", scope)
    nodes, unresolved, targets = objects(view, refs, scope)
    nodes.insert(0, dict(node_id=issuer, kind="thread", role="collector", generation=actor,
                         evidence=[refs.line(1, "/pid", "/process_created", "/tid", "/thread_created", "/run")]))
    condition, edges, reason = wait_edges(view, rows, refs, scope, issuer, targets)
    lab = parent_edge(operation, refs, targets, condition, nodes, edges) if operation is not None else None
    unavailable = [p["slots"] for p in view["comparisons"] if p["relation"] == "unavailable"]
    complete = (view["status"] == "complete" and actor["boot_id"] is not None and not unresolved and
                (condition is not None or reason == "passive_capture") and (lab is None or lab["effect_verified"]))
    return dict(schema=SCHEMA, receipt_sha256=pin, graph_scope=scope, operation=lab,
                status="complete" if complete else "partial", replay_status=view["status"],
                qualified_prefix_lines=len(rows), committed_lines=view["committed_lines"],
                missing_sequences=view["missing_sequences"], trailing_bytes=view["trailing_bytes"],
                close_win32=view["close_win32"], condition=condition, wait_relation_status=reason,
                unavailable_comparisons=unavailable, alias_conflicts=view["alias_conflicts"],
                property_conflicts=view["property_conflicts"],
                nodes=nodes, edges=edges, unresolved_slots=unresolved, source_records=refs.entries,
                deadlock_assessment="not_assessed", continuous_blocking_established=False, kernel_waker_identified=False)


def result(graph, expected=None):
    payload = encoded(graph)
    check(len(payload) <= LIMIT, "wait graph exceeds budget")
    complete = graph["status"] == "complete"
    if expected is None:
        return graph, int(not complete)
    actual = sha(payload)
    matched = digest(expected.lower()) == actual
    return (dict(schema="kn.wait_object_graph_check.v1", receipt_sha256=graph["receipt_sha256"],
                 head_sha256=graph["operation"]["head_sha256"] if graph["operation"] else None,
                 graph_sha256=actual, matched=matched, status=graph["status"]), int(not (complete and matched)))
