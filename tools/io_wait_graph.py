"""Build one historical directory wait graph from verified native records and their replay."""
import hashlib
import json
import re


SCHEMA = "kn.io_wait_graph.v1"
LIMIT = 512 << 10
TIMEOUT, FAILED = 258, 0xffffffff


def encode(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)+"\n").encode("ascii")


def key(*parts):
    return hashlib.sha256(encode([SCHEMA, *parts])).hexdigest()


class Journal:
    """Only the consecutive, pinned prefix may supply identifiers or references."""

    def __init__(self, rows, lines, pin):
        self.rows = rows
        self.pin = pin
        self.plan = rows[0]
        self.scope = key("journal", pin, self.plan["run"], self.plan["schema"])
        self.records = []
        self.index = {}
        for line, row in zip(lines, rows, strict=True):
            n = line["line"]
            self.index.setdefault(row["kind"], n)
            self.records.append(dict(evidence_id=key("record", self.scope, n, line["line_sha256"]),
                                     source_sha256=pin, record_sha256=line["line_sha256"], line=n,
                                     byte_offset=line["byte_offset"], byte_length=line["byte_length"],
                                     kind=row["kind"], generation=row["generation"]))

    def ref(self, n, *paths):
        return dict(evidence_id=self.records[n-1]["evidence_id"], json_pointers=list(paths or ("",)))

    def row(self, n):
        return self.rows[n-1]

    def node(self, kind, generation=0):
        return key("node", self.scope, kind, generation)


def request_record(journal, request, port):
    op = request["handle_observations"] if port else request
    g = op["generation"]
    lines = op["observation_lines"]
    issues = []
    submit = journal.row(lines["submit"]) if "submit" in lines else None
    if not submit or not submit["ok"]:
        issues.append("no_accepted_submission")
    if not op["resources_released"]:
        issues.append("release_unconfirmed")
    if op["outcome"] == "UnknownOutcome" or not op["native_final_result"]:
        issues.append("terminal_result_unconfirmed")
    if any(s["state"] == "IdentityConflict" for s in op["states"]):
        issues.append("request_identity_conflict")
    if port:
        if request["cancellation_bound"] is False:
            issues.append("cancellation_identity_conflict")
        if request["correspondence"] != "packet_and_result_agree":
            issues.append("packet_result_unconfirmed")
    cancellation = None
    if "cancel" in lines:
        cancel = journal.row(lines["cancel"])
        fields = ("directory_handle", "overlapped") if port else ("directory_handle", "overlapped", "operation_event")
        bound = (all(cancel[k] == submit[k] for k in fields) if all(k in cancel for k in fields) else None)
        cancellation = dict(arguments_match=bound, accepted=cancel["ok"], win32_error=cancel["error"],
                            call_tick_ms=[str(cancel["start"]), str(cancel["tick"])],
                            evidence=journal.ref(lines["cancel"]))
    admission = journal.row(lines["admit"]) if "admit" in lines else None
    return dict(node_id=journal.node("request", g), kind="request", generation=g,
                admitted=bool(admission and admission["stage"] == "ready"),
                directory_identity=(key("directory", journal.scope, admission["volume"], admission["file_id"])
                                    if admission and admission["stage"] == "ready" else None),
                submitted=bool(submit and submit["ok"]), cancellation_attempt=cancellation,
                observed_outcome=op["outcome"], released=op["resources_released"],
                packet_correspondence=request["correspondence"] if port else None,
                issues=issues, evidence=[journal.ref(n) for n in sorted(lines.values())])


def condition(journal, line, mode, members, phase_line):
    row = journal.row(line)
    w = row.get("event_witness")
    return dict(condition_id=key("condition", journal.scope, line), mode=mode, wait_line=line,
                phase=journal.row(phase_line)["kind"], member_generations=members,
                call_tick_ms=[str(row["start"]), str(row["tick"])],
                call_qpc=[w["wait_begin_qpc"], w["wait_return_qpc"]] if w else None,
                timeout_ms=row["timeout_ms"], win32_error=row["error"], issues=[],
                qualified_generations=[], edge_ids=[],
                evidence=[journal.ref(phase_line), journal.ref(line)])


def edge(journal, edges, cond, relation, source, target, semantics, evidence, **fields):
    uid = key("edge", journal.scope, cond["condition_id"], relation, source, target)
    cond["edge_ids"].append(uid)
    edges.append(dict(edge_id=uid, relation=relation, source_node=source, target_node=target,
                      condition_id=cond["condition_id"], owner_semantics=semantics,
                      call_tick_ms=cond["call_tick_ms"], call_qpc=cond["call_qpc"],
                      timeout_ms=cond["timeout_ms"], cancellation="separate_request_cancellation",
                      evidence=[journal.ref(1), *evidence], **fields))


def event_clock_issue(journal, gens, witness):
    # The same thread submits every operation before it starts monitoring.
    # Timed schemas have a second, higher-resolution clock for this ordering.
    first = int(witness["wait_begin_qpc"] or 0)
    previous = 0
    for row in journal.rows:
        if row["kind"] != "submit" or "submit_begin_qpc" not in row or row["generation"] not in gens:
            continue
        start, end = (int(row[k] or 0) for k in ("submit_begin_qpc", "submit_return_qpc"))
        if not 0 < start <= end <= first or previous > start:
            return True
        previous = end
    return False


def event_conditions(journal, view, requests, nodes, edges, terminal_ok):
    all_wait = "wait_all" in view
    proofs = {p["wait_line"]: p for p in view.get("event_waits", ())}
    emitted = set()
    for line, row in enumerate(journal.rows, 1):
        if row["kind"] != "wait":
            continue
        gens = row["generations"]
        cond = condition(journal, line, "all" if all_wait else "any", gens, journal.index["monitor"])
        rc = row["result"]
        selected = (gens if all_wait else [gens[rc]]) if rc < len(gens) else []
        cond.update(required_count=len(gens) if all_wait else 1, native_result=rc,
                    native_generations=selected, sole_signaled_at_return=None, last_signal_generation=None)
        proof = proofs.get(line)
        if not proof:
            cond["issues"].append("event_witness_missing")
        else:
            cond["issues"].extend(proof["issues"])
            if event_clock_issue(journal, gens, row["event_witness"]):
                cond["issues"].append("submission_clock_conflict")
        if not terminal_ok:
            cond["issues"].append("terminal_evidence_conflict")
        if any(requests[g]["issues"] for g in gens):
            cond["issues"].append("request_lifetime_unqualified")
        if rc == FAILED:
            cond["issues"].append("native_wait_failed")
        if cond["issues"]:
            # A disputed slot invalidates the whole AND/OR condition.
            yield cond
            continue
        cond.update(qualified_generations=proof["satisfied_generations"],
                    sole_signaled_at_return=proof["sole_signaled_at_return"],
                    last_signal_generation=proof["last_signal_generation"])
        for m in proof["members"]:
            i, g, refs = m["slot"], m["generation"], m["request_lines"]
            obj = journal.node("event", g)
            if g not in emitted:
                emitted.add(g)
                nodes.append(dict(node_id=obj, kind="manual_reset_event", generation=g,
                                  evidence=[journal.ref(refs["admit"], "/created_event"),
                                            journal.ref(refs["submit"], "/operation_event"),
                                            journal.ref(refs["release"], "/checked_event", "/quiesce_result")]))
            paths = [journal.ref(line, "/generations", "/result", f"/event_witness/slots/{i}"),
                     *requests[g]["evidence"]]
            slot = row["event_witness"]["slots"][i]
            edge(journal, edges, cond, "waits_for", journal.node("thread"), obj, "no_exclusive_owner", paths,
                 slot=i, generation=g, selected=g in cond["qualified_generations"],
                 signaled_before_call=slot["before"]["wait_result"] == 0,
                 clear_probe_in_call=m["interior_clear_probe"])
            edge(journal, edges, cond, "requires_completion", obj, requests[g]["node_id"],
                 "private_event_for_one_request", paths, slot=i, generation=g)
        yield cond

def port_conditions(journal, view, requests, nodes, edges):
    opened, closed = view["port_open"], view["port_close"]
    usable = bool(opened and opened["ok"] and closed and closed["ok"] and view["port_close_matches_open"])
    # The private port stays open through every directory request. A
    # simultaneous directory handle with that value disputes the queue
    # itself, including calls that returned some other request's packet.
    if usable and any(r.get("directory_handle") == opened["port_handle"] for r in journal.rows):
        usable = False
    queue = journal.node("port")
    if usable:
        refs = [journal.ref(journal.index[k]) for k in ("port_open", "port_close")]
        nodes.append(dict(node_id=queue, kind="completion_port", owner_semantics="queue_without_exclusive_owner",
                          evidence=refs))
    for wait in view["waits"]:
        line, gens = wait["evidence_line"], wait["outstanding_generations"]
        cond = condition(journal, line, "queue", gens, wait["phase_line"])
        cond.update(required_count=None, native_result=wait["relation"],
                    native_generations=[] if wait["reported_generation"] is None else [wait["reported_generation"]])
        if not usable or wait["port_handle"] != opened["port_handle"]:
            cond["issues"].append("port_lifetime_unqualified")
            yield cond
            continue
        # A dequeue waits for the port. Its candidate set is not an array of wait handles.
        edge(journal, edges, cond, "waits_for", journal.node("thread"), queue,
             "queue_without_exclusive_owner", [*refs, *cond["evidence"]])
        g = wait["joined_generation"]
        if g is None:
            if wait["relation"] != "timeout_without_packet":
                cond["issues"].append(wait["relation"])
        elif requests[g]["issues"] or view["requests"][g-1]["dequeue_line"] != line:
            cond["issues"].append("packet_result_unconfirmed")
        else:
            cond["qualified_generations"] = [g]
            edge(journal, edges, cond, "returns_completion_for", queue, requests[g]["node_id"],
                 "packet_key_and_request_storage", [*refs, journal.ref(line), *requests[g]["evidence"]],
                 generation=g, packet_outcome=view["requests"][g-1]["packet_outcome"])
        yield cond


def build(rows, lines, view, terminal, generation):
    journal = Journal(rows, lines, view["receipt_sha256"])
    port = "port_open" in view
    gaps = []
    if not view["journal_complete"] or view["missing_sequences"] or view["trailing_bytes"]:
        gaps.append("incomplete_journal")
    thread = dict(node_id=journal.node("thread"), kind="thread",
                  generation={k: journal.plan[k] for k in ("pid", "process_created", "tid", "thread_created")},
                  evidence=[journal.ref(1)])
    requests = {r["generation"]: request_record(journal, r, port) for r in view["requests"]}
    nodes, edges = [thread, *requests.values()], []
    terminal_ok = True
    terminal_check = None
    if terminal is not None:
        terminal_ok = (terminal["status"] == "both_original_results_observed" and
                       (terminal["source"] == "event" or terminal["port_status"] == "both_kernel_completion_packets_observed"))
        terminal_check = dict(source=terminal["source"], results=terminal["status"], packets=terminal["port_status"],
                              evidence=[journal.ref(i) for i, r in enumerate(rows, 1)
                                        if r["kind"] in ("plan", "submit", "result", "end")])
        if not terminal_ok:
            gaps.append("terminal_evidence_unqualified")
    if port:
        conditions = list(port_conditions(journal, view, requests, nodes, edges))
        if view["status"] != "complete":
            gaps.append("port_assessment_partial")
    else:
        conditions = list(event_conditions(journal, view, requests, nodes, edges, terminal_ok))
    if not conditions:
        gaps.append("no_wait_observed")
    if any(r["issues"] for r in requests.values()):
        gaps.append("request_evidence_incomplete")
    if any(c["issues"] for c in conditions):
        gaps.append("wait_evidence_incomplete")
    focus = None
    if generation is not None:
        if generation not in requests:
            raise ValueError("generation outside the original plan")
        focus = dict(request_node_id=requests[generation]["node_id"], generation=generation,
                     condition_ids=[c["condition_id"] for c in conditions if generation in c["member_generations"]],
                     return_lines=[c["wait_line"] for c in conditions if generation in c["qualified_generations"]])
    return dict(schema=SCHEMA, graph_scope=journal.scope, journal_sha256=journal.pin, run=journal.plan["run"],
                status="partial" if gaps else "evaluated", scope_gaps=gaps,
                journal_schema=journal.plan["schema"], clock=journal.plan["clock"],
                qpc_hz=journal.plan.get("event_qpc_frequency"), qualified_prefix_lines=len(rows),
                missing_sequences=view["missing_sequences"], trailing_bytes=view["trailing_bytes"],
                unjoined_records=view["unjoined_records"], source_records=journal.records, terminal_check=terminal_check,
                nodes=nodes, edges=edges, conditions=conditions, focus=focus,
                kernel_irp_generation_bound=False, kernel_waker_identified=False, cross_capture_joins=False,
                provider_authenticated=False, continuous_scheduler_blocking_established=False,
                deadlock_established=False, deadlock_excluded=False)


def render(rows, lines, view, terminal=None, generation=None, expected=None):
    graph = build(rows, lines, view, terminal, generation)
    raw = encode(graph)
    if len(raw) > LIMIT:
        raise ValueError("directory wait graph exceeds limit")
    ok = graph["status"] == "evaluated"
    if expected is None:
        return raw, int(not ok)
    if not re.fullmatch("[a-f0-9]{64}", expected):
        raise ValueError("invalid graph SHA-256")
    actual = hashlib.sha256(raw).hexdigest()
    matched = expected == actual
    receipt = dict(schema="kn.io_wait_graph_check.v1", graph_scope=graph["graph_scope"],
                   status=graph["status"], graph_sha256=actual, matched=matched)
    return encode(receipt), int(not (ok and matched))
