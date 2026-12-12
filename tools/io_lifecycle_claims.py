"""Evaluate a single retained directory request using the qualified lifecycle replay."""
import hashlib
import json
import re


POLICY = "kn.io_lifetime_claim_policy.v1"
MAX_PROPOSAL = 32 * 1024
MAX_IDS = 32
TIMEOUT, INCOMPLETE, ABORTED, ENUM_DIR, FAILED = 258, 996, 995, 1022, 0xffffffff
COMMON = {
    "request_admitted": "admission_return",
    "submission_accepted": "bound_submission_return",
    "pending_at_initial_probe": "bound_initial_pending_or_terminal_result",
    "cancellation_accepted": "bound_cancel_return",
    "final_io_succeeded": "confirmed_final_io_result",
    "final_io_aborted": "confirmed_final_io_result",
    "both_closes_succeeded": "both_close_returns",
}


def require(test, reason):
    if not test:
        raise ValueError(reason)


def issuer(plan):
    return {k: plan[k] for k in ("run", "pid", "process_created", "tid", "thread_created")}


def validate(proposal, pin, target, generation, claims):
    require(type(proposal) is dict and proposal.keys() == set("schema policy receipt_sha256 issuer generation claims".split())
            and proposal["schema"] == "kn.io_lifetime_claim_proposal.v1" and proposal["policy"] == POLICY,
            "invalid I/O claim proposal")
    other = proposal["issuer"]
    require(proposal["receipt_sha256"] == pin and type(proposal["generation"]) is int and proposal["generation"] == generation
            and type(other) is dict and other.keys() == target.keys()
            and all(type(other[k]) is type(v) and other[k] == v for k, v in target.items()),
            "proposal does not match the receipt, issuer and generation")
    proposed = proposal["claims"]
    require(type(proposed) is list and 1 <= len(proposed) <= len(claims), "invalid proposed claim count")
    seen = set()
    for item in proposed:
        require(type(item) is dict and item.keys() == {"claim", "verdict", "evidence_ids"}, "invalid claim fields")
        name, ids = item["claim"], item["evidence_ids"]
        require(type(name) is str and name in claims and name not in seen and item["verdict"] in ("supported", "refuted"),
                "invalid or repeated I/O claim")
        seen.add(name)
        require(type(ids) is list and 1 <= len(ids) <= MAX_IDS
                and all(type(i) is str and re.fullmatch("[0-9a-f]{64}", i) for i in ids) and len(set(ids)) == len(ids),
                "invalid evidence IDs")
    return proposed


def prepare(plan, pin, generation, mode, committed, budget, proposal, proposal_hash):
    claims = dict(COMMON)
    if mode == "port":
        claims["packet_dequeued_during_monitor"] = "bound_packet_phase_and_confirmed_final_result"
        for name in ("final_io_succeeded", "final_io_aborted"):
            claims[name] = "matching_packet_and_confirmed_final_result"
    else:
        claims["selected_on_last_wait"] = "qualified_last_member_wait_return"
        if mode == "wait_all":
            claims["pending_at_post_wait_probe"] = "bound_post_wait_pending_or_terminal_result"
    proposed = validate(proposal, pin, issuer(plan), generation, claims) if proposal_hash is not None else []
    operation = dict(goal="check_recorded_directory_request", allowed_source=plan["schema"], operation="replay_request_generation",
                     hypotheses=list(claims), selected_claims=[p["claim"] for p in proposed] or list(claims),
                     prerequisites=claims, committed_lines=committed, max_committed_lines=budget, evaluated_lines=0,
                     max_additional_observations=0, max_proposal_bytes=MAX_PROPOSAL, max_evidence_ids_per_claim=MAX_IDS,
                     stop_conditions=["line_budget_exceeded", "pinned_source_exhausted", "proposal_not_verified"])
    report = dict(schema="kn.io_lifetime_investigation.v1", policy=POLICY, receipt_sha256=pin, issuer=None,
                  generation=generation, mode=mode, plan=operation, status="deferred", stop_reason="line_budget_exceeded",
                  replay_status=None, coverage=None, facts=[], sources=[], hypotheses=[], missing_observations=[],
                  proposal_sha256=proposal_hash, proposal_checks=[], provider_authenticated=False,
                  kernel_irp_generation_bound=False, cancellation_cause_established=False, cross_capture_joins=False)
    return report, proposed


def verify(proposal, hypotheses):
    by_name = {h["claim"]: h for h in hypotheses}
    checks = []
    for claim in proposal:
        decision = by_name[claim["claim"]]
        groups = decision["required_evidence_groups"]
        supplied = set(claim["evidence_ids"])
        if decision["verdict"] != claim["verdict"] or not groups:
            result = "verdict_not_established"
        elif not supplied.issubset(key for group in groups for key in group):
            result = "citation_outside_decisive_evidence"
        elif not all(supplied.intersection(group) for group in groups):
            result = "missing_required_witness"
        else:
            result = "verified"
        checks.append(dict(claim=claim["claim"], proposed_verdict=claim["verdict"], evidence_ids=claim["evidence_ids"], result=result))
    return checks


def binding_conflict(request, rows, port):
    """Do not transfer observations to a generation with inconsistent arguments."""
    lines = request["observation_lines"]
    if "submit" not in lines:
        return False
    submit = rows[lines["submit"]-1]
    if port:
        opened = rows[1]["port_handle"]
        association = rows[lines["associate"]-1]
        return (association["port_handle"] != opened or association["directory_handle"] == opened or
                association["directory_handle"] != submit["directory_handle"])
    if "operation_event" not in submit:
        return False
    if submit["operation_event"] != rows[lines["admit"]-1]["created_event"]:
        return True
    # These providers retain separate event, directory and OVERLAPPED resources.
    handles = {submit["operation_event"], submit["directory_handle"]}
    if len(handles) != 2:
        return True
    return any(r["kind"] == "submit" and r["generation"] != request["generation"]
               and (r["overlapped"] == submit["overlapped"] or handles.intersection((r["directory_handle"], r["operation_event"])))
               for r in rows)


def pending(row):
    if row["error"] == INCOMPLETE:
        return True
    if row["event_result"] == 0 and (row["ok"] or row["error"] in (ABORTED, ENUM_DIR)):
        return False
    return None


def evaluate(report, proposed, view, rows, sources, disputes):
    generation, mode = report["generation"], report["mode"]
    port = mode == "port"
    records = view["requests"]
    requests = [r["handle_observations"] for r in records] if port else records
    request = requests[generation-1]
    lines = request["observation_lines"]
    conflicts = {r["generation"] for r in requests if binding_conflict(r, rows, port)
                 or any(s["state"] == "IdentityConflict" for s in r["states"])}
    bound = generation not in conflicts
    report.update(issuer=issuer(rows[0]), sources=sources)
    report["plan"]["evaluated_lines"] = len(rows)

    def fact(kind, citations, **values):
        data = dict(kind=kind, generation=generation, evidence_lines=sorted({1, *citations}), **values)
        encoded = json.dumps(["kn.io_lifetime_fact.v1", report["receipt_sha256"], data], sort_keys=True,
                             separators=(",", ":"), allow_nan=False).encode("ascii")
        key = hashlib.sha256(encoded).hexdigest()
        report["facts"].append(dict(id=key, **data))
        return key

    def observation(kind, *fields, extra=()):
        if kind not in lines:
            return None
        line = lines[kind]
        return fact(kind, [line, *extra], **{field: rows[line-1][field] for field in fields})

    def decide(claim, outcome, *ids):
        if outcome is not None:
            require(type(outcome) is bool and ids and all(ids), "decision without original evidence")
        else:
            ids = ()
            if claim in report["plan"]["selected_claims"]:
                report["missing_observations"].append(dict(claim=claim, required_observation=report["plan"]["prerequisites"][claim]))
        report["hypotheses"].append(dict(claim=claim, verdict="inconclusive" if outcome is None else "supported" if outcome else "refuted",
                                         supporting_facts=list(ids) if outcome is True else [],
                                         counterevidence=list(ids) if outcome is False else [],
                                         required_evidence_groups=[[i] for i in ids]))

    admission = observation("admit", "stage", "error")
    decide("request_admitted", request["admission"]["stage"] == "ready" if admission else None, admission)
    intent = [lines[k] for k in ("associate", "issue") if k in lines]
    if port and "associate" in lines:
        intent.append(2)  # port_open follows the plan.
    submission = observation("submit", "ok", "error", extra=intent)
    accepted = rows[lines["submit"]-1]["ok"] if submission and bound else None
    decide("submission_accepted", accepted, admission, submission)

    def probe(kind, name, *context):
        key = observation(kind, "ok", "error", "event_result", "bytes")
        value = pending(rows[lines[kind]-1]) if accepted and key and all(context) else None
        decide(name, value, admission, submission, *context, key)

    probe("probe", "pending_at_initial_probe")
    cancel = observation("cancel", "ok", "error")
    member = records[generation-1]
    cancel_bound = bound and (not port or member["cancellation_bound"] is True)
    cancel_ok = rows[lines["cancel"]-1]["ok"] if accepted and cancel and cancel_bound else None
    decide("cancellation_accepted", cancel_ok, admission, submission, cancel)

    result = observation("result", "ok", "error", "event_result", "bytes")
    final_ids = [admission, submission, result]
    outcome = request["observed_completion"]
    confirmed = bool(accepted and result and outcome and outcome["evidence_line"] == lines["result"])
    packet = None
    if port:
        packet = next((w for w in view["waits"] if w["joined_generation"] == generation), None)
        if packet:
            final_ids.append(fact("dequeue", [packet["port_open_line"], packet["phase_line"], packet["evidence_line"]],
                                  phase=packet["phase"], relation=packet["relation"], correspondence=member["correspondence"]))
        confirmed = bool(confirmed and packet and member["correspondence"] == "packet_and_result_agree"
                         and member["packet_outcome"] == outcome["outcome"])
    decide("final_io_succeeded", outcome["win32_error"] is None if confirmed else None, *final_ids)
    decide("final_io_aborted", outcome["win32_error"] == ABORTED if confirmed else None, *final_ids)
    release = observation("release", "close_attempted", "directory_error", "event_error")
    closed = request["resources_released"] if release and bound and rows[lines["release"]-1]["close_attempted"] else None
    decide("both_closes_succeeded", closed, admission, release)

    if port:
        decide("packet_dequeued_during_monitor", packet["phase"] == "monitor" if confirmed else None, *final_ids)
    else:
        selected = wait_id = None
        for line in range(len(rows), 0, -1):
            wait = rows[line-1]
            if wait["kind"] != "wait" or generation not in wait["generations"]:
                continue
            roster, rc = wait["generations"], wait["result"]
            qualified = line not in disputes and not conflicts.intersection(roster)
            if qualified and rc != FAILED:
                selected = rc != TIMEOUT and (mode == "wait_all" or roster[rc] == generation)
            witnesses = [index for g in roster for index in requests[g-1]["observation_lines"].values()]
            wait_id = fact("wait", [line, *witnesses], generations=roster, result=rc, error=wait["error"], qualified=qualified)
            break
        decide("selected_on_last_wait", selected, admission, submission, wait_id)
        if mode == "wait_all":
            probe("wait_probe", "pending_at_post_wait_probe", wait_id if selected is not None else None)

    checks = verify(proposed, report["hypotheses"])
    rejected = any(c["result"] != "verified" for c in checks)
    full = (view["journal_complete"] and len(rows) == view["committed_lines"] and not view["trailing_bytes"]
            and not conflicts and not disputes and all(r["resources_released"] and r["observed_completion"] for r in requests))
    if port:
        full = full and view["status"] == "complete"
    else:
        full = full and not any(r["kind"] == "wait" and r["result"] == FAILED for r in rows)
    coverage = {k: view[k] for k in ("journal_complete", "qualified_prefix_lines", "trailing_bytes", "missing_sequences")}
    coverage.update(planned=len(requests), conflicting_generations=sorted(conflicts), disputed_wait_lines=sorted(disputes),
                    cancellation_bound=cancel_bound if cancel else None, packet_correspondence=member.get("correspondence"))
    report.update(coverage=coverage, replay_status="complete" if full else "partial", proposal_checks=checks,
                  status="rejected" if rejected else "evaluated",
                  stop_reason="proposal_not_verified" if rejected else "pinned_source_exhausted")
    return report
