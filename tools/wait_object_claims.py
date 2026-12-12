"""Check typed claims about one event or semaphore in an already pinned journal."""
from owned_module_benchmark import check, encoded, fields, sha, uint
from saved_etl_comparison import digest


POLICY = "kn.wait_object_claim_policy.v1"
MAX_PROPOSAL = 32 * 1024
MAX_IDS = 32
SAMPLE_CLAIMS = {
    "first_snapshot_ready": "qualified_first_snapshot",
    "ready_at_every_planned_snapshot": "complete_snapshot_series_or_one_not_ready",
    "change_between_adjacent_snapshots": "two_adjacent_qualified_different_values",
}
WAIT_CLAIMS = {
    "wait_satisfied": "successful_or_timeout_return",
    "slot_selected_by_wait": "successful_return_with_ordered_operands",
    "wait_consumed_signal_or_permit": "successful_selection_and_qualified_object_effect",
    "slot_matches_wait_only_transition": "ordered_before_and_after_samples_and_known_wait_effect",
}
LAB_CLAIMS = {"lab_wait_approved": "matching_offer_and_recorded_decision"}


def validate_proposal(proposal, pin, issuer, slot, claims):
    fields(proposal, "schema policy receipt_sha256 issuer slot claims", "wait object proposal")
    check(proposal["schema"] == "kn.wait_object_claim_proposal.v1" and proposal["policy"] == POLICY,
          "unsupported wait object proposal")
    check(proposal["receipt_sha256"] == pin and uint(proposal["slot"], 15) == slot,
          "proposal does not match this journal and slot")
    other = proposal["issuer"]
    fields(other, " ".join(issuer), "issuing thread")
    check(all(type(other[key]) is type(value) and other[key] == value for key, value in issuer.items()),
          "proposal identifies another issuing thread or run")
    rows = proposal["claims"]
    check(type(rows) is list and 1 <= len(rows) <= len(claims), "invalid proposed claim count")
    seen = set()
    for row in rows:
        fields(row, "claim verdict evidence_ids", "wait object claim")
        name, ids = row["claim"], row["evidence_ids"]
        check(type(name) is str and name in claims and name not in seen and row["verdict"] in ("supported", "refuted"),
              "invalid proposed wait object claim")
        seen.add(name)
        check(type(ids) is list and 1 <= len(ids) <= MAX_IDS and len({digest(i) for i in ids}) == len(ids),
              "invalid proposed evidence IDs")
    return rows


def check_proposals(rows, hypotheses):
    by_claim = {h["claim"]: h for h in hypotheses}
    checks = []
    for row in rows:
        finding = by_claim[row["claim"]]
        groups = finding["required_evidence_groups"]
        ids = set(row["evidence_ids"])
        if finding["verdict"] != row["verdict"]:
            result = "verdict_not_established"
        elif not ids.issubset(i for group in groups for i in group):
            result = "citation_outside_decisive_evidence"
        elif not all(ids.intersection(group) for group in groups):
            result = "missing_required_witness"
        else:
            result = "verified"
        checks.append(dict(claim=row["claim"], proposed_verdict=row["verdict"], evidence_ids=row["evidence_ids"], result=result))
    return checks


def wait_prediction(state, action):
    """Expected slot state if only the successful call acted on this slot."""
    if action == "not_selected":
        return state
    if action == "semaphore_decrement":
        count = state["current_count"]
        return dict(state, current_count=count - 1) if count else None
    check(action in ("manual_event_satisfied", "auto_event_reset"), "unexpected event effect")
    if not state["signaled"]:
        return None
    return dict(state, signaled=action == "manual_event_satisfied")


def evaluate(record, wait, planned):
    facts, hypotheses = [], []
    transition = None
    disputed = bool(record["property_conflicts"] or record["alias_conflicts"])

    def fact(kind, lines, **details):
        data = dict(kind=kind, slot=record["slot"], evidence_lines=lines, **details)
        key = sha(encoded(["kn.wait_object_fact.v1", record["receipt_sha256"], data]))
        facts.append(dict(id=key, **data))
        return key

    def decide(claim, outcome, *groups):
        witnesses = [i for group in groups for i in group]
        if outcome is None:
            verdict = "inconclusive"
        else:
            check(groups and all(groups), "decision without witnesses")
            verdict = "supported" if outcome else "refuted"
        hypotheses.append(dict(claim=claim, verdict=verdict,
                               supporting_facts=witnesses if outcome is True else [],
                               counterevidence=witnesses if outcome is False else [],
                               required_evidence_groups=list(groups) if outcome is not None else []))

    observed = record["observations"]
    ready, ids = [], []
    for sample in observed:
        state = sample["state"]
        value = None
        if state is not None:
            value = state["signaled"] if "signaled" in state else state["current_count"] > 0
        ready.append(value)
        ids.append(fact("slot_snapshot", [1, 2, sample["line"]], phase=sample["phase"], status=sample["status"],
                        state=state, ready=value, begin_qpc=sample["begin_qpc"], end_qpc=sample["end_qpc"]))

    # A contradictory binding still permits review of the individual samples.
    # Do not combine them into a statement about the same object.
    first = ready[0] if ready and not disputed else None
    decide("first_snapshot_ready", first, ids[:1])
    contrary = [key for key, value in zip(ids, ready) if value is False]
    if contrary and not disputed:
        decide("ready_at_every_planned_snapshot", False, contrary)
    else:
        complete = len(ready) == planned and all(ready) and not disputed
        decide("ready_at_every_planned_snapshot", True if complete else None, *([key] for key in ids))
    if record["observed_changes"] and not disputed:
        # Fix a single pair so citations cannot join non-adjacent observations.
        lines = record["observed_changes"][0]["evidence_lines"]
        by_line = {s["line"]: key for s, key in zip(observed, ids)}
        decide("change_between_adjacent_snapshots", True, *([by_line[line]] for line in lines))
    else:
        decide("change_between_adjacent_snapshots", None)

    if wait is not None:
        selected = record["selected_by_wait"]
        status = wait["status"]
        authorization = []
        if "lab" in record:
            lab = record["lab"]
            decision = lab["decision"]
            if decision is None:
                decide("lab_wait_approved", None)
            else:
                authorization = [lab["offer_line"], lab["decision_line"]]
                key = fact("lab_wait_decision", [1, 2, observed[0]["line"], *authorization],
                           possible_effect=lab["possible_effects"][record["slot"]], status=decision["status"],
                           elapsed_ms=decision["elapsed_ms"], max_satisfied=lab["max_satisfied"])
                decide("lab_wait_approved", decision["status"] == "approved", [key])
        result, action, matches = [], None, None
        if wait["return_line"] is not None:
            result = [fact("native_wait_return", [1, 2, observed[0]["line"], *authorization, wait["intent_line"], wait["return_line"]],
                           mode=wait["mode"], slots=wait["slots"], timeout_ms=wait["timeout_ms"], status=status,
                           begin_qpc=wait["begin_qpc"], end_qpc=wait["end_qpc"], result=wait["result"],
                           win32=wait["win32"], selected_by_wait=selected)]
        decide("wait_satisfied", {"satisfied": True, "timeout": False}.get(status), result)
        decide("slot_selected_by_wait", selected, result)
        if not disputed and selected is not None:
            action = record["effect"]["action"] if selected else "not_selected"
        consumed = None if action is None else action in ("auto_event_reset", "semaphore_decrement")
        decide("wait_consumed_signal_or_permit", consumed, ids[:1], result)

        # Equal clock boundaries cannot order the samples strictly around the call.
        transition = dict(slot_action=action, expected_after=None, comparison="effect_unavailable")
        if action is not None:
            transition["comparison"] = "missing_observation"
        if action is not None and len(observed) == 2 and all(s["state"] is not None for s in observed):
            before, after = observed
            transition["comparison"] = "order_unconfirmed"
            if (wait["begin_qpc"] is not None and wait["end_qpc"] is not None and
                    int(before["end_qpc"]) < int(wait["begin_qpc"]) and int(wait["end_qpc"]) < int(after["begin_qpc"])):
                expected = wait_prediction(before["state"], action)
                matches = expected == after["state"]
                comparison = "matches" if matches else "different"
                if expected is None:
                    comparison = "initially_not_ready"
                transition.update(expected_after=expected, comparison=comparison)
        decide("slot_matches_wait_only_transition", matches, ids[:1], result, ids[1:])
    return facts, hypotheses, transition


def plan_investigation(pin, plan, issuer, slot, committed, budget, proposal, proposal_hash):
    passive = plan["mode"] == "sample"
    claims = list(SAMPLE_CLAIMS) + ([] if passive else list(WAIT_CLAIMS))
    if "lab" in plan:
        claims += list(LAB_CLAIMS)
    rows = validate_proposal(proposal, pin, issuer, slot, claims) if proposal_hash is not None else []
    operation = dict(goal="check_selected_wait_object", allowed_source=plan["schema"], operation="replay_retained_slot",
                     hypotheses=claims, selected_claims=[r["claim"] for r in rows] or claims,
                     max_committed_lines=budget, committed_lines=committed, evaluated_lines=0, max_additional_observations=0,
                     max_proposal_bytes=MAX_PROPOSAL, max_evidence_ids_per_claim=MAX_IDS,
                     stop_conditions=["line_budget_exceeded", "pinned_source_exhausted", "proposal_not_verified"])
    report = dict(schema="kn.wait_object_investigation.v1", policy=POLICY, receipt_sha256=pin, slot=slot, issuer=None,
                  plan=operation, status="deferred", stop_reason="line_budget_exceeded", replay_status=None,
                  coverage=None, wait_only_prediction=None, facts=[], sources=[], hypotheses=[], missing_observations=[],
                  proposal_sha256=proposal_hash, proposal_checks=[], collector_authenticated=False,
                  continuous_readiness_established=False, wait_only_cause_established=False, external_actor_identified=False)
    return report, rows


def finish_investigation(report, rows, plan, record, wait):
    planned = plan["samples"] if wait is None else 2
    facts, hypotheses, transition = evaluate(record, wait, planned)
    checks = check_proposals(rows, hypotheses)
    rejected = any(row["result"] != "verified" for row in checks)
    active = report["plan"]["selected_claims"]
    prerequisites = {**SAMPLE_CLAIMS, **WAIT_CLAIMS, **LAB_CLAIMS}
    missing = [dict(claim=h["claim"], required_observation=prerequisites[h["claim"]])
               for h in hypotheses if h["claim"] in active and h["verdict"] == "inconclusive"]
    report["plan"]["evaluated_lines"] = len(record["sources"])
    coverage = dict(journal_complete=record["journal_complete"], missing_sequences=record["missing_sequences"],
                    trailing_bytes=record["trailing_bytes"], planned_snapshots=planned, recorded_snapshots=len(record["observations"]),
                    qualified_snapshots=sum(s["state"] is not None for s in record["observations"]),
                    property_conflicts=record["property_conflicts"], alias_conflicts=record["alias_conflicts"],
                    wait_status=record["wait_status"])
    report.update(issuer=record["issuer"], mode=record["mode"], object_type=record["selector"]["type"],
                  status="rejected" if rejected else "evaluated", replay_status=record["status"], coverage=coverage,
                  stop_reason="proposal_not_verified" if rejected else "pinned_source_exhausted",
                  wait_only_prediction=transition, facts=facts, sources=record["sources"], hypotheses=hypotheses,
                  missing_observations=missing, proposal_checks=checks)
    return report
