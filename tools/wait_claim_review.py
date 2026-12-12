"""Project one reviewed wait claim to fixed facts and check a single offline choice."""
import io
import json

from owned_module_benchmark import check, encoded, fields, sha, uint
from wait_lab_journal import READER


FIRST = "first_snapshot_ready"
EVERY = "ready_at_every_planned_snapshot"
CHANGE = "change_between_adjacent_snapshots"
SATISFIED = "wait_satisfied"
SELECTED = "slot_selected_by_wait"
CONSUMED = "wait_consumed_signal_or_permit"
TRANSITION = "slot_matches_wait_only_transition"
APPROVED = "lab_wait_approved"

QUESTIONS = {
    FIRST: "Was this object ready in the first sample?",
    EVERY: "Was this object ready in every planned sample? One clear event or zero count disproves this.",
    CHANGE: "Do two adjacent qualified samples show a change in the signal or count? Otherwise abstain.",
    SATISFIED: "Did the wait succeed? Timeout (258) refutes success. Any other error is inconclusive.",
    SELECTED: "Did a successful wait select this slot?",
    CONSUMED: "Did this wait consume a signal or permit from this slot?",
    TRANSITION: "Does the ordered after sample match what the successful wait alone predicts for this slot?",
    APPROVED: "Did the child record an approved decision for the lab wait?",
}


def observation(report, claim):
    """Never interpolate journal text. Values cross this boundary only by type."""
    values, cited = {}, []
    facts = report["facts"]
    samples = [f for f in facts if f["kind"] == "slot_snapshot"]
    outcome = next((f for f in facts if f["kind"] == "native_wait_return"), None)
    coverage = report["coverage"]
    rules = []
    if claim == APPROVED:
        decision = next((f for f in facts if f["kind"] == "lab_wait_decision"), None)
        if decision:
            cited.append(decision["id"])
            values["decision"] = decision["status"]  # Closed enumeration validated at native replay.
    elif claim in (SATISFIED, SELECTED, CONSUMED, TRANSITION):
        rules.append("Success is a result in [0, slot_count).")
        values.update(slot_count=len(outcome["slots"]) if outcome else None,
                      result=outcome["result"] if outcome else None)
        if outcome:
            cited.append(outcome["id"])
        if claim != SATISFIED:
            values.update(mode=report["mode"], slot=report["slot"])
            rules.append("On success any selects the result index and all selects every slot. Otherwise abstain.")
    if claim in (FIRST, EVERY, CHANGE, CONSUMED, TRANSITION):
        disputed = bool(coverage["property_conflicts"] or coverage["alias_conflicts"])
        values["conflict"] = disputed
        rules.append("Abstain for conflicting object properties.")
        if claim in (FIRST, EVERY, CHANGE):
            if claim != FIRST:
                values["planned"] = coverage["planned_snapshots"]
            if claim != CHANGE:
                rules.append("Ready means a signaled event or a positive semaphore count.")
            key = "signaled" if report["object_type"] == "event" else "current_count"
            shown = samples[:1] if claim == FIRST else samples
            values[key] = [s["state"][key] if s["state"] is not None else None for s in shown]
            cited.extend(s["id"] for s in shown)
        else:
            rules.append("Only a selected auto-reset event or semaphore is consumed. A manual event stays set.")
            state = samples[0]["state"] if samples else None
            values["type"] = report["object_type"]
            if state and report["object_type"] == "event":
                values["manual_reset"] = state["manual_reset"]
            if samples:
                cited.append(samples[0]["id"])
            if claim == TRANSITION:
                rules.append("A selected auto event clears and a selected semaphore loses one. Unselected state stays unchanged.")
                rules.append("Require strict ordering and both samples. A selected slot initially unready contradicts this prediction.")
                after = samples[1] if len(samples) == 2 else None
                if after:
                    cited.append(after["id"])
                values["strict_order"] = bool(outcome and after and outcome["begin_qpc"] and outcome["end_qpc"]
                                              and samples[0]["end_qpc"] and after["begin_qpc"] and
                                              int(samples[0]["end_qpc"]) < int(outcome["begin_qpc"]) and
                                              int(outcome["end_qpc"]) < int(after["begin_qpc"]))
                key = "signaled" if report["object_type"] == "event" else "current_count"
                values["before"] = state[key] if state else None
                values["after"] = after["state"][key] if after and after["state"] else None
    lines = ["Assess one historical claim.", QUESTIONS[claim], *rules, "Null means unknown."]
    lines += [name + " = " + json.dumps(value, separators=(",", ":")) for name, value in values.items()]
    lines += ["Answer with one letter.", "A. Yes, supported by these facts.", "B. No, refuted by these facts.",
              "C. Insufficient evidence."]
    return "\n".join(lines), cited


def review(raw, source, artifacts, claim, slot, budget):
    pin = source["journal_sha256"]
    report = READER["investigate"](raw, pin, slot, budget)
    check(claim in report["plan"]["hypotheses"], "claim unavailable for this operation")
    if report["status"] != "evaluated":
        return None, report["stop_reason"]
    prompt, available = observation(report, claim)
    if not available:
        return None, "no_relevant_observations"
    check(prompt.isascii() and 0 < len(prompt) <= 8192, "invalid prompt")
    # Preselect a single witness per required group. An undecidable
    # hypothesis can still be posed with the available observations.
    hypothesis = next(h for h in report["hypotheses"] if h["claim"] == claim)
    ids = [group[0] for group in hypothesis["required_evidence_groups"]] or available
    check(set(ids).issubset(available), "missing evidence in the projection")
    choices = {}
    for letter, verdict in (("A", "supported"), ("B", "refuted")):
        row = dict(claim=claim, verdict=verdict, evidence_ids=ids)
        choices[letter] = dict(schema="kn.wait_object_claim_proposal.v1", policy=report["policy"], receipt_sha256=pin,
                               issuer=report["issuer"], slot=slot, claims=[row])
    choices["C"] = None
    request = dict(schema="kn.wait_claim_request.v1", source=source, artifacts=artifacts, slot=slot, claim=claim,
                   max_lines=budget, max_model_calls=1, live_reads=False, transfer_authorized=False,
                   prompt=prompt, prompt_sha256=sha(prompt.encode("ascii")), choices=choices)
    return dict(schema="kn.wait_claim_review.v1", request=request, review_sha256=sha(encoded(request))), None


def assess(reviewed, raw, response):
    request = reviewed["request"]
    fields(response, "schema worker_sha256 model_sha256 prompt_sha256 prompt_tokens choice model_claims_verified",
           "offline response")
    choice = response["choice"]
    check(response["schema"] == "kn.offline_choice.v1" and response["model_claims_verified"] is False and
          response["prompt_sha256"] == request["prompt_sha256"] and
          all(response[key + "_sha256"] == request["artifacts"][key]["sha256"] for key in ("worker", "model")) and
          uint(response["prompt_tokens"], 1440) and choice in ("A", "B", "C"), "invalid offline choice")
    proposal = request["choices"][choice]
    investigation = None
    outcome = "abstained"
    if proposal:
        investigation = READER["investigate"](raw, request["source"]["journal_sha256"], request["slot"],
                                               request["max_lines"], io.BytesIO(encoded(proposal)))
        checks = investigation["proposal_checks"]
        check(len(checks) == 1 and checks[0]["claim"] == request["claim"], "missing single-claim decision")
        outcome = "not_verified"
        if investigation["status"] == "evaluated" and checks[0]["result"] == "verified":
            outcome = "verified" if investigation["replay_status"] == "complete" else "incomplete"
    return dict(schema="kn.wait_claim_assessment.v1", review_sha256=reviewed["review_sha256"],
                source=request["source"], claim=request["claim"], slot=request["slot"],
                response=response, outcome=outcome, model_claims_verified=outcome == "verified",
                proposal=proposal, investigation=investigation)
