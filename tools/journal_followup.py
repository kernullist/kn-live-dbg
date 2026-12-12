"""Plan one same-journal observation and bind it to the retained physical records."""
import json


def wait_candidates(view, slot, planned):
    """Which still-missing observations could the unfinished plan contain?"""
    samples, handles = view["snapshots"], view["admissions"]
    if ((handles and handles[slot]["status"] != "opened")
            or any(c["slot"] == slot for c in view["property_conflicts"])
            or any(slot in c["slots"] for c in view["alias_conflicts"])):
        return set()
    candidates = set()
    if not samples:
        candidates.add("first_snapshot_ready")
    left = planned - len(samples)
    if left > 0:
        candidates.add("ready_at_every_planned_snapshot")
        if left > 1 or (samples and samples[-1]["slots"][slot]["state"] is not None):
            candidates.add("change_between_adjacent_snapshots")
    wait = view["wait"]
    if not wait or left <= 0:
        return candidates
    lab = view.get("lab")
    if lab and lab["decision"] and lab["decision"]["status"] != "approved":
        return set()
    if (wait["status"] == "skipped" or handles and any(h["status"] != "opened" for h in handles)
            or any(c["relation"] != "distinct" for c in view["comparisons"])
            or samples and not all(s["status"] == "observed" and s["can_wait"] for s in samples[0]["slots"])):
        # A skipped call has no second snapshot. The first can still refute
        # readiness throughout the planned series.
        return candidates - {"change_between_adjacent_snapshots"} if not samples else set()
    if wait["status"] not in ("unobserved", "return_unobserved", "satisfied"):
        return candidates
    if lab and not lab["decision"]:
        candidates.add("lab_wait_approved")
    if wait["return_line"] is None:
        candidates.update(("wait_satisfied", "slot_selected_by_wait", "wait_consumed_signal_or_permit"))
    if not samples or samples[0]["end_qpc"] is not None:
        if wait["return_line"] is None or (wait["begin_qpc"] is not None and wait["end_qpc"] is not None
                                          and int(samples[0]["end_qpc"]) < int(wait["begin_qpc"])):
            candidates.add("slot_matches_wait_only_transition")
    return candidates


def shared_wait(view, rows, generation, mode, conflicts):
    """A shared event witness depends on every member's lifetime, even after this release."""
    waits = [(i, r) for i, r in enumerate(rows, 1) if r["kind"] == "wait" and generation in r["generations"]]
    if not waits:
        return True, True
    line, last = waits[-1]
    roster, result = last["generations"], last["result"]
    selected = result < len(roster) and (mode == "wait_all" or roster[result] == generation)
    if result < len(roster) and not selected:
        return True, True  # This generation can appear in a later wait-any.
    issues = next((p["issues"] for p in view.get("event_waits", ()) if p["wait_line"] == line), [])
    pending = ("request_lifetime_unobserved" in issues and not set(conflicts).intersection(roster)
               and set(issues) <= {"request_lifetime_unobserved", "request_result_unconfirmed"})
    return result != 0xffffffff and pending, not selected


def io_candidates(view, rows, generation, mode, conflicts):
    port = mode == "port"
    record = view["requests"][generation-1]
    request = record["handle_observations"] if port else record
    lines = request["observation_lines"]
    if generation in conflicts or (port and view["port_open"] and not view["port_open"]["ok"]):
        return set()
    if request["admission"] and request["admission"]["stage"] != "ready":
        return set()
    if any(s["state"] in ("PortAssociationUnavailable", "SubmissionFailed") for s in request["states"]):
        return set() if "release" in lines else {"both_closes_succeeded"}
    candidates = set()
    can_cancel = "cancel" not in lines and "result" not in lines
    if not port:
        recover_wait, cancel_possible = shared_wait(view, rows, generation, mode, conflicts)
        can_cancel &= cancel_possible
        if recover_wait:
            candidates.add("selected_on_last_wait")
        if mode == "wait_all" and (recover_wait or "wait_probe" not in lines and
                                    not any(w["kind"] == "wait" and w["result"] == 0xffffffff for w in rows)):
            candidates.add("pending_at_post_wait_probe")
    if "release" in lines:
        return candidates
    candidates.add("both_closes_succeeded")
    for phase, claim in (("admit", "request_admitted"), ("submit", "submission_accepted"),
                         ("probe", "pending_at_initial_probe")):
        if phase not in lines:
            candidates.add(claim)
    if port:
        can_cancel &= not any(w["reported_generation"] == generation for w in view["waits"])
        # A drain that stopped without a packet cannot dequeue one later.
        drained = any(w["phase"] == "drain" and w["reported_generation"] is None for w in view["waits"])
        if (record["correspondence"] == "conflicting_observations" or
                (drained and record["dequeue_line"] is None)):
            return candidates | ({"cancellation_accepted"} if can_cancel else set())
        if "result" not in lines:
            candidates.add("packet_dequeued_during_monitor")
    if can_cancel:
        candidates.add("cancellation_accepted")
    if "result" not in lines:
        candidates.update(("final_io_succeeded", "final_io_aborted"))
    return candidates


def plan_followup(report, candidates, line_limit, byte_limit):
    """An operator can review one complete copy. Never extend a live capture."""
    plan = report["plan"]
    pending = [h["claim"] for h in report["hypotheses"]
               if h["claim"] in plan["selected_claims"] and h["verdict"] == "inconclusive"]
    affected = [name for name in pending if name in candidates]
    plan.update(inconclusive_claims=pending, next_observation=None)
    if report["status"] == "deferred":
        reason = "line_budget_exceeded"
    elif not pending:
        reason = "selected_claims_decided"
    elif report["coverage"]["journal_complete"] or not affected or plan["committed_lines"] >= line_limit:
        reason = "no_restorable_observation"
    else:
        reason = "operator_review_required"
        plan["next_observation"] = dict(kind="restore_same_journal", affected_claims=affected,
                                        original_sha256=report["receipt_sha256"],
                                        qualified_prefix_lines=plan["evaluated_lines"],
                                        committed_lines=plan["committed_lines"], trailing_bytes=report["coverage"]["trailing_bytes"],
                                        max_restored_lines=line_limit, max_restored_bytes=byte_limit,
                                        max_additional_journals=1, automatic_execution=False, new_collection=False)
    plan["followup_status"] = reason
    return report


def projection(original, restored, observation):
    """No evaluation of restored records here. The approved reader must prove continuity."""
    retained = original.split(b"\n")
    tail = retained.pop()
    full = restored.split(b"\n")
    if (full.pop() or not len(retained) < len(full) <= observation["max_restored_lines"]
            or len(restored) > observation["max_restored_bytes"]):
        raise ValueError("expected a longer newline-terminated journal within the original format limits")
    # The original reader has already checked every committed sequence number,
    # including those beyond the first hole. Preserve the exact line bodies.
    positions = []
    for line in retained:
        seq = json.loads(line)["seq"]
        if seq >= len(full) or full[seq] != line:
            raise ValueError("restored journal differs at a retained sequence")
        positions.append(seq)
    if tail:
        next_seq = positions[-1] + 1
        if next_seq >= len(full) or not full[next_seq].startswith(tail):
            raise ValueError("restored journal does not preserve the uncommitted tail")
    return dict(retained_sequences=positions, added_sequences=sorted(set(range(len(full))) - set(positions)),
                preserved_tail_bytes=len(tail), restored_lines=len(full))
