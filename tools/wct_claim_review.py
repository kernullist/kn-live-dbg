"""Review a single hypothesis using retained Windows Wait Chain Traversal evidence."""
import io
import json
from pathlib import Path
import runpy

import reviewed_claim_model as model
from owned_module_benchmark import check, sha


READER = runpy.run_path(str(Path(__file__).with_name("replay-wait-chain.py")))
FAMILY = "kn.wct_claim"
POLICIES = (*READER["CLAIM_POLICIES"], READER["MUTEX_POLICY"])
CYCLE = "primary_cycle_observed"
OPEN = "primary_owned_wait_without_reported_cycle_observed"
THREAD = "primary_waited_for_thread_termination"
REPEATED = "cycle_corroborated_in_consecutive_paired_rounds"
PERSISTED = "reference_cycle_persisted_to_end_of_capture"
CONTENTION = "primary_contention_without_a_reported_cycle_throughout_capture"
MESSAGE = "primary_waited_for_message_receiver"
PEER = "primary_wait_path_to_selected_peer"
RECIPROCAL = "reciprocal_wait_paths_in_overlapping_calls"
PEER_REPEAT = "reciprocal_wait_paths_in_consecutive_rounds"
WAITED = "primary_wait_on_selected_mutex_observed"
IDENTIFIED = "primary_wait_owner_identified"
ADJACENT = "primary_wait_in_consecutive_rounds"
SAMPLED = "generation_bound_owner_sampled"
ABANDONED = "abandoned_mutex_reported"
CHANGED = "selected_mutex_state_change_observed"
STABLE = "same_owner_at_all_recorded_pss_samples"
MATCH = "first_primary_wait_owner_matches_both_samples"

QUESTIONS = {
    CYCLE: "Did any traversal observe a cycle including the primary thread?",
    OPEN: "Was a primary wait with an owner observed in a traversal reporting no cycle?",
    THREAD: "Was the primary thread observed waiting for another thread to terminate?",
    REPEATED: "Did consecutive qualified paired rounds corroborate the same primary cycle?",
    PERSISTED: "Did the first observed primary cycle persist to the end of the capture?",
    CONTENTION: "Was there primary contention without a reported cycle throughout the capture?",
    MESSAGE: "Was the primary thread observed waiting for a synchronous message receiver?",
    PEER: "Was a primary wait path to the selected peer observed?",
    RECIPROCAL: "Did overlapping calls show reciprocal wait paths between the selected peers?",
    PEER_REPEAT: "Did consecutive qualified rounds show matching reciprocal wait paths?",
    WAITED: "Was a primary wait on this selected mutex observed?",
    IDENTIFIED: "Was the owner identified on any such primary wait?",
    ADJACENT: "Was this primary wait observed in two consecutive rounds?",
    SAMPLED: "Did any sample identify an owner generation?",
    ABANDONED: "Did any sample report this mutex abandoned?",
    CHANGED: "Did strictly ordered samples show a change in state or owner generation?",
    STABLE: "Did every recorded sample identify the same owner generation?",
    MATCH: "Did the owner on the first primary wait match both samples bracketing its query?",
}


def path_values(facts, claim, values, rules, cited):
    def count(*kinds):
        selected = [f for f in facts if f["kind"] in kinds]
        cited.extend(f["id"] for f in selected)
        return len(selected)

    if claim in (CYCLE, REPEATED, PERSISTED, CONTENTION):
        values["primary_cycle_views"] = count(*READER["OBSERVED_CYCLES"])
    if claim in (OPEN, CONTENTION):
        values["owned_wait_views_without_cycle"] = count(READER["OPEN_WAIT"])
    if claim == THREAD:
        values["thread_termination_waits"] = count(READER["THREAD_WAIT_FACT"])
    if claim == MESSAGE:
        values["synchronous_message_waits"] = count(READER["MESSAGE_FACT"])
    if claim == REPEATED:
        values["corroborated_cycle_streaks"] = count(READER["REPEATED"])
        rules.append("A streak requires at least two qualifying rounds. A single traversal is insufficient.")
    if claim == PERSISTED:
        values["later_process_or_cycle_member_exits"] = count(*READER["EXITS"])
        rules.append("A later process or member exit refutes persistence. Samples alone cannot prove it.")
    if claim == CONTENTION:
        rules.append("Any primary cycle refutes this claim. Sampled waits alone cannot prove it.")
    if claim in (PEER, RECIPROCAL, PEER_REPEAT):
        values["primary_paths_to_peer"] = count(READER["PEER_WAIT"])
        if claim != PEER:
            values["overlapping_reciprocal_rounds"] = count(READER["PEER_CYCLE"])
        if claim == PEER_REPEAT:
            values["matching_reciprocal_streaks"] = count(READER["PEER_REPEAT"])
            rules.append("A streak requires at least two matching consecutive rounds.")


def mutex_values(facts, claim, values, rules, cited):
    waits = [f for f in facts if f["kind"] == "primary_mutex_wait"]
    samples = [f for f in facts if f["kind"] == "mutex_owner_sample"]
    if claim in (WAITED, IDENTIFIED, ADJACENT):
        cited.extend(w["id"] for w in waits)
        values["primary_waits"] = len(waits)
        if claim == IDENTIFIED:
            values["waits_with_bound_owner"] = sum(w["observed_owner"] is not None for w in waits)
        if claim == ADJACENT:
            values["distinct_wait_rounds"] = sorted({w["round"] for w in waits})
            rules.append("Two observations in one round count only once.")
        return

    # Allocate labels within this question only. Equality includes both
    # process and thread creation times, even when their IDs were reused.
    owners = []

    def label(owner):
        if owner is None:
            return None
        if owner not in owners:
            owners.append(owner)
        return owners.index(owner) + 1

    if claim == MATCH:
        if not waits:
            return
        first = waits[0]
        index = 2 * first["round"]
        left, right = samples[index:index + 2]
        cited.extend(f["id"] for f in (first, left, right))
        interval = (left["sample_qpc"][1], *first["query_qpc"], right["sample_qpc"][0])
        ordered = None
        if None not in interval:
            before, start, end, after = map(int, interval)
            ordered = before < start and end < after
        values.update(wait_owner=label(first["observed_owner"]), before_owner=label(left["owner"]),
                      after_owner=label(right["owner"]), strictly_bracketed=ordered)
        rules.append("Require strict bracketing and three known owner labels. Otherwise abstain.")
        return

    cited.extend(s["id"] for s in samples)
    if claim == SAMPLED:
        values["samples_with_bound_owner"] = sum(s["state"] == "owned" for s in samples)
    elif claim == ABANDONED:
        values["abandonment_reports"] = sum(s["state"] == "abandoned_reported" for s in samples)
    else:
        assertions = {"abandoned_reported": "abandoned", "no_owner_reported": "unowned"}
        states = [label(s["owner"]) if s["state"] == "owned" else assertions.get(s["state"]) for s in samples]
        rules.append("Numbers identify owner generations for this question only.")
        if claim == STABLE:
            values["samples"] = states
            rules.append("Different numbers or any ownerless report refute agreement. Support requires all samples.")
        else:
            check(claim == CHANGED, "unknown owner hypothesis")
            # The reader compares successive qualified samples, skipping
            # unavailable ones. A shared tick does not establish an order.
            valid = [i for i, state in enumerate(states) if state is not None]
            values["ordered_pairs"] = [[states[a], states[b]] for a, b in zip(valid, valid[1:])
                                       if int(samples[a]["sample_qpc"][1]) < int(samples[b]["sample_qpc"][0])]
            cited.extend(f["id"] for f in facts if f["kind"] == "mutex_state_change")


def observation(report, claim):
    rules, values, cited = [], {}, []
    if claim not in (PERSISTED, CONTENTION, STABLE, MATCH):
        rules.append("Support requires an observation. Absence is inconclusive.")
    project = mutex_values if report["policy"] == READER["MUTEX_POLICY"] else path_values
    project(report["facts"], claim, values, rules, cited)
    return model.prompt(QUESTIONS[claim], rules, values), cited


def investigate(raw, pin, budget, policy, slot, stream=None):
    capture, size = READER["read_capture"](io.BytesIO(raw), pin)
    proposal = digest = None
    if stream is not None:
        limit = READER["PROPOSAL_LIMIT"]
        data = stream.read(limit + 1)
        check(0 < len(data) <= limit, "invalid proposal size")
        proposal = json.loads(data.decode("ascii"), object_pairs_hook=READER["unique_object"])
        digest = sha(data)
    return READER["investigate"](capture, pin, size, budget, proposal, digest, policy, slot)


def review(raw, source, artifacts, claim, budget, policy=None, slot=None):
    report = investigate(raw, source["capture_sha256"], budget, policy, slot)
    source = dict(source, policy=report["policy"])
    target = dict(target=report["target"])
    if slot is not None:
        target["mutex_slot"] = slot
    schema = "kn.mutex_claim_proposal.v1" if slot is not None else "kn.wait_claim_proposal.v1"
    return model.propose(report, source, artifacts, claim, observation, FAMILY, schema, target, views=True)


def assess(reviewed, raw, response):
    def check_proposal(data, request, stream):
        source = request["source"]
        return investigate(data, source["capture_sha256"], request["max_views"], source["policy"],
                           request.get("mutex_slot"), stream)

    keys = ("target", "mutex_slot") if "mutex_slot" in reviewed["request"] else ("target",)
    return model.assess(reviewed, raw, response, check_proposal, FAMILY, *keys)
