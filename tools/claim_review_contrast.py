"""Compare independent review pairs with and without retained follow-up measurements."""

from types import SimpleNamespace
from typing import NamedTuple

import claim_cohort as cohort
import claim_execution as proof
import claim_review_investigation as investigation
import claim_review_pair as pair
import claim_review_work as work
from owned_module_benchmark import check, encoded, fields, sha


GROUPS = ("standard", "observed")
ASSIGNMENT = work.FAMILY + "_assignment.v4"
ASSIGNED = work.FAMILY + "_assigned.v4"
REPORT = work.FAMILY + "_contrast.v1"
JOINT_ASSIGNMENT = work.FAMILY + "_assignment.v5"
JOINT_ASSIGNED = work.FAMILY + "_assigned.v5"
JOINT_REPORT = work.FAMILY + "_contrast.v2"
RELEASE = work.FAMILY + "_observation_release.v1"
SET = work.FAMILY + "_first_pass_set.v1"
LIMIT = 2 * pair.LIMIT + 256


class Assignment(NamedTuple):
    groups: dict
    joint_release: bool


def issue(report, registration, args, rubric):
    roster = dict(schema=JOINT_ASSIGNMENT if args.joint_release else ASSIGNMENT)
    for group in GROUPS:
        options = SimpleNamespace(view=args.view, review_mode=args.review_mode, isolated=True,
                                  evaluator_sha256=args.evaluator_sha256)
        for role in pair.ROLES:
            key = role + "_reviewer_sha256"
            setattr(options, key, getattr(args, group + "_" + key))
        roster[group] = pair.roster(report, registration, options, rubric)
    raw = encoded(roster)
    return raw, load(raw, report, registration)


def load(raw, report, registration):
    value = proof.decode(raw, LIMIT)
    fields(value, "schema standard observed", "contrast assignment")
    check(value["schema"] in (ASSIGNMENT, JOINT_ASSIGNMENT), "expected a four-person assignment")
    groups = {}
    keys = set()
    nonces = set()
    # Every packet commits to both pairs. A standalone pair assignment cannot
    # authorize reuse of answers after the observation condition is chosen.
    for group in GROUPS:
        roster = value[group]
        check(roster["schema"] == pair.ISOLATED_ASSIGNMENT, "expected isolated pairs")
        studies = pair.bind(roster, sha(raw), report, registration)
        nonces.add(roster["review_isolation_nonce"])
        for study in studies.values():
            keys.add(study.binding["reviewer_sha256"])
            nonces.add(study.binding["review_session"])
        groups[group] = studies
    check(len(keys) == 4 and len(nonces) == 6 and not keys.intersection(nonces),
          "repeated reviewer or nonce")
    for role in pair.ROLES:
        a, b = (groups[group][role] for group in GROUPS)
        check(a.rubric_pin == b.rubric_pin and a.displays == b.displays and
              all(a.binding[k] == b.binding[k] for k in ("view", "review_mode", "review_displays_sha256")),
              "different review conditions")
    return Assignment(groups, value["schema"] == JOINT_ASSIGNMENT)


def select(raw, report, registration, args):
    if proof.decode(raw, LIMIT)["schema"] not in (ASSIGNMENT, JOINT_ASSIGNMENT):
        return pair.select(pair.load(raw, report, registration), args)
    assignment = load(raw, report, registration)
    check(args.action != "observations" or not assignment.joint_release, "all four checkpoints required")
    for group, studies in assignment.groups.items():
        if any(study.binding["reviewer_sha256"] == args.reviewer_sha256 for study in studies.values()):
            check(args.action != "observations" or group == "observed", "no assigned supplement")
            return pair.select(studies, args)
    raise ValueError("unassigned reviewer")


def intervals(rows, role, field):
    totals = [sum(int(q[g][role][field]) for q in rows) for g in GROUPS]
    return dict(pairs=len(rows), standard_ns=str(totals[0]) if rows else None,
                observed_ns=str(totals[1]) if rows else None,
                observed_minus_standard_ns=str(totals[1] - totals[0]) if rows else None)


def compare_role(rows, role):
    def correct(q, group):
        return investigation.correct(q[group], role, "investigation_final_choice")

    # Quit and skip have valid timestamps but no completed first decision.
    reviewed = [q for q in rows if all(q[g][role]["state"] == "reviewed" for g in GROUPS)]
    requested = [q for q in rows if all(q[g][role]["review_followup"] not in (None, "none") for g in GROUPS)]
    attempted = [q for q in requested if all(q[g][role]["investigation_state"] in investigation.ATTEMPTS
                                            for g in GROUPS)]
    final = [q for q in rows if all(q[g][role]["investigation_final_choice"] is not None for g in GROUPS)]
    abstentions = {g: sum(q[g][role]["investigation_final_choice"] == "C" for q in final) for g in GROUPS}
    known = [q for q in final if q["standard"]["independent_reference"] != "unknown" and
             all(q[g][role]["investigation_final_choice"] in cohort.DECISIONS for g in GROUPS)]
    both = [q for q in known if all(correct(q, g) for g in GROUPS)]
    left, right = (sum(correct(q, g) for q in known) - len(both) for g in GROUPS)
    return dict(both_requested_over_registered=cohort.fraction(len(requested), len(rows)),
                both_final_over_registered=cohort.fraction(len(final), len(rows)),
                final_abstentions=abstentions,
                known_final_pairs=dict(pairs=len(known), both_correct=len(both), standard_only_correct=left,
                                       observed_only_correct=right, neither_correct=len(known)-len(both)-left-right),
                first_times=intervals(reviewed, role, "review_elapsed_ns"),
                attempt_times=intervals(attempted, role, "investigation_elapsed_ns"),
                final_times=intervals(final, role, "investigation_combined_ns"),
                correct_final_times=intervals(both, role, "investigation_combined_ns"))


def first_pass(assignment, first, rubric, evaluator):
    """Validate all four signatures and both rubrics before deriving a common commitment."""
    results = {g: pair.compare(studies, first[g], rubric, evaluator=evaluator)
               for g, studies in assignment.groups.items()}
    if not assignment.joint_release:
        return results, None
    pins = {}
    for group, result in results.items():
        for role, review in result["reviews"].items():
            if review is None or not review["review_complete"]:
                return results, None
            pins[group + "-" + role] = review["review_receipt_sha256"]
    # Only the digest goes into each packet. Never expose the other
    # reviewers' keys, answers or individual checkpoint digests there.
    roster = results["standard"]["review_assignment_sha256"]
    return results, sha(encoded(dict(schema=SET, review_assignment_sha256=roster, first_checkpoints=pins)))


def release(assignment, first, rubric, evaluator, sources):
    check(assignment.joint_release, "expected a joint assignment")
    results, pin = first_pass(assignment, first, rubric, evaluator)
    check(pin is not None, "incomplete first pass")
    result = dict(schema=RELEASE, review_assignment_sha256=results["observed"]["review_assignment_sha256"],
                  review_set_sha256=pin, complete=results["observed"]["adjudication_complete"],
                  observation_packets={})
    packets = {}
    for role, study in assignment.groups["observed"].items():
        session = investigation.Session(study, first["observed"][role], sources=sources, review_set=pin)
        available = sum(expected is not None for _, expected in session.screens.values())
        requested = len(session.screens)
        result["complete"] = result["complete"] and available == requested
        packets[role] = session.observation_packet
        result["observation_packets"][role] = dict(review_observations_sha256=sha(packets[role]),
                                                   requested=requested, available=available)
    return result, packets


def compare(assignment, first, follow, rubric, evaluator, sources):
    results, pin = first_pass(assignment, first, rubric, evaluator)
    observed = [r for r in pair.ROLES if follow["observed"][r] is not None]
    if assignment.joint_release:
        check(pin is not None or not observed, "cannot verify the first-pass set")
    for group, studies in assignment.groups.items():
        investigation.compare(results[group], studies, first[group], follow[group],
                              sources=sources if group == "observed" else None,
                              review_set=pin if group == "observed" else None)
    rows = []
    for a, b in zip(*(results[g]["questions"] for g in GROUPS), strict=True):
        check(all(a[k] == b[k] for k in a if k not in pair.ROLES), "different question")
        rows.append(dict(standard=a, observed=b))

    # A difference between the two advice gaps is meaningful only on the
    # intersection of all four reviewers' questions, even for complete files.
    final = [q for q in rows if all(q[g][role]["investigation_combined_ns"] is not None
                                    for g in GROUPS for role in pair.ROLES)]
    correct = [q for q in final if all(investigation.correct(q[g], role, "investigation_final_choice")
                                      for g in GROUPS for role in pair.ROLES)]

    def gaps(subset):
        values = {g: pair.intervals([q[g] for q in subset], "investigation_combined_ns") for g in GROUPS}
        standard, observed = (values[g]["assisted_minus_unaided_ns"] for g in GROUPS)
        difference = str(int(observed) - int(standard)) if subset else None
        return dict(cases=len(subset), **values, observed_minus_standard_gap_ns=difference)

    summary = dict(schema=REPORT, review_assignment_sha256=results["standard"]["review_assignment_sha256"],
                   complete=all(r["complete"] for r in results.values()), registered=len(rows),
                   review_conditions=results, material_by_role={r: compare_role(rows, r) for r in pair.ROLES},
                   four_reviewer_times=dict(final=gaps(final), all_correct=gaps(correct)))
    if assignment.joint_release:
        summary.update(schema=JOINT_REPORT, review_set_sha256=pin, verified_observation_roles=observed)
    return summary
