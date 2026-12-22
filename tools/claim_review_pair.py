"""Bind two independent review sessions to the same signed claim comparison."""

import secrets
from types import SimpleNamespace

import claim_cohort as cohort
import claim_execution as proof
import claim_review_packet as packet
import claim_review_work as work
from owned_module_benchmark import check, encoded, fields, sha, uint
from saved_etl_comparison import digest


ASSIGNMENT = work.FAMILY + "_assignment.v1"
COMPARISON = work.FAMILY + "_comparison.v1"
ROLES = ("unaided", "assisted")
LIMIT = 4096
RUBRIC_LIMIT = 32 << 10
RUBRIC = work.FAMILY + "_followups.v1"
GRADED_ASSIGNMENT = work.FAMILY + "_assignment.v2"
GRADED_COMPARISON = work.FAMILY + "_comparison.v2"
ISOLATED_ASSIGNMENT = work.FAMILY + "_assignment.v3"
ISOLATED_COMPARISON = work.FAMILY + "_comparison.v3"


def followups(raw, archive, count):
    """Read one private, ordered set of acceptable actions per frozen question."""
    check(0 < len(raw) <= RUBRIC_LIMIT, "invalid rubric size")
    data = cohort.decode(raw)
    fields(data, "schema archive_sha256 followup_nonce questions", "follow-up rubric")
    check(data["schema"] == RUBRIC and digest(data["archive_sha256"]) == archive,
          "different reference archive")
    # The assignment exposes a digest. Salt the small set of possible answers.
    check(digest(data["followup_nonce"]) != "0"*64, "missing private nonce")
    rows = data["questions"]
    check(type(rows) is list and len(rows) == count, "different rubric length")
    allowed = []
    for index, row in enumerate(rows, 1):
        fields(row, "case acceptable_followups", "follow-up question")
        check(uint(row["case"]) == index, "out of order follow-up question")
        actions = row["acceptable_followups"]
        if actions is not None:
            check(type(actions) is list and 1 <= len(actions) <= len(work.FOLLOWUP)
                  and all(a in work.FOLLOWUP.values() for a in actions) and len(set(actions)) == len(actions),
                  "invalid follow-up options")
        allowed.append(actions)
    return allowed


def create(report, registration, args, rubric=None):
    """Return the canonical assignment bytes for existing callers."""
    return issue(report, registration, args, rubric)[0]


def issue(report, registration, args, rubric=None):
    """Freeze both displays before either reviewer can sign an assigned answer."""
    slots = []
    for role in ROLES:
        key = getattr(args, role + "_reviewer_sha256")
        view = "unaided" if role == "unaided" else args.view
        scope = SimpleNamespace(view=view, review_mode=args.review_mode, reviewer_sha256=key,
                                review_session=secrets.token_hex(32))
        slots.append(work.Study(report, registration, scope).binding)
    assignment = dict(schema=ASSIGNMENT, unaided=slots[0], assisted=slots[1])
    if rubric is not None:
        followups(rubric, report["archive_sha256"], len(report["questions"]))
        assignment.update(schema=GRADED_ASSIGNMENT, followup_rubric_sha256=sha(rubric))
    if getattr(args, "isolated", False):
        # Keep a random secret on the evaluator even if the reviewers later
        # exchange their two session IDs. The assignment commits to labels.
        assignment.update(schema=ISOLATED_ASSIGNMENT, review_isolation_nonce=secrets.token_hex(32))
    raw = encoded(assignment)
    # Apply the same role and scope checks as an independent reader.
    return raw, load(raw, report, registration)


def load(raw, report, registration):
    value = proof.decode(raw, LIMIT)
    isolated = value["schema"] == ISOLATED_ASSIGNMENT
    modes = ("console", "scripted", work.READBACK) if isolated else ("console", "scripted")
    studies = {}
    keys = {registration.controller, "0"*64}
    sessions = {"0"*64, report["challenge"]}
    for role in ROLES:
        slot = value[role]
        key = digest(slot["reviewer_sha256"])
        session = digest(slot["review_session"])
        view, mode = slot["view"], slot["review_mode"]
        check(key not in keys and session not in sessions, "invalid reviewer or session")
        keys.add(key)
        sessions.add(session)
        if role == "unaided":
            check(view == "unaided" and mode in modes, "expected unaided session")
        else:
            check(view in ("arm-1", "arm-2") and mode == value["unaided"]["review_mode"], "wrong assisted view")
        scope = SimpleNamespace(view=view, review_mode=mode, reviewer_sha256=key, review_session=session)
        studies[role] = work.Study(report, registration, scope)
    expected = dict(schema=ASSIGNMENT, **{role: study.binding for role, study in studies.items()})
    rubric_pin = None
    if value["schema"] == GRADED_ASSIGNMENT or (isolated and "followup_rubric_sha256" in value):
        rubric_pin = digest(value["followup_rubric_sha256"])
        check(rubric_pin != "0"*64, "missing rubric digest")
        expected.update(schema=GRADED_ASSIGNMENT, followup_rubric_sha256=rubric_pin)
    if isolated:
        nonce = digest(value["review_isolation_nonce"])
        check(nonce not in sessions and nonce not in keys, "invalid isolation nonce")
        expected.update(schema=ISOLATED_ASSIGNMENT, review_isolation_nonce=nonce)
    check(encoded(expected) == raw, "assignment differs from adjudicated evidence")
    for study in studies.values():
        study.bind_assignment(sha(raw), rubric_pin)
        if isolated:
            packet.attach(study)
    return studies


def select(studies, args):
    role = "unaided" if args.view == "unaided" else "assisted"
    study = studies[role]
    fields = ("view", "review_mode", "review_session", "reviewer_sha256")
    check(all(study.binding[k] == getattr(args, k) for k in fields), "different reviewer assignment")
    return study


def observation(review, index, readback):
    names = ("state", "review_choice", "review_followup", "review_elapsed_ns")
    if readback:
        names += ("review_setup_ns", "review_response_ns")
    if review is None:
        return dict(dict.fromkeys(names), state="missing_receipt")
    item = review["questions"][index]
    return {k: item[k] for k in names}


def intervals(rows, field="review_elapsed_ns"):
    """Sum only intervals from the same questions on both sides."""
    totals = [sum(int(row[role][field]) for row in rows) for role in ROLES]
    return dict(pairs=len(rows), unaided_ns=str(totals[0]) if rows else None,
                assisted_ns=str(totals[1]) if rows else None,
                assisted_minus_unaided_ns=str(totals[1] - totals[0]) if rows else None)


def followup_agreement(rows, allowed, readback=False):
    """Count next steps even for abstentions. Never infer a missing response."""
    for row, options in zip(rows, allowed, strict=True):
        row["followup_known"] = options is not None
        for role in ROLES:
            answer = row[role]
            answer["followup_match"] = (answer["review_followup"] in options
                                        if options is not None and answer["state"] == "reviewed" else None)

    known = [q for q in rows if q["followup_known"]]
    joint = [q for q in known if q["independent_reference"] != "unknown"]
    paired = [q for q in known if all(q[r]["followup_match"] is not None for r in ROLES)]
    both = [q for q in paired if all(q[r]["followup_match"] for r in ROLES)]
    only = {r: sum(q[r]["followup_match"] for q in paired) - len(both) for r in ROLES}
    scores = dict(known=len(known), unknown=len(rows) - len(known), known_with_verdict=len(joint),
                  paired=dict(pairs=len(paired), both=len(both), unaided_only=only["unaided"],
                              assisted_only=only["assisted"], neither=len(paired) - len(both) - sum(only.values())),
                  paired_times=intervals(both))
    if readback:
        scores.update(paired_setup_times=intervals(both, "review_setup_ns"),
                      paired_response_times=intervals(both, "review_response_ns"))
    for role in ROLES:
        matches = sum(q[role]["followup_match"] is True for q in known)
        correct = sum(q[role]["followup_match"] is True and
                      cohort.DECISIONS.get(q[role]["review_choice"]) == q["independent_reference"] for q in joint)
        scores[role] = dict(over_known=cohort.fraction(matches, len(known)),
                            over_registered=cohort.fraction(matches, len(rows)),
                            with_correct_verdict=cohort.fraction(correct, len(joint)))
    return scores


def compare(studies, receipts, rubric=None):
    # A missing checkpoint must be declared. Never treat a failed verification as absence.
    reports = {role: studies[role].replay(receipts[role]) if receipts[role] is not None else None for role in ROLES}
    baseline, assisted = studies["unaided"], studies["assisted"]
    readback = baseline.receipt_schema == packet.READBACK_RECEIPT
    pin = baseline.rubric_pin
    check(pin == assisted.rubric_pin and (sha(rubric) if rubric is not None else None) == pin,
          "different follow-up rubric")
    rows = []
    for index, (task, other) in enumerate(zip(baseline.tasks, assisted.tasks, strict=True)):
        row = {k: v for k, v in task.items() if k not in ("display_sha256", "advice")}
        check(all(other[k] == v for k, v in row.items()), "different question")
        row["available_advice_rounds"] = sum(c is not None for c in other["advice"] or [])
        for role in ROLES:
            row[role] = observation(reports[role], index, readback)
        rows.append(row)

    reviewed = [q for q in rows if all(q[r]["state"] == "reviewed" for r in ROLES)]
    advised = [q for q in reviewed if q["available_advice_rounds"]]
    answered = [q for q in reviewed if all(q[r]["review_choice"] in cohort.DECISIONS for r in ROLES)]
    known = [q for q in answered if q["independent_reference"] != "unknown"]

    def correct(q, role):
        return cohort.DECISIONS[q[role]["review_choice"]] == q["independent_reference"]

    both = [q for q in known if all(correct(q, r) for r in ROLES)]
    outcomes = {r: sum(correct(q, r) for q in known) - len(both) for r in ROLES}
    both_advised = [q for q in both if q["available_advice_rounds"]]

    def times(field):
        return dict(reviewed=intervals(reviewed, field), with_advice=intervals(advised, field),
                    both_correct=intervals(both, field), both_correct_with_advice=intervals(both_advised, field))

    n = len(rows)
    result = dict(schema=COMPARISON, review_assignment_sha256=baseline.binding["review_assignment_sha256"],
                  review_mode=baseline.binding["review_mode"], assisted_view=assisted.binding["view"],
                  adjudication_complete=baseline.adjudicated,
                  complete=all(report is not None and report["complete"] for report in reports.values()),
                  registered=n, eligible=len(baseline.displays),
                  known=sum(q["independent_reference"] != "unknown" for q in rows),
                  reviews={r: {k: v for k, v in report.items() if k not in ("schema", "questions")} if report else None
                           for r, report in reports.items()},
                  paired_reviews=cohort.fraction(len(reviewed), n), paired_answers=cohort.fraction(len(answered), n),
                  paired_followup_changes=cohort.fraction(
                      sum(q["unaided"]["review_followup"] != q["assisted"]["review_followup"] for q in reviewed),
                      len(reviewed)),
                  paired_known_answers=dict(pairs=len(known), both_correct=len(both),
                                            unaided_only_correct=outcomes["unaided"],
                                            assisted_only_correct=outcomes["assisted"],
                                            neither_correct=len(known) - len(both) - sum(outcomes.values())),
                  paired_review_times=times("review_elapsed_ns"),
                  questions=rows)
    if rubric is not None:
        allowed = followups(rubric, baseline.binding["archive_sha256"], n)
        result.update(schema=GRADED_COMPARISON, followup_rubric_sha256=pin,
                      followup_agreement=followup_agreement(rows, allowed, readback))
    if readback:
        result.update(schema=work.FAMILY + "_comparison.v4", paired_setup_times=times("review_setup_ns"),
                      paired_response_times=times("review_response_ns"))
    elif baseline.receipt_schema == packet.RECEIPT:
        result["schema"] = ISOLATED_COMPARISON
    return result
