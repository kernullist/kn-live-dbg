"""Bind two independent review sessions to the same signed claim comparison."""

import secrets
from types import SimpleNamespace

import claim_cohort as cohort
import claim_execution as proof
import claim_review_work as work
from owned_module_benchmark import check, encoded, sha
from saved_etl_comparison import digest


ASSIGNMENT = work.FAMILY + "_assignment.v1"
COMPARISON = work.FAMILY + "_comparison.v1"
ROLES = ("unaided", "assisted")
LIMIT = 4096


def create(report, registration, args):
    """Freeze both displays before either reviewer can sign an assigned answer."""
    slots = []
    for role in ROLES:
        key = getattr(args, role + "_reviewer_sha256")
        view = "unaided" if role == "unaided" else args.view
        scope = SimpleNamespace(view=view, review_mode=args.review_mode, reviewer_sha256=key,
                                review_session=secrets.token_hex(32))
        slots.append(work.Study(report, registration, scope).binding)
    raw = encoded(dict(schema=ASSIGNMENT, unaided=slots[0], assisted=slots[1]))
    # Apply the same role and scope checks as an independent reader.
    load(raw, report, registration)
    return raw


def load(raw, report, registration):
    value = proof.decode(raw, LIMIT)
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
            check(view == "unaided" and mode in ("scripted", "console"), "expected unaided session")
        else:
            check(view in ("arm-1", "arm-2") and mode == value["unaided"]["review_mode"], "wrong assisted view")
        scope = SimpleNamespace(view=view, review_mode=mode, reviewer_sha256=key, review_session=session)
        studies[role] = work.Study(report, registration, scope)
    expected = dict(schema=ASSIGNMENT, **{role: study.binding for role, study in studies.items()})
    check(encoded(expected) == raw, "assignment differs from adjudicated evidence")
    for study in studies.values():
        study.bind_assignment(sha(raw))
    return studies


def select(studies, args):
    role = "unaided" if args.view == "unaided" else "assisted"
    study = studies[role]
    fields = ("view", "review_mode", "review_session", "reviewer_sha256")
    check(all(study.binding[k] == getattr(args, k) for k in fields), "different reviewer assignment")
    return study


def observation(review, index):
    if review is None:
        return dict(state="missing_receipt", review_choice=None, review_followup=None, review_elapsed_ns=None)
    item = review["questions"][index]
    return {k: item[k] for k in ("state", "review_choice", "review_followup", "review_elapsed_ns")}


def intervals(rows):
    """Sum only intervals from the same questions on both sides."""
    totals = [sum(int(row[role]["review_elapsed_ns"]) for row in rows) for role in ROLES]
    return dict(pairs=len(rows), unaided_ns=str(totals[0]) if rows else None,
                assisted_ns=str(totals[1]) if rows else None,
                assisted_minus_unaided_ns=str(totals[1] - totals[0]) if rows else None)


def compare(studies, receipts):
    # A missing checkpoint must be declared. Never treat a failed verification as absence.
    reports = {role: studies[role].replay(receipts[role]) if receipts[role] is not None else None for role in ROLES}
    baseline, assisted = studies["unaided"], studies["assisted"]
    rows = []
    for index, (task, other) in enumerate(zip(baseline.tasks, assisted.tasks, strict=True)):
        row = {k: v for k, v in task.items() if k not in ("display_sha256", "advice")}
        check(all(other[k] == v for k, v in row.items()), "different question")
        row["available_advice_rounds"] = sum(c is not None for c in other["advice"] or [])
        for role in ROLES:
            row[role] = observation(reports[role], index)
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
    n = len(rows)
    return dict(schema=COMPARISON, review_assignment_sha256=baseline.binding["review_assignment_sha256"],
                review_mode=baseline.binding["review_mode"], assisted_view=assisted.binding["view"],
                adjudication_complete=baseline.adjudicated,
                complete=all(report is not None and report["complete"] for report in reports.values()),
                registered=n, eligible=len(baseline.displays),
                known=sum(q["independent_reference"] != "unknown" for q in rows),
                reviews={r: {k: v for k, v in result.items() if k not in ("schema", "questions")} if result else None
                         for r, result in reports.items()},
                paired_reviews=cohort.fraction(len(reviewed), n), paired_answers=cohort.fraction(len(answered), n),
                paired_followup_changes=cohort.fraction(
                    sum(q["unaided"]["review_followup"] != q["assisted"]["review_followup"] for q in reviewed),
                    len(reviewed)),
                paired_known_answers=dict(pairs=len(known), both_correct=len(both),
                                          unaided_only_correct=outcomes["unaided"],
                                          assisted_only_correct=outcomes["assisted"],
                                          neither_correct=len(known) - len(both) - sum(outcomes.values())),
                paired_review_times=dict(reviewed=intervals(reviewed), with_advice=intervals(advised),
                                         both_correct=intervals(both),
                                         both_correct_with_advice=intervals(both_advised)),
                questions=rows)
