"""Bind a mixed reference roster to signed local trials before any answers are collected."""
from collections import Counter
from types import SimpleNamespace

import claim_cohort as cohort
import claim_execution as proof
import claim_repeat as repeat
import io_claim_references as directory
import mutex_wait_evidence as mutex
import wait_claim_references as owner
import wct_claim_references as actors
from owned_module_benchmark import check, encoded, fields, sha
from saved_etl_comparison import digest


FAMILY = "kn.claim_references"
ARCHIVE = FAMILY + "_archive.v1"
REPORT = FAMILY + "_report.v1"
ARCHIVE_LIMIT = 44 << 20
INPUT_LIMIT = 32 << 20
METHODS = {"wait": "owner_probes", "io": "status_block_and_packet", "wct": "cooperating_mutex_participants"}


def pack(plan_raw, args, wait, sources, captures):
    def records(items):
        return {pin: owner.b64(items[pin]) for pin in sorted(items)}

    archive = encoded(dict(schema=ARCHIVE, plan_base64=owner.b64(plan_raw), controller_sha256=args.controller_sha256,
                           nonce=args.nonce, wait=wait, source_base64=records(sources),
                           collector_sha256=args.collector_sha256, captures_base64=records(captures)))
    check(len(archive) <= ARCHIVE_LIMIT, "reference archive too large")
    return archive


def unpack(raw, args):
    """Repeat every input check on replay, including the budgets used at collection."""
    body = proof.decode(raw, ARCHIVE_LIMIT)
    fields(body, "schema plan_base64 controller_sha256 nonce wait source_base64 collector_sha256 captures_base64",
           "reference archive")
    check(body["schema"] == ARCHIVE and digest(body["nonce"]) != "0"*64 and
          digest(body["controller_sha256"]) == args.controller_sha256, "different reference scope")
    if args.action == "replay":
        check(body["nonce"] == args.nonce, "different verifier nonce")
    plan_raw = proof.unbase(body["plan_base64"], cohort.PLAN_LIMIT)
    plan = cohort.validate_plan(plan_raw, args.plan_sha256)
    families = {c["source_sha256"]: c["family"] for c in plan["cases"]}
    originals = dict.fromkeys(families)
    wait, studies = {}, {}
    retained = supplied = 0

    def add(pin, family, data):
        nonlocal retained
        check(families.get(pin) == family and originals[pin] is None and data and sha(data) == pin,
              "original not unique, registered and intact")
        retained += len(data)
        check(len(data) <= cohort.LIMITS[family] and retained <= cohort.DATA_LIMIT, "too many original bytes")
        originals[pin] = data

    def inputs(items, limit):
        nonlocal supplied
        check(type(items) is dict and len(items) <= len(families), "invalid input roster")
        total = 0
        for pin, value in items.items():
            digest(pin)
            data = proof.unbase(value, min(limit, cohort.DATA_LIMIT-total, INPUT_LIMIT-supplied))
            check(data and sha(data) == pin, "wrong original")
            supplied += len(data)
            total += len(data)
            yield data, pin

    archive = body["wait"]
    if archive is not None:
        fields(archive, "manifest_sha256 archive_sha256 archive_base64", "wait reference")
        data = proof.unbase(archive["archive_base64"], owner.ARCHIVE_LIMIT)
        supplied += len(data)
        check(sha(data) == digest(archive["archive_sha256"]), "different wait archive")
        _, pin, wait, journals = owner.unpack(data, archive["manifest_sha256"])
        check(pin == args.plan_sha256, "different wait plan")
        for key, journal in journals.items():
            add(key, "wait", journal)
    for data, pin in inputs(body["source_base64"], max(cohort.LIMITS.values())):
        check(pin in families, "unregistered source")
        add(pin, families[pin], data)

    collector = body["collector_sha256"]
    check(bool(body["captures_base64"]) == (collector is not None), "collector requires captures")
    if collector is not None:
        digest(collector)
    captures = inputs(body["captures_base64"], mutex.PACKAGE_LIMIT)
    for report, wct in actors.checked_captures(captures, collector):
        pin = report["source_sha256"]
        add(pin, "wct", wct)
        studies[pin] = report
    io = directory.sources(SimpleNamespace(cases=plan["cases"], originals=originals))
    return plan_raw, plan, originals, wait, io, studies


def source_roster(originals, cases, wait, io, studies):
    result = []
    families = {c["source_sha256"]: c["family"] for c in cases}
    for pin, family in families.items():
        available = originals[pin] is not None
        state = "no_independent_observation" if available else "source_missing"
        qualified = False
        anchor = None
        if pin in wait:
            op = wait[pin]
            state, anchor = op["state"], op["head_sha256"]
            qualified = op.get("lab_state") == "verified"
        elif pin in io:
            state, qualified, anchor = io[pin]["state"], io[pin]["complete"], pin if available else None
        elif pin in studies:
            study = studies[pin]
            anchor = study["capture_sha256"]
            qualified = not study["scope_gaps"]
            state = "participant_records_bound" if qualified else "scope_gap"
        result.append(dict(source_sha256=pin, family=family, retained=available, method=METHODS[family],
                           observation_sha256=anchor, state=state, scope_qualified=qualified))
    return result


def reference(case, row, wait, io, studies):
    pin = row["source_sha256"]
    if row["family"] == "wait":
        return owner.reference_for(case, wait.get(pin))
    if row["family"] == "io":
        finding = directory.question(row, io[pin])
        return finding["terminal_reference"], finding["reason"], finding["terminal_evidence_id"]
    finding = actors.reference_for(row, studies.get(pin))
    return finding["actor_reference"], finding["reason"], finding["actor_evidence_id"]


def review(raw, args):
    report, plan_raw, originals, _ = review_with_sources(raw, args)
    return report, plan_raw, originals


def review_with_sources(raw, args):
    """Keep private measurements outside the canonical report and its challenge."""
    plan_raw, plan, originals, wait, io, studies = unpack(raw, args)
    cases = plan["cases"]
    sources = source_roster(originals, cases, wait, io, studies)
    records = {pin + ".source": data for pin, data in originals.items()}
    questions = []
    for index, case in enumerate(cases, 1):
        # No answers, trials or proposed labels enter any of the three reference rules.
        row = cohort.question(index, case, (), records)
        label, reason, evidence = reference(case, row, wait, io, studies)
        questions.append(dict(case=index, family=row["family"], source_sha256=row["source_sha256"],
                              claim=row["claim"], selection=row["selection"], independent_reference=label,
                              reason=reason, independent_evidence_id=evidence, submitted_reference=row["reference"],
                              submitted_conflict=cohort.conflict(label, row["reference"]),
                              frozen_replay=row["replay"], frozen_deferral=row["deferral"],
                              frozen_verdict=row["policy_verdict"],
                              native_conflict=cohort.conflict(label, row["policy_verdict"])))
    # Commit to both the retained bytes and their interpretation. Changing a rule
    # must not silently rescore a previously registered comparison.
    decisions = sha(encoded([sources, questions]))
    archive_pin = sha(raw)
    challenge = sha(encoded([FAMILY + "_challenge.v1", archive_pin, decisions]))
    complete = all(s["scope_qualified"] for s in sources) and all(
        q["frozen_replay"] == "complete" and q["frozen_deferral"] is None and
        q["native_conflict"] is False and not q["submitted_conflict"]
        for q in questions)
    report = dict(schema=REPORT, plan_sha256=args.plan_sha256, controller_sha256=args.controller_sha256,
                  archive_sha256=archive_pin, decisions_sha256=decisions, challenge=challenge,
                  reference_complete=complete, complete=complete, unit="claim", sources=sources, questions=questions,
                  retained_sources=cohort.fraction(sum(s["retained"] for s in sources), len(sources)),
                  adjudicated_claims=cohort.fraction(sum(q["independent_reference"] != "unknown" for q in questions),
                                                     len(questions)),
                  submitted_conflicts=sum(q["submitted_conflict"] is True for q in questions),
                  native_conflicts=sum(q["native_conflict"] is True for q in questions))
    measurements = SimpleNamespace(questions=questions, wait=wait, io=io, studies=studies)
    return report, plan_raw, originals, measurements


def paired(matrix):
    counts = dict(both=0, first_only=0, second_only=0, neither=0, unknown=0)
    for left, right in matrix:
        if left is None or right is None:
            key = "unknown"
        elif left:
            key = "both" if right else "first_only"
        else:
            key = "second_only" if right else "neither"
        counts[key] += 1
    return counts


def score(questions, execution):
    """Keep unsuccessful and absent attempts in the original roster. Never sum family percentages."""
    rows = [execution["questions"][q["case"]-1] for q in questions]
    labels = [q["independent_reference"] for q in questions]
    scores, correct, matches = cohort.rescore(dict(questions=rows, scores=execution["scores"]), labels)
    verified, by_source, excluded = [], {}, Counter()
    for row, label, values in zip(rows, labels, matches, strict=True):
        if label == "supported" and (row["replay"] != "complete" or row["deferral"] is not None):
            excluded[row["replay"] if row["replay"] != "complete" else "no_relevant_observations"] += 1
        decisions = [None if label == "unknown" else (match is True and attempt["status"] == "verified")
                     for attempt, match in zip(row["attempts"], values, strict=True)]
        verified.append(decisions)
        by_source.setdefault(row["source_sha256"], []).append(decisions)
    # A source earns credit once, only if every question registered on it qualifies.
    whole = [[None if None in arm else all(arm) for arm in zip(*group, strict=True)] for group in by_source.values()]
    for i, result in enumerate(scores):
        confirmed = sum(v[i] is True and row["attempts"][i]["execution"]["broker_confirmed"]
                        for v, row in zip(verified, rows, strict=True))
        result.update(confirmed_verified_over_registered=cohort.fraction(confirmed, len(rows)),
                      fully_verified_sources=cohort.fraction(sum(g[i] is True for g in whole), len(whole)))
    return dict(claims=len(rows), distinct_sources=len(whole), references=dict(Counter(labels)),
                adjudicated_claims=cohort.fraction(len(rows)-labels.count("unknown"), len(rows)),
                positive_exclusions=dict(excluded), independent_scores=scores, paired_correct=correct,
                paired_verified=paired(verified) if len(scores) == 2 else None,
                paired_fully_verified_sources=paired(whole) if len(scores) == 2 else None), matches


def adjudicate(report, originals, registration, execution):
    check(report["plan_sha256"] == execution["plan_sha256"] and report["challenge"] == execution["challenge"] and
          report["controller_sha256"] == execution["controller_sha256"], "unrelated execution")
    for source in report["sources"]:
        pin = source["source_sha256"]
        frozen = originals[pin]
        registered = registration.originals[pin]
        if registered is None:
            state = "missing_at_registration" if frozen is not None else "missing_in_both"
        elif frozen is None:
            state = "registration_only"
        else:
            check(frozen == registered, "different registered original")
            state = "matched"
        source["registration"] = state
    questions = report["questions"]
    report["execution"] = execution
    if registration.repeated:
        rounds = execution["rounds"]
        report.update(schema=FAMILY + "_report.v2", repeated=repeat.comparison(rounds, questions, "independent_reference"))
        scores = []
        for r in rounds:
            overall, matches = score(questions, r)
            scores.append(overall)
            for q, values in zip(questions, matches, strict=True):
                q.setdefault("matches_independent_by_round", []).append(values)
        report["round_scores"] = scores
    else:
        for q, row in zip(questions, execution["questions"], strict=True):
            check(all(q[k] == row[k] for k in ("case", "family", "claim", "selection", "source_sha256")),
                  "different registered question")
        overall, matches = score(questions, execution)
        for q, values in zip(questions, matches, strict=True):
            q["matches_independent"] = values
        groups = {}
        for family in METHODS:
            subset = [q for q in questions if q["family"] == family]
            if subset:
                groups[family] = score(subset, execution)[0]
        report.update(overall=overall, by_family=groups)
    matched = sum(s["registration"] == "matched" for s in report["sources"])
    all_matched = matched == len(report["sources"])
    report.update(registered_source_matches=cohort.fraction(matched, len(report["sources"])),
                  complete=report["reference_complete"] and all_matched and execution["complete"]
                  and execution["execution_authenticated"])
