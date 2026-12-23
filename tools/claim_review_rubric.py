"""Private follow-up rules and signed evaluator decisions for a frozen archive."""

import base64
from datetime import datetime, timezone
import secrets

import claim_cohort as cohort
import claim_execution as proof
import claim_review_work as work
from owned_module_benchmark import check, encoded, fields, sha, uint
from saved_etl_comparison import digest


LEGACY = work.FAMILY + "_followups.v1"
DRAFT = work.FAMILY + "_followup_draft.v1"
SEALED = work.FAMILY + "_followup_seal.v1"
LEGACY_LIMIT = 32 << 10
DRAFT_LIMIT = 128 << 10
SEALED_LIMIT = 192 << 10


def context(report):
    # The challenge binds the archive and the independent reference decisions.
    # No model outputs or reviewer responses enter the evaluator's decision.
    return {k: report[k] for k in ("plan_sha256", "controller_sha256", "archive_sha256", "challenge")}


def utc_now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def utc(value):
    check(type(value) is str and len(value) == 20, "invalid decision time")
    stamp = datetime.fromisoformat(value[:-1])
    check(stamp.isoformat(timespec="seconds") + "Z" == value, "noncanonical decision time")
    return value


def options(rows, count, *, explained):
    check(type(rows) is list and len(rows) == count, "different rubric length")
    allowed = []
    for index, row in enumerate(rows, 1):
        names = "case acceptable_followups" + (" followup_rationale" if explained else "")
        fields(row, names, "follow-up question")
        check(uint(row["case"]) == index, "out of order follow-up question")
        if explained:
            reason = row["followup_rationale"]
            check(type(reason) is str and 1 <= len(reason) <= 512 and reason.isprintable()
                  and reason.strip(), "missing or invalid rationale")
        actions = row["acceptable_followups"]
        if actions is not None:
            check(type(actions) is list and 1 <= len(actions) <= len(work.FOLLOWUP)
                  and all(a in work.FOLLOWUP.values() for a in actions) and len(set(actions)) == len(actions),
                  "invalid follow-up options")
        allowed.append(actions)
    return allowed


def draft(raw, scope, count):
    check(0 < len(raw) <= DRAFT_LIMIT, "invalid decision size")
    data = cohort.decode(raw)
    fields(data, "schema archive_sha256 challenge followup_decided_utc questions", "evaluator decision")
    check(data["schema"] == DRAFT and digest(data["archive_sha256"]) == scope["archive_sha256"]
          and digest(data["challenge"]) == scope["challenge"], "different frozen references")
    return options(data["questions"], count, explained=True), utc(data["followup_decided_utc"])


def seal(raw, scope, count, evaluator, key):
    _, decided = draft(raw, scope, count)
    check(sha(key.public_key().public_bytes_raw()) == evaluator and evaluator != scope["controller_sha256"],
          "wrong evaluator")
    recorded = utc_now()
    check(decided <= recorded, "decision follows recording")
    body = dict(scope, followup_sealed_utc=recorded, followup_nonce=secrets.token_hex(32),
                followup_draft_base64=base64.b64encode(raw).decode("ascii"))
    signed = encoded(proof.signed(key, SEALED, body))
    _, summary = read(signed, scope, count, evaluator, ())
    return signed, summary


def read(raw, scope, count, evaluator, reviewers):
    """Require an independently supplied evaluator pin for every signed replay."""
    if evaluator is None:
        check(0 < len(raw) <= LEGACY_LIMIT, "invalid rubric size")
        data = cohort.decode(raw)
        fields(data, "schema archive_sha256 followup_nonce questions", "follow-up rubric")
        check(data["schema"] == LEGACY and digest(data["archive_sha256"]) == scope["archive_sha256"],
              "different reference archive")
        check(digest(data["followup_nonce"]) != "0"*64, "missing private nonce")
        return options(data["questions"], count, explained=False), None

    check(digest(evaluator) not in (*reviewers, scope["controller_sha256"], "0"*64), "shared evaluator key")
    body = proof.verify(proof.decode(raw, SEALED_LIMIT), SEALED, evaluator)
    fields(body, "plan_sha256 controller_sha256 archive_sha256 challenge followup_sealed_utc "
           "followup_nonce followup_draft_base64", "sealed evaluator decision")
    check(context(body) == scope and digest(body["followup_nonce"]) != "0"*64, "wrong decision scope")
    original = proof.unbase(body["followup_draft_base64"], DRAFT_LIMIT)
    allowed, decided = draft(original, scope, count)
    recorded = utc(body["followup_sealed_utc"])
    check(decided <= recorded <= utc_now(), "inconsistent decision times")
    return allowed, dict(evaluator_sha256=evaluator, followup_decided_utc=decided,
                         followup_sealed_utc=recorded, followup_draft_sha256=sha(original))
