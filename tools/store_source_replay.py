"""Bind private recovery results to original process-image reports and source ledgers."""
from collections import Counter
import re

import direct_image_replay as direct
from owned_module_benchmark import check, encoded
from windows_private_archive import held


REPLAY = "kn.image_source_replay.v1"
CAPTURE = "kn.image_capture.v3"
LEDGER = "kn.image_source_session.v1"
OUTCOMES = ("recorded", "interrupted", "failed")


def closure(restore, stack, key, name, members, report, length):
    """Only a committed report contributes an archived attempt."""
    if not restore.owners.get(name):
        return None
    ledger = f"image-captures/session-{key}.knsourceledger"
    check(restore.owners[name] == {key} and restore.owners.get(ledger) == {key} and
          ledger in members and members[ledger][0]["schema"] == LEDGER, "source_ledger_membership")
    member = members[ledger][0]
    stream = stack.enter_context(held(restore.files, restore.root / ledger))
    saved = restore.read_member(stream, member, 32768)
    expected = dict(schema=LEDGER, collection_id=key, report_path=name, report_sha256=members[name][0]["sha256"],
                    capture_status=report["status"], source_status=report["source_initialization"]["status"],
                    archived_attempts="1", archived_claims="1" if report["original_claim_recorded"] else "0",
                    logical_referenced_bytes=str(length), denominator_scope="one_supplied_capture_report",
                    collector_authenticated=False)
    check(encoded(saved) == encoded(expected), "source_ledger_changed")
    return member["sha256"]


def replay(restore, stack, source, name, members, command):
    member = members[name][0]
    pin = member["sha256"]
    match = re.fullmatch(r"image-captures/source-(0|[1-9][0-9]{0,19})-([0-9a-f]{64})\.knsource", name)
    check(match and match[2] == pin and member["schema"] == CAPTURE, "source_report_identity")
    key = match[1]
    original = restore.read_member(source, member, direct.MAX_CAPTURE)
    status = original["status"]
    published = status in ("recorded", "interrupted")
    receipt = original["source_initialization"]
    check(original["schema"] == CAPTURE and status in OUTCOMES and original["original_claim_recorded"] is published and
          receipt["schema"] == "kn.process_image_source.v1" and type(original["open_status"]) is int and
          0 <= original["open_status"] < 2**32, "source_report_changed")
    length = int(member["bytes"])
    claim = dict(recovered_claim_file_sha256=None, recovered_claim_replay_sha256=None,
                 recovered_recipe_sha256=None, recovered_reference_sha256=None,
                 recovered_publication_sha256=None, recovered_assessment_sha256=None,
                 recovered_capture_collections=[], recovered_reference_collections=[])
    if published:
        # The paired filename contains the report digest, not the digest
        # of the claim file. Resolve all three physical members independently.
        case = f"image-captures/case-{key}-{pin}.kncapture"
        owners = restore.owners.get(name, set())
        check(case in members and members[case][0]["schema"] == direct.PUBLICATION and
              restore.owners.get(case, set()) == owners, "source_claim_unavailable")
        item = members[case][0]
        stream = stack.enter_context(held(restore.files, restore.root / case))
        inputs = restore.direct_inputs(stack, stream, item, members)
        _, recipe, reference, blob = inputs
        check(recipe == original["recipe_sha256"] and reference == original["reference_sha256"] and
              owners <= restore.owners.get(blob, set()), "source_claim_mismatch")
        length += int(item["bytes"]) + int(members[blob][0]["bytes"])
        direct_report, digest = restore.run_replay("replay-image", direct.REPLAY, case)
        claim.update(restore.direct_record(direct_report, case, *inputs),
                     recovered_claim_file_sha256=item["sha256"], recovered_claim_replay_sha256=digest)

    ledger = closure(restore, stack, key, name, members, original, length)
    # Native source replay also checks operation, target generation, policy,
    # interruption and the exact recorded result against the managed neighbor.
    result, digest = restore.run_replay(command, REPLAY, name, pin)
    check(result["report_sha256"] == pin and result["capture_status"] == status and
          result["original_claim_matched"] is published and result["collector_authenticated"] is False and
          encoded(result["source_initialization"]) == encoded(receipt), "source_replay_mismatch")
    return dict(recovered_replay_path=name, recovered_file_sha256=pin, recovered_replay_schema=REPLAY,
                recovered_replay_sha256=digest, recovered_journal_member=ledger is not None,
                recovered_claim_status="reproduced" if published else "not_recorded",
                recovered_capture_status=status, recovered_source_status=receipt["status"],
                recovered_source_open_status=original["open_status"], recovered_original_claim_matched=published,
                recovered_source_collections=[key] if ledger else [], recovered_source_ledger_sha256=ledger, **claim)


def coverage(rows, members):
    """Count selected paths, distinct report bytes and original ledger entries separately."""
    reports = [r for r in rows if r["recovered_replay_schema"] == REPLAY]
    if not reports:
        return {}
    paths = sum(name.endswith(".knsource") for name in members)
    distinct = {r["recovered_file_sha256"]: r for r in reports}
    journal = [r for r in reports if r["recovered_journal_member"]]

    def outcomes(records):
        counts = Counter(r["recovered_capture_status"] for r in records)
        return {outcome: counts[outcome] for outcome in OUTCOMES}

    return dict(recovered_source_coverage=dict(
        recovered_source_paths=paths, recovered_source_selected=len(reports),
        recovered_source_unselected=paths - len(reports), recovered_source_distinct=len(distinct),
        recovered_source_outcomes=outcomes(reports), recovered_distinct_outcomes=outcomes(distinct.values()),
        recovered_source_unattributed=len(reports) - len(journal), recovered_archived_attempts=len(journal),
        recovered_archived_claims=sum(r["recovered_original_claim_matched"] for r in journal)))
