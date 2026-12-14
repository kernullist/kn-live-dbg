"""Check typed IRP originals and report bounded replay coverage in a recovered store."""
import json
import os

from etl_reader_process import file_hash
from owned_module_benchmark import check, sha
from saved_etl_comparison import digest
from windows_private_archive import held, verify_single_stream


CAPTURE = "kn.irp_capture.v2"
PUBLICATION = "kn.irp_claim_publication.v1"
REPLAY = "kn.irp_replay.v1"


def paths(mode, names, members, *, bound=False):
    if mode is None:
        return names
    check(mode in ("all", "selected"), "irp_coverage_mode")
    available = {name for name in members if name.endswith(".knirp")}
    selected = {name for name in names if name.endswith(".knirp")}
    check(selected <= available, "unsupported_replay_selection")
    if mode == "all":
        missing = available - selected
        check(not bound or not missing, "irp_selection_changed")
        names = names + sorted(missing)
    else:
        check(selected, "irp_selection_required")
    check(available, "irp_selection_required")
    check(len(names) <= 128, "replay_selection_limit")
    return names


def canonical(value):
    return json.dumps(value, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode()


def inputs(restore, stack, source, name, members):
    member = members[name][0]
    document = restore.read_member(source, member, 16 << 20)
    schema = document["schema"]
    check(schema in (CAPTURE, PUBLICATION) and schema == member["schema"], "irp_capture_schema")
    capture = document["payload"]["capture"] if schema == PUBLICATION else document
    check(capture["schema"] == CAPTURE and len(capture["schemas"]) == 3, "irp_capture_schema")
    # The replay reference may be supplied by a different collection, or
    # have no journal owner at all. Do not infer its ownership from the root.
    hashes = {digest(package["payload"]["image_sha256"]) for package in capture["schemas"]}
    check(len(hashes) == 1, "irp_reference_mismatch")
    reference, = hashes
    path = f"irp-reference-{reference}.knblob"
    check(path in members and capture["reference_captured_bytes"] != "0", "irp_reference_not_reproduced")
    item = members[path][0]
    stream = stack.enter_context(held(restore.files, restore.root / path))
    size = os.fstat(stream.fileno()).st_size
    check(0 < size <= 64 << 20 and capture["reference_captured_bytes"] == item["bytes"] == str(size)
          and item["schema"] == "raw.bytes" and item["sha256"] == reference, "irp_reference_mismatch")
    verify_single_stream(restore.files, stream, size)
    check(file_hash(stream) == reference, "irp_reference_mismatch")
    return document, capture, path, reference, size


def original(report, document, identity):
    claim = report["original_claim_replay"]
    check(claim["journal_membership_checked"] is False and claim["collector_authenticated"] is False,
          "irp_claim_mismatch")
    if document["schema"] == CAPTURE:
        check(claim["status"] == "not_recorded" and claim["original_claim_policy_reproduced"] is False and
              not claim["publication_sha256"] and not claim["recorded_report_sha256"] and
              identity == report["capture_sha256"], "irp_claim_mismatch")
        return None, None
    payload = document["payload"]
    stored = payload["recorded_claim"]
    publication, recorded = sha(canonical(payload)), sha(canonical(stored))
    check(claim["status"] == "reproduced" and claim["original_claim_policy_reproduced"] is True and
          publication == document["publication_sha256"] == claim["publication_sha256"] and
          recorded == claim["recorded_report_sha256"] and stored["capture_sha256"] == identity and
          stored["registry"] == claim["registry"] and stored["policy"] == claim["policy"] and
          stored["evaluation_mode"] == "capture_time_policy", "irp_claim_mismatch")
    return publication, recorded


def observation(restore, name, report, member, document, capture, path, reference, size):
    identity = sha(canonical(capture))
    issue = "irp_observation_mismatch"
    result = report["result"]
    qualified = capture["runtime_qualified"]
    check(report["capture_sha256"] == member["sha256"] and report["original_capture_sha256"] == identity and
          type(qualified) is bool and qualified is result["policy_runtime_qualified"] and
          qualified is report["qualified_observation_reproduced"] and
          report["collector_authenticated"] is report["referenced_lifetime"] is report["atomic_snapshot"] is False,
          issue)
    publication, recorded = original(report, document, identity)
    fields = ("requests", "qualification_reason", "enumeration_complete", "next_cursor",
              "threads_visited", "irps_inspected", "unstable_observations")
    check(all(canonical(capture[k]) == canonical(result[k]) for k in fields) and
          all(type(capture[k]) is bool for k in ("enumeration_complete", "final_cancelled", "readset_complete")),
          issue)
    requests = capture["requests"]
    # These are individual packet observations. A cancellation flag or a
    # registered callback is not a terminal outcome or a request lifetime.
    for request in requests:
        check(request["schema"] == "kn.irp_observation.v1" and request["state"] == "RequestObserved" and
              request["outcome"] == "UnknownOutcome" and request["transitions"] == [] and
              all(request[k] is False for k in ("execution_observed", "referenced_lifetime", "deadlock_established",
                                                "actor_attributed", "global_inventory", "atomic")), issue)
    current = report["claim_assessment"]
    possible = sum(4 + 3 * len(r["stacks"]) for r in requests)
    emitted = len(current["claims"])
    check(current["schema"] == "kn.irp_claim_report.v1" and current["capture_sha256"] == identity and
          current["evaluation_mode"] == "current_policy_on_replayed_observations" and
          current["ledgers"]["semantic"]["request_lifetime_bound"] is False and
          current["claims_possible"] == str(possible) and current["claims_emitted"] == str(emitted) and
          emitted <= min(128, possible) and current["claims_omitted"] == str(possible - emitted) and
          current["report_complete"] is (emitted == possible), issue)
    return dict(recovered_irp_capture_sha256=identity, recovered_publication_sha256=publication,
                recovered_irp_recorded_sha256=recorded, recovered_irp_current_sha256=sha(canonical(current)),
                recovered_reference_sha256=reference, recovered_irp_reference_bytes=size,
                recovered_capture_collections=sorted(restore.owners.get(name, ()), key=int),
                recovered_reference_collections=sorted(restore.owners.get(path, ()), key=int),
                recovered_irp_enumeration_complete=capture["enumeration_complete"],
                recovered_irp_scan_cancelled=capture["final_cancelled"],
                recovered_irp_readset_complete=capture["readset_complete"],
                recovered_irp_unstable=int(capture["unstable_observations"]),
                recovered_irp_inspected=int(capture["irps_inspected"]),
                recovered_irp_unknown_outcomes=len(requests),
                recovered_irp_claims_emitted=emitted, recovered_irp_claims_omitted=possible - emitted)


def totals(rows):
    # Count one request per retained observation, even if the same address
    # occurs in another snapshot. The capture never records a final state.
    result = dict(recovered_irp_qualified=sum(r["qualified_observation_reproduced"] for r in rows),
                  recovered_irp_unqualified=sum(not r["qualified_observation_reproduced"] for r in rows),
                  recovered_irp_incomplete=sum(not r["recovered_irp_enumeration_complete"] for r in rows),
                  recovered_irp_incomplete_reads=sum(not r["recovered_irp_readset_complete"] for r in rows),
                  recovered_irp_cancelled_scans=sum(r["recovered_irp_scan_cancelled"] for r in rows),
                  recovered_irp_qualified_requests=sum(r["recovered_irp_unknown_outcomes"] for r in rows
                                                      if r["qualified_observation_reproduced"]))
    for key in ("recovered_irp_inspected", "recovered_irp_unstable", "recovered_irp_unknown_outcomes",
                "recovered_irp_claims_emitted", "recovered_irp_claims_omitted"):
        result[key] = sum(r[key] for r in rows)
    return result


def coverage(mode, rows, members):
    if mode is None:
        return {}
    selected = [r for r in rows if r["recovered_replay_schema"] == REPLAY]
    available = sum(name.endswith(".knirp") for name in members)
    distinct = {r["recovered_irp_capture_sha256"]: r for r in selected}
    refs = {r["recovered_reference_sha256"]: r["recovered_irp_reference_bytes"] for r in selected}
    return dict(recovered_irp_coverage=dict(
        recovered_irp_mode=mode, recovered_irp_paths=available, recovered_irp_selected=len(selected),
        recovered_irp_unselected=available - len(selected), recovered_irp_distinct=len(distinct),
        recovered_irp_distinct_files=len({r["recovered_file_sha256"] for r in selected}),
        recovered_irp_unattributed=sum(not r["recovered_journal_member"] for r in selected),
        recovered_irp_recorded=sum(r["recovered_claim_status"] == "reproduced" for r in selected),
        recovered_irp_references=len(refs), recovered_irp_reference_bytes=sum(refs.values()),
        recovered_irp_path_totals=totals(selected), recovered_irp_capture_totals=totals(distinct.values())))
