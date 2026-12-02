"""Match file-provider operation ends to already identified directory notification IRPs."""
from io_rename_driver import source_order
from io_rename_trace_evidence import OBSERVED_DRIVER_PACKETS, distinct_native_outcomes


def compare_terminals(note, ctx, driver, manifest):
    result = dict(status="driver_packets_unqualified", requests=[])
    if not driver or driver["status"] not in OBSERVED_DRIVER_PACKETS or not distinct_native_outcomes(ctx):
        return result
    page = driver["driver_page"]
    if (not page or page["source_status"] != "read" or page["file_end_limit"] or any(page["unplaced_file_ends"]) or
            len(driver["watched_requests"]) != 2):
        return result
    driver_rows = {r["event"]["record_ordinal"]: r for r in page["driver_records"]}
    histories = {r["generation"]: r for r in manifest["requests"]} if (
        manifest and manifest["status"] == "completed_directory_notification") else {}
    result["status"] = "file_terminals_partial"
    for watch in driver["watched_requests"]:
        generation = watch["generation"]
        entry = dict(generation=generation, dispatch_group_record=watch["dispatch_group_record"], providers={},
                     native_result=next(r for r in ctx["outcomes"] if r["kind"] == "result" and r["generation"] == generation),
                     status="completion_unqualified")
        result["requests"].append(entry)
        completion = watch["returned_completion"]
        if not completion:
            continue
        root = driver_rows[watch["dispatch_group_record"]]
        call, leave = (driver_rows[completion[key]] for key in ("call_record", "return_record"))
        if (root["packet_identity_record"] != call["packet_identity_record"] or root["packet_identity_record"] != leave["packet_identity_record"] or
                root["dispatch_group_record"] != call["dispatch_group_record"] or root["dispatch_group_record"] != leave["dispatch_group_record"] or
                not source_order(root["event"], call["event"], leave["event"])):
            continue
        entry["status"] = "terminal_not_identified"
        ends = [r for r in page["matching_file_ends"] if r["packet_identity_record"] == root["packet_identity_record"]]
        selected = []
        conflict = False
        for name in ("classic", "manifest"):
            candidates = [r for r in ends if r["provider"] == name]
            bracketed = [r for r in candidates if source_order(call["event"], r["event"], leave["event"])]
            history = histories.get(generation, {}).get("completion") if name == "manifest" else None
            witnessed = [r for r in candidates if history and r["event"] == history]
            qualified = [r for r in candidates if r in bracketed or r in witnessed]
            evidence = dict(matching_records=len(candidates), within_completion=[r["event"]["record_ordinal"] for r in bracketed],
                            matched_manifest_history=[r["event"]["record_ordinal"] for r in witnessed], terminal=None)
            entry["providers"][name] = evidence
            if name == "manifest" and note["file_provider_win32"] != 0:
                conflict |= bool(candidates)
                continue
            if len(qualified) != 1:
                conflict |= len(qualified) > 1 or bool(history)
                continue
            row, = qualified
            event = row["event"]
            if (not event["payload_sha256"] or event["logger_id"] != root["event"]["logger_id"] or
                    event["pointer_bytes"] != root["event"]["pointer_bytes"] or not source_order(root["event"], event, page["end_marker"])):
                conflict = True
                continue
            evidence["terminal"] = row
            selected.append((event["ntstatus"], row["bounded_information"]))
        if conflict or len(set(selected)) > 1:
            entry["status"] = "file_terminal_conflict"
        elif selected:
            status, info = selected[0]
            winner = generation == ctx["selected_generation"]
            if status == (0 if winner else 0xc0000120) and (not winner or info == ctx["returned"]):
                entry["status"] = "terminal_matches_native_result"
            else:
                entry["status"] = "file_terminal_conflict"
    if len(result["requests"]) == 2 and all(r["status"] == "terminal_matches_native_result" for r in result["requests"]):
        result["status"] = "both_file_terminals_observed"
    return result
