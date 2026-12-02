"""Match file-provider operation ends to already identified directory notification IRPs."""
from io_rename_driver import source_order
from io_rename_trace_evidence import OBSERVED_DRIVER_PACKETS, distinct_native_outcomes


def dispatch_result_pairs(ctx, driver, results, file_results):
    if (not driver or driver["status"] not in OBSERVED_DRIVER_PACKETS or not distinct_native_outcomes(ctx) or
            not results or results["status"] != "both_original_results_observed"):
        return None
    requests = results["requests"]
    watches = driver["watched_requests"]
    if [r["generation"] for r in requests] != [1, 2] or [w["generation"] for w in watches] != [1, 2]:
        return None
    pairs = []
    for r, w in zip(requests, watches, strict=True):
        end = w["returned_completion"]
        sub = w["submission"]
        original = next(o for o in ctx["outcomes"] if o["kind"] == "result" and o["generation"] == r["generation"])
        if (not end or not end["routine_records"] or not w["dispatch_group_record"] or
                r["submit"] != {"line": sub["line"], "sha256": sub["line_sha256"]} or
                r["result"] != {"line": original["line"], "sha256": original["sha256"]}):
            return None
        for req in (file_results or {}).get("requests", []):
            if req["generation"] == r["generation"]:
                for provider in req["providers"].values():
                    terminal = provider["terminal"]
                    if terminal and (terminal["event"]["ntstatus"] != r["ntstatus"] or terminal["bounded_information"] != int(r["information"])):
                        return None
        pairs.append(dict(generation=r["generation"], dispatch_record=w["dispatch_group_record"], completion_return=end["return_record"],
                          submit=r["submit"], result=r["result"], completion_packet=r["completion_packet"]))
    return pairs if pairs[0]["dispatch_record"] != pairs[1]["dispatch_record"] else None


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
        other_history = False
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
            if history and len(witnessed) != 1:
                if candidates:
                    conflict = True
                else:
                    other_history = True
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
        elif other_history:
            entry["status"] = "manifest_terminal_not_on_driver_packet"
        elif selected:
            status, info = selected[0]
            winner = generation == ctx["selected_generation"]
            if status == (0 if winner else 0xc0000120) and info is not None and (not winner or info == ctx["returned"]):
                entry["status"] = "terminal_matches_native_result"
            else:
                entry["status"] = "file_terminal_conflict"
    if len(result["requests"]) == 2 and all(r["status"] == "terminal_matches_native_result" for r in result["requests"]):
        result["status"] = "both_file_terminals_observed"
    return result
