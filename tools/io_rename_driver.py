"""Compare driver dispatches with the two timed submissions in an owned directory notification run."""
from collections import defaultdict

import io_rename_evidence as rename
from io_rename_trace_evidence import RESULT_SESSIONS, distinct_native_outcomes, source_names
from owned_module_benchmark import check


def open_aliases(note, ctx):
    watches, admissions = note["watched_directories"], ctx["driver_admissions"]
    if len(watches) != 2 or [r["generation"] for r in admissions] != [1, 2]:
        return None
    paths, ids = [], []
    for watch, admission in zip(watches, admissions, strict=True):
        ident, name = rename.snapshot(watch["identity"])
        aliases = source_names(watch["names"])
        if (not ident or not name or aliases.get("dos", (None,))[0] != name or
                admission["volume"] != str(int.from_bytes(ident[:8], "little")) or admission["file_id"] != ident[8:].hex()):
            return None
        ids.append(ident)
        paths.append({item[1] for item in aliases.values()})
    selected = ctx["selected_generation"]-1
    held, _ = rename.snapshot(ctx["actor"]["parent_final"])
    if ids[0] == ids[1] or not paths[0].isdisjoint(paths[1]) or ids[selected] != held:
        return None
    return paths


def source_order(*events):
    return all(a["record_ordinal"] < b["record_ordinal"] and int(a["raw_timestamp"]) < int(b["raw_timestamp"])
               for a, b in zip(events, events[1:]))


def issuer_context(row, issuer, stack_enabled):
    c, event = row["dispatch_context"], row["event"]
    if not c or not c["verified"] or not event["payload_sha256"] or (stack_enabled and c["unplaced_stacks"]):
        return None
    identity = (issuer["pid"], issuer["tid"])
    header = (row["header_pid"], row["header_tid"])
    if any(value not in (0xffffffff, expected) for value, expected in zip(header, identity)):
        return None
    direct = header == identity
    if stack_enabled and c["matching_stacks"]:
        stack = c["stack"]
        if (c["matching_stacks"] != 1 or c["same_cpu_triggers"] != 1 or not stack or not stack["payload_sha256"] or
                (c["stack_pid"], c["stack_tid"]) != identity or c["stack_cpu"] != row["cpu"] or not 1 <= c["frame_count"] <= 192 or
                stack["logger_id"] != event["logger_id"] or stack["pointer_bytes"] != event["pointer_bytes"] or
                stack["record_ordinal"] <= event["record_ordinal"] or int(stack["raw_timestamp"]) < int(event["raw_timestamp"])):
            return None
        direct = True
    before, after = c["previous_switch"], c["next_switch"]
    if any(edge and (edge["cpu"] != row["cpu"] or edge["logger_id"] != event["logger_id"]) for edge in (before, after)):
        return None
    if before and (not source_order(before, event) or before["incoming_tid"] != issuer["tid"]):
        return None
    if after and (not source_order(event, after) or after["outgoing_tid"] != issuer["tid"]):
        return None
    scheduled = bool(before and after)
    if direct:
        return "stack_or_header_and_switches" if scheduled else "stack_or_header"
    return "between_issuer_switches" if scheduled else None


def returned(rows, entry, start, finish):
    pair = [r for r in rows if r["driver_match_id"] == entry["driver_match_id"] and r["event"]["opcode"] in (start, finish)]
    if len(pair) == 2 and pair[0] is entry and pair[1]["event"]["opcode"] == finish and source_order(entry["event"], pair[1]["event"]):
        return pair[1]
    return None


def nested_return_order(outer_call, inner_call, inner_return, outer_return, *, allow_tied):
    before, inner, leave, after = (r["event"] for r in (outer_call, inner_call, inner_return, outer_return))
    if source_order(before, inner, leave, after):
        return "distinct_qpc"
    # Both call/return pairs have already been checked independently by match ID.
    # Keep the order of two same-CPU source records without claiming elapsed time.
    if (allow_tied and source_order(before, inner, leave) and leave["record_ordinal"] < after["record_ordinal"] and
            leave["raw_timestamp"] == after["raw_timestamp"] and leave["logger_id"] == after["logger_id"] and
            inner_return["cpu"] == outer_return["cpu"] and inner_return["driver_match_id"] != outer_return["driver_match_id"]):
        return "same_cpu_returns_at_one_qpc"
    return None


def compare_page(note, ctx, binding, index, page):
    minor = 2 if note["notification_api"] == "basic" else 3
    result = dict(status="watched_identity_unqualified", expected_minor=minor, selected_generation=ctx["selected_generation"],
                  native_outcomes=ctx["outcomes"], watched_requests=[])
    paths = open_aliases(note, ctx)
    if not paths or not distinct_native_outcomes(ctx):
        return result
    lo, hi = binding["clock_offset_bounds"]
    submissions = ctx["driver_submissions"]
    if (not lo <= 0 <= hi or ctx["issuer"]["event_qpc_frequency"] != note["qpc_frequency"] or
            [s["generation"] for s in submissions] != [1, 2] or any(not s["begin_qpc"] or not s["return_qpc"] for s in submissions)):
        result["status"] = "submission_clock_unqualified"
        return result
    windows = [(int(s["begin_qpc"]), int(s["return_qpc"])) for s in submissions]
    if not (int(note["open_marker"]["after_qpc"]) < windows[0][0] < windows[0][1] < windows[1][0] < windows[1][1] < ctx["wait_begin"]):
        result["status"] = "submission_clock_unqualified"
        return result

    result["status"] = "driver_source_unqualified"
    if not page or page["source_status"] != "read" or page["unplaced_driver_records"] or page["driver_limit"]:
        return result
    logger = binding["open_record"]["logger_id"]
    for key, reference in (("begin_marker", "open_record"), ("end_marker", "close_record")):
        if not page[key] or any(page[key][k] != binding[reference][k] for k in
                                ("record_ordinal", "raw_timestamp", "logger_id", "pointer_bytes", "payload_sha256")):
            return result
    groups = defaultdict(list)
    for row in page["driver_records"]:
        event = row["event"]
        if (event["logger_id"] != logger or event["pointer_bytes"] != page["begin_marker"]["pointer_bytes"] or
                not event["payload_sha256"] or not source_order(page["begin_marker"], event, page["end_marker"])):
            return result
        groups[row["dispatch_group_record"]].append(row)
    notification = [r for r in page["driver_records"] if r["major"] == 12 and r["minor"] in (2, 3)]
    result["status"] = "driver_evidence_partial"
    selected_packets = []
    bounds = [lo, hi]
    for i, (begin, end) in enumerate(windows):
        watch = dict(generation=i+1, submission=submissions[i], admission=ctx["driver_admissions"][i], open_records=[],
                     dispatch_group_record=None, calls=[], returned_completion=None)
        result["watched_requests"].append(watch)
        watch["open_records"] = [r for r in index["records"] if r["event"]["opcode"] == 64 and
            r["open_path_sha256"] in paths[i] and r["event"]["issuing_tid"] == ctx["issuer"]["tid"] and r["event"]["logger_id"] == logger and
            source_order(page["begin_marker"], r["event"], page["end_marker"]) and int(r["event"]["raw_timestamp"]) < begin]
        # A notification possibly overlapping this call under either marker bound must agree
        # with the generation, even when the narrow call itself cannot contain every offset.
        possible = [r for r in notification if begin-hi <= int(r["event"]["raw_timestamp"]) <= end-lo]
        candidates = {r["dispatch_group_record"] for r in possible}
        if len(candidates) != 1 or not watch["open_records"] or any(r["minor"] != minor for r in possible):
            continue
        group, = candidates
        rows = groups[group]
        calls = [r for r in rows if r["event"]["opcode"] == 34]
        if calls != possible or not calls or calls[0]["event"]["record_ordinal"] != group:
            continue
        if any(r["event"]["opcode"] in (52, 53) and int(r["event"]["raw_timestamp"])+hi < ctx["wait_begin"] for r in rows):
            continue
        for row in calls:
            ret = returned(rows, row, 34, 35)
            context = issuer_context(row, ctx["issuer"], note["driver_stack_win32"] == 0)
            if not ret or not context:
                break
            first = int(row["event"]["raw_timestamp"])
            last = int(ret["event"]["raw_timestamp"])
            if not begin <= first < last <= end:
                break
            bounds[0] = max(bounds[0], begin-first)
            bounds[1] = min(bounds[1], end-last)
            watch["calls"].append(dict(call_record=row["event"]["record_ordinal"], return_record=ret["event"]["record_ordinal"],
                                       issuer_context=context, within_all_marker_offsets=begin <= first+lo and last+hi <= end))
        if len(watch["calls"]) != len(calls):
            continue
        outer_return = returned(rows, calls[0], 34, 35)
        outer = outer_return["event"]
        result_mode = note.get("schema") in RESULT_SESSIONS
        orders = [nested_return_order(calls[0], inner, returned(rows, inner, 34, 35), outer_return, allow_tied=result_mode)
                  for inner in calls[1:]]
        if None in orders:
            continue
        if result_mode:
            watch["dispatch_return_order"] = ("same_cpu_returns_at_one_qpc" if "same_cpu_returns_at_one_qpc" in orders
                                              else "distinct_qpc" if orders else "single_call")
        tokens = {r["packet_identity_record"] for r in rows}
        if len(tokens) != 1:
            continue
        watch["dispatch_group_record"] = group
        selected_packets.extend(tokens)
        completes = [r for r in rows if r["event"]["opcode"] == 52]
        if len(completes) == 1:
            entry = completes[0]
            leave = returned(rows, entry, 52, 53)
            if leave and source_order(outer, entry["event"], leave["event"]):
                tick = int(entry["event"]["raw_timestamp"])
                in_window = (ctx["rename_begin"] <= tick+lo and tick+hi <= ctx["wait_return"]
                             if i+1 == ctx["selected_generation"] else ctx["wait_return"] <= tick+lo)
                routines = [r["event"]["record_ordinal"] for r in rows if r["event"]["opcode"] == 37 and
                            r["driver_match_id"] == entry["driver_match_id"] and source_order(entry["event"], r["event"], leave["event"])]
                watch["returned_completion"] = dict(call_record=entry["event"]["record_ordinal"], return_record=leave["event"]["record_ordinal"],
                                                     routine_records=routines, entry_in_native_outcome_for_all_marker_offsets=in_window)
    if len(set(selected_packets)) == 2 and bounds[0] <= 0 <= bounds[1]:
        result["common_submission_offset_bounds"] = bounds
        direct = [sum(c["issuer_context"] != "between_issuer_switches" for c in w["calls"]) for w in result["watched_requests"]]
        if all(count == len(w["calls"]) for count, w in zip(direct, result["watched_requests"], strict=True)):
            result["status"] = "both_notifications_dispatched"
        elif all(direct):
            result["status"] = "both_packets_have_issuer_context"
        else:
            result["status"] = "both_submissions_in_issuer_slices"
    return result


def compare(note, ctx, binding, index, query, *, terminals=False):
    first, last = (binding[key]["record_ordinal"] for key in ("open_record", "close_record"))
    selector = "--directory-driver-terminals" if terminals else "--directory-driver-records"
    schema = "kn.etl_directory_driver_terminals.v1" if terminals else "kn.etl_directory_driver.v1"
    page, reader = query([selector, str(first), str(last)])
    check(not page or page["schema"] == schema, "unexpected directory driver page")
    result = compare_page(note, ctx, binding, index, page)
    result.update(reader=reader, driver_page=page)
    return result
