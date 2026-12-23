"""Compare two freshly calculated WHEA projections, including their first unresolved positions."""
from itertools import zip_longest


def reader_terminal(proof, frames):
    """After agreeing on every transition, check the last frame's own return."""
    if not proof or proof["unwind_stop"] != "zero_return_slot":
        return "unavailable"
    index = len(proof["unwind_steps"])
    if not index or index != proof["reader_agreement_prefix"] or index >= len(frames):
        return "unavailable"
    value = frames[index]["return"]
    if value is None:
        return "unavailable"
    return "agrees" if value == "0x0" and index+1 == len(frames) else "conflict"


def positions(report):
    proof = report.get("reference_unwind")
    if proof is None:
        return
    # An entry offset identifies a module only within one dump. Resolve it there.
    location = report["crash_module_location"]
    roles = {location["triage_entry_offset"]: "image"}
    roles.update((ref["triage_entry_offset"], ref["unwind_input_role"]) for ref in report["unwind_references"])
    yield ("top", "image", location["crash_ip_rva"], None)
    comparison = report["whea_return_comparison"]
    hits = {}
    if comparison["status"] == "compared":
        hits = {row["unwind_step_index"]: bool(row["driver_text_indices"])
                for row in comparison["projected_return_rows"]}
    for i, step in enumerate(proof["unwind_steps"]):
        kind = "interrupted" if "unwind_machine_frame" in step else "return"
        yield (kind, roles.get(step["unwind_caller_entry"]), step["unwind_caller_rva"], hits.get(i))


def compare_paths(report):
    """Bind positions to the same signed file, including the type of stack transition."""
    runs = report["paired_crash_reports"]
    rows = []
    result = dict(paired_crash_positions=rows, paired_matching_positions=0, paired_matching_returns=0,
                  paired_named_returns=0, paired_unknown_names=0, paired_stop="incomplete")
    report["paired_projection"] = result
    evidence = dict(candidate="same_signed_positions_to_zero_slots", support=[], contrary=[], missing=[],
                    next="Check reader conflicts, missing bytes and independent device records for each dump.")
    report["assessment"] = evidence
    for i, run in enumerate(runs):
        base = f"/paired_crash_reports/{i}"
        if "reference_unwind" not in run:
            bucket = "contrary" if run["status"] == "reference_window_differs" else "missing"
            evidence[bucket].append(base+"/status")
            continue
        proof = run["reference_unwind"]
        if proof["unwind_stop"] != "zero_return_slot":
            evidence["missing"].append(base+"/reference_unwind/unwind_stop")
        elif proof["reader_agreement_prefix"] == len(proof["unwind_steps"]):
            state = report["paired_reader_terminals"][i]
            if state != "agrees":
                bucket = "contrary" if state == "conflict" else "missing"
                evidence[bucket].append(f"/paired_reader_terminals/{i}")
        if run["status"] == "unwind_conflict":
            evidence["contrary"].append(base+"/status")
        elif proof["reader_agreement_prefix"] != len(proof["unwind_steps"]):
            evidence["missing"].append(base+"/reference_unwind/reader_agreement_prefix")

    for index, pair in enumerate(zip_longest(*(positions(run) for run in runs))):
        path = f"/paired_projection/paired_crash_positions/{index}"
        row = dict(paired_kinds=[], paired_image_roles=[], paired_rvas=[], paired_name_hits=[])
        rows.append(row)
        for item in pair:
            kind, role, rva, hit = item or (None,)*4
            row["paired_kinds"].append(kind)
            row["paired_image_roles"].append(role)
            row["paired_rvas"].append(rva)
            row["paired_name_hits"].append(hit)
        if None in pair:
            result["paired_stop"] = "missing_position"
            evidence["missing"].append(path)
            break
        if None in row["paired_image_roles"]:
            result["paired_stop"] = "missing_reference"
            evidence["missing"].append(path)
            break
        keys = [(kind, run["crash_input_pins"][role], rva)
                for run, (kind, role, rva, _) in zip(runs, pair)]
        if keys[0] != keys[1]:
            result["paired_stop"] = "different_position"
            evidence["contrary"].append(path)
            break
        result["paired_matching_positions"] += 1
        evidence["support"].append(path)
        if keys[0][0] == "return":
            result["paired_matching_returns"] += 1
            if None in row["paired_name_hits"]:
                result["paired_unknown_names"] += 1
            elif all(row["paired_name_hits"]):
                result["paired_named_returns"] += 1
    else:
        if not result["paired_matching_returns"]:
            result["paired_stop"] = "no_matching_returns"
            evidence["missing"].append("/paired_projection/paired_matching_returns")
        elif all(r["reference_unwind"]["unwind_stop"] == "zero_return_slot" for r in runs):
            result["paired_stop"] = "matched_to_zero_slots"

    if "conflict" in report["paired_reader_terminals"] or any(r["status"] == "unwind_conflict" for r in runs):
        report["status"] = "unwind_conflict"
    elif result["paired_stop"] == "different_position":
        report["status"] = "projected_paths_differ"
    elif result["paired_stop"] == "matched_to_zero_slots" and not evidence["missing"] and not evidence["contrary"]:
        report["status"] = "projected_paths_agree"
        return 0
    return 1
