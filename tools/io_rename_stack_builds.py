"""Compare one owned wait across its original ETL and a separately pinned image-ID merge."""
import re
import uuid

from io_rename_stack_images import SYSTEM_IMAGES


def fields(row, keys):
    return tuple(row[key] for key in keys.split())


def identity(image):
    if not image or image["build_relation"] != "paired_merge_build":
        return None
    return str(uuid.UUID(image["pdb_guid"])), image["pdb_age"]


def wait_sources(report):
    wait = report.get("wait_stack") or {}
    if report.get("run_relation") != "same_run" or wait.get("status") != "matched_inline_stack":
        return None
    records = wait["stack"]["stack_records"]
    if len(records) != 1:
        return None
    stack = records[0]
    digests = [stack["stack_payload_sha256"]]
    digests.extend(report["run_evidence"][k]["payload_sha256"] for k in ("open_record", "close_record"))
    if "event_ready_stack" in report:
        from io_rename_event_stack import request_sources
        requests = request_sources(report)
        if requests is None:
            return None
    else:
        packets = report.get("kernel_manifest_request") or {}
        end = wait.get("manifest_completion") or {}
        if (packets.get("status") != "completed_directory_notification" or len(packets["requests"]) != 2 or
                end.get("order") not in ("completion_before_ready", "completion_after_ready", "same_qpc")):
            return None
        digests.extend(r[k]["payload_sha256"] for r in packets["requests"] for k in ("issue", "completion"))
        requests = (packets["selected_generation"], tuple((r["generation"], fields(r["issue"], "issuing_tid raw_timestamp payload_sha256"),
                    fields(r["completion"], "raw_timestamp payload_sha256 ntstatus")) for r in packets["requests"]))
    if (any(not isinstance(d, str) or not re.fullmatch("[0-9a-f]{64}", d) for d in digests)
            or not 0 < stack["frame_count"] == len(stack["frames"]) <= 192):
        return None
    span = report["kernel_wait"]["span"]
    markers = tuple(fields(report["run_evidence"][k], "issuing_tid raw_timestamp payload_sha256") for k in ("open_record", "close_record"))
    key = (markers, requests, span["qpc"], span["dispatch_qpc"], span["wait_reason"],
           fields(wait["ready"], "payload_tid raw_timestamp cpu cpu_field adjust_reason adjust_increment ready_flags reserved_field"),
           fields(stack, "stack_payload_sha256 stack_payload_bytes original_event_qpc raw_timestamp stack_pid stack_tid cpu cpu_field pointer_bytes frame_count"))
    return key, stack


def select_frames(raw, merged, images, pdbs):
    wake = merged.get("wait_stack") or {}
    coverage = wake.get("stack") or {}
    result = dict(status="original_wait_unqualified", original_ready=None, merged_ready=None, merged_stack_reader=merged.get("wait_stack_reader"),
                  merged_run_relation=merged.get("run_relation"), merged_index_reader=merged.get("index_reader"),
                  merged_wait_status=(merged.get("kernel_wait") or {}).get("status"), merged_stack_status=wake.get("status"),
                  merged_packet_status=(merged.get("kernel_manifest_request") or {}).get("status"),
                  build_coverage={k: coverage.get(k) for k in ("supported_build_records", "unsupported_build_records", "build_pid_conflicts")},
                  original_stack_record=None, merged_stack_record=None, frames=[])
    original = wait_sources(raw)
    if not original:
        return result
    result["original_ready"] = raw["wait_stack"]["ready"]["record_ordinal"]
    second = wait_sources(merged)
    if not second or original[0] != second[0]:
        result["status"] = "merged_wait_unqualified" if not second else "original_records_differ"
        return result
    a, b = original[1], second[1]
    result.update(merged_ready=merged["wait_stack"]["ready"]["record_ordinal"], original_stack_record=a["record_ordinal"],
                  merged_stack_record=b["record_ordinal"], stack_payload_sha256=a["stack_payload_sha256"])
    pairs = list(zip(a["frames"], b["frames"], strict=True))
    raw_stack = raw["wait_stack"]["stack"]
    bare = all(raw_stack[k] == 0 for k in ("supported_build_records", "unsupported_build_records", "build_pid_conflicts"))
    for left, right in pairs:
        old, new = left["image"], right["image"]
        if (fields(left, "frame_index payload_offset") != fields(right, "frame_index payload_offset") or
                (old is None) != (new is None) or old and fields(old, "recorded_pid leaf rva size") != fields(new, "recorded_pid leaf rva size")):
            result.update(status="image_mapping_conflict", frames=[])
            return result
        if not old:
            continue
        previous = identity(old)
        if (previous and previous != identity(new)) or old["build_relation"] == "endpoint_build_conflict":
            result.update(status="original_build_conflict", frames=[])
            return result
    named, built = set(), set()
    for original_frame, frame in pairs:
        mapping = frame["image"]
        if not mapping or mapping["recorded_pid"] != 0 or (mapping["leaf"] or "").lower() not in SYSTEM_IMAGES:
            continue
        leaf = mapping["leaf"].lower()
        row = dict(frame_index=frame["frame_index"], leaf=leaf, rva=mapping["rva"], status="image_build_unavailable",
                   original_image=fields(original_frame, "image_before_record image_after_record"),
                   merged_image=fields(frame, "image_before_record image_after_record"), function_name=None)
        result["frames"].append(row)
        if not bare and not identity(original_frame["image"]):
            row["status"] = "original_build_unqualified"
            continue
        build = identity(mapping)
        if not build:
            continue
        built.add(leaf)
        row.update(status="paired_image_build", pdb_guid=build[0], pdb_age=build[1],
                   merged_image_ids=fields(mapping, "before_image_id after_image_id"), merged_rsds=fields(mapping, "before_rsds after_rsds"))
        image = images.get(leaf)
        if image is None:
            continue
        if build != (image.guid, image.age) or mapping["size"] != image.size:
            row["status"] = "reference_build_conflict"
            continue
        bounded = image.frame(frame, mapping["rva"])
        row.update(bounded)
        if "runtime_begin_rva" not in bounded:
            continue
        if leaf in pdbs:
            lookup = pdbs[leaf]
            if lookup is None:
                row["status"] = "pdb_build_conflict"
                continue
            begin, pc = bounded["runtime_begin_rva"], mapping["rva"]
            name = lookup(pc, begin)
            exports = image.exports.get(begin)
            if (not name or (frame["frame_index"] and lookup(pc-1, begin) != name) or (exports and name not in exports)):
                row["status"] = "public_symbol_unqualified"
                continue
            row.update(status="bounded_public_symbol", function_name=name)
        elif bounded["status"] == "bounded_export":
            row["function_name"], = bounded["export_names"]
        if row["function_name"]:
            named.add(leaf)
    if images:
        result["status"] = "bounded_function_names" if named == images.keys() and not any(
            r["status"] in ("pdb_build_conflict", "reference_build_conflict") for r in result["frames"]) else "function_evidence_partial"
    else:
        result["status"] = "paired_image_builds" if built else "image_builds_unavailable"
    return result
