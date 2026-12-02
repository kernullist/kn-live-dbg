"""Relate the selected directory event to its original ReadyThread stack and driver completion."""
import re

from io_rename_driver import source_order


def ready_position(entry, ready, leave):
    tick = int(ready["raw_timestamp"])
    for boundary in (entry, leave):
        delta = tick-int(boundary["raw_timestamp"])
        ordinal = ready["record_ordinal"]-boundary["record_ordinal"]
        if ordinal == 0 or (delta and (ordinal > 0) != (delta > 0)):
            return "record_order_conflict"
    if tick < int(entry["raw_timestamp"]):
        return "before_driver_completion"
    if tick > int(leave["raw_timestamp"]):
        return "after_driver_completion"
    if ready["raw_timestamp"] in (entry["raw_timestamp"], leave["raw_timestamp"]):
        return "same_qpc_as_boundary"
    return "inside_driver_completion"


def recorded_wake(report, ctx):
    obj = report.get("kernel_dispatcher_object")
    wake = report.get("wait_stack") or {}
    if not obj or wake.get("status") != "matched_inline_stack":
        return None
    stack, ready = wake["stack"], wake["ready"]
    if (report["run_relation"] != "same_run" or stack["stack_relation"] != wake["status"] or
            stack["same_tick_trigger_records"] != 1 or stack["first_other_trigger"] is not None or
            stack["unplaced_inline_records"] or stack["matching_stack_records"] != 1 or len(stack["stack_records"]) != 1 or
            ready["payload_tid"] != ctx["issuer"]["tid"] or ready["record_ordinal"] != obj["ready"] or stack["trigger_record"] != obj["ready"]):
        return None
    frame, = stack["stack_records"]
    if (frame["stack_issue"] or frame["cpu"] != ready["cpu"] or frame["original_event_qpc"] != ready["raw_timestamp"] or
            not frame["stack_payload_sha256"] or not 0 < frame["frame_count"] == len(frame["frames"]) <= 192):
        return None
    winner = obj["generation"]
    held = report["held_wait_objects"]
    selected = held.get("selected_object") or {}
    if (winner != ctx["selected_generation"] or held.get("status") != "both_dispatcher_events_observed" or
            obj["held_source_sha256"] != held["source_sha256"] or
            any(obj[k] != selected.get(k) for k in ("generation", "wait_slot", "admission_sha256", "wait_line_sha256"))):
        return None
    driver = report["driver_notifications"]
    watch = driver["watched_requests"][winner-1]
    completion = watch["returned_completion"]
    if (watch["generation"] != winner or watch["dispatch_group_record"] != obj["dispatch_record"] or
            not completion or completion["return_record"] != obj["completion_return"]):
        return None
    group = [r for r in driver["driver_page"]["driver_records"] if r["dispatch_group_record"] == obj["dispatch_record"]]
    by_record = {r["event"]["record_ordinal"]: r for r in group}
    if completion["call_record"] not in by_record or completion["return_record"] not in by_record:
        return None
    entry, leave = [by_record[k]["event"] for k in (completion["call_record"], completion["return_record"])]
    if (entry["opcode"] != 52 or leave["opcode"] != 53 or entry["logger_id"] != ready["logger_id"] or
            leave["logger_id"] != ready["logger_id"] or not source_order(entry, leave)):
        return None
    position = ready_position(entry, ready, leave)
    if position == "record_order_conflict":
        return None
    caller = ctx["actor"]
    scheduled = wake["readying_context"]
    identity = (caller["process"]["pid"], caller["tid"])
    cpu = wake["source_cpu_context"]
    incoming, outgoing = cpu["switch_in"], cpu["switch_out"]
    thread = cpu["thread_evidence"]
    actor = None
    if (not ready["ready_flags"] & 1 and scheduled["relation"] == "readying_thread_context" and
            cpu["relation"] == "running_on_cpu" and cpu["header_binding"] in ("matched", "unreported") and
            incoming and outgoing and (incoming["kind"], outgoing["kind"]) == ("switch_in", "switch_out") and
            source_order(incoming, ready, outgoing) and all((s["cpu"], s["cpu_field"], s["logger_id"], s["payload_tid"]) ==
                (ready["cpu"], ready["cpu_field"], ready["logger_id"], caller["tid"]) for s in (incoming, outgoing)) and
            thread["paired_record_pid"] == identity[0] and all(b and (b["payload_pid"], b["payload_tid"]) == identity
                for b in (thread["before"], thread["after"])) and
            (scheduled["readying_pid"], scheduled["readying_tid"]) == (frame["stack_pid"], frame["stack_tid"]) == identity):
        actor = dict(process=caller["process"], tid=caller["tid"], thread_created=caller["thread_created"])
    tick = int(ready["raw_timestamp"])
    low, high = report["run_evidence"]["clock_offset_bounds"]
    return dict(generation=winner, wait_slot=obj["wait_slot"], held_source_sha256=obj["held_source_sha256"],
                wait_line_sha256=obj["wait_line_sha256"], ready_record=obj["ready"], stack_record=frame["record_ordinal"],
                stack_payload_sha256=frame["stack_payload_sha256"], frame_count=frame["frame_count"],
                readying_actor=actor, scheduler_relation=scheduled["relation"],
                ready_inside_rename_for_all_marker_offsets=ctx["rename_begin"] <= tick+low <= tick+high <= ctx["rename_end"],
                driver_completion_entry=entry["record_ordinal"], driver_completion_return=leave["record_ordinal"],
                ready_position=position, ready_minus_entry_qpc=str(tick-int(entry["raw_timestamp"])),
                ready_minus_return_qpc=str(tick-int(leave["raw_timestamp"])), signal_event_argument=None)


def request_sources(report):
    """A merge can renumber records. Compare original bytes and times for both distinct request generations."""
    joined = report.get("event_ready_stack")
    obj = report.get("kernel_dispatcher_object")
    wait = report["wait_stack"] or {}
    if (not joined or not obj or joined["generation"] != obj["generation"] or joined["held_source_sha256"] != obj["held_source_sha256"] or
            joined["ready_record"] != obj["ready"] or joined["ready_record"] != wait["ready"]["record_ordinal"] or
            joined["stack_record"] != wait["stack"]["stack_records"][0]["record_ordinal"]):
        return None
    driver = report["driver_notifications"]
    rows = driver["driver_page"]["driver_records"]
    signatures = []
    for pair in report["dispatch_result_pairs"]:
        packet = [r for r in rows if r["dispatch_group_record"] == pair["dispatch_record"]]
        if not packet or any(not re.fullmatch(r"[0-9a-f]{64}", r["event"]["payload_sha256"] or "") for r in packet):
            return None
        events = tuple((r["event"]["opcode"], r["event"]["version"], r["event"]["pointer_bytes"], r["cpu"],
                        r["event"]["raw_timestamp"], r["event"]["payload_sha256"]) for r in packet)
        signatures.append((pair["generation"], pair["submit"], pair["result"], events))
    cpu = wait["source_cpu_context"]
    actor_edges = None
    if joined["readying_actor"]:
        actor_edges = (tuple((cpu[k]["raw_timestamp"], cpu[k]["payload_tid"], cpu[k]["cpu"]) for k in ("switch_in", "switch_out")),
                       tuple((cpu["thread_evidence"][k]["opcode"], cpu["thread_evidence"][k]["raw_timestamp"],
                              cpu["thread_evidence"][k]["payload_pid"], cpu["thread_evidence"][k]["payload_tid"]) for k in ("before", "after")))
    return (obj["held_source_sha256"], obj["generation"], obj["wait_slot"], obj["admission_sha256"], obj["wait_line_sha256"],
            joined["readying_actor"], actor_edges, joined["scheduler_relation"], joined["ready_position"], signatures)


def event_functions(report):
    """Report bounded functions on this ready stack. The ETW stack carries no event argument."""
    joined, resolved = report.get("event_ready_stack"), report.get("stack_functions") or {}
    if (not joined or resolved.get("status") != "bounded_function_names" or resolved["original_ready"] != joined["ready_record"] or
            resolved["original_stack_record"] != joined["stack_record"] or resolved["stack_payload_sha256"] != joined["stack_payload_sha256"]):
        return None
    named = [dict(frame_index=r["frame_index"], image=r["leaf"], name=r["function_name"]) for r in resolved["frames"]
             if r["function_name"] and r["status"] in ("bounded_public_symbol", "bounded_export")]
    if not named:
        return None
    kernel_named = [r for r in named if r["image"] == "ntoskrnl.exe"]
    return dict(generation=joined["generation"], ready_record=joined["ready_record"], stack_record=joined["stack_record"],
                held_source_sha256=joined["held_source_sha256"], stack_payload_sha256=joined["stack_payload_sha256"],
                stack_frame_count=joined["frame_count"], kernel_frames_mapped=sum(r["leaf"] == "ntoskrnl.exe" for r in resolved["frames"]),
                kernel_frames_named=len(kernel_named), named_frames=named,
                ke_set_event_frames=[r["frame_index"] for r in kernel_named if r["name"] == "KeSetEvent"] if kernel_named else None,
                signal_event_argument=None)
