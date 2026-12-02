"""Adversarial replay checks for captured directory event references."""
from copy import deepcopy
import io
import json

import io_rename_evidence as rename
import io_wait_study as study
from io_wait_objects import SOURCE_LIMIT, compare, selected_at_dispatch
from owned_module_benchmark import check, encoded, sha
from saved_etl_comparison import original


def check_objects(package, report, live, slot):
    waits = study.decode(original(package["wait_capture"], study.PACKAGE_LIMIT)[0])
    actor = study.decode(original(package["rename_actor"], rename.ACTOR_LIMIT)[0])
    raw, full = original(package["wait_objects"], SOURCE_LIMIT)
    source = study.decode(raw)
    lines = original(waits["producer"]["stdout"], study.IO["CHANGE_JOURNAL_LIMIT"])[0].splitlines(keepends=True)
    rows = [study.decode(line.removeprefix(b"\xef\xbb\xbf")) for line in lines]
    observed = live["held_wait_objects"]
    check(full and observed == report["held_wait_objects"] and observed == compare(source, sha(raw), waits, actor, live, rows, lines) and
          observed["status"] == "both_dispatcher_events_observed", "retained event references unavailable")
    objects = observed["objects"]
    check([o["generation"] for o in objects] == [1, 2] and [o["wait_slot"] for o in objects] == [0, 1] and
          all(o["before_rename"] == 0 and o["after_issuer_exit"] == 1 and o["after_rename"] == int(o["generation"] == slot)
              and o["type"] == "NotificationEvent" for o in objects) and observed["selected_object"] == objects[slot-1],
          "original wait slots or dispatcher states differ")
    cases = [
        (("issuer", "process_created"), "0"), (("thread_created",), "0"), (("tid",), 0),
        (("plan_line_sha256",), "0"*64), (("monitor_line_sha256",), "0"*64), (("roster_line_sha256",), "0"*64),
        (("copies", 1, "source"), source["copies"][3]["source"]), (("copies", 3, "retained"), source["copies"][0]["retained"]),
        (("copies", 1, "access"), 0x100001), (("copies", 0, "begin_qpc"), "0"), (("types", 1, "event_name_hex"), None),
        (("comparisons", 1, "same"), True), (("comparisons", 2, "win32"), 6),
        (("initial_states", 1, "basic_hex"), "0100000000000000"), (("before", "wait_result"), 0),
        (("after", "states", slot-1, "basic_hex"), "0000000000000000"), (("after", "alias_probes", 2-slot, "result"), 0),
        (("after", "wait_inputs"), source["after"]["wait_inputs"][::-1]), (("after", "end_qpc"), source["exit_wait"]["qpc"]),
        (("exit_wait", "result"), 258), (("exited", "states", 2-slot, "basic_hex"), "0000000000000000"),
        (("closes", 0, "win32"), 6), (("closes", 0, "qpc"), "0")
    ]
    def reject(data, journal=rows):
        value = compare(data, sha(encoded(data)), waits, actor, live, journal, lines)
        check(value["status"] != observed["status"] and not value["objects"] and value["selected_object"] is None,
              "unqualified event reference accepted")
    for path, value in cases:
        bad = deepcopy(source)
        field = bad
        for key in path[:-1]:
            field = field[key]
        field[path[-1]] = value
        reject(bad)
    bad_rows = deepcopy(rows)
    slots = bad_rows[live["native_wait_line"]-1]["event_witness"]["slots"]
    slots[0]["witness_handle"], slots[1]["witness_handle"] = slots[1]["witness_handle"], slots[0]["witness_handle"]
    reject(source, bad_rows)
    print("retained events", len(objects), "selected slot", slot, "state and identity rejection controls", len(cases)+1, flush=True)


def check_link(ctx, report, slot):
    link = report["kernel_dispatcher_object"]
    held = report["held_wait_objects"]
    obj, pair = held["objects"][slot-1], report["dispatch_result_pairs"][slot-1]
    span = report["kernel_wait"]["span"]
    check(link == selected_at_dispatch(ctx, report) and link and link["generation"] == slot and link["wait_slot"] == slot-1 and
          (link["wait_line"], link["wait_line_sha256"], link["admission_sha256"], link["held_source_sha256"]) ==
          (obj["wait_line"], obj["wait_line_sha256"], obj["admission_sha256"], held["source_sha256"]) and
          (link["dispatch_record"], link["completion_return"], link["result"]) ==
          (pair["dispatch_record"], pair["completion_return"], pair["result"]) and
          all(link[k] == span[k] for k in ("switch_out", "ready", "switch_in")) and report["kernel_signaling_thread"] is None,
          "selected event does not correspond to the original wait and kernel records")
    wrong = dict(held, selected_object=held["objects"][2-slot])
    for changes in (dict(run_relation="foreign"), dict(kernel_wait=None), dict(dispatch_result_pairs=None),
                    dict(held_wait_objects=wrong), dict(held_wait_objects=dict(held, clear_sample_qpc=["1", "2"])),
                    dict(directory_results=dict(report["directory_results"], status="incomplete"))):
        check(selected_at_dispatch(ctx, dict(report, **changes)) is None, "unqualified scheduler link accepted")
    print("selected event, scheduler wait and original completion linked; 6 link rejection controls", flush=True)


def check_event_stack(ctx, report, slot):
    from io_rename_event_stack import recorded_wake
    obj, wake, source = report["kernel_dispatcher_object"], report["wait_stack"], report["event_ready_stack"]
    check(source and source == recorded_wake(report, ctx) and source["generation"] == slot and
          source["ready_record"] == obj["ready"] == wake["ready"]["record_ordinal"] and
          source["driver_completion_return"] == obj["completion_return"] and source["signal_event_argument"] is None,
          "ReadyThread, retained event and driver result disagree")
    frame, = wake["stack"]["stack_records"]
    check(source["stack_payload_sha256"] == frame["stack_payload_sha256"] and source["stack_record"] == frame["record_ordinal"] and
          source["frame_count"] == frame["frame_count"] and report["kernel_signaling_thread"] is None, "stack operand or frame conflict")
    actor = ctx["actor"]
    scheduled = wake["readying_context"]
    eligible = (not wake["ready"]["ready_flags"] & 1 and scheduled["relation"] == "readying_thread_context" and
                (actor["process"]["pid"], actor["tid"]) == (scheduled["readying_pid"], scheduled["readying_tid"]) ==
                (frame["stack_pid"], frame["stack_tid"]))
    actual = dict(process=actor["process"], tid=actor["tid"], thread_created=actor["thread_created"])
    check(source["readying_actor"] == (actual if eligible else None), "unqualified readying actor")
    for changed in (dict(kernel_dispatcher_object=None), dict(kernel_dispatcher_object=dict(obj, generation=3-slot)),
                    dict(kernel_dispatcher_object=dict(obj, held_source_sha256="0"*64)),
                    dict(wait_stack=dict(wake, ready=dict(wake["ready"], payload_tid=0))),
                    dict(wait_stack=dict(wake, stack=dict(wake["stack"], same_tick_trigger_records=2))),
                    dict(wait_stack=dict(wake, stack=dict(wake["stack"], unplaced_inline_records=1)))):
        check(recorded_wake(dict(report, **changed), ctx) is None, "foreign event or other trigger accepted")
    cpu = wake["source_cpu_context"]
    for changed in (dict(ready=dict(wake["ready"], ready_flags=1)), dict(readying_context=dict(scheduled, relation="idle_context")),
                    dict(readying_context=dict(scheduled, readying_tid=0)), dict(source_cpu_context=dict(cpu, switch_in=None)),
                    dict(source_cpu_context=dict(cpu, header_binding="conflict"))):
        check(recorded_wake(dict(report, wait_stack=dict(wake, **changed)), ctx)["readying_actor"] is None,
              "interrupted or foreign thread credited with readying the issuer")
    print("retained wake generation", slot, "actor qualified", eligible, "scheduler context", scheduled["relation"],
          "stack matches actor", wake["stack_context_matches_rename_caller"], "completion position", source["ready_position"],
          "inside rename for all offsets", source["ready_inside_rename_for_all_marker_offsets"], flush=True)


def check_tick_census(stack, independent):
    """Compare all non-StackWalk records at this tick, including events on other CPUs."""
    total, ready, calls = (independent[k] for k in ("same_tick_nonstack", "same_tick_ready", "same_tick_driver_calls"))
    check(independent["schema"] == "kn.traceevent_directory_ready_records.v1" and total == stack["same_tick_trigger_records"] and
          1 <= ready <= total and 0 <= calls <= total-ready, "independent same-tick records differ")
    collision = stack["stack_relation"] == "trigger_time_ambiguous"
    check((total > 1) == collision and
          ((collision and stack["first_other_trigger"] and stack["first_other_trigger"] != stack["trigger_record"]) or
           (not collision and stack["first_other_trigger"] is None)), "competing record and stack verdict disagree")
    return ready, calls, total-ready-calls


def check_unlinked_collision(report):
    wake = report["wait_stack"]
    stack = wake["stack"]
    rows = stack["stack_records"]
    check(report["relation"] == "kernel_wait_and_retained_event_observed" and report["event_ready_stack"] is None and
          report.get("event_ready_functions") is None and report["kernel_signaling_thread"] is None and
          wake["status"] == stack["stack_relation"] == "trigger_time_ambiguous" and wake["stack_context_matches_rename_caller"] is None and
          stack["same_tick_trigger_records"] > 1 and not stack["unplaced_inline_records"] and
          len(rows) == stack["matching_stack_records"] and any(not r["stack_issue"] for r in rows) and
          all(len(r["frames"]) == r["frame_count"] and r["frame_count"] > 0 and
              all(f["image"] is None and f["image_relation"] == "frame_unqualified" for f in r["frames"]) for r in rows),
          "ambiguous trigger supplied an attribution or lacks candidate bytes")


def check_stack_setup():
    import ctypes as ct
    from types import SimpleNamespace
    from unittest.mock import Mock, patch
    import uuid
    from io_rename_event_stack import ready_position
    from io_rename_trace_session import enable_stacks

    def event(ordinal, tick):
        return dict(record_ordinal=ordinal, raw_timestamp=str(tick))
    start, end = event(20, 1000), event(40, 2000)
    for ordinal, tick, expected in ((10, 900, "before_driver_completion"), (25, 1100, "inside_driver_completion"),
                                    (42, 2200, "after_driver_completion"), (38, 2000, "same_qpc_as_boundary"),
                                    (41, 1000, "record_order_conflict"), (20, 1010, "record_order_conflict")):
        check(ready_position(start, event(ordinal, tick), end) == expected, "incorrect completion and wake order")
    planned = [("3d6fa8d1-fe05-11d0-9dda-00c04fd7ba7c", 50), ("3d6fa8d4-fe05-11d0-9dda-00c04fd7ba7c", 34)]
    api = Mock(return_value=87)
    with patch.object(ct, "WinDLL", return_value=SimpleNamespace(TraceSetInformation=api)):
        check(enable_stacks(SimpleNamespace(handle=79), planned) == 87, "stack setup error discarded")
    api.assert_called_once()
    handle, kind, events, size = api.call_args.args
    check((handle, kind, size) == (79, 3, 48) and
          [(str(uuid.UUID(bytes_le=bytes(e.guid))), e.opcode) for e in events] == planned and
          all(not any(e.reserved) for e in events), "combined stack list overwrote a trigger")


def check_ready_cpu(raw_switches, report):
    """Locate the neighboring switches in the independent TraceEvent decoder's stream."""
    wait = report["wait_stack"]
    ready, source = wait["ready"], wait["source_cpu_context"]
    tick = int(ready["raw_timestamp"])
    neighbors = [None, None]
    counts = [0, 0]
    simultaneous = 0
    for line in io.BytesIO(raw_switches):
        row = json.loads(line)
        if row["cpu"] != ready["cpu"]:
            continue
        stamp = int(row["raw_timestamp"])
        if stamp == tick:
            simultaneous += 1
            continue
        side = int(stamp > tick)
        distance = abs(stamp-tick)
        prior = neighbors[side]
        if prior is None or distance < prior[0]:
            neighbors[side] = (distance, row)
            counts[side] = 1
        elif distance == prior[0]:
            counts[side] += 1
    if source["relation"] == "running_on_cpu":
        check(not simultaneous and counts == [1, 1], "independent CPU switch interval ambiguous")
        for (_, row), edge, tid in zip(neighbors, (source["switch_in"], source["switch_out"]),
                                        ("new_thread_id", "old_thread_id"), strict=True):
            check((row["raw_timestamp"], row["cpu"], row["version"], row[tid]) ==
                  (edge["raw_timestamp"], edge["cpu"], edge["version"], edge["payload_tid"]), "independent readying CPU context differs")
        print("independent readying CPU switches verified", len(neighbors), flush=True)
    else:
        check(report["event_ready_stack"]["readying_actor"] is None, "source thread assigned outside a measured CPU interval")
