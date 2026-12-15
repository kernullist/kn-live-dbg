"""Check original ReadyThread pages against scheduler episodes from the same saved trace."""
from etl_disk_waits import Unavailable
from mutex_wait_evidence import tick
from owned_module_benchmark import check, decimal, uint
from saved_etl_comparison import digest
from scheduler_phases import times


def same(actual, expected):
    # JSON true must never stand in for an ordinal, processor, count or version of one.
    if type(actual) is not type(expected):
        return False
    if isinstance(expected, dict):
        return actual.keys() == expected.keys() and all(same(actual[k], v) for k, v in expected.items())
    if isinstance(expected, list):
        return len(actual) == len(expected) and all(map(same, actual, expected))
    return actual == expected


def coverage(query, common):
    p = query["page"]
    check(p["schema"] == "kn.etl_ready_stack.v1" and p["source_sha256"] == common["source_sha256"]
          and uint(p["source_bytes"]) == common["source_bytes"], "different wake source")
    if p["status"] != "read":
        raise Unavailable("wake_source_incomplete")
    check(query["reader"]["exit_code"] == 0 and all(same(p[k], v) for k, v in common.items())
          and p["provider_guid"] == "3d6fa8d1-fe05-11d0-9dda-00c04fd7ba7c" and uint(p["event_id"]) == 0
          and uint(p["ready_opcode"]) == 50 and uint(p["ready_version"]) == 2 and uint(p["switch_opcode"]) == 36
          and same(p["switch_versions"], [2, 3, 4]) and p["next_after"] is None
          and p["qualification"] == dict(evidence="reported_readying_cpu_context", producer_authenticity="unverified",
                                          wait_object=None, wait_cause=None, critical_path=None),
          "different wake coverage")
    if any(uint(p[k]) for k in ("unsupported_switch_records", "unsupported_ready_records",
                                 "unassigned_ready_records", "unsupported_thread_boundaries")):
        raise Unavailable("wake_records_incomplete")


def dispatch(page, actor, episode):
    ready, out, incoming = (episode[k] for k in ("ready_event", "switch_out", "switch_in"))
    a, b, c = times(episode)
    d = page["target_dispatch"]
    check(uint(page["requested_ready_record"]) == ready["record_ordinal"] and same(page["selected_ready"], ready)
          and ready["payload_tid"] == actor["tid"] and page["executing_dpc"] is bool(ready["ready_flags"] & 1)
          and page["direct_switch_attempt"] is False, "wrong wake trigger")
    if page["executing_dpc"]:
        check(page["relationship"] == dict(relation="dpc_context", readying_tid=None, readying_pid=None),
              "unexpected waking thread in DPC")
    if d["relation"] != "waiting_ready_switch_in":
        raise Unavailable("wake_dispatch_unconfirmed")
    end = d["switch_in"]
    check(d["off_cpu_relation"] == "off_cpu" and same(d["preceding_thread_event"], out) and same(d["switch_out"], out)
          and same(d["first_ready"], ready) and d["last_ready"] is None
          and uint(d["ready_records"]) == uint(d["dispatchable_records"]) == 1
          and decimal(d["switch_out_to_ready_ticks"]) == b-a and decimal(d["ready_to_switch_in_ticks"]) == c-b
          and end["kind"] == "switch_in" and end["opcode"] == 36 and end["version"] in page["switch_versions"]
          and uint(end["payload_tid"]) == incoming["new_thread_id"] == actor["tid"]
          and uint(out["switch_ordinal"]) < uint(end["switch_ordinal"]) <= uint(page["decoded_switches"])
          and all(same(end[k], incoming[k]) for k in ("record_ordinal", "raw_timestamp", "cpu", "cpu_field", "logger_id")),
          "wake and scheduler dispatch differ")
    evidence = d["thread_evidence"]
    bounds = {r["record_ordinal"]:r for r in actor["lifetimes"]["boundaries"]}
    check(uint(evidence["paired_record_pid"]) == actor["pid"], "wrong wake target process")
    for side, record in zip(("before", "after"), episode["thread_records"], strict=True):
        row = evidence[side]
        check(all(same(row[k], bounds[record][k]) for k in
                  ("record_ordinal", "raw_timestamp", "logger_id", "opcode", "payload_pid", "payload_tid")),
              "wake target generation differs")


def validate(query, common, actor, episode):
    coverage(query, common)
    page = query["page"]
    dispatch(page, actor, episode)
    return inline_stack(page, common)


def inline_stack(page, common):
    """Check the stack after the caller has bound the trigger and target dispatch."""
    ready, stack = page["selected_ready"], page["ready_stack"]
    check(uint(stack["trigger_record"]) == ready["record_ordinal"]
          and stack["symbol_lookup"] is stack["kernel_wait_object"] is stack["causing_irp"] is None,
          "wrong stack trigger or unsupported attribution")
    if stack["stack_relation"] != "matched_inline_stack":
        raise Unavailable("wake_stack_unconfirmed")
    check(uint(stack["same_tick_trigger_records"]) == 1 and stack["first_other_trigger"] is None
          and uint(stack["unplaced_inline_records"]) == 0 and uint(stack["inline_records"]) >= 1
          and uint(stack["matching_stack_records"]) == len(stack["stack_records"]) == 1, "ambiguous wake stack")
    row, = stack["stack_records"]
    width, count = uint(row["pointer_bytes"]), uint(row["frame_count"], 192)
    check(ready["record_ordinal"] < uint(row["record_ordinal"]) <= common["records_seen"]
          and tick(row["raw_timestamp"]) >= tick(ready["raw_timestamp"])
          and row["original_event_qpc"] == ready["raw_timestamp"] and row["stack_issue"] is None
          and all(same(row[k], ready[k]) for k in ("cpu", "cpu_field", "logger_id"))
          and width in (4, 8) and 0 < count == len(row["frames"])
          and uint(row["stack_payload_bytes"]) == 16+width*count and digest(row["stack_payload_sha256"]),
          "invalid wake stack payload")
    for suffix, key in (("pid", "header_process_id"), ("tid", "header_thread_id")):
        owner = uint(row["stack_"+suffix], 0xffffffff)
        check(uint(page[key]) in (0xffffffff, owner), "wake stack header mismatch")
    source = page["source_cpu_context"]
    check(all(not source[k] or source[k]["record_ordinal"] != row["record_ordinal"]
              for k in ("switch_in", "switch_out")), "stack reuses a source CPU switch")
    if source["relation"] in ("running_on_cpu", "idle_on_cpu"):
        pid = source["thread_evidence"]["paired_record_pid"]
        check(source["switch_out"]["payload_tid"] == row["stack_tid"] and (pid is None or pid == row["stack_pid"]),
              "wake stack CPU context differs")
    for i, frame in enumerate(row["frames"]):
        check(uint(frame["frame_index"]) == i and uint(frame["payload_offset"]) == 16+i*width, "wrong inline frame position")
    return row["record_ordinal"]
