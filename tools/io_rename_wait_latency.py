"""Measure the blocked and ready portions of one issuer wait on a retained directory event."""
from etl_ready_correspondence import correlate, key
from etl_traceprocessor import read_query
from io_wait_objects import selected_at_dispatch
from io_wait_study import decode
from mutex_scheduler_evidence import generation


def native_interval(ctx, report, origin):
    obj = report["kernel_dispatcher_object"]
    wait = report["kernel_wait"]
    if (not obj or obj != selected_at_dispatch(ctx, report) or not wait["ordering_for_all_marker_offsets"] or wait["gaps"] or
            origin["source_sha256"] != report["etl_sha256"] or
            origin["status"] != "read" or not origin.get("target_dispatch") or not origin.get("selected_ready")):
        return None
    span, dispatch, ready = wait["span"], origin["target_dispatch"], origin["selected_ready"]
    out, incoming = dispatch["switch_out"], dispatch["switch_in"]
    life = dispatch["thread_evidence"]
    pid, tid = ctx["issuer"]["pid"], ctx["issuer"]["tid"]
    if (origin["requested_ready_record"] != obj["ready"] or
            dispatch["relation"] != "waiting_ready_switch_in" or not out or not incoming or
            dispatch["ready_records"] != 1 or dispatch["dispatchable_records"] != 1 or
            dispatch["first_ready"] != ready or dispatch["last_ready"] is not None or
            out["kind"] != "switch_out" or out["old_state"] != 5 or out["old_wait_reason"] != span["wait_reason"] or
            incoming["kind"] != "switch_in" or not out["record_ordinal"] < ready["record_ordinal"] < incoming["record_ordinal"] or
            ready["ready_flags"] not in (0, 1) or ready["reserved_field"] != 0 or
            origin["executing_dpc"] is not bool(ready["ready_flags"]) or origin["direct_switch_attempt"] is not False or
            life["paired_record_pid"] != pid or not life["before"] or not life["after"]):
        return None
    if generation([life["before"], life["after"]], pid, tid, out, incoming, span["logger"]) != span["thread_records"]:
        return None
    if any((row["record_ordinal"], row["logger_id"], row["payload_tid"], row["cpu_field"]) !=
           (obj[k], span["logger"], tid, ready["cpu_field"]) for row, k in
           ((out, "switch_out"), (ready, "ready"), (incoming, "switch_in"))):
        return None
    switched_out, readied, switched_in = (int(r["raw_timestamp"]) for r in (out, ready, incoming))
    start, end, rename = ctx["wait_begin"], ctx["wait_return"], ctx["rename_begin"]
    lo, hi = report["run_evidence"]["clock_offset_bounds"]
    blocked, runnable = readied-switched_out, switched_in-readied
    hz = ctx["actor"]["qpc_frequency"]
    if (origin["clock"] != dict(kind="qpc", raw_type=1, header_perf_frequency=hz) or
            span["qpc"] != [str(switched_out+1), str(readied-1)] or span["dispatch_qpc"] != incoming["raw_timestamp"] or
            min(blocked, runnable) <= 0 or (str(blocked), str(runnable)) !=
            (dispatch["switch_out_to_ready_ticks"], dispatch["ready_to_switch_in_ticks"]) or
            lo > hi or not (start < switched_out+lo and switched_out+hi < rename < readied+lo and switched_in+hi <= end)):
        return None
    return dict(generation=obj["generation"], wait_slot=obj["wait_slot"], held_source_sha256=obj["held_source_sha256"],
                wait_line_sha256=obj["wait_line_sha256"], wait_line=obj["wait_line"], completion_return=obj["completion_return"],
                thread_records=span["thread_records"], switch_out=obj["switch_out"], ready=obj["ready"], switch_in=obj["switch_in"],
                qpc_frequency=hz, native_wait_qpc=[str(start), str(end)], rename_begin_qpc=str(rename),
                wait_call_ticks=str(end-start), blocked_ticks=str(blocked), ready_queue_ticks=str(runnable),
                off_cpu_ticks=str(switched_in-switched_out), outside_selected_span_ticks=str(end-start-(switched_in-switched_out)),
                blocked_before_rename_ticks=[str(rename-switched_out-hi), str(rename-switched_out-lo)],
                rename_to_ready_ticks=[str(readied+lo-rename), str(readied+hi-rename)])


def measure(ctx, report, runtime, etl, pin, size, native, work, files):
    result = dict(status="selected_event_unavailable", native_reader=None, native_page=None, sdk_query=None, interval=None)
    obj = report["kernel_dispatcher_object"]
    if not obj:
        return result
    origin, receipt = native(["--ready-origin", str(obj["ready"])], mode="--etl-switches")
    result.update(status="native_dispatch_unqualified", native_reader=receipt, native_page=origin)
    if (not origin or receipt["exit_code"] != 0 or origin["schema"] != "kn.etl_switches.v5" or
            origin["source_sha256"] != pin or origin["source_bytes"] != size):
        return result
    interval = native_interval(ctx, report, origin)
    if interval is None:
        return result

    def compare(document):
        match, = correlate(document, [origin], pin, size, target_only=True)
        return match

    sdk = read_query([str(etl), "--cpu-context", key(origin)], receipt["stdout_sha256"], runtime, work, 60000, files, decode, compare)
    result.update(status="traceprocessor_unconfirmed", sdk_query=sdk)
    if (sdk["status"] == "matched" and not sdk["reader"]["stderr_bytes"] and sdk["correspondence"]["scope"] == "target_dispatch"):
        result.update(status="measured", interval=interval)
    return result
