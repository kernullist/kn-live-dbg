"""Record a controlled pause before an owned rename and locate it inside the original wait."""
import time

from io_rename_trace_evidence import match_marker, source_names, validate_marker
from owned_module_benchmark import check, decimal, fields, uint


MAX_MS = 30000


def source(milliseconds):
    return dict(requested_ms=uint(milliseconds, MAX_MS), before_marker=None, call_begin_qpc=None,
                call_end_qpc=None, after_marker=None)


def record(pause, uid, tick, marker):
    pause["before_marker"] = marker("delay-before-"+uid)
    pause["call_begin_qpc"] = tick()
    if pause["requested_ms"]:
        time.sleep(pause["requested_ms"]/1000)
    pause["call_end_qpc"] = tick()
    pause["after_marker"] = marker("delay-after-"+uid)


def validate(pause):
    fields(pause, "requested_ms before_marker call_begin_qpc call_end_qpc after_marker", "rename delay")
    uint(pause["requested_ms"], MAX_MS)
    first, last = pause["before_marker"], pause["after_marker"]
    validate_marker(first)
    validate_marker(last)
    sequence = (first and first["after_qpc"], pause["call_begin_qpc"], pause["call_end_qpc"], last and last["before_qpc"])
    ticks = [decimal(v) for v in sequence if v is not None]
    check(all(t > 0 for t in ticks) and ticks == sorted(ticks) and all(v is None for v in sequence[len(ticks):]),
          "incomplete or reversed rename delay call")


def observation(pause):
    return dict(status="trace_markers_unavailable", requested_ms=pause["requested_ms"],
                call_qpc=[pause["call_begin_qpc"], pause["call_end_qpc"]], markers=None, clock_offset_bounds=None, interval=None)


def match_markers(note, index, binding, observed):
    pause = note["rename_delay"]
    parents = {form: path.rpartition("\\")[0] for form, (path, _) in source_names(note["open_marker"]["names"]).items()}
    found = []
    lo, hi = binding["clock_offset_bounds"]
    for key, prefix in (("before_marker", "delay-before-"), ("after_marker", "delay-after-")):
        status, match = match_marker(note, index, pause[key], prefix+note["session_id"])
        if match is None:
            observed["status"] = status
            return
        row, marker_parents, low, high = match
        if parents != marker_parents:
            observed["status"] = "delay_marker_directory_conflict"
            return
        found.append(row)
        lo, hi = max(lo, low), min(hi, high)
    events = [binding["open_record"], *(row["event"] for row in found), binding["close_record"]]
    if (not lo <= 0 <= hi or len({e["logger_id"] for e in events}) != 1 or
            any(a["record_ordinal"] >= b["record_ordinal"] or int(a["raw_timestamp"]) >= int(b["raw_timestamp"])
                for a, b in zip(events, events[1:]))):
        observed["status"] = "delay_marker_order_conflict"
        return
    observed.update(status="markers_matched", markers=found, clock_offset_bounds=[lo, hi])


def locate(note, ctx, report):
    observed = report["rename_delay"]
    observed["interval"] = None
    if observed["markers"] is None:
        return
    timing = report["wait_latency"]
    if timing["status"] != "measured":
        observed["status"] = "wait_latency_unavailable"
        return
    first, last = (row["event"] for row in observed["markers"])
    interval = timing["interval"]
    native = timing["native_page"]["target_dispatch"]
    out = int(native["switch_out"]["raw_timestamp"])
    ready = int(native["first_ready"]["raw_timestamp"])
    begin, end = map(int, observed["call_qpc"])
    lo, hi = observed["clock_offset_bounds"]
    hz = int(interval["qpc_frequency"])
    marker_lo, marker_hi = (int(e["raw_timestamp"]) for e in (first, last))
    _, clear_end = map(int, report["held_wait_objects"]["clear_sample_qpc"])
    pause = note["rename_delay"]
    if (observed["call_qpc"] != [pause["call_begin_qpc"], pause["call_end_qpc"]] or
            not interval["switch_out"] < first["record_ordinal"] < last["record_ordinal"] < interval["ready"] or
            not out < marker_lo < marker_hi < ready or not out+hi < begin <= end < ready+lo or
            not marker_lo+hi <= begin <= end <= marker_hi+lo or
            not clear_end <= int(pause["before_marker"]["before_qpc"]) or
            not int(pause["after_marker"]["after_qpc"]) <= ctx["rename_begin"] or
            not ctx["wait_begin"] < begin <= end <= ctx["rename_begin"] < ctx["wait_return"]):
        observed["status"] = "delay_outside_selected_wait"
        return
    elapsed = end-begin
    if elapsed*1000 < pause["requested_ms"]*hz:
        observed["status"] = "delay_shorter_than_requested"
        return
    observed.update(status="verified_in_blocked_interval",
                    interval=dict(qpc_frequency=str(hz), rename_delay_call_ticks=str(elapsed),
                                  delay_marker_span_ticks=str(marker_hi-marker_lo),
                                  blocked_outside_delay_ticks=str(ready-out-elapsed)))
