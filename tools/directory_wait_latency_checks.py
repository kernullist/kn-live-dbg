"""Compare one directory wait report with the original inputs and TraceProcessor table rows."""
from copy import deepcopy
import json

from etl_ready_correspondence import correlate
from io_rename_wait_latency import native_interval
from owned_module_benchmark import check


def check_latency(folder, query, adapter, baseline, ctx, slot, denied, run, pin):
    output = folder/"wait-latency.json"
    command = [*query, "--wait-latency", *adapter]
    receipt = run("measure wait latency", [*command, "--output", output], (0, 1))
    page = json.loads(output.read_bytes())
    latency = page["wait_latency"]
    check(pin(output) == receipt["report_sha256"] and page["schema"] == "kn.io_rename_trace_held_wait_latency.v1" and
          page["latency_adapter"]["package_sha256"] == adapter[1] and receipt["wait_latency_status"] == latency["status"] and
          {k: v for k, v in page.items() if k not in ("schema", "latency_adapter", "wait_latency")} ==
          {k: v for k, v in baseline.items() if k != "schema"}, "latency replay changed the underlying evidence")
    needs_stack = "event_ready_stack" in page and page["event_ready_stack"] is None
    code = int(denied or needs_stack or latency["status"] != "measured")
    replay = run("replay wait latency", [*command, "--check-report", pin(output)], (code,))
    check(replay["status"] == "matched" and replay["wait_latency_status"] == latency["status"], "latency report did not reproduce")
    if denied:
        check(latency["status"] == "original_capture_unavailable" and
              all(latency[k] is None for k in ("native_page", "native_reader", "sdk_query", "interval")),
              "ETW access denial produced timings")
        return
    sdk = latency["sdk_query"] or {}
    print("latency observation", latency["status"], "CPU table comparison", sdk.get("status"), flush=True)
    if latency["status"] != "measured":
        reader = sdk.get("reader") or {}
        match = sdk.get("correspondence") or {}
        print("native status", (latency["native_page"] or {}).get("status"), "all marker offsets",
              (page["kernel_wait"] or {}).get("ordering_for_all_marker_offsets"), "SDK exit", reader.get("exit_code"),
              "ready rows", len(match.get("ready_table_rows", [])), "activity rows", len(match.get("activity_table_rows", [])), flush=True)
    check(latency["status"] == "measured", "selected directory wait has no independently measured interval")
    data, origin, doc = latency["interval"], latency["native_page"], sdk["projection"]
    rows = sdk["correspondence"]
    event, = [r for r in doc["ready_rows"] if r["row"] in rows["ready_table_rows"]]
    activity, = [r for r in doc["activity_rows"] if r["row"] in rows["activity_table_rows"]]
    target, cpu, ready = map(int, event["key"].split(","))
    out, incoming = int(activity["previous_out"]), int(activity["switch_in"])
    begin, end, rename = ctx["wait_begin"], ctx["wait_return"], ctx["rename_begin"]
    check(target == activity["target_tid"] == ctx["issuer"]["tid"] and activity["target_pid"] == ctx["issuer"]["pid"] and
          cpu == origin["selected_ready"]["cpu"] and rows["scope"] == "target_dispatch" and not rows["cpu_slice_rows"] and
          sdk["native_page_sha256"] == latency["native_reader"]["stdout_sha256"] and doc["source_sha256"] == page["etl_sha256"],
          "CPU table or source identity differs")
    blocked, runnable, outside = (int(data[k]) for k in ("blocked_ticks", "ready_queue_ticks", "outside_selected_span_ticks"))
    check(data["generation"] == slot and data["wait_slot"] == slot-1 and data["native_wait_qpc"] == [str(begin), str(end)] and
          data["rename_begin_qpc"] == str(rename) and 0 < blocked == ready-out and 0 < runnable == incoming-ready and
          0 <= outside == end-begin-(incoming-out) and blocked+runnable == int(data["off_cpu_ticks"]) and
          blocked+runnable+outside == int(data["wait_call_ticks"]) == end-begin, "wait accounting differs from CPU activity")
    offsets = page["run_evidence"]["clock_offset_bounds"]
    check(list(map(int, data["blocked_before_rename_ticks"])) == sorted(rename-out-offset for offset in offsets) and
          list(map(int, data["rename_to_ready_ticks"])) == sorted(ready+offset-rename for offset in offsets),
          "rename durations do not use both marker bounds")
    for changed in (dict(kernel_dispatcher_object=None), dict(kernel_wait=dict(page["kernel_wait"], ordering_for_all_marker_offsets=False)),
                    dict(kernel_dispatcher_object=dict(page["kernel_dispatcher_object"], generation=3-slot)),
                    dict(run_evidence=dict(page["run_evidence"], clock_offset_bounds=[0, rename-out]))):
        check(native_interval(ctx, dict(page, **changed), origin) is None, "foreign event or ambiguous native order supplied timings")
    bad = deepcopy(origin)
    bad["target_dispatch"]["thread_evidence"]["before"]["record_ordinal"] += 1
    check(native_interval(ctx, page, bad) is None, "foreign issuer lifetime supplied timings")
    bad = deepcopy(origin)
    bad["target_dispatch"]["thread_evidence"]["after"]["raw_timestamp"] = str(incoming)
    check(native_interval(ctx, page, bad) is None, "a lifetime ending at dispatch supplied timings")
    check(native_interval(ctx, page, dict(origin, source_sha256="0"*64)) is None, "a different ETL supplied timings")
    bad = deepcopy(origin)
    bad["target_dispatch"]["ready_to_switch_in_ticks"] = "0"
    check(native_interval(ctx, page, bad) is None, "contradictory native duration accepted")
    for changes in (dict(target_pid=0), dict(previous_out=str(out+1)), dict(switch_in_cpu=activity["switch_in_cpu"]+1)):
        changed = dict(doc, activity_rows=[dict(activity, **changes)])
        match, = correlate(changed, [origin], page["etl_sha256"], origin["source_bytes"], target_only=True)
        check(match["status"] == "unconfirmed", "foreign SDK activity row accepted")
    changed = dict(doc, activity_rows=[dict(activity, source_tid=None, source_pid=None)], cpu_slices=[])
    match, = correlate(changed, [origin], page["etl_sha256"], origin["source_bytes"], target_only=True)
    check(match == rows, "issuer timings depend on optional readying-thread data")
    print("verified wait ticks", "generation", slot, "hz", data["qpc_frequency"], "call", end-begin,
          "blocked", blocked, "ready", runnable, "outside", outside, flush=True)
