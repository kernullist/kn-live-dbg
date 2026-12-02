"""Compare one directory wait report with the original inputs and TraceProcessor table rows."""
from copy import deepcopy
from contextlib import ExitStack
import ctypes
from ctypes import wintypes
import json
import os
from pathlib import Path
import tempfile

from etl_reader_process import WindowsFiles
from etl_ready_correspondence import correlate
from etl_traceprocessor import admit
from io_rename_wait_latency import native_interval, outside_bounds
from owned_module_benchmark import check


def check_adapter_path(package):
    short_name = ctypes.WinDLL("kernel32", use_last_error=True).GetShortPathNameW
    short_name.argtypes = (wintypes.LPCWSTR, wintypes.LPWSTR, wintypes.DWORD)
    short_name.restype = wintypes.DWORD
    with tempfile.TemporaryDirectory(prefix="Directory timing reader ") as name, ExitStack() as held:
        short = ctypes.create_unicode_buffer(32768)
        check(0 < short_name(name, short, len(short)) < len(short), "cannot identify the test deployment directory")
        folder = Path(short.value)
        program, stream, _ = admit(package, folder, WindowsFiles(), held, set(), cpu=True)
        check(str(program) == str(program.resolve(strict=True)) and os.path.samestat(program.stat(), os.fstat(stream.fileno())),
              "adapter launch path differs from the normalized pinned deployment")
        print("normalized CPU adapter launch path, short directory alias present", str(folder) != str(folder.resolve(strict=True)), flush=True)


def check_call_bounds():
    # Include offsets that clip each endpoint separately and both within the same range.
    for lo, hi in ((0, 0), (-2, 3), (-7, 3), (-2, 8), (-7, 8)):
        samples = [sum(not 105+d <= tick < 116+d for tick in range(100, 120)) for d in range(lo, hi+1)]
        check(outside_bounds(100, 120, 105, 116, lo, hi) == [min(samples), max(samples)], "clipped wait accounting differs")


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
              (page["kernel_wait"] or {}).get("ordering_for_all_marker_offsets"), "SDK state", reader.get("state"), "exit", reader.get("exit_code"),
              "binding", (reader.get("image_binding") or {}).get("status"), "win32", (reader.get("image_binding") or {}).get("win32_status"),
              "ready rows", len(match.get("ready_table_rows", [])), "activity rows", len(match.get("activity_table_rows", [])), flush=True)
        projection = sdk.get("projection") or {}
        if len(projection.get("activity_rows", [])) == 1:
            observed, = projection["activity_rows"]
            native = latency["native_page"]["target_dispatch"]
            print("activity agrees on issuer", observed["target_pid"] == ctx["issuer"]["pid"] and observed["target_tid"] == ctx["issuer"]["tid"],
                  "switch-out", observed["previous_out"] == native["switch_out"]["raw_timestamp"],
                  "switch-in", observed["switch_in"] == native["switch_in"]["raw_timestamp"],
                  "CPU", observed["switch_in_cpu"] == native["switch_in"]["cpu"], flush=True)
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
    blocked, runnable = (int(data[k]) for k in ("blocked_ticks", "ready_queue_ticks"))
    check(data["generation"] == slot and data["wait_slot"] == slot-1 and data["native_wait_qpc"] == [str(begin), str(end)] and
          data["rename_begin_qpc"] == str(rename) and 0 < blocked == ready-out and 0 < runnable == incoming-ready and
          blocked+runnable == int(data["off_cpu_ticks"]) and int(data["wait_call_ticks"]) == end-begin, "wait accounting differs from CPU activity")
    lo, hi = page["run_evidence"]["clock_offset_bounds"]
    # Translate each possible interval, counting the leading and trailing uncovered ticks separately.
    def outside_at(offset):
        return max(0, out+offset-begin)+max(0, end-incoming-offset)
    low, high = outside_at(0), max(outside_at(lo), outside_at(hi))
    check(data["outside_selected_span_tick_bounds"] == [str(low), str(high)] and blocked+runnable+low == end-begin and
          data["outside_selected_span_ticks"] == (str(low) if low == high else None), "wait-call offset bounds disagree")
    if out+hi < rename < ready+lo:
        check(list(map(int, data["blocked_before_rename_ticks"])) == [rename-out-hi, rename-out-lo] and
              list(map(int, data["rename_to_ready_ticks"])) == [ready+lo-rename, ready+hi-rename],
              "rename durations do not use both marker bounds")
    else:
        check(data["blocked_before_rename_ticks"] is None and data["rename_to_ready_ticks"] is None, "ambiguous rename time accepted")
    ordering = page["kernel_wait"]["ordering_for_all_marker_offsets"]
    for changed in (dict(kernel_dispatcher_object=None), dict(kernel_wait=dict(page["kernel_wait"], ordering_for_all_marker_offsets=not ordering)),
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
          "blocked", blocked, "ready", runnable, "outside bounds", low, high,
          "rename split", data["rename_to_ready_ticks"] is not None, flush=True)
