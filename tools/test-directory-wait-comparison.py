"""Cross-check paired directory reports against both original journals and Microsoft CPU table rows."""
import argparse
from collections import Counter, defaultdict
from dataclasses import dataclass
from fractions import Fraction
from itertools import product
import json
import os
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from io_rename_trace_evidence import context, validate_note
from io_rename_wait_comparison import MAX_PAIRS, issuer_builds, summarize
from owned_module_benchmark import check
from saved_etl_comparison import outputs_safe

fixture = runpy.run_path(str(HERE/"test-directory-driver-notify.py"))
run, pin = fixture["run"], fixture["pin"]
CLI = [sys.executable, "-I", "-B", HERE/"measure-directory-rename-trace.py"]


def recorded_values(page, note, ctx):
    observation = page["wait_latency"]
    sdk = observation["sdk_query"]
    ready, = sdk["projection"]["ready_rows"]
    activity, = sdk["projection"]["activity_rows"]
    tid, _, wake = map(int, ready["key"].split(","))
    leave, resume = int(activity["previous_out"]), int(activity["switch_in"])
    check(tid == ctx["issuer"]["tid"] == activity["target_tid"] and ctx["issuer"]["pid"] == activity["target_pid"] and
          leave < wake < resume and sdk["status"] == "matched", "independent target activity unavailable")
    opening, closing = (int(page["run_evidence"][k]["raw_timestamp"]) for k in ("open_record", "close_record"))
    markers = [(note["open_marker"], opening), (note["close_marker"], closing)]
    lo = max(int(marker["before_qpc"])-t for marker, t in markers)
    hi = min(int(marker["after_qpc"])-t for marker, t in markers)
    begin, end, rename = ctx["wait_begin"], ctx["wait_return"], ctx["rename_begin"]
    points = (lo, 0, hi)
    outside = [max(0, leave+d-begin)+max(0, end-resume-d) for d in points]
    ticks = dict(wait_call=(end-begin,)*2, blocked=(wake-leave,)*2, ready_queue=(resume-wake,)*2,
                 off_cpu=(resume-leave,)*2, outside_selected_span=(min(outside), max(outside)))
    if all(leave+d < rename < wake+d for d in points):
        ticks["blocked_before_rename"] = (rename-leave-hi, rename-leave-lo)
        ticks["rename_to_ready"] = (wake+lo-rename, wake+hi-rename)
    hz = int(note["qpc_frequency"])
    return {k: tuple(Fraction(t*1_000_000_000, hz) for t in pair) for k, pair in ticks.items()}


@dataclass
class Recording:
    selection: tuple
    replay_pin: str
    status: str
    cleanup: dict | None
    has_workload: bool
    terminal_results: tuple
    values: dict | None


def terminal_results(rows):
    return tuple((r["generation"], r["ntstatus"], r["transferred"]) for r in rows)


def comparable(before, after):
    return before.values is not None and after.values is not None and before.terminal_results == after.terminal_results


def capture(folder, common, cell, denied, delay_ms=None, typed=None, issuer=None):
    api, terminal, slot, stack = cell
    settings = ["--wait-objects", "--notification-api", api, "--terminal-source", terminal, "--slot", str(slot), "--wait-ms", "4000"]
    if stack:
        settings.append("--ready-stack")
    if delay_ms is not None:
        settings.extend(["--rename-delay-ms", str(delay_ms)])
    image = common[:4] if issuer is None else issuer
    receipt = run("capture directory wait", [*CLI, "capture", *image, "--directory", folder, *settings], (1,) if denied else (0, 1))
    note = json.loads((folder/"session.json").read_bytes())
    validate_note(note)
    check(pin(folder/"session.json") == receipt["session_sha256"], "capture receipt differs")
    cleaned = run("verify capture cleanup", [*CLI, "cleanup", "--directory", folder, "--owner-sha256", receipt["owner_sha256"]])
    check(cleaned["query_win32"] == 4201 and not list(folder.glob(".kn-rename-*")), "capture session or working files remain")
    out = folder/"single-wait.json"
    single = run("replay one directory wait", [*CLI, "replay", *common, "--directory", folder,
                 "--session-sha256", receipt["session_sha256"], "--output", out], (0, 1))
    page = json.loads(out.read_bytes())
    status = single["wait_latency_status"]
    timing = page["wait_latency"]
    trace_files = list(folder.glob("*.etl"))
    cleanup = note["cleanup"] or {}
    print("independent capture", api, terminal, "slot", slot, "stack", stack, "start", note["start_win32"],
          "ETL files", len(trace_files), "timing", status, flush=True)
    if not denied and (receipt["status"] != "captured" or status != "measured"):
        print("partial evidence", receipt["status"], receipt["rename_relation"], "event", (page["held_wait_objects"] or {}).get("status"),
              "run", page["run_relation"], "scheduler", (page["kernel_wait"] or {}).get("status"), "native", (timing["native_page"] or {}).get("status"),
              "SDK", (timing["sdk_query"] or {}).get("status"), "lost", cleanup.get("events_lost"), cleanup.get("file_buffers_lost"), flush=True)
    check(single["report_sha256"] == pin(out) and status == timing["status"], "single wait replay receipt differs")
    original = json.loads((folder/"rename.json").read_bytes())
    check(pin(folder/"rename.json") == note["capture_sha256"], "native capture digest differs")
    _, ctx = context(original, note["capture_sha256"], driver=True)
    if issuer is not None:
        import io_wait_study as study
        from saved_etl_comparison import original as read_original
        source = study.decode(read_original(original["wait_capture"], study.PACKAGE_LIMIT)[0])
        producer = source["producer"]
        check(note["exe_sha256"] == source["collector_sha256"] == image[3] and producer["image_binding"] == study.MATCHED,
              "recorded issuer differs from the launched image")
        if ctx is not None:
            check(producer["process_identity"]["pid"] == ctx["issuer"]["pid"] and
                  producer["process_identity"]["process_created"] == ctx["issuer"]["process_created"],
                  "the native wait journal belongs to a different issuer lifetime")
    terminal_rows = terminal_results((page["directory_results"] or {}).get("requests", []))
    values = None
    if denied:
        check(note["start_win32"] == 5 and not trace_files and status == "original_capture_unavailable" and ctx is not None,
              "expected an actual ETW start denial with native observations")
    else:
        check(note["start_win32"] == note["file_provider_win32"] == note["driver_stack_win32"] == 0 and
              (not stack or note["ready_stack_win32"] == 0) and len(trace_files) == 1 and pin(trace_files[0]) == note["etl_sha256"] and
              cleanup["stop_win32"] == 0 and cleanup["buffers_written"] and cleanup["final_query_win32"] == 4201,
              "ETL configuration, digest or cleanup differs")
        if cleanup["events_lost"] or cleanup["file_buffers_lost"]:
            check(issuer is not None, "loss-free directory trace required for this test")
            reason = "trace_cleanup_or_loss_unqualified" if ctx is not None else "rename_unqualified"
            timing_reason = "selected_event_unavailable" if ctx is not None else "original_capture_unavailable"
            check(receipt["status"] == "partial" and page["relation"] == reason and status == timing_reason and
                  all(timing[k] is None for k in ("native_reader", "native_page", "sdk_query", "interval")),
                  "a lossy trace supplied a timing observation")
        elif status == "measured":
            check(receipt["status"] == "captured" and len(terminal_rows) == 2, "incomplete acquisition supplied timing")
            values = recorded_values(page, note, ctx)
        else:
            observed_gap = ((status == "original_capture_unavailable" and ctx is None) or
                            (status == "selected_event_unavailable" and page["kernel_dispatcher_object"] is None) or
                            (status == "native_dispatch_unqualified" and timing["native_page"] and timing["native_reader"]["exit_code"] == 0))
            check(observed_gap and timing["interval"] is None and timing["sdk_query"] is None,
                  "missing timing did not have a recorded native evidence gap")
    if delay_ms is not None:
        import directory_rename_delay_checks as delay_checks
        check(single["rename_delay_status"] == page["rename_delay"]["status"], "delay receipt differs")
        extra = delay_checks.values(folder, note, ctx, page, delay_ms, typed, values is not None)
        if values is not None:
            values.update(extra)
            delay_checks.reject_altered_markers(note, ctx, page)
        elif denied:
            check(page["rename_delay"]["markers"] is None, "denied capture attributed a kernel marker")
    return Recording((folder, receipt["session_sha256"]), single["report_sha256"], status, note["cleanup"], ctx is not None, terminal_rows, values)


def fraction(value):
    return Fraction(int(value["numerator"]), int(value["denominator"]))


def check_arithmetic():
    def example(number, hz, blocked, ready, outside):
        timing = dict(qpc_frequency=str(hz), wait_call_ticks=str(blocked+ready+outside[0]),
                      blocked_ticks=str(blocked), ready_queue_ticks=str(ready), off_cpu_ticks=str(blocked+ready),
                      outside_selected_span_tick_bounds=list(map(str, outside)), blocked_before_rename_ticks=None, rename_to_ready_ticks=None)
        return dict(status="measured", session_sha256=str(number), condition={"wait_ms": 1000},
                    terminal_results=[dict(generation=1, transferred=168), dict(generation=2, transferred=None)], interval=timing)
    a, b = example(1, 3, 5, 2, (3, 9)), example(2, 7, 12, 4, (7, 20))
    c, d = example(3, 3, 6, 1, (2, 2)), example(4, 7, 10, 3, (5, 5))
    data = summarize([(a, b), (c, d)])
    first = data["pairs"][0]["candidate_minus_baseline_ns"]
    expected = (Fraction(12, 7)-Fraction(5, 3))*10**9
    check(fraction(first["blocked"]["lower"]) == fraction(first["blocked"]["upper"]) == expected and
          fraction(first["outside_selected_span"]["lower"]) == -2*10**9 and
          fraction(first["outside_selected_span"]["upper"]) == (Fraction(20, 7)-1)*10**9, "cross-frequency or signed bounds differ")
    group, = data["condition_groups"]
    check(group["changes"]["outside_selected_span"]["unresolved"] == 1 and group["changes"]["rename_to_ready"]["pairs"] == 0 and
          fraction(group["changes"]["blocked"]["median_lower_ns"]) == (expected+(Fraction(10, 7)-2)*10**9)/2, "paired median differs")
    for earlier, later in ((a, dict(b, interval=a["interval"])), (a, b)):
        forward = summarize([(earlier, later)])["pairs"][0]["candidate_minus_baseline_ns"]
        reverse = summarize([(later, earlier)])["pairs"][0]["candidate_minus_baseline_ns"]
        for k, f in forward.items():
            check((reverse[k] is None) if f is None else
                  (fraction(reverse[k]["lower"]), fraction(reverse[k]["upper"])) == (-fraction(f["upper"]), -fraction(f["lower"])),
                  "reversing a pair changed its uncertainty")
    for key in ("owner_sha256", "etl_sha256", "capture_sha256", "journal_sha256", "held_source_sha256"):
        repeated = summarize([(dict(a, **{key: "same"}), b), (c, dict(d, **{key: "same"}))])
        check(repeated["pair_status_counts"] == {"reused_recording": 2} and not repeated["compared_pairs"], "reused original counted")
    for key in ("wait_ms", "notification_api", "terminal_source", "selected_generation", "ready_stack", "enable_flags",
                "collector_sha256", "host", "watched_volumes", "interval_ms", "sample_limit"):
        changed = dict(b, condition=dict(b["condition"], **{key: "changed"}))
        check(summarize([(a, changed)])["pair_status_counts"] == {"different_conditions": 1}, "different workload counted")
    check(summarize([(a, dict(b, terminal_results=list(reversed(b["terminal_results"]))))])["pair_status_counts"] ==
          {"different_completion_results": 1}, "different terminal results counted")
    def marked(arm, ms, ticks):
        original = arm["interval"]
        interval = dict(qpc_frequency=original["qpc_frequency"], rename_delay_call_ticks=str(ticks),
                        delay_marker_span_ticks=str(ticks+1), blocked_outside_delay_ticks=str(int(original["blocked_ticks"])-ticks))
        delay = dict(requested_ms=ms, status="verified_in_blocked_interval", interval=interval)
        return dict(arm, condition=dict(arm["condition"], rename_delay_ms=ms), rename_delay=delay)
    zero, long = marked(a, 0, 1), marked(b, 200, 4)
    treated = summarize([(zero, long)], [0, 200])["pairs"][0]["candidate_minus_baseline_ns"]
    delay_change = (Fraction(4, 7)-Fraction(1, 3))*10**9
    check(fraction(treated["rename_delay_call"]["lower"]) == delay_change and
          fraction(treated["blocked_outside_delay"]["upper"]) == expected-delay_change, "delay decomposition differs across clocks")
    for arms, settings, status in (((zero, long), None, "different_conditions"), ((a, long), [0, 200], "different_delay_plan"),
                                   ((zero, long), [200, 0], "different_delay_plan"),
                                   ((zero, dict(long, rename_delay=None)), [0, 200], "delay_evidence_unavailable")):
        check(summarize([arms], settings)["pair_status_counts"] == {status: 1}, "unverified or undeclared delay contributed a difference")
    pins = issuer_builds(["1"*64, "2"*64])
    old = dict(a, condition=dict(a["condition"], collector_sha256=pins["baseline"]))
    new = dict(b, condition=dict(b["condition"], collector_sha256=pins["candidate"]))
    check(summarize([(old, new)], builds=pins)["pairs"][0]["candidate_minus_baseline_ns"] ==
          summarize([(a, b)])["pairs"][0]["candidate_minus_baseline_ns"], "build treatment changed measured intervals")
    for other, status in ((old, "reused_recording"), (dict(new, condition=old["condition"]), "issuer_build_mismatch"),
                          (dict(new, condition=dict(new["condition"], interval_ms=2)), "different_conditions"),
                          (dict(new, condition=None), "measurement_unavailable")):
        check(summarize([(old, other)], builds=pins)["pair_status_counts"] == {status: 1}, "invalid build difference accepted")


def verify(report, cells, arms, delay_plan=None, builds=None):
    groups = defaultdict(lambda: defaultdict(list))
    members = defaultdict(list)
    for number, (pair, cell, (before, after)) in enumerate(zip(report["pairs"], cells, arms, strict=True), 1):
        check(pair["pair"] == number, "pair order differs")
        for role, original in (("baseline", before), ("candidate", after)):
            arm = pair[role]
            plan = arm["condition"]
            check(arm["replay_report_sha256"] == original.replay_pin and arm["status"] == original.status and
                  arm["cleanup"] == original.cleanup and
                  terminal_results(arm["terminal_results"]) == original.terminal_results and (plan is not None) == original.has_workload,
                  "paired selection differs from individual replay")
            if plan:
                check((plan["notification_api"], plan["terminal_source"], plan["selected_generation"], plan["ready_stack"]) == cell and
                      plan["wait_ms"] == 4000 and plan["request_count"] == 2, "workload does not match the requested cell")
                if delay_plan is not None:
                    check(plan["rename_delay_ms"] == delay_plan[int(role == "candidate")], "wrong role-specific treatment")
                if builds is not None:
                    check(plan["collector_sha256"] == builds[role], "wrong issuer in paired replay")
        key = cell, before.terminal_results
        if before.has_workload and after.has_workload and before.terminal_results and before.terminal_results == after.terminal_results:
            members[key].append(number)
        changes = pair["candidate_minus_baseline_ns"]
        if not comparable(before, after):
            expected = "measurement_unavailable" if before.values is None or after.values is None else "different_completion_results"
            check(pair["status"] == expected and changes is None, "an incomplete or mismatched pair contributed a delta")
            continue
        check(pair["status"] == "compared", "a qualified pair was dropped")
        for metric, value in changes.items():
            if metric not in before.values or metric not in after.values:
                check(value is None, "uncertain rename split produced a delta")
                continue
            # Evaluate all four endpoint combinations independently of the comparison.
            outcomes = [c-b for c in after.values[metric] for b in before.values[metric]]
            actual = (fraction(value["lower"]), fraction(value["upper"]))
            check(actual == (min(outcomes), max(outcomes)), "pair difference contradicts the original CPU rows")
            groups[key][metric].append(actual)
    for group in report["condition_groups"]:
        plan = group["condition"]["workload"]
        if delay_plan is not None:
            check(plan["rename_delay_pair_ms"] == delay_plan and "rename_delay_ms" not in plan, "group lost its two delay settings")
        if builds is not None:
            check(plan["issuer_build_sha256"] == builds and "collector_sha256" not in plan, "group lost its issuer identities")
        cell = (plan["notification_api"], plan["terminal_source"], plan["selected_generation"], plan["ready_stack"])
        key = cell, terminal_results(group["condition"]["terminal_results"])
        check(key in members and group["pair_numbers"] == members.pop(key) and
              group["compared_pairs"] == len(groups[key]["blocked"]), "wrong pair membership")
        for metric, summary in group["changes"].items():
            samples = groups[key][metric]
            n = len(samples)
            check(summary["pairs"] == n and summary["longer"] == sum(l > 0 for l, h in samples) and
                  summary["shorter"] == sum(h < 0 for l, h in samples) and summary["equal"] == samples.count((0, 0)),
                  "group coverage or direction differs")
            check(summary["unresolved"] == sum(l <= 0 <= h and l != h for l, h in samples), "uncertain direction count differs")
            if n:
                for i, field in enumerate(("median_lower_ns", "median_upper_ns")):
                    ordered = sorted(v[i] for v in samples)
                    check(fraction(summary[field]) == (ordered[(n-1)//2]+ordered[n//2])/2, "median bound differs")
            else:
                check(summary["median_lower_ns"] is None and summary["median_upper_ns"] is None, "empty group has a median")
    check(not members, "a known condition group was omitted")


def check_loss_controls(folder, first, second, write):
    for role, field in enumerate(("events_lost", "file_buffers_lost")):
        case, source_pin = first[role]
        control = folder/field
        control.mkdir()
        note = json.loads((case/"session.json").read_bytes())
        check(note["cleanup"][field] == 0, "loss control needs a clean original")
        note["cleanup"][field] = 1
        for source in (case/"owner.json", case/"rename.json", *case.glob("scheduler-*.etl")):
            os.link(source, control/source.name)
        (control/"session.json").write_text(json.dumps(note), encoding="utf-8")
        changed = list(first)
        changed[role] = (control, pin(control/"session.json"))
        cmd, path, report = write("recorded-"+field, [changed, second], 1)
        gap, good = report["pairs"]
        arm = gap[("baseline", "candidate")[role]]
        check(report["planned_pairs"] == 2 and report["compared_pairs"] == 1 and good["status"] == "compared" and
              gap["status"] == "measurement_unavailable" and gap["candidate_minus_baseline_ns"] is None and
              arm["cleanup"] == note["cleanup"] and arm["replay_relation"] == "trace_cleanup_or_loss_unqualified" and
              arm["etl_sha256"] == note["etl_sha256"] and arm["interval"] is None and arm["sdk_rows"] is None,
              "reported ETW loss was counted as a measurement or hid the clean pair")
        replay = run("replay loss control", [*cmd, "--check-report", pin(path)], (1,))
        check(replay["status"] == "matched" and pin(case/"session.json") == source_pin, "loss control changed a source or its replay")
    print("ETW event and buffer loss controls retained the missing times and the independent measured pair", flush=True)


def exercise(folder, common, denied, delay_plan=None, typed=None, baseline=None):
    scheduled = list(product(("basic", "extended"), ("event", "port"), (1, 2), (False, True)))
    if denied:
        scheduled = [scheduled[0], scheduled[-1]]
    scheduled.append(scheduled[0])
    cells, arms = [], []
    issuers = builds = None
    if baseline is not None:
        issuers = dict(baseline=["--exe", baseline, "--exe-sha256", pin(baseline)], candidate=common[:4])
        builds = issuer_builds([issuers[role][3] for role in ("baseline", "candidate")])
    def acquire(cell, candidate_first):
        cells.append(cell)
        roles = ("candidate", "baseline") if candidate_first else ("baseline", "candidate")
        completed = {role: capture(folder/(role+"-"+str(len(cells))), common, cell, denied,
                                   delay_plan[int(role == "candidate")] if delay_plan is not None else None, typed,
                                   issuers[role] if issuers else None) for role in roles}
        arms.append((completed["baseline"], completed["candidate"]))
    for i, cell in enumerate(scheduled):
        acquire(cell, i%2 or i == len(scheduled)-1)
    first_gaps = [i for i, pair in enumerate(arms) if not comparable(*pair)]
    print("first acquisition pass", len(scheduled)-len(first_gaps), "of", len(scheduled), "comparable pairs", flush=True)
    if not denied:
        # One new independent pair for a first-pass gap. The original pair stays in the report.
        for i in first_gaps[:MAX_PAIRS-len(scheduled)]:
            acquire(scheduled[i], not (i%2 or i == len(scheduled)-1))
    compare = [*CLI, "compare", *common]
    if delay_plan is not None:
        compare.extend(["--rename-delay-pair", *map(str, delay_plan)])
    if builds is not None:
        compare.extend(["--issuer-build-pair", builds["baseline"], builds["candidate"]])
    def write(label, selections, expected):
        path = folder/(label+".json")
        cmd = list(compare)
        for baseline, candidate in selections:
            cmd.extend(["--pair", *baseline, *candidate])
        receipt = run(label, [*cmd, "--output", path], (expected,), timeout=900)
        check(receipt["report_sha256"] == pin(path), "comparison receipt digest differs")
        return cmd, path, json.loads(path.read_bytes())
    pairs = [(a.selection, b.selection) for a, b in arms]
    measured = [i for i, pair in enumerate(arms) if comparable(*pair)]
    expected_exit = int(len(measured) != len(cells))
    cmd, path, result = write("all-pairs", pairs, expected_exit)
    print("pair statuses", result["pair_status_counts"], flush=True)
    check(result["planned_pairs"] == len(cells) and result["compared_pairs"] == len(measured), "comparison denominator differs")
    verify(result, cells, arms, delay_plan, builds)
    if builds is not None:
        check(result["schema"] == "kn.io_rename_trace_issuer_build_comparison.v1" and
              result["issuer_build_sha256"] == builds and result["reader_sha256"] == common[3],
              "comparison conflated issuer builds and replay reader")
    if delay_plan is not None:
        check(result["rename_delay_pair_ms"] == delay_plan, "comparison changed the declared treatments")
    replay = run("replay paired report", [*cmd, "--check-report", pin(path)], (expected_exit,), timeout=900)
    check(replay["status"] == "matched" and replay["compared_pairs"] == result["compared_pairs"], "paired report did not reproduce")
    if builds is not None:
        check(replay["schema"] == "kn.io_rename_trace_issuer_build_comparison_receipt.v1" and replay["issuer_build_sha256"] == builds,
              "replay receipt lost its issuer roles")
    print("verified pairs", result["compared_pairs"], "planned", len(cells), "condition groups", len(result["condition_groups"]),
          "independent originals", 2*len(cells), flush=True)
    if not denied:
        check(Counter(cells[i] for i in measured) == Counter(scheduled), "a requested condition still lacks its positive comparison")
        repeated, = [group for group in result["condition_groups"] if group["compared_pairs"] == 2]
        metrics = ["blocked", "ready_queue", "outside_selected_span"]
        if delay_plan is not None:
            metrics.extend(["rename_delay_call", "delay_marker_span", "blocked_outside_delay"])
        for metric in metrics:
            summary = repeated["changes"][metric]
            print("two-pair basic event slot 1 stack off", metric, "median ns",
                  str(fraction(summary["median_lower_ns"])), str(fraction(summary["median_upper_ns"])),
                  "longer", summary["longer"], "shorter", summary["shorter"], "unresolved", summary["unresolved"], flush=True)

    usable = list(range(len(cells))) if denied else measured
    first = usable[0]
    second = next(i for i in usable if cells[i] != cells[first])
    a, b = pairs[first]
    c, d = pairs[second]
    if builds is not None:
        if not denied:
            check_loss_controls(folder, pairs[first], pairs[second], write)
        for label, options, expected in (
            ("undeclared-builds", [], "different_conditions"),
            ("swapped-builds", ["--issuer-build-pair", builds["candidate"], builds["baseline"]], "issuer_build_mismatch"),
        ):
            target = folder/(label+".json")
            run(label, [*CLI, "compare", *common, *options, "--pair", *a, *b, "--output", target], (1,))
            observed = json.loads(target.read_bytes())
            check(observed["pair_status_counts"] == {expected: 1} and observed["pairs"][0]["candidate_minus_baseline_ns"] is None,
                  "unregistered build role supplied a timing difference")
    if delay_plan is not None:
        import directory_rename_delay_checks as delay_checks
        delay_checks.altered_session(folder, CLI, common, b, run, pin, denied)
        delay_checks.late_rename(folder, CLI, common, typed, denied, run, pin)
        base_cli = [*CLI, "compare", *common]
        for label, opts, expected in (("ordinary", [], "different_conditions"),
                                      ("wrong-roles", ["--rename-delay-pair", *map(str, reversed(delay_plan))], "different_delay_plan")):
            target = folder/(label+".json")
            receipt = run(label, [*base_cli, *opts, "--pair", *a, *b, "--output", target], (1,))
            observed = json.loads(target.read_bytes())
            check(observed["pair_status_counts"] == {expected: 1} and observed["schema"] == result["schema"] and
                  receipt["rename_delay_pair_ms"] == observed["rename_delay_pair_ms"] == (list(reversed(delay_plan)) if opts else None),
                  "undeclared treatment comparison accepted or marked schema missing")
    _, _, mixed = write("mismatched-conditions", [(a, d)], 1)
    check(mixed["pair_status_counts"] == {"different_conditions": 1}, "different capture settings supplied a delta")
    _, _, reused = write("reused-original", [(a, b), (c, a)], 1)
    check(reused["pair_status_counts"] == {"reused_recording": 2} and not any(g["compared_pairs"] for g in reused["condition_groups"]),
          "a reused acquisition counted")
    absent = (folder/"missing-case", "f"*64)
    _, _, partial = write("partially-available", [(a, b), (c, absent)], 1)
    check(partial["planned_pairs"] == 2 and partial["compared_pairs"] == int(not denied) and
          partial["pairs"][1]["candidate"]["missing_original"] == "session" and partial["pairs"][1]["baseline"]["replay_report_sha256"] == arms[second][0].replay_pin,
          "absent original hid its peer or altered the denominator")
    clone = folder/"incomplete-original"
    clone.mkdir()
    for name in (("session.json", "owner.json") if denied else ("session.json", "owner.json", "rename.json")):
        os.link(b[0]/name, clone/name)
    _, _, incomplete = write("missing-member", [(a, (clone, b[1]))], 1)
    missing = incomplete["pairs"][0]["candidate"]
    check(missing["status"] == "original_unavailable" and missing["missing_original"] == ("rename" if denied else "etl") and
          missing["capture_sha256"] == pin(b[0]/"rename.json") and incomplete["compared_pairs"] == 0,
          "missing source member or its pin was lost")
    if delay_plan is not None:
        check(missing["rename_delay"]["requested_ms"] == delay_plan[1] and missing["rename_delay"]["interval"] is None,
              "missing original lost its declared treatment or acquired a duration")
    if not denied:
        complete = result["pairs"][first]["candidate"]
        check(all(missing[k] and missing[k] == complete[k] for k in ("journal_sha256", "held_source_sha256")),
              "missing ETL hid an already verified original")
    collision = folder/"must-not-publish.json"
    def rejected(arguments, **streams):
        child = subprocess.run(arguments, stdout=streams.get("stdout", subprocess.PIPE), stderr=streams.get("stderr", subprocess.PIPE), timeout=120)
        check(child.returncode == 2 and not child.stdout and not collision.exists(), "invalid input produced a report")
    if builds is not None:
        for options in (["--issuer-build-pair", builds["baseline"], builds["baseline"]],
                        ["--issuer-build-pair", builds["baseline"], "malformed"],
                        ["--issuer-build-pair", builds["baseline"], builds["candidate"], "--rename-delay-pair", "0", "1"]):
            rejected([*CLI, "compare", *common, "--pair", *a, *b, *options, "--output", collision])
    rejected([*compare, "--pair", *a, b[0], "0"*64, "--output", collision])
    existing_hash = pin(path)
    rejected([*compare, "--pair", *a, *b, "--output", path])
    check(pin(path) == existing_hash, "existing report changed")
    wrong = run("mismatched comparison digest", [*compare, "--pair", *a, *b, "--check-report", "0"*64], (1,))
    check(wrong["status"] == "mismatch" and wrong["compared_pairs"] == int(not denied), "incorrect comparison digest matched")
    missing_path = clone/("rename.json" if denied else next(b[0].glob("scheduler-*.etl")).name)
    rejected([*compare, "--pair", *a, clone, b[1], "--output", missing_path])
    rejected([*compare, "--pair", *a, *absent, "--output", absent[0]])
    check(not missing_path.exists() and not absent[0].exists(), "comparison occupied a missing original path")
    # Replace the missing member with a different recording. A corrupt original
    # must fail admission even when the other side is available.
    foreign_member = a[0]/("rename.json" if denied else next(a[0].glob("scheduler-*.etl")).name)
    os.link(foreign_member, missing_path)
    rejected([*compare, "--pair", *a, clone, b[1], "--output", collision])

    # A session may have closed its trace without retaining a native capture.
    # Exercise admission separately from timing on that explicitly partial plan.
    interrupted = folder/"no-native-capture"
    interrupted.mkdir()
    session = json.loads((b[0]/"session.json").read_bytes())
    session.update(start_win32=0, capture_sha256=None, etl_sha256=session["etl_sha256"] or "1"*64)
    (interrupted/"session.json").write_text(json.dumps(session), encoding="utf-8")
    os.link(b[0]/"owner.json", interrupted/"owner.json")
    selection = (interrupted, pin(interrupted/"session.json"))
    _, _, missing_trace = write("missing-trace-without-native-capture", [(a, selection)], 1)
    check(missing_trace["pairs"][0]["candidate"]["missing_original"] == "etl", "declared ETL was skipped")
    (interrupted/("scheduler-"+session["session_id"]+".etl")).write_bytes(b"incomplete test capture")
    rejected([*compare, "--pair", *a, *selection, "--output", collision])
    session["capture_sha256"] = pin(b[0]/"rename.json")
    (interrupted/"session.json").write_text(json.dumps(session), encoding="utf-8")
    rejected([*compare, "--pair", *a, interrupted, pin(interrupted/"session.json"), "--output", collision])
    for source, channel in ((a[0]/"session.json", "stdout"), (b[0]/"rename.json", "stderr")):
        original_pin = pin(source)
        alias = folder/("alias-"+source.name)
        os.link(source, alias)
        with alias.open("ab") as sink:
            rejected([*compare, "--pair", *a, *b, "--help"], **{channel: sink})
        check(pin(source) == original_pin, "a diagnostic overwrote an original")
    print("foreign condition, reused source, missing original, bad pin and both role output-alias checks passed", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--exe", required=True, type=Path)
    parser.add_argument("--adapter", required=True, type=Path)
    parser.add_argument("--expect-denied", action="store_true")
    treatment = parser.add_mutually_exclusive_group()
    treatment.add_argument("--rename-delay-pair", type=int, nargs=2, metavar=("BASE_MS", "CAND_MS"))
    treatment.add_argument("--baseline-exe", type=Path, help="capture the baseline with this product and use --exe for candidate and replay")
    parser.add_argument("--typed", type=Path, help="independent Microsoft TraceEvent file marker reader")
    args = parser.parse_args()
    exe, adapter = args.exe.resolve(strict=True), args.adapter.resolve(strict=True)
    common = ["--exe", exe, "--exe-sha256", pin(exe), "--wait-latency", adapter, pin(adapter)]
    check_arithmetic()
    typed = args.typed.resolve(strict=True) if args.typed else None
    if args.rename_delay_pair is not None:
        check(args.rename_delay_pair[0] != args.rename_delay_pair[1] and all(0 <= n < 4000 for n in args.rename_delay_pair),
              "test requires two distinct delays inside its wait budget")
        check(args.expect_denied or typed is not None, "delay test requires the independent file marker reader")
    with tempfile.TemporaryDirectory() as temp:
        exercise(Path(temp), common, args.expect_denied, args.rename_delay_pair, typed,
                 args.baseline_exe.resolve(strict=True) if args.baseline_exe else None)


if __name__ == "__main__":
    if not outputs_safe(sys.argv[1:]):
        raise SystemExit(2)
    try:
        main()
    except (ValueError, OSError, KeyError, TypeError, subprocess.TimeoutExpired) as error:
        print("Directory wait comparison failed:", str(error) if type(error) is ValueError else type(error).__name__, file=sys.stderr)
        raise SystemExit(1)
