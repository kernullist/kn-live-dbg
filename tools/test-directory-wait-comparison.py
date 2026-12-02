"""Cross-check paired directory reports against both original journals and Microsoft CPU table rows."""
import argparse
from collections import defaultdict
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
from io_rename_wait_comparison import summarize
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


def capture(folder, common, cell, denied):
    api, terminal, slot, stack = cell
    settings = ["--wait-objects", "--notification-api", api, "--terminal-source", terminal, "--slot", str(slot), "--wait-ms", "4000"]
    if stack:
        settings.append("--ready-stack")
    receipt = run("capture directory wait", [*CLI, "capture", *common[:4], "--directory", folder, *settings], (1,) if denied else (0,))
    note = json.loads((folder/"session.json").read_bytes())
    validate_note(note)
    check(pin(folder/"session.json") == receipt["session_sha256"], "capture receipt differs")
    cleaned = run("verify capture cleanup", [*CLI, "cleanup", "--directory", folder, "--owner-sha256", receipt["owner_sha256"]])
    check(cleaned["query_win32"] == 4201 and not list(folder.glob(".kn-rename-*")), "capture session or working files remain")
    out = folder/"single-wait.json"
    single = run("replay one directory wait", [*CLI, "replay", *common, "--directory", folder,
                 "--session-sha256", receipt["session_sha256"], "--output", out], (0, 1))
    page = json.loads(out.read_bytes())
    expected = "original_capture_unavailable" if denied else "measured"
    print("independent capture", api, terminal, "slot", slot, "stack", stack, "start", note["start_win32"],
          "ETL files", len(list(folder.glob("*.etl"))), "timing", single["wait_latency_status"], flush=True)
    if single["wait_latency_status"] != expected:
        timing = page["wait_latency"]
        print("run", page["run_relation"], "scheduler", (page["kernel_wait"] or {}).get("status"),
              "native", (timing["native_page"] or {}).get("status"), "SDK", (timing["sdk_query"] or {}).get("status"), flush=True)
    check(single["report_sha256"] == pin(out) and single["wait_latency_status"] == expected, "single wait could not supply the expected evidence")
    values = None
    if denied:
        check(note["start_win32"] == 5 and not list(folder.glob("*.etl")), "expected an actual ETW start denial")
    else:
        check(note["cleanup"]["events_lost"] == note["cleanup"]["file_buffers_lost"] == 0 and note["cleanup"]["buffers_written"],
              "capture lost events or file buffers")
        original = json.loads((folder/"rename.json").read_bytes())
        _, ctx = context(original, pin(folder/"rename.json"), driver=True)
        values = recorded_values(page, note, ctx)
    return (folder, receipt["session_sha256"]), single["report_sha256"], values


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


def verify(report, cells, arms, denied):
    groups = defaultdict(lambda: defaultdict(list))
    for pair, cell, (before, after) in zip(report["pairs"], cells, arms, strict=True):
        for role, original in (("baseline", before), ("candidate", after)):
            arm = pair[role]
            plan = arm["condition"]
            check(arm["replay_report_sha256"] == original[1] and
                  (plan["notification_api"], plan["terminal_source"], plan["selected_generation"], plan["ready_stack"]) == cell and
                  plan["wait_ms"] == 4000 and plan["request_count"] == 2, "paired selection differs from individual replay")
        changes = pair["candidate_minus_baseline_ns"]
        if denied:
            check(pair["status"] == "measurement_unavailable" and changes is None, "a denied run contributed a delta")
            continue
        check(pair["status"] == "compared", "a qualified pair was dropped")
        for metric, value in changes.items():
            if metric not in before[2] or metric not in after[2]:
                check(value is None, "uncertain rename split produced a delta")
                continue
            # Evaluate all four endpoint combinations independently of the comparison.
            outcomes = [c-b for c in after[2][metric] for b in before[2][metric]]
            actual = (fraction(value["lower"]), fraction(value["upper"]))
            check(actual == (min(outcomes), max(outcomes)), "pair difference contradicts the original CPU rows")
            groups[cell][metric].append(actual)
    check(len(set(cells)) == len(report["condition_groups"]), "unlike workload conditions were pooled or missing pairs were hidden")
    for group in report["condition_groups"]:
        plan = group["condition"]["workload"]
        cell = (plan["notification_api"], plan["terminal_source"], plan["selected_generation"], plan["ready_stack"])
        members = [i for i, v in enumerate(cells, 1) if v == cell]
        check(group["pair_numbers"] == members and group["compared_pairs"] == (0 if denied else len(members)), "wrong pair membership")
        for metric, summary in group["changes"].items():
            samples = groups[cell][metric]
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


def exercise(folder, common, denied):
    cells = list(product(("basic", "extended"), ("event", "port"), (1, 2), (False, True)))
    if denied:
        cells = [cells[0], cells[-1]]
    cells.append(cells[0])
    arms = []
    for i, cell in enumerate(cells):
        # The repeated condition is also collected with the opposite role first.
        roles = ("candidate", "baseline") if i%2 or i == len(cells)-1 else ("baseline", "candidate")
        completed = {role: capture(folder/(role+"-"+str(i+1)), common, cell, denied) for role in roles}
        arms.append((completed["baseline"], completed["candidate"]))
    compare = [*CLI, "compare", *common]
    def write(label, selections, expected):
        path = folder/(label+".json")
        cmd = list(compare)
        for baseline, candidate in selections:
            cmd.extend(["--pair", *baseline, *candidate])
        receipt = run(label, [*cmd, "--output", path], (expected,), timeout=900)
        check(receipt["report_sha256"] == pin(path), "comparison receipt digest differs")
        return cmd, path, json.loads(path.read_bytes())
    pairs = [(a[0], b[0]) for a, b in arms]
    cmd, path, result = write("all-pairs", pairs, int(denied))
    print("pair statuses", result["pair_status_counts"], flush=True)
    check(result["planned_pairs"] == len(cells) and result["compared_pairs"] == (0 if denied else len(cells)), "comparison denominator differs")
    verify(result, cells, arms, denied)
    replay = run("replay paired report", [*cmd, "--check-report", pin(path)], (int(denied),), timeout=900)
    check(replay["status"] == "matched" and replay["compared_pairs"] == result["compared_pairs"], "paired report did not reproduce")
    print("verified pairs", result["compared_pairs"], "planned", len(cells), "condition groups", len(result["condition_groups"]),
          "independent originals", 2*len(cells), flush=True)
    if not denied:
        repeated, = [group for group in result["condition_groups"] if len(group["pair_numbers"]) == 2]
        for metric in ("blocked", "ready_queue", "outside_selected_span"):
            summary = repeated["changes"][metric]
            print("two-pair basic event slot 1 stack off", metric, "median ns",
                  str(fraction(summary["median_lower_ns"])), str(fraction(summary["median_upper_ns"])),
                  "longer", summary["longer"], "shorter", summary["shorter"], "unresolved", summary["unresolved"], flush=True)

    a, b = pairs[0]
    c, d = pairs[1]
    _, _, mixed = write("mismatched-conditions", [(a, d)], 1)
    check(mixed["pair_status_counts"] == {"different_conditions": 1}, "different capture settings supplied a delta")
    _, _, reused = write("reused-original", [(a, b), (c, a)], 1)
    check(reused["pair_status_counts"] == {"reused_recording": 2} and not any(g["compared_pairs"] for g in reused["condition_groups"]),
          "a reused acquisition counted")
    absent = (folder/"missing-case", "f"*64)
    _, _, partial = write("partially-available", [(a, b), (c, absent)], 1)
    check(partial["planned_pairs"] == 2 and partial["compared_pairs"] == int(not denied) and
          partial["pairs"][1]["candidate"]["missing_original"] == "session" and partial["pairs"][1]["baseline"]["replay_report_sha256"] == arms[1][0][1],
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
    if not denied:
        complete = result["pairs"][0]["candidate"]
        check(all(missing[k] and missing[k] == complete[k] for k in ("journal_sha256", "held_source_sha256")),
              "missing ETL hid an already verified original")
    collision = folder/"must-not-publish.json"
    def rejected(arguments, **streams):
        child = subprocess.run(arguments, stdout=streams.get("stdout", subprocess.PIPE), stderr=streams.get("stderr", subprocess.PIPE), timeout=120)
        check(child.returncode == 2 and not child.stdout and not collision.exists(), "invalid input produced a report")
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
    args = parser.parse_args()
    exe, adapter = args.exe.resolve(strict=True), args.adapter.resolve(strict=True)
    common = ["--exe", exe, "--exe-sha256", pin(exe), "--wait-latency", adapter, pin(adapter)]
    check_arithmetic()
    with tempfile.TemporaryDirectory() as temp:
        exercise(Path(temp), common, args.expect_denied)


if __name__ == "__main__":
    if not outputs_safe(sys.argv[1:]):
        raise SystemExit(2)
    try:
        main()
    except (ValueError, OSError, KeyError, TypeError, subprocess.TimeoutExpired) as error:
        print("Directory wait comparison failed:", str(error) if type(error) is ValueError else type(error).__name__, file=sys.stderr)
        raise SystemExit(1)
