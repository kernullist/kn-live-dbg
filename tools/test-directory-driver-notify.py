"""Check driver I/O events for an owned NTFS notification in both directory slots."""
from collections import Counter
from copy import deepcopy
import argparse
import hashlib
import json
from pathlib import Path
import re
import runpy
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from io_rename_trace_evidence import (DRIVER_FLAGS, DRIVER_SESSION, RESULT_SESSION, OBJECT_SESSION, OBJECT_READY_FLAGS,
                                      OBJECT_READY_SESSION, OBSERVED_DRIVER_PACKETS, TRACE_FAILURE_FILES, context, validate_note)
from io_rename_driver import compare_page, open_aliases
from saved_etl_comparison import outputs_safe


def require(condition, message):
    if not condition:
        raise ValueError(message)


def pin(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def run(operation, arguments, codes=(0,), *, timeout=220):
    try:
        child = subprocess.run(arguments, capture_output=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        raise ValueError(operation+" exceeded the child timeout") from None
    if child.returncode not in codes:
        detail = ""
        lines = child.stderr.splitlines() if len(child.stderr) <= 384 else ()
        for line in lines:
            site = re.fullmatch(rb"Trace failure at ([a-z_-]+\.py) line ([1-9][0-9]{0,4})\.(?: Win32 ([0-9]{1,10}))?", line)
            if site and site[1].decode("ascii") in TRACE_FAILURE_FILES:
                detail = " " + line.decode("ascii")
                break
        raise ValueError(f"{operation} exited {child.returncode}.{detail}")
    return json.loads(child.stdout)


def check_failure_diagnostic(folder, exe):
    bad_pin = "0"*64
    cli = [sys.executable, "-I", "-B", HERE/"measure-directory-rename-trace.py", "capture",
           "--directory", folder, "--exe", exe, "--exe-sha256", bad_pin, "--wait-objects", "--ready-stack"]
    try:
        run("capture", cli)
    except ValueError as error:
        require(re.fullmatch(r"capture exited 2\. Trace failure at io_rename_trace_session\.py line [1-9][0-9]*\.", str(error))
                and not folder.exists(), "invalid pin diagnostic or unexpected session")
    else:
        raise ValueError("invalid collector digest accepted")


def check_results(package, report, source, slot, api):
    import io_wait_study as study
    from io_directory_results import compare
    from saved_etl_comparison import original
    waits = study.decode(original(package["wait_capture"], study.PACKAGE_LIMIT)[0])
    raw, entire = original(waits["producer"]["stdout"], study.IO["CHANGE_JOURNAL_LIMIT"])
    lines = raw.splitlines(keepends=True)
    rows = [study.decode(line.removeprefix(b"\xef\xbb\xbf")) for line in lines]
    res = report["directory_results"]
    require(entire and res == compare(rows, lines, slot) and res["status"] == "both_original_results_observed" and res["source"] == source,
            "original directory result blocks unavailable")
    expected = 168 if api == "basic" else 312
    for r in res["requests"]:
        win = r["generation"] == slot
        require((r["ntstatus"], r["information"], r["transferred"]) ==
                ((0, str(expected), expected) if win else (0xc0000120, "0", None)), "terminal result differs from original notification")
    print("source", source, "original results", [(hex(r["ntstatus"]), r["information"], r["transferred"]) for r in res["requests"]],
          "kernel packets", res["port_status"], flush=True)
    bad = deepcopy(rows)
    next(r for r in bad if r["kind"] == "result")["terminal_block"]["words_hex"] = "03010000" + "00"*(2*rows[0]["terminal_word_bytes"]-4)
    require(compare(bad, lines, slot)["status"] != res["status"], "pending result accepted as terminal")
    bad = deepcopy(rows)
    results = [r for r in bad if r["kind"] == "result"]
    results[0]["terminal_block"], results[1]["terminal_block"] = results[1]["terminal_block"], results[0]["terminal_block"]
    require(compare(bad, lines, slot)["status"] != res["status"], "crossed result blocks accepted")
    bad = deepcopy(rows)
    next(r for r in bad if r["kind"] == "result")["terminal_block"]["qpc"] = str(int(rows[-1]["rename_reference"]["end_qpc"])+1)
    require(compare(bad, lines, slot)["status"] != res["status"], "result sample outside request lifetime accepted")
    if source == "event":
        require(res["port_status"] is None and all(r["completion_packet"] is None for r in res["requests"]), "unexpected port evidence")
        return
    require(res["port_status"] == "both_kernel_completion_packets_observed" and all(r["completion_packet"] for r in res["requests"]),
            "kernel-issued completion packets unavailable")
    reordered = deepcopy(rows)
    packets = reordered[-1]["terminal_port"]["packets"]
    packets.reverse()
    for packet in packets:
        packet["begin_qpc"] = packet["end_qpc"] = reordered[-1]["rename_reference"]["begin_qpc"]
    require(compare(reordered, lines, slot)["port_status"] == res["port_status"], "dequeue order used as request identity")
    for field in ("key", "context", "status", "information"):
        bad = deepcopy(rows)
        packets = bad[-1]["terminal_port"]["packets"]
        packets[1][field] = packets[0][field]
        failed = compare(bad, lines, slot)
        require(failed["port_status"] != res["port_status"] and all(r["completion_packet"] is None for r in failed["requests"]),
                "crossed packet field published a completion receipt")
    for field, value in (("packets", []), ("overflow", True), ("last_remove_status", 0), ("receiver_tid", rows[0]["tid"])):
        bad = deepcopy(rows)
        bad[-1]["terminal_port"][field] = value
        require(compare(bad, lines, slot)["port_status"] != res["port_status"], "incomplete or foreign queue accepted")
    bad = deepcopy(rows)
    next(r for r in bad if r["kind"] == "submit")["terminal_association"]["returned"] = None
    require(compare(bad, lines, slot)["port_status"] != res["port_status"], "failed port association accepted")


class VerifiedReadyCollision(Exception):
    """Independent readers confirmed that this one retained wait cannot be assigned a stack."""


def trial(folder, exe, typed_reader, slot, api, denied, terminals=False, source_mode=None, objects=False, ready_stack=False, latency_adapter=None):
    cli = [sys.executable, "-I", "-B", HERE/"measure-directory-rename-trace.py"]
    shared = ["--directory", folder, "--exe", exe, "--exe-sha256", pin(exe)]
    options = ["--terminal-source", source_mode] if source_mode else []
    if objects and source_mode == "event":
        options = []  # The held-object plan defaults to the original event result.
    if ready_stack:
        options.append("--ready-stack")
    mode = "--wait-objects" if objects else "--driver-notify"
    receipt = run("capture", [*cli, "capture", *shared, mode, *options, "--notification-api", api, "--slot", str(slot), "--wait-ms", "4000"],
                  (1,) if denied else (0, 1))
    note = json.loads((folder/"session.json").read_bytes())
    validate_note(note)
    if ready_stack:
        try:
            validate_note(dict(note, ready_stack_win32=87, driver_stack_win32=0))
        except ValueError:
            pass
        else:
            raise ValueError("divergent results for one stack configuration accepted")
    schema = OBJECT_READY_SESSION if ready_stack else OBJECT_SESSION if objects else RESULT_SESSION if source_mode else DRIVER_SESSION
    require(pin(folder/"session.json") == receipt["session_sha256"] and note["schema"] == schema and
            note.get("terminal_source") == source_mode and
            note["enable_flags"] == (OBJECT_READY_FLAGS if ready_stack else DRIVER_FLAGS) and note["notification_api"] == api, "capture plan mismatch")
    cases = note["watched_directories"]
    require(len(cases) == 2 and all(d["identity"]["id_win32"] == d["identity"]["name_win32"] == 0 for d in cases) and
            cases[0]["identity"]["file_id_info_hex"] != cases[1]["identity"]["file_id_info_hex"], "directory identity missing")
    package = json.loads((folder/"rename.json").read_bytes())
    live, ctx = context(package, note["capture_sha256"], driver=True)
    require(ctx and open_aliases(note, ctx) and [s["generation"] for s in ctx["driver_submissions"]] == [1, 2] and
            all(0 < int(s["begin_qpc"]) < int(s["return_qpc"]) for s in ctx["driver_submissions"]), "native admission or clock unavailable")
    output = folder/"comparison.json"
    query = [*cli, "replay", *shared, "--session-sha256", receipt["session_sha256"]]
    if terminals and not source_mode:
        query.append("--driver-terminals")
    written = run("write comparison", [*query, "--output", output], (0, 1))
    report = json.loads(output.read_bytes())
    require(ctx and live["request_generation"] == slot and written["report_sha256"] == pin(output), "wrong notification or report")
    require(run("replay comparison", [*query, "--check-report", pin(output)], (0, 1))["status"] == "matched", "pinned replay differs")
    clean = run("clean up session", [*cli, "cleanup", "--directory", folder, "--owner-sha256", receipt["owner_sha256"]])
    require(clean["query_win32"] == 4201 and not list(folder.glob(".kn-rename-*")), "owned session or files remain")
    if source_mode:
        check_results(package, report, source_mode, slot, api)
    if objects:
        from directory_wait_object_checks import check_objects
        require(written["held_wait_object_status"] == "both_dispatcher_events_observed" and
                report["schema"] == ("kn.io_rename_trace_held_ready.v1" if ready_stack else "kn.io_rename_trace_held_objects.v1"),
                "wrong retained event comparison")
        check_objects(package, report, live, slot)
    if latency_adapter and denied:
        from directory_wait_latency_checks import check_latency
        check_latency(folder, query, latency_adapter, report, ctx, slot, True, run, pin)
    if denied:
        require(note["start_win32"] == 5 and report["run_evidence"] is None and not list(folder.glob("*.etl")), "denied capture has kernel evidence")
        if terminals:
            require(report["driver_terminals"] is None and written.get("driver_terminal_status") is None and
                    report.get("dispatch_result_pairs") is None, "denied ETW terminal evidence")
        if objects:
            require(report["kernel_dispatcher_object"] is None and report["kernel_signaling_thread"] is None, "denied scheduler link")
            run("replay denied capture", [*query, "--check-report", pin(output)], (1,))
        if ready_stack:
            require(note["ready_stack_win32"] is note["driver_stack_win32"] is None and report["event_ready_stack"] is None and
                    report["wait_stack"] is None and written["event_ready_stack_observed"] is False, "denied trace supplied a stack")
        print(api, "slot", slot, "StartTrace Win32 5, retained notification bytes", ctx["returned"], flush=True)
        return True
    counters = note["cleanup"] or {}
    print(api, "slot", slot, "start", note["start_win32"], "run", report["run_relation"], "buffers", counters.get("buffers_written"),
          "events lost", counters.get("events_lost"), "file buffers lost", counters.get("file_buffers_lost"), flush=True)
    require(receipt["status"] == "captured" and report["run_relation"] == "same_run" and counters["final_query_win32"] == 4201 and
            counters["stop_win32"] == counters["events_lost"] == counters["file_buffers_lost"] == 0,
            "same-run loss-free capture unavailable")
    source = folder/("scheduler-"+note["session_id"]+".etl")
    marks = report["run_evidence"]
    selector = "--notify-driver-terminals" if terminals else "--notify-driver-records"
    page = run("decode driver records", [typed_reader, source, selector, str(ctx["issuer"]["tid"]),
                marks["open_record"]["raw_timestamp"], marks["close_record"]["raw_timestamp"]])
    schema = "kn.traceevent_directory_driver_terminals.v1" if terminals else "kn.traceevent_directory_driver.v2"
    require(page["schema"] == schema, "unexpected independent records")
    rows = page["rows"]
    wanted = 2 if api == "basic" else 3
    calls = [r for r in rows if r["op"] == 34 and r["minor"] == wanted]
    driver = report["driver_notifications"]
    native = (driver or {}).get("driver_page") or {}
    data = native.get("driver_records", [])
    typed_ctx = page["contexts"]
    windows = [(int(s["begin_qpc"]), int(s["return_qpc"])) for s in ctx["driver_submissions"]]
    print("typed 34/35/37/52/53", page["counts"], "interval basic/extended", page["notifications"], "header/file/zero packet",
          page["issuerCalls"], page["objectCalls"], page["zeroPackets"], "groups", len({r["group"] for r in calls}),
          "opcodes", dict(Counter(r["op"] for r in rows)), "versions/sizes", sorted({(r["version"], r["bytes"]) for r in calls}), flush=True)
    print("stack setup", note["driver_stack_win32"], "typed inline stacks", [c["Stacks"] for c in typed_ctx],
          "issuer stack", sum((c["Pid"], c["Tid"]) == (ctx["issuer"]["pid"], ctx["issuer"]["tid"]) for c in typed_ctx),
          "issuer CPU bracket", sum(c["In"] == c["Out"] == ctx["issuer"]["tid"] for c in typed_ctx),
          "calls in native windows", [sum(a <= int(r["tick"]) <= b for r in calls) for a, b in windows], flush=True)
    print("native source", native.get("source_status"), "unplaced", native.get("unplaced_driver_records"), "limit", native.get("driver_limit"),
          "driver rows", dict(Counter(r["event"]["opcode"] for r in data)), "binding", (driver or {}).get("status"),
          "opens/calls/returns", [(len(w["open_records"]), len(w["calls"]), bool(w["returned_completion"])) for w in (driver or {}).get("watched_requests", [])],
          "output bytes", ctx["returned"], flush=True)
    if driver:
        print("direct caller records per packet", [sum(c["issuer_context"] != "between_issuer_switches" for c in w["calls"])
              for w in driver["watched_requests"]], "completion entry within outcome for all marker offsets",
              [(w["returned_completion"] or {}).get("entry_in_native_outcome_for_all_marker_offsets") for w in driver["watched_requests"]], flush=True)
        if source_mode:
            print("paired dispatch return clock order", [w.get("dispatch_return_order") for w in driver["watched_requests"]], flush=True)
    if terminals:
        final = report["driver_terminals"] or {}
        print("file-end totals classic/manifest", page["endCounts"], "same packet records", dict(Counter(r["provider"] for r in page["fileEnds"])),
              "native counts", native.get("file_end_counts"), "unplaced", native.get("unplaced_file_ends"), "terminal result", final.get("status"), flush=True)
        for req in final.get("requests", []):
            print("request", req["generation"], req["status"], "matching/inside/lifetime",
                  [(name, p["matching_records"], len(p["within_completion"]), len(p["matched_manifest_history"]))
                   for name, p in req["providers"].items()], flush=True)
    for group in sorted({r["group"] for r in calls}):
        members = [r for r in rows if r["group"] == group]
        match_order = list(dict.fromkeys(r["match"] for r in members))
        print("packet", group, "driver opcode/match index", [(r["op"], match_order.index(r["match"])) for r in members][:24],
              "adjacent tied timestamps", [i for i in range(1,len(members)) if members[i]["tick"] == members[i-1]["tick"]], flush=True)
    if not native or native["source_status"] != "read" or native["driver_event_counts"] != page["counts"]:
        return False
    # Independent readers visit the same buffer payloads in order. Relative packet IDs are local to each reader.
    if len(data) != len(rows):
        return False
    groups = {}
    identities = {}
    for source_row, typed in zip(data, rows):
        event = source_row["event"]
        key = source_row["dispatch_group_record"]
        other = groups.setdefault(key, typed["group"])
        if identities.setdefault(source_row["packet_identity_record"], typed["identity"]) != typed["identity"]:
            return False
        if ((event["opcode"], event["raw_timestamp"], event["payload_sha256"], event["version"], event["pointer_bytes"], event["payload_bytes"],
             source_row["cpu"], source_row["driver_match_id"], source_row["major"], source_row["minor"], other) !=
                (typed["op"], typed["tick"], typed["digest"], typed["version"], typed["width"], typed["bytes"], typed["cpu"], typed["match"],
                 None if typed["major"] == -1 else typed["major"], None if typed["minor"] == -1 else typed["minor"], typed["group"])):
            return False
    if len(set(groups.values())) != len(groups) or len(set(identities.values())) != len(identities) or len(calls) < 2:
        return False
    if terminals:
        if native["file_end_counts"] != page["endCounts"] or len(native["matching_file_ends"]) != len(page["fileEnds"]):
            return False
        for row, peer in zip(native["matching_file_ends"], page["fileEnds"], strict=True):
            event = row["event"]
            if ((row["provider"], identities[row["packet_identity_record"]], event["raw_timestamp"], event["payload_sha256"], event["version"],
                 event["pointer_bytes"], event["payload_bytes"], event["ntstatus"], row["bounded_information"]) !=
                    (peer["provider"], peer["identity"], peer["tick"], peer["digest"], peer["version"], peer["width"], peer["bytes"],
                     peer["status"], peer["information"])):
                return False
    contexts = {(r["tick"], r["Cpu"], r["Digest"]): r for r in typed_ctx}
    for row in data:
        c = row["dispatch_context"]
        if not c:
            continue
        event = row["event"]
        t = contexts.get((event["raw_timestamp"], row["cpu"], event["payload_sha256"]))
        if not t or not c["verified"] or t["Stacks"] != c["matching_stacks"]:
            return False
        if t["Stacks"] and (not c["stack"] or (t["Stack"], t["Pid"], t["Tid"], t["Frames"]) !=
                            (c["stack"]["payload_sha256"], c["stack_pid"], c["stack_tid"], c["frame_count"])):
            return False
        left, right = c["previous_switch"], c["next_switch"]
        if ((int(left["raw_timestamp"]), left["incoming_tid"]) if left else (0, 0)) != (t["Before"], t["In"]):
            return False
        if ((int(right["raw_timestamp"]), right["outgoing_tid"]) if right else (0, 0)) != (t["After"], t["Out"]):
            return False
    expected = "kernel_wait_and_retained_event_observed" if objects else "kernel_wait_and_driver_dispatch_observed"
    collision = False
    if ready_stack:
        status = (report.get("wait_stack") or {}).get("status")
        collision = status == "trigger_time_ambiguous" and written["relation"] == "kernel_wait_and_retained_event_observed"
        expected = "retained_event_and_ready_stack_observed"
        print("joint wake", status, "retained selection", bool(report.get("kernel_dispatcher_object")),
              "driver status", driver["status"], "ready stack linked", written["event_ready_stack_observed"], flush=True)
    if (driver["status"] not in OBSERVED_DRIVER_PACKETS or (written["relation"] != expected and not collision) or
            not all(any(c["issuer_context"] != "between_issuer_switches" for c in w["calls"]) and
                    w["returned_completion"] and w["returned_completion"]["routine_records"] for w in driver["watched_requests"])):
        return False
    # Replay must withdraw both generations for a crossed clock, a different issuer, an incomplete source or a competing packet.
    index = dict(records=[r for w in driver["watched_requests"] for r in w["open_records"]])
    def accepted(context, page):
        return compare_page(note, context, marks, index, page)["status"] in (*OBSERVED_DRIVER_PACKETS, "both_submissions_in_issuer_slices")
    require(accepted(ctx, native), "standalone driver replay disagrees")
    other = deepcopy(ctx)
    other["driver_submissions"][1]["begin_qpc"] = other["driver_submissions"][0]["begin_qpc"]
    require(not accepted(other, native), "overlapping submissions accepted")
    other = deepcopy(ctx)
    other["issuer"]["tid"] += 1
    require(not accepted(other, native), "foreign thread accepted")
    other = deepcopy(native)
    other["unplaced_driver_records"] += 1
    require(not accepted(ctx, other), "incomplete driver records accepted")
    competing = deepcopy(next(r for r in data if r["minor"] == wanted))
    competing["dispatch_group_record"] = 0
    require(not accepted(ctx, dict(native, driver_records=[*data, competing])), "competing packet accepted")
    reused = deepcopy(native)
    for row in reused["driver_records"]:
        row["packet_identity_record"] = 1
    require(not accepted(ctx, reused), "same packet assigned to two pending requests")
    altered = deepcopy(native)
    altered["end_marker"]["payload_sha256"] = "0"*64
    require(not accepted(ctx, altered), "different closing marker accepted")
    altered = deepcopy(native)
    call = next(r for r in altered["driver_records"] if r["minor"] == wanted)
    call["cpu"] += 1
    require(not accepted(ctx, altered), "foreign CPU accepted")
    missing = next(r for r in data if r["event"]["opcode"] == 35)
    require(not accepted(ctx, dict(native, driver_records=[r for r in data if r is not missing])), "missing return accepted")
    if source_mode:
        final = report["driver_terminals"]
        require(native["file_end_counts"] == page["endCounts"] and all(n > 0 for n in page["endCounts"]) and
                not any(native["unplaced_file_ends"]) and not native["file_end_limit"], "unqualified file provider comparison")
        if not page["fileEnds"]:
            require(final["status"] == "file_terminals_partial" and
                    all(p["terminal"] is None for req in final["requests"] for p in req["providers"].values()),
                    "file terminal asserted without an original record")
        pairs = report["dispatch_result_pairs"]
        require(pairs and [r["generation"] for r in pairs] == [1, 2] and pairs[0]["dispatch_record"] != pairs[1]["dispatch_record"],
                "completed driver submissions differ from native result generations")
        if objects:
            from directory_wait_object_checks import check_link
            check_link(ctx, report, slot)
        if latency_adapter:
            from directory_wait_latency_checks import check_latency
            check_latency(folder, query, latency_adapter, report, ctx, slot, False, run, pin)
        if ready_stack:
            from directory_wait_object_checks import check_event_stack, check_ready_cpu, check_unlinked_collision
            stack_test = runpy.run_path(str(HERE/"test-live-directory-rename-trace.py"))
            stack_test["check_wait_stack"](exe, typed_reader, source, note, ctx, report, require_manifest=False, directory_census=True)
            if collision:
                check_unlinked_collision(report)
                require(written["event_ready_stack_observed"] is False, "ambiguous replay receipt credited the stack")
                run("replay clock collision", [*query, "--check-report", pin(output)], (1,))
                raise VerifiedReadyCollision()
            check_event_stack(ctx, report, slot)
            check_ready_cpu(stack_test["run"]([typed_reader, source]), report)
        run("replay verified comparison", [*query, "--check-report", pin(output)])
        return True
    return not terminals or report["driver_terminals"]["status"] == "both_file_terminals_observed"


def measure_cell(base, api, slot, exe, typed, denied, **options):
    name = api+"-"+str(slot)
    for attempt in range(1, 4):
        folder = base/(name if attempt == 1 else name+"-attempt-"+str(attempt))
        print("collecting", base.name, api, "slot", slot, "attempt", attempt, flush=True)
        try:
            require(trial(folder, exe, typed, slot, api, denied, **options), "driver dispatch or requested terminal evidence unavailable for "+name)
        except VerifiedReadyCollision:
            print(base.name, api, "slot", slot, "attempt", attempt, "verified same-QPC collision, attribution withheld", flush=True)
            continue
        return folder
    raise ValueError("three independently verified same-QPC collisions for "+base.name+" "+name)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--exe", type=Path, required=True)
    p.add_argument("--typed", type=Path, required=True)
    p.add_argument("--expect-denied", action="store_true")
    modes = p.add_mutually_exclusive_group()
    modes.add_argument("--check-terminals", action="store_true")
    modes.add_argument("--check-results", action="store_true")
    modes.add_argument("--check-wait-objects", action="store_true")
    modes.add_argument("--check-event-stacks", action="store_true")
    p.add_argument("--latency-adapter", type=Path, help="verify measured wait times with the packaged TraceProcessor CPU reader")
    args = p.parse_args()
    if args.latency_adapter and not (args.check_wait_objects or args.check_event_stacks):
        p.error("--latency-adapter requires a retained-event test")
    adapter = None
    if args.latency_adapter:
        from directory_wait_latency_checks import check_adapter_path, check_call_bounds
        check_call_bounds()
        package = args.latency_adapter.resolve(strict=True)
        adapter = (package, pin(package))
        check_adapter_path(adapter)
    if args.check_event_stacks:
        from directory_wait_object_checks import check_stack_setup
        check_stack_setup()
    exe, typed = (x.resolve(strict=True) for x in (args.exe, args.typed))
    with tempfile.TemporaryDirectory() as tmp:
        if args.check_event_stacks:
            check_failure_diagnostic(Path(tmp)/"invalid-pin", exe)
        objects = args.check_wait_objects or args.check_event_stacks
        results_mode = args.check_results or objects
        symbol_cache = None
        for source in (("event", "port") if results_mode else (None,)):
            base = Path(tmp)/(source or "driver")
            base.mkdir()
            completed = {(api, slot): measure_cell(base, api, slot, exe, typed, args.expect_denied,
                         terminals=args.check_terminals or results_mode, source_mode=source, objects=objects,
                         ready_stack=args.check_event_stacks, latency_adapter=adapter)
                         for api in ("extended", "basic") for slot in (1, 2)}
            if not args.expect_denied:
                cross = runpy.run_path(str(HERE/"test-live-directory-rename-trace.py"))["cross_run"]
                cross(base, [(completed["extended", slot], None) for slot in (1, 2)], exe, latency_adapter=adapter)
                print("Foreign capture and wrong ETL digest controls passed.", flush=True)
                if args.check_event_stacks:
                    from io_rename_stack_test import validate
                    raw_run = runpy.run_path(str(HERE/"test-live-directory-rename-trace.py"))["run"]
                    for api in ("basic", "extended"):
                        folders = [completed[api, slot] for slot in (1, 2)]
                        trials = [(f, json.loads((f/"comparison.json").read_bytes())) for f in folders]
                        work = base/(api+"-functions")
                        work.mkdir()
                        validate(work, trials, exe, typed, symbol_cache, raw_run, require, latency_adapter=adapter)
                        symbol_cache = symbol_cache or work/"symbols"


if __name__ == "__main__":
    if not outputs_safe(sys.argv[1:]):
        raise SystemExit(2)
    try:
        main()
    except (ValueError, OSError, KeyError, subprocess.TimeoutExpired) as exc:
        print("Directory driver comparison failed:", str(exc) if type(exc) is ValueError else type(exc).__name__, file=sys.stderr)
        raise SystemExit(1)
