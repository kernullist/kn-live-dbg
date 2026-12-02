"""Check driver I/O events for an owned NTFS notification in both directory slots."""
from collections import Counter
from copy import deepcopy
import argparse
import hashlib
import json
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from io_rename_trace_evidence import DRIVER_FLAGS, DRIVER_SESSION, OBSERVED_DRIVER_PACKETS, context, validate_note
from io_rename_driver import compare_page, open_aliases
from saved_etl_comparison import outputs_safe


def require(condition, message):
    if not condition:
        raise ValueError(message)


def pin(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def run(arguments, codes=(0,)):
    child = subprocess.run(arguments, capture_output=True, timeout=220)
    require(child.returncode in codes, "unexpected child exit "+str(child.returncode))
    return json.loads(child.stdout)


def trial(base, exe, typed, slot, api, denied, terminals=False):
    folder = base/(api+"-"+str(slot))
    cli = [sys.executable, "-I", "-B", HERE/"measure-directory-rename-trace.py"]
    shared = ["--directory", folder, "--exe", exe, "--exe-sha256", pin(exe)]
    receipt = run([*cli, "capture", *shared, "--driver-notify", "--notification-api", api, "--slot", str(slot), "--wait-ms", "4000"],
                  (1,) if denied else (0, 1))
    note = json.loads((folder/"session.json").read_bytes())
    validate_note(note)
    require(pin(folder/"session.json") == receipt["session_sha256"] and note["schema"] == DRIVER_SESSION and
            note["enable_flags"] == DRIVER_FLAGS and note["notification_api"] == api, "capture plan mismatch")
    cases = note["watched_directories"]
    require(len(cases) == 2 and all(d["identity"]["id_win32"] == d["identity"]["name_win32"] == 0 for d in cases) and
            cases[0]["identity"]["file_id_info_hex"] != cases[1]["identity"]["file_id_info_hex"], "directory identity missing")
    live, ctx = context(json.loads((folder/"rename.json").read_bytes()), note["capture_sha256"], driver=True)
    require(ctx and open_aliases(note, ctx) and [s["generation"] for s in ctx["driver_submissions"]] == [1, 2] and
            all(0 < int(s["begin_qpc"]) < int(s["return_qpc"]) for s in ctx["driver_submissions"]), "native admission or clock unavailable")
    output = folder/"comparison.json"
    query = [*cli, "replay", *shared, "--session-sha256", receipt["session_sha256"]]
    if terminals:
        query.append("--driver-terminals")
    written = run([*query, "--output", output], (0, 1))
    report = json.loads(output.read_bytes())
    require(ctx and live["request_generation"] == slot and written["report_sha256"] == pin(output), "wrong notification or report")
    require(run([*query, "--check-report", pin(output)], (0, 1))["status"] == "matched", "pinned replay differs")
    clean = run([*cli, "cleanup", "--directory", folder, "--owner-sha256", receipt["owner_sha256"]])
    require(clean["query_win32"] == 4201 and not list(folder.glob(".kn-rename-*")), "owned session or files remain")
    if denied:
        require(note["start_win32"] == 5 and report["run_evidence"] is None and not list(folder.glob("*.etl")), "denied capture has kernel evidence")
        if terminals:
            require(report["driver_terminals"] is None and written["driver_terminal_status"] is None, "denied terminal evidence")
        print(api, "slot", slot, "StartTrace Win32 5, retained notification bytes", ctx["returned"], flush=True)
        return True
    counters = note["cleanup"] or {}
    print(api, "slot", slot, "start", note["start_win32"], "run", report["run_relation"], "buffers", counters.get("buffers_written"),
          "events lost", counters.get("events_lost"), "file buffers lost", counters.get("file_buffers_lost"), flush=True)
    require(receipt["status"] == "captured" and report["run_relation"] == "same_run" and counters["final_query_win32"] == 4201,
            "same-run loss-free capture unavailable")
    source = folder/("scheduler-"+note["session_id"]+".etl")
    marks = report["run_evidence"]
    selector = "--notify-driver-terminals" if terminals else "--notify-driver-records"
    page = run([typed, source, selector, str(ctx["issuer"]["tid"]),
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
        print("packet", group, "driver opcode/match index", [(r["op"], match_order.index(r["match"])) for r in members][:24], flush=True)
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
    if (driver["status"] not in OBSERVED_DRIVER_PACKETS or written["relation"] != "kernel_wait_and_driver_dispatch_observed" or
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
    return not terminals or report["driver_terminals"]["status"] == "both_file_terminals_observed"


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--exe", type=Path, required=True)
    p.add_argument("--typed", type=Path, required=True)
    p.add_argument("--expect-denied", action="store_true")
    p.add_argument("--check-terminals", action="store_true")
    args = p.parse_args()
    exe, typed = (x.resolve(strict=True) for x in (args.exe, args.typed))
    with tempfile.TemporaryDirectory() as tmp:
        results = [trial(Path(tmp), exe, typed, slot, api, args.expect_denied, args.check_terminals) for api in ("extended", "basic") for slot in (1, 2)]
        require(all(results), "driver dispatch unavailable for one or more watched directories")
        if not args.expect_denied:
            cross = runpy.run_path(str(HERE/"test-live-directory-rename-trace.py"))["cross_run"]
            cross(Path(tmp), [(Path(tmp)/("extended-"+str(slot)), None) for slot in (1, 2)], exe)
            print("Foreign capture and wrong ETL digest controls passed.", flush=True)


if __name__ == "__main__":
    if not outputs_safe(sys.argv[1:]):
        raise SystemExit(2)
    try:
        main()
    except (ValueError, OSError, KeyError, subprocess.TimeoutExpired) as exc:
        print("Directory driver comparison failed:", str(exc) if type(exc) is ValueError else type(exc).__name__, file=sys.stderr)
        raise SystemExit(1)
