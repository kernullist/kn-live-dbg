"""Check a real rename trace against an independent typed Windows ETW consumer."""
import argparse
import copy
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from owned_module_benchmark import encoded, sha
from io_rename_trace_evidence import (STACK_SESSION, anchor, basic_submissions, closing_leaf, context, kernel_wait,
                                     manifest_packets, packet_match, source_names, stack_at_wait)
from saved_etl_comparison import outputs_safe


class Failure(Exception):
    pass


def require(condition, message):
    if not condition:
        raise Failure(message)


def run(arguments, codes=(0,)):
    p = subprocess.run(arguments, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=220)
    if "--directory-ready-names" in arguments and p.returncode not in codes:
        label = p.stderr.strip()
        known = {b"build_marker_limit", b"multiple_inline_stacks", b"image_record_limit", b"ready_trigger",
                 b"image_lifetime_count", b"image_lifetime_bounds", b"image_build_marker", b"image_range_overlap",
                 b"InvalidDataException", b"FileNotFoundException"}
        raise Failure("independent directory stack reader: "+(label.decode("ascii") if label in known else "reader error"))
    require(p.returncode in codes, "unexpected child exit " + str(p.returncode))
    return p.stdout


def pin(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def check_held_names(note):
    leaf = closing_leaf(note)
    names = source_names(note["close_marker"]["names"])
    require(names and all(name.rpartition("\\")[2] == leaf for name, _ in names.values()), "unbound last file open")
    altered = copy.deepcopy(note)
    altered["directory_names"]["nt"] = {"win32": 3, "utf16le": None}
    require(closing_leaf(altered) != leaf, "changed directory alias accepted")
    altered = copy.deepcopy(note)
    altered["open_marker"]["after_qpc"] = str(int(altered["open_marker"]["after_qpc"])+1)
    require(closing_leaf(altered) != leaf, "changed first open timing accepted")
    if note["schema"] == STACK_SESSION:
        for key in ("ready_stack_win32", "file_provider_win32", "enable_flags"):
            require(closing_leaf(dict(note, **{key: 1})) != leaf, "changed stack plan accepted")
        require(closing_leaf(dict(note, schema="kn.io_rename_trace_session.v1")) != leaf, "legacy marker accepted")


def check_source_controls(note, ctx, index, report):
    binding = report["run_evidence"]
    ordinal = binding["close_record"]["record_ordinal"]
    row, = [r for r in index["records"] if r["event"]["record_ordinal"] == ordinal]
    remaining = [r for r in index["records"] if r is not row]
    for rows in (remaining, [*remaining, row, row]):
        reason, evidence = anchor(note, ctx, dict(index, records=rows))
        require(reason == "file_marker_missing_or_ambiguous" and evidence is None, "non-unique marker accepted")
    altered = copy.deepcopy(note)
    altered["close_marker"]["before_qpc"] = altered["close_marker"]["after_qpc"] = str(int(row["event"]["raw_timestamp"])+1)
    require(anchor(altered, ctx, index) == ("file_marker_clock_conflict", None), "disjoint marker clock accepted")
    span = report["kernel_wait"]["span"]
    for spans in ([], [span, span]):
        view = dict(gaps=[], qpc_hz=ctx["actor"]["qpc_frequency"], spans=spans)
        require(kernel_wait(binding, ctx, view)["span"] is None, "non-unique scheduler transition accepted")


def check_submission_boundaries():
    def row(ordinal, tick, tid=11, logger=7):
        return dict(record_ordinal=ordinal, raw_timestamp=str(tick), issuing_tid=tid, logger_id=logger)

    note = dict(file_provider_win32=0)
    ctx = dict(issuer=dict(tid=11), wait_begin=61, submissions=[
        dict(generation=1, begin_qpc="20", return_qpc="30"), dict(generation=2, begin_qpc="40", return_qpc="50")])
    binding = dict(open_record=row(3, 10), close_record=row(17, 70), clock_offset_bounds=[-2, 2])
    events = [row(6, 25), row(12, 45), row(8, 27, tid=12), row(15, 46, logger=8), row(2, 25), row(18, 45)]
    index = dict(source_status="read", manifest_matches=len(events), manifest_unplaced=0,
                 records=[dict(event=dict(r, opcode=77)) for r in events], manifest_records=[dict(r, id=25) for r in events])
    def compare():
        return basic_submissions(note, ctx, binding, index)["calls"]
    for label in ("classic", "manifest"):
        calls = compare()
        require([r[label+"_record"]["record_ordinal"] for r in calls] == [6, 12] and
                all(r[label+"_unique_for_all_marker_offsets"] is True for r in calls), "qualified submissions missing")
    index["records"].extend([dict(event=dict(row(5, 19), opcode=77)), dict(event=dict(row(14, 45), opcode=77))])
    index["manifest_records"][1]["raw_timestamp"] = "40"
    first, second = compare()
    require(first["classic_matches"] == 1 and first["classic_unique_for_all_marker_offsets"] is False and
            second["classic_matches"] == 2 and second["classic_record"] is None and
            second["manifest_unique_for_all_marker_offsets"] is False, "clock boundary or competing record accepted")
    index["records"].clear()
    note["file_provider_win32"] = 5
    require(all(r["classic_matches"] == 0 and r["manifest_matches"] is None for r in compare()), "provider failure counted as zero")
    note["file_provider_win32"] = 0
    index["manifest_unplaced"] = 1
    require(all(r["manifest_matches"] is None for r in compare()), "incomplete manifest counted as covered")
    index["source_status"] = "partial"
    require(all(r["classic_matches"] is None for r in compare()), "incomplete index counted as covered")


def check_output_controls(cli, folder, query, output, receipt):
    note = folder/"session.json"
    saved = pin(note)
    # Append mode leaves the input intact before the child can check the hard link.
    alias = folder/"redirect-test"
    os.link(note, alias)
    try:
        with alias.open("ab") as stream:
            p = subprocess.run([*cli, "replay", "--directory", folder, "--help"], stdout=stream, stderr=stream, timeout=30)
        require(p.returncode == 2 and pin(note) == saved, "help wrote into a retained source")
    finally:
        alias.unlink()
    run([*query, "--output", output], (2,))
    require(pin(output) == receipt["report_sha256"], "existing report changed")
    mismatch = json.loads(run([*query, "--check-report", "0"*64], (1,)))
    require(mismatch["status"] == "mismatch", "wrong replay digest accepted")


def check_terminal_assignment():
    name, second = (p.encode("utf-16-le").hex() for p in ("\\first", "\\second"))
    note = dict(directory_names={k:dict(win32=0, utf16le=name) for k in ("dos", "nt", "volume_relative")})
    binding = dict(open_record=dict(record_ordinal=1, logger_id=8), close_record=dict(record_ordinal=90))
    outcomes = [dict(generation=1, kind="result", ok=True, error=None, returned=168),
                dict(generation=2, kind="cancel", ok=True, error=None, returned=None),
                dict(generation=2, kind="result", ok=False, error=995, returned=None)]
    ctx = dict(actor=dict(parent_final=dict(final_name_utf16le=name)), issuer=dict(tid=13), selected_generation=1,
               wait_begin=30, rename_begin=40, wait_return=60, returned=168, submissions=[], outcomes=outcomes)
    pairs, calls = [], []
    for g, path, status in ((1, name, 0), (2, second, 0xc0000120)):
        start = dict(record_ordinal=g+2, payload_sha256=str(g)*64, logger_id=8, raw_timestamp=str(g+20), issuing_tid=13)
        end = dict(record_ordinal=g+60, raw_timestamp=str(g+43), ntstatus=status)
        page = dict(source_status="read", directory_request_kind="directory_notification", file_start=start,
                    open_path_status="observed", lifetime_status="bracketed", open_path_utf16le=path,
                    io_completion=dict(candidate_end=end), request_completion_observed=True, create_record=2, cleanup_record=70,
                    close_record=72, issuer_dispatch=None, completion_extra_info="168")
        pairs.append((start, page))
        calls.append(dict(generation=g, classic_record=start, classic_unique_for_all_marker_offsets=False))
    def get():
        return packet_match(note, ctx, binding, pairs, dict(calls=calls))[1]
    require(get()["generation_basis"] == "held_path_and_distinct_outcomes", "two distinct outcomes could not identify the request")
    outcomes[2]["error"] = 5
    require(get() is None, "different application failure accepted as cancellation")
    outcomes[2]["error"] = 995
    pairs[1][1]["io_completion"]["candidate_end"]["ntstatus"] = 0
    require(get() is None, "two successes accepted as opposite outcomes")
    pairs[1][1]["io_completion"]["candidate_end"]["ntstatus"] = 0xc0000120
    pairs[1][1]["open_path_utf16le"] = name
    require(get() is None, "duplicate watched directory accepted")
    pairs[1][1]["open_path_utf16le"] = second
    for call, (classic, page) in zip(calls, pairs):
        original = dict(classic, record_ordinal=classic["record_ordinal"]+3)
        call["manifest_record"] = original
        page.update(boundary_status="candidate_interval", open_completion=dict(packet_status="completed"),
                    manifest_directory_packet=dict(same_request_fields=True, selected_record=original["record_ordinal"], issue=original,
                        completion_extra="168", history=dict(start_record=original["record_ordinal"], packet_status="completed",
                                                            candidate_end=page["io_completion"]["candidate_end"])))
        page["io_completion"]["candidate_end"]["logger_id"] = 8
    def matched():
        return manifest_packets(note, ctx, binding, pairs, dict(calls=calls))["status"] == "completed_directory_notification"
    require(matched(), "independent manifest pair rejected")
    first = pairs[0][1]["manifest_directory_packet"]
    first["same_request_fields"] = False
    require(not matched(), "manifest from a different IRP accepted")
    first["same_request_fields"] = True
    first["history"]["packet_status"] = "packet_conflict"
    require(not matched(), "intervening manifest use ignored")
    first["history"]["packet_status"] = "completed"
    calls[0]["manifest_record"] = dict(first["issue"], payload_sha256="0"*64)
    require(not matched(), "different manifest issue payload accepted")


def check_completion_order():
    span = dict(switch_out=10, ready=20, switch_in=30, logger=2, qpc=["101", "199"], dispatch_qpc="300")
    def edge(key, tick):
        return dict(record_ordinal=span[key], raw_timestamp=str(tick), logger_id=2, payload_tid=7)
    ready = edge("ready", 200)
    page = dict(status="read", selected_ready=ready, requested_ready_record=20, relationship={},
                target_dispatch=dict(relation="waiting_ready_switch_in", switch_out=edge("switch_out", 100), switch_in=edge("switch_in", 300)),
                ready_stack=dict(trigger_record=20, stack_relation="no_matching_inline_stack"))
    for ordinal, tick, order, delta in ((18, 190, "completion_before_ready", "10"), (21, 203, "completion_after_ready", "-3"),
                                        (19, 200, "same_qpc", "0"), (22, 195, "order_conflict", "5")):
        end = dict(record_ordinal=ordinal, logger_id=2, raw_timestamp=str(tick), payload_sha256="ab"*32)
        packets = dict(status="completed_directory_notification", selected_generation=2, requests=[dict(generation=2, completion=end)])
        observed = stack_at_wait(page, span, dict(issuer=dict(tid=7)), packets)["manifest_completion"]
        require((observed["order"], observed["ready_minus_completion_qpc"], observed["record_ordinal"]) == (order, delta, ordinal),
                "manifest completion ordering or signed distance changed")


def check_typed(typed, etl, note, ctx, index, report):
    raw = run([typed, etl, "--rename-threads", str(ctx["issuer"]["tid"]), str(note["actor_tid"])])
    rows = [json.loads(line) for line in raw.splitlines()]
    native = {(r["event"]["opcode"], int(r["event"]["raw_timestamp"]), r["event"]["issuing_tid"],
               r["event"]["payload_sha256"], r["open_path_sha256"]) for r in index["records"]}
    decoded = {(r["op"], r["tick"], r["tid"], r["digest"], r["name"]) for r in rows if r["op"] in (64, 77)}
    print("native file records", len(native), "typed file records", len(decoded),
          "shared records", len(native & decoded), flush=True)
    require(native == decoded and len(native) == len(index["records"]), "independent directory record disagreement")
    census, = [r for r in rows if r["op"] == -2]
    require((census["classicNotifications"], census["manifestNotifications"]) ==
            (index["classic_notifications"], index["manifest_notifications"]), "independent notification census disagreement")
    manifest = {(r["id"], int(r["raw_timestamp"]), r["issuing_tid"], r["info_class"], r["payload_sha256"], r["file_path_sha256"])
                for r in index["manifest_records"]}
    independent = {(r["id"], r["tick"], r["tid"], r["info"], r["digest"], r["name"]) for r in rows if r["op"] == -1}
    print("manifest selected", len(manifest), "independent", len(independent), "shared", len(manifest & independent),
          "global notifications classic", index["classic_notifications"], "manifest", index["manifest_notifications"], flush=True)
    require(manifest == independent and len(manifest) == len(index["manifest_records"]), "independent manifest records disagreement")
    wake = report["kernel_wait"] or {}
    span = wake.get("span")
    if span:
        out, ready = int(span["qpc"][0])-1, int(span["qpc"][1])+1
        tid = ctx["issuer"]["tid"]
        require(sum(r["op"] == 36 and r["tick"] == out and r["oldTid"] == tid and r["state"] == 5 for r in rows) == 1,
                "independent switch-out mismatch")
        require(sum(r["op"] == 50 and r["tick"] == ready and r["tid"] == tid for r in rows) == 1,
                "independent ready mismatch")
        require(sum(r["op"] == 36 and r["tick"] == int(span["dispatch_qpc"]) and r["newTid"] == tid for r in rows) == 1,
                "independent dispatch mismatch")
    return len(decoded)


def check_wait_stack(exe, typed, etl, note, ctx, report, *, require_manifest=True, directory_census=False):
    evidence = report["wait_stack"] or {}
    stack = evidence.get("stack") or {}
    rows = stack.get("stack_records", [])
    print("ReadyThread stack Win32", note["ready_stack_win32"], "relation", evidence.get("status"),
          "inline records", stack.get("inline_records"), "same-QPC triggers", stack.get("same_tick_trigger_records"),
          "candidate frame counts", [r["frame_count"] for r in rows], flush=True)
    collision = directory_census and evidence.get("status") == "trigger_time_ambiguous"
    require(note["ready_stack_win32"] == 0 and (collision or evidence.get("status") in ("matched_inline_stack", "multiple_inline_stacks")),
            "no qualified stack or candidate records at the selected wait")
    ready = evidence["ready"]
    selector = "--directory-ready-stack-records" if directory_census else "--ready-stack-records"
    independent = json.loads(run([typed, etl, selector, ready["raw_timestamp"], str(ctx["issuer"]["tid"])]))
    if directory_census:
        from directory_wait_object_checks import check_tick_census
        counts = check_tick_census(stack, independent)
        print("same-QPC records, ReadyThread/driver call/other", *counts, flush=True)
    expected = [dict(qpc=r["raw_timestamp"], cpu=r["cpu"], width=r["pointer_bytes"], pid=r["stack_pid"], tid=r["stack_tid"],
                     frames=r["frame_count"], stack_payload_bytes=r["stack_payload_bytes"], stack_payload_sha256=r["stack_payload_sha256"])
                for r in rows]
    issues = (None, "stack_cpu_disagrees", "stack_context_disagrees", "stack_precedes_trigger") if collision else (None,)
    require(independent["cpu"] == ready["cpu"] and independent["records"] == expected and
            len(rows) == stack["matching_stack_records"] and all(r["frame_count"] and r["stack_issue"] in issues for r in rows),
            "independent StackWalk records differ")
    span = report["kernel_wait"]["span"]
    raw = run([exe, "--etl-switches", etl, "--sha256", note["etl_sha256"], "--ready-stack", str(span["ready"])])
    page = json.loads(raw)
    require(page["ready_stack"] == stack and page["selected_ready"] == ready, "standalone stack evidence differs")
    packets = report.get("kernel_manifest_request") or {}
    terminal = evidence["manifest_completion"]
    if require_manifest or terminal or packets.get("status") == "completed_directory_notification":
        require(packets.get("status") == "completed_directory_notification" and terminal and terminal["generation"] == ctx["selected_generation"],
                "missing selected manifest completion")
        end, = [r["completion"] for r in packets["requests"] if r["generation"] == ctx["selected_generation"]]
        require(all(terminal[k] == end[k] for k in ("payload_sha256", "record_ordinal", "raw_timestamp")) and
                int(terminal["ready_minus_completion_qpc"]) == int(ready["raw_timestamp"])-int(end["raw_timestamp"]) and
                terminal["order"] in ("completion_before_ready", "completion_after_ready", "same_qpc"),
                "missing selected manifest completion or contradictory ordering")
    images = [f["image"] for r in rows for f in r["frames"] if f["image"]]
    leaves = [(image["leaf"] or "").lower() for image in images]
    print("independent stack payloads", len(rows), "mapped frames", len(images),
          "stack context matches rename caller", evidence["stack_context_matches_rename_caller"],
          "selected manifest end", (terminal or {}).get("order"), "ready minus end QPC", (terminal or {}).get("ready_minus_completion_qpc"), flush=True)
    print("mapped ntoskrnl frames", leaves.count("ntoskrnl.exe"), "ntfs frames", leaves.count("ntfs.sys"),
          "frames with paired build records", sum(image["build_relation"] == "paired_merge_build" for image in images), flush=True)
    require(stack_at_wait(dict(page, status="partial"), span, ctx, packets)["stack"] is None, "partial source accepted")
    for changed in (dict(span, logger=span["logger"]+1), dict(span, switch_in=span["switch_in"]+1),
                    dict(span, qpc=[span["qpc"][0], span["qpc"][0]])):
        require(stack_at_wait(page, changed, ctx, packets)["stack"] is None, "foreign dispatch interval accepted")


def trial(base, slot, exe, typed, denied, check_coverage, api, record_stack=False):
    folder = base/("trace-"+str(slot))
    output = base/("report-"+str(slot)+".json")
    cli = [sys.executable, "-I", "-B", HERE/"measure-directory-rename-trace.py"]
    shared = ["--directory", folder, "--exe", exe, "--exe-sha256", pin(exe)]
    stack_args = ["--ready-stack"] if record_stack else []
    receipt = json.loads(run([*cli, "capture", *shared, "--notification-api", api, "--slot", str(slot), "--wait-ms", "4000", *stack_args],
                             (1,) if denied else (0, 1)))
    note_path = folder/"session.json"
    note = json.loads(note_path.read_bytes())
    counters = note["cleanup"] or {}
    if record_stack:
        print("ReadyThread stack configuration Win32", note["ready_stack_win32"], flush=True)
    print("API", api, "slot", slot, "start Win32", note["start_win32"], "final query Win32",
          counters.get("final_query_win32"), "rename", receipt["rename_relation"], flush=True)
    print("capture status", receipt["status"], "ETL retained", note["etl_sha256"] is not None,
          "marker errors", *((note[key] or {}).get("win32") for key in ("open_marker", "close_marker")),
          "stop", counters.get("stop_win32"), "retry", counters.get("retry_stop_win32"),
          "buffers", counters.get("buffers_written"), "events lost", counters.get("events_lost"),
          "file buffers lost", counters.get("file_buffers_lost"), flush=True)
    expected = "matched_rename_names" if api == "basic" else "matched_rename"
    require(pin(note_path) == receipt["session_sha256"] and receipt["rename_relation"] == expected, "rename source incomplete")
    check_held_names(note)
    query = [*cli, "replay", *shared, "--session-sha256", receipt["session_sha256"]]
    wrote = json.loads(run([*query, "--output", output], (0, 1)))
    report = json.loads(output.read_bytes())
    schema = "kn.io_basic_rename_trace_comparison.v1" if api == "basic" else "kn.io_rename_trace_comparison.v1"
    require(report["schema"] == ("kn.io_rename_trace_ready_stack_comparison.v1" if record_stack else schema), "unexpected trace comparison schema")
    require(wrote["report_sha256"] == pin(output) and report["request_generation"] == slot, "wrong original report")
    codes = (0, 1)
    if record_stack:
        witness = report["wait_stack"] or {}
        end = witness.get("manifest_completion") or {}
        codes = (0,) if witness.get("status") == "matched_inline_stack" and end.get("order") in (
            "completion_before_ready", "completion_after_ready", "same_qpc") else (1,)
    checked = json.loads(run([*query, "--check-report", wrote["report_sha256"]], codes))
    require(checked["status"] == "matched" and report["kernel_signaling_thread"] is None and report["kernel_dispatcher_object"] is None,
            "replay or unsupported kernel identity")
    check_output_controls(cli, folder, query, output, wrote)
    cleanup = json.loads(run([*cli, "cleanup", "--directory", folder, "--owner-sha256", receipt["owner_sha256"]]))
    require(cleanup["query_win32"] == 4201 and cleanup["cleanup"] is None, "live session remains")
    require(not list(folder.glob("begin-*")) and not list(folder.glob("end-*")) and not list(folder.glob(".kn-rename-*")), "fixture residue")
    pkg = json.loads((folder/"rename.json").read_bytes())
    live, ctx = context(pkg, note["capture_sha256"])
    require(live["relation"] == expected and all((r["file_id_le"] is None) == (api == "basic") and
            (r["parent_file_id_le"] is None) == (api == "basic") for r in live["notification"]["entries"]), "notification layout mismatch")
    print("returned notification bytes", ctx["returned"], flush=True)
    if denied:
        require(note["start_win32"] == 5 and report["relation"] == "kernel_trace_unavailable" and not list(folder.glob("*.etl")),
                "unqualified denied capture")
        if record_stack:
            require(note["ready_stack_win32"] is None and report["wait_stack"] is report["wait_stack_reader"] is None,
                    "stack evidence after a denied start")
        return folder, report
    require(receipt["status"] == "captured", "kernel session or workload incomplete")
    etl = folder/("scheduler-"+note["session_id"]+".etl")
    require(pin(etl) == note["etl_sha256"] and note["cleanup"]["events_lost"] == note["cleanup"]["file_buffers_lost"] == 0,
            "trace digest or loss")
    index = json.loads(run([exe, "--etl-file-lifetime", etl, "--sha256", note["etl_sha256"], "--directory-threads",
                            str(ctx["issuer"]["tid"]), str(note["actor_tid"])], (0, 1)))
    print("slot", slot, "buffers", note["cleanup"]["buffers_written"], "index", index["source_status"],
          "unplaced", index["unplaced_records"], "issuer notifications", sum(r["event"]["opcode"] == 77 for r in index["records"]),
          "run", report["run_relation"], "wait", (report["kernel_wait"] or {}).get("status"),
          "packet", (report["kernel_request"] or {}).get("status"), flush=True)
    for key in ("open_marker", "close_marker"):
        marker = note[key]
        names = source_names(marker["names"])
        hits = [r for r in index["records"] if r["open_path_sha256"] in {d for _, d in names.values()}]
        print(key, "path matches", len(hits), "inside clock", sum(int(marker["before_qpc"]) <= int(r["event"]["raw_timestamp"]) <=
              int(marker["after_qpc"]) for r in hits), flush=True)
    for item in report["directory_readers"]:
        print("directory lifetime", item["lifetime"], "packet", item["packet"], "open", item["open_packet"],
              "boundaries", item["boundaries"], "path", item["open_path"], "unplaced", item["unplaced_packets"],
              "opaque", item["opaque_records"], flush=True)
    manifest = index["manifest_records"]
    print("file provider Win32", note["file_provider_win32"], "unplaced", index["manifest_unplaced"],
          "actor rename operations", sum(r["id"] == 19 for r in manifest), "actor rename paths", sum(r["id"] == 27 for r in manifest),
          "issuer manifest notifications", sum(r["id"] == 25 for r in manifest),
          "kernel rename", (report["kernel_rename"] or {}).get("status"), flush=True)
    print("manifest rename classes", sorted({r["info_class"] for r in manifest if r["id"] in (19, 27)}),
          "in native call", sum(ctx["rename_begin"] <= int(r["raw_timestamp"]) <= ctx["rename_end"]
                                for r in manifest if r["id"] in (19, 27)), flush=True)
    check_typed(typed, etl, note, ctx, index, report)
    require(report["run_relation"] == "same_run" and report["kernel_wait"]["status"] == "waiting_ready_dispatched", "same-run scheduler evidence")
    check_source_controls(note, ctx, index, report)
    if record_stack:
        check_wait_stack(exe, typed, etl, note, ctx, report)
    if api == "basic":
        proof = report["basic_submissions"]
        require(proof["status"] == "compared" and [r["generation"] for r in proof["calls"]] == [1, 2],
                "original submission times unavailable")
        for call in proof["calls"]:
            print("basic submission", call["generation"], "classic", call["classic_matches"], "manifest", call["manifest_matches"],
                  "unique across marker offsets", call["classic_unique_for_all_marker_offsets"],
                  call["manifest_unique_for_all_marker_offsets"], flush=True)
            require(all(call[k+"_matches"] in (0, 1) for k in ("classic", "manifest")), "ambiguous provider event in submission")
        overlapping = copy.deepcopy(ctx)
        overlapping["submissions"][1]["begin_qpc"] = proof["calls"][0]["return_qpc"]
        require(not basic_submissions(note, overlapping, report["run_evidence"], index)["calls"], "overlapping submissions accepted")
        for r, reader in zip(report["directory_notifications"][:2], report["directory_readers"]):
            page = json.loads(run([exe, "--etl-file-lifetime", etl, "--sha256", note["etl_sha256"],
                                   "--typed-directory-record", str(r["record_ordinal"])], (0, 1)))
            end = page["io_completion"]["candidate_end"] or {}
            print("directory requested bytes", (page["file_start"] or {}).get("requested_bytes"),
                  "observed end", page["request_completion_observed"], "candidate status", end.get("ntstatus"),
                  "open conflict", page["open_completion"]["first_conflict_record"] is not None,
                  "request conflict", page["io_completion"]["first_conflict_record"] is not None,
                  "file types", page["file_record_types"], flush=True)
            if end:
                independent = [json.loads(row) for row in run([typed, etl, "--file-lifetime", "77@"+r["raw_timestamp"]]).splitlines()]
                require(any(row.get("opcode") == 76 and row.get("raw_timestamp") == end["raw_timestamp"] and
                            row.get("ntstatus") == end["ntstatus"] and row.get("payload_sha256") == end["payload_sha256"]
                            for row in independent), "independent notification end differs")
            manifest_packet = reader.get("manifest_directory_packet") or {}
            mh = manifest_packet.get("history") or {}
            mi, me = manifest_packet.get("issue"), mh.get("candidate_end")
            print("manifest packet", mh.get("packet_status"), "same request fields", manifest_packet.get("same_request_fields"),
                  "candidate status", me.get("ntstatus") if me else None, flush=True)
            if mi:
                independent = json.loads(run([typed, etl, "--manifest-notification", mi["raw_timestamp"]]))
                require(independent["matches"] == 1 and independent["issue"] == mi["payload_sha256"], "independent manifest issue differs")
                if me:
                    require(independent["end"] == me["payload_sha256"] and str(independent["endTick"]) == me["raw_timestamp"] and
                            independent["status"] == me["ntstatus"], "independent manifest terminal differs")
                if mh["packet_status"] == "completed":
                    require(independent["conflicts"] == 0 and me is not None, "independent manifest history has a competing record")
        mp = report["kernel_manifest_request"]
        if mp["status"] == "completed_directory_notification":
            require(len(mp["requests"]) == 2 and mp["selected_generation"] == slot and
                    [r["completion"]["ntstatus"] for r in mp["requests"]] == ([0, 0xc0000120] if slot == 1 else [0xc0000120, 0]),
                    "wrong manifest request assignment")
            print("manifest generations", len(mp["requests"]), "selected", slot, "extra matches returned bytes",
                  mp["requests"][slot-1]["extra_matches_returned_bytes"], flush=True)
            if check_coverage and report["kernel_request"]["packet"] is None:
                require(report["relation"] == "kernel_wait_and_manifest_request_observed" and
                        report["kernel_rename"]["status"] == "rename_path_recorded", "missing manifest packet, wait or held rename path")
                return folder, report
    if check_coverage and report["kernel_request"]["packet"] is None:
        require(note["file_provider_win32"] == 0 and index["manifest_unplaced"] == 0 and
                len(manifest) == index["manifest_matches"] and report["kernel_rename"]["status"] == "rename_path_recorded",
                "missing original kernel rename path")
        require(index["source_status"] == "read" and not any(r["event"]["opcode"] == 77 for r in index["records"]) and
                not any(r["id"] == 25 for r in manifest) and report["relation"] == "kernel_evidence_partial" and
                report["directory_notifications"] == report["directory_readers"] == [] and
                report["kernel_request"]["status"] == "kernel_request_count_unqualified", "unsupported packet coverage")
        print("Verified the kernel rename path and scheduler wait; neither provider recorded an issuer notification.", flush=True)
        return folder, report
    require(report["kernel_request"]["status"] == "completed_directory_notification", "same-run packet evidence")
    packet = report["kernel_request"]["packet"]
    print("selected packet basis", packet.get("generation_basis"), "extra matches returned bytes", packet["extra_matches_returned_bytes"],
          "completion and ReadyThread same context", report["completion_and_ready_context"] is not None, flush=True)
    end = report["kernel_request"]["packet"]["completion"]
    typed_life = [json.loads(row) for row in run([typed, etl, "--file-lifetime",
                  "77@"+report["kernel_request"]["packet"]["issue"]["raw_timestamp"]]).splitlines()]
    require(any(r.get("opcode") == 76 and r.get("raw_timestamp") == end["raw_timestamp"] and r.get("ntstatus") == 0 and
                r.get("payload_sha256") == end["payload_sha256"] for r in typed_life), "independent terminal packet mismatch")
    return folder, report


def cross_run(base, trials, exe, *, latency_adapter=None):
    first, second = [folder for folder, _ in trials]
    note = json.loads((first/"session.json").read_bytes())
    foreign = json.loads((second/"session.json").read_bytes())
    mixed = base/"mixed"
    mixed.mkdir()
    for path in [first/"owner.json", first/("scheduler-"+note["session_id"]+".etl"), second/"rename.json"]:
        os.link(path, mixed/path.name)
    note.update(capture_sha256=foreign["capture_sha256"], actor_pid=foreign["actor_pid"], actor_tid=foreign["actor_tid"],
                directory_names=foreign["directory_names"], close_marker=foreign["close_marker"])
    if "watched_directories" in note:
        note["watched_directories"] = foreign["watched_directories"]
    data = encoded(note)
    (mixed/"session.json").write_bytes(data)
    report_path = base/"mixed-report.json"
    options = ["--wait-latency", *latency_adapter] if latency_adapter else []
    command = [sys.executable, "-I", "-B", HERE/"measure-directory-rename-trace.py", "replay", "--exe", exe,
               "--exe-sha256", pin(exe), "--directory", mixed, *options, "--session-sha256", sha(data), "--output", report_path]
    run(command, (1,))
    report = json.loads(report_path.read_bytes())
    require(report["run_relation"] != "same_run" and report["kernel_request"] is None and
            not report.get("kernel_manifest_request") and report["kernel_wait"] is None and report["kernel_rename"] is None and
            report.get("wait_stack") is None and report.get("driver_notifications") is None and report.get("kernel_dispatcher_object") is None and
            report.get("event_ready_stack") is None,
            "kernel evidence accepted from another run")
    if latency_adapter:
        require(report["wait_latency"]["interval"] is None and report["wait_latency"]["sdk_query"] is None,
                "different captures supplied wait timings")
    note["etl_sha256"] = "0"*64
    data = encoded(note)
    (mixed/"session.json").write_bytes(data)
    destination = base/"wrong-input-report.json"
    run([*command[:-3], sha(data), "--output", destination], (2,))
    require(not destination.exists(), "published a comparison for the wrong trace")


def historical(exe, typed, path):
    expected = "b4cf77219bacbe8b7ed9467e2b499962cc679373cf141eaae8c25c23bdc7fb23"
    require(pin(path) == expected, "unexpected historical input")
    command = [exe, "--etl-file-lifetime", path, "--sha256", expected, "--directory-threads", "15808", "15808"]
    index = json.loads(run(command))
    require(index["matching_records"] == 7 and index["unplaced_records"] == 0 and index["source_status"] == "read",
            "historical directory coverage")
    events = [r["event"] for r in index["records"] if r["event"]["opcode"] == 77]
    require(len(events) == 5 and any(r["record_ordinal"] == 549878 for r in events), "historical notifications")
    n = check_typed(typed, path, {"actor_tid":15808}, {"issuer":{"tid":15808}}, index, {"kernel_wait":None})
    require(n == 7, "historical file records")
    for ordinal, expected_status in ((2371, "completed"), (549878, "completed"), (550117, "packet_conflict")):
        args = [*command[:5], "--typed-directory-record", str(ordinal)]
        raw = run(args, (0, 1))
        page = json.loads(raw)
        require(page["source_status"] == "read" and page["io_completion"]["packet_status"] == expected_status and
                page["file_record_types"]["paths"] == 7 and page["opaque_file_records"] > 0, "typed file packet coverage")
        if expected_status == "packet_conflict":
            require(page["file_record_types"]["unresolved_opcode"] == 84 and not page["request_completion_observed"], "unknown record accepted")
        require(json.loads(run([*args, "--check-page", sha(raw)], (0, 1)))["status"] == "matched", "typed page replay mismatch")
    args = [*command[:5], "--typed-directory-record", "549878", "--manifest-start", "550098"]
    raw = run(args, (1,))
    control = json.loads(raw)["manifest_directory_packet"]
    require(not control["same_request_fields"] and control["issue"] is None and
            control["history"]["packet_status"] == "not_selected", "classic event accepted as manifest issue")
    require(json.loads(run([*args, "--check-page", sha(raw)], (1,)))["status"] == "matched", "unqualified manifest replay mismatch")
    wrong = list(command)
    wrong[4] = "0"*64
    require(json.loads(run(wrong, (1,)))["source_status"] == "digest_mismatch", "wrong ETL digest")
    for invalid in ("0", "-1", "4294967296", "01"):
        require(not run([*command[:-1], invalid], (2,)), "invalid thread selector accepted")
    print("Seven original file records, typed paths and digests, and selector controls passed.")


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--exe", required=True, type=Path)
    p.add_argument("--typed", type=Path)
    p.add_argument("--expect-denied", action="store_true")
    p.add_argument("--check-provider-coverage", action="store_true",
                   help="also check a measured absence of issuer notifications against the original kernel rename path and both decoders")
    plans = p.add_mutually_exclusive_group()
    plans.add_argument("--compare-notification-apis", action="store_true", help="exercise both native directory APIs in each directory slot")
    plans.add_argument("--ready-stack", action="store_true", help="collect and independently compare ReadyThread stacks in both basic slots")
    plans.add_argument("--stack-functions", action="store_true", help="also check same-host image-ID merges and bounded public symbols")
    p.add_argument("--symbol-cache", type=Path, help="existing Microsoft public PDB store; uses only local files when supplied")
    p.add_argument("--reference-etl", type=Path)
    p.add_argument("--keep", type=Path)
    args = p.parse_args()
    require(not args.symbol_cache or args.stack_functions, "symbol cache requires the stack function test")
    check_submission_boundaries()
    check_terminal_assignment()
    check_completion_order()
    exe = args.exe.resolve(strict=True)
    typed = args.typed.resolve(strict=True) if args.typed else None
    if args.reference_etl:
        require(typed is not None, "independent ETW reader required")
        historical(exe, typed, args.reference_etl.resolve(strict=True))
        return
    require(args.expect_denied or typed is not None, "independent ETW reader required")
    def suite(base):
        series = []
        failures = []
        stack = args.ready_stack or args.stack_functions
        apis = ("extended", "basic") if args.compare_notification_apis else ("basic" if stack else "extended",)
        for api in apis:
            root = base/api if args.compare_notification_apis else base
            if root != base:
                root.mkdir()
            trials = []
            for slot in (1, 2):
                try:
                    trials.append(trial(root, slot, exe, typed, args.expect_denied, args.check_provider_coverage, api, stack))
                except Failure as exc:
                    failures.append(f"{api} slot {slot}: {exc}")
                    print(failures[-1], flush=True)
            series.append(trials)
            if len(trials) == 2 and not args.expect_denied:
                cross_run(root, trials, exe)
                if args.stack_functions:
                    from io_rename_stack_test import validate
                    validate(root, trials, exe, typed, args.symbol_cache.resolve(strict=True) if args.symbol_cache else None, run, require)
        require(not failures, ", ".join(failures))
        if len(series) == 2 and not args.expect_denied:
            cross_run(base, (series[1][0], series[0][0]), exe)
    if args.keep:
        args.keep.mkdir()
        suite(args.keep.resolve())
    else:
        with tempfile.TemporaryDirectory() as name:
            suite(Path(name))
    print("Both slots, pinned replay and owned session cleanup passed.")


if __name__ == "__main__":
    if not outputs_safe(sys.argv[1:]):
        raise SystemExit(2)
    try:
        main()
    except Failure as exc:
        print("Rename trace check failed:", exc, file=sys.stderr)
        raise SystemExit(1)
    except (ValueError, KeyError, OSError, subprocess.TimeoutExpired) as exc:
        print("Rename trace check failed with", type(exc).__name__, file=sys.stderr)
        raise SystemExit(1)
