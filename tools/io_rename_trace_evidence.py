"""Join original kernel records to the held directory and native wait in one rename run."""
import uuid

import io_rename_evidence as rename
import io_wait_study as study
from owned_module_benchmark import check, decimal, encoded, fields, sha, uint
from saved_etl_comparison import digest, original


PREFIX = "kn.io_rename_trace"
FLAGS = 0x06000813
STACK_FLAGS = FLAGS | 0x4  # EVENT_TRACE_FLAG_IMAGE_LOAD
STACK_SESSION = PREFIX + "_ready_stack_session.v1"
DRIVER_FLAGS = FLAGS | 0x00800100  # EVENT_TRACE_FLAG_DRIVER and EVENT_TRACE_FLAG_DISK_IO.
ORIGINAL_DRIVER_SESSION = PREFIX + "_driver_session.v1"
DRIVER_SESSION = PREFIX + "_driver_session.v2"
RESULT_SESSION = PREFIX + "_directory_results_session.v1"
OBJECT_SESSION = PREFIX + "_held_objects_session.v1"
OBJECT_READY_SESSION = PREFIX + "_held_ready_session.v1"
DELAY_SESSION = PREFIX + "_rename_delay_session.v1"
DELAY_READY_SESSION = PREFIX + "_rename_delay_ready_session.v1"
DELAY_SESSIONS = (DELAY_SESSION, DELAY_READY_SESSION)
OBJECT_READY_SESSIONS = (OBJECT_READY_SESSION, DELAY_READY_SESSION)
OBJECT_READY_FLAGS = DRIVER_FLAGS | STACK_FLAGS
OBJECT_SESSIONS = (OBJECT_SESSION, OBJECT_READY_SESSION, *DELAY_SESSIONS)
READY_SESSIONS = (STACK_SESSION, *OBJECT_READY_SESSIONS)
RESULT_SESSIONS = (RESULT_SESSION, *OBJECT_SESSIONS)
DRIVER_SESSIONS = (DRIVER_SESSION, *RESULT_SESSIONS)
OBSERVED_DRIVER_PACKETS = ("both_notifications_dispatched", "both_packets_have_issuer_context")

# Only these source filenames and line numbers may appear in a trace failure diagnostic.
TRACE_FAILURE_FILES = frozenset((
    "measure-directory-rename-trace.py", "io_rename_trace_session.py", "measure-directory-rename.py", "measure-io-waits.py",
    "io_rename_trace_evidence.py", "io_rename_evidence.py", "io_rename_event_stack.py", "io_rename_driver.py",
    "io_rename_terminals.py", "io_wait_object_capture.py", "io_wait_objects.py", "io_rename_actor.py",
    "etl_reader_process.py", "mutex_scheduler_session.py", "io_rename_wait_latency.py", "io_rename_wait_comparison.py", "io_rename_delay.py",
    "io_rename_wait_campaign.py",
))


def closing_leaf(note):
    # Bind the handle aliases and first clock sample as well as the application capture.
    data = [note[key] for key in ("session_id", "capture_sha256", "directory_names", "open_marker")]
    if note.get("schema") in (*DRIVER_SESSIONS, ORIGINAL_DRIVER_SESSION):
        data.extend(note[key] for key in ("schema", "enable_flags", "file_provider_win32", "watched_directories", "notification_api"))
        if note["schema"] in DRIVER_SESSIONS:
            data.append(note["driver_stack_win32"])
            if note["schema"] in RESULT_SESSIONS:
                data.append(note["terminal_source"])
                if note["schema"] in DELAY_SESSIONS:
                    data.extend((note.get("ready_stack_win32"), note["rename_delay"]))
                    return "end-" + sha(b"KnLiveDbg NTFS rename delay v1\0" + encoded(data))
                if note["schema"] == OBJECT_READY_SESSION:
                    data.append(note["ready_stack_win32"])
                    return "end-" + sha(b"KnLiveDbg NTFS retained event ready stack v1\0" + encoded(data))
                if note["schema"] == OBJECT_SESSION:
                    return "end-" + sha(b"KnLiveDbg NTFS retained events v1\0" + encoded(data))
                return "end-" + sha(b"KnLiveDbg NTFS directory results v1\0" + encoded(data))
            return "end-" + sha(b"KnLiveDbg NTFS notification dispatch v2\0" + encoded(data))
        return "end-" + sha(b"KnLiveDbg NTFS notification dispatch v1\0" + encoded(data))
    if note.get("schema") == STACK_SESSION:
        data.extend(note[key] for key in ("schema", "enable_flags", "ready_stack_win32", "file_provider_win32"))
        return "end-" + sha(b"KnLiveDbg NTFS rename ready stack v1\0" + encoded(data))
    return "end-" + sha(b"KnLiveDbg NTFS rename trace v1\0" + encoded(data))


def source_names(names):
    required = {"dos", "nt", "volume_relative"}
    check(type(names) is dict and (names.keys() == required or names.keys() == required | {"opened_"+key for key in required}),
          "invalid held Windows names")
    result = {}
    for form, item in names.items():
        fields(item, "win32 utf16le", "name query")
        if uint(item["win32"], 0xffffffff):
            check(item["utf16le"] is None, "name after failed query")
            continue
        raw = rename.octets(item["utf16le"], 65534)
        check(raw and not len(raw) % 2, "invalid held name length")
        name = raw.decode("utf-16-le", "surrogatepass")
        check(name.startswith("\\") and "\0" not in name, "invalid held Windows name")
        result[form] = (name, sha(raw))
    return result


def validate_note(note):
    check(type(note) is dict, "invalid rename session")
    with_stack = note.get("schema") in READY_SESSIONS
    with_driver = note.get("schema") in (*DRIVER_SESSIONS, ORIGINAL_DRIVER_SESSION)
    results = note.get("schema") in RESULT_SESSIONS
    fields(note, "schema session_id owner_sha256 exe_sha256 enable_flags actor_pid actor_tid qpc_frequency start_win32 file_provider_win32 "
           "cleanup etl_sha256 capture_sha256 open_marker close_marker directory_names" + (" ready_stack_win32" if with_stack else "") +
           (" watched_directories notification_api" if with_driver else "") + (" driver_stack_win32" if note.get("schema") in DRIVER_SESSIONS else "") +
           (" terminal_source" if results else "") + (" rename_delay" if note.get("schema") in DELAY_SESSIONS else ""),
           "rename trace session")
    plans = {PREFIX+"_session.v1": FLAGS, STACK_SESSION: STACK_FLAGS, DRIVER_SESSION: DRIVER_FLAGS, ORIGINAL_DRIVER_SESSION: DRIVER_FLAGS,
             RESULT_SESSION: DRIVER_FLAGS, OBJECT_SESSION: DRIVER_FLAGS, OBJECT_READY_SESSION: OBJECT_READY_FLAGS,
             DELAY_SESSION: DRIVER_FLAGS, DELAY_READY_SESSION: OBJECT_READY_FLAGS}
    check(uint(note["enable_flags"]) == plans.get(note["schema"]), "unexpected trace plan")
    if results:
        check(note["terminal_source"] in ("event", "port"), "invalid directory result source")
    if with_driver:
        watches = note["watched_directories"]
        check(note["notification_api"] in ("basic", "extended") and type(watches) is list and len(watches) in (0, 2), "invalid driver capture plan")
        for watch in watches:
            fields(watch, "identity names", "watched directory")
            rename.snapshot(watch["identity"])
            source_names(watch["names"])
    uid = uuid.UUID(hex=note["session_id"])
    check(uid.int and uid.hex == note["session_id"], "invalid trace session identity")
    digest(note["owner_sha256"])
    digest(note["exe_sha256"])
    for key in ("capture_sha256", "etl_sha256"):
        if note[key] is not None:
            digest(note[key])
    check(uint(note["actor_pid"], 0xffffffff) and uint(note["actor_tid"], 0xffffffff) and
          decimal(note["qpc_frequency"]), "invalid trace actor or clock")
    err = uint(note["start_win32"], 0xffffffff)
    if note.get("driver_stack_win32") is not None:
        uint(note["driver_stack_win32"], 0xffffffff)
        check(not err, "dispatch stacks configured without a session")
    if with_stack and note["ready_stack_win32"] is not None:
        uint(note["ready_stack_win32"], 0xffffffff)
        check(not err, "stack collection configured without a session")
    if note["schema"] in OBJECT_READY_SESSIONS:
        check(note["ready_stack_win32"] == note["driver_stack_win32"], "combined stack setup results differ")
    if note["file_provider_win32"] is not None:
        uint(note["file_provider_win32"], 0xffffffff)
        check(not err, "file provider enabled without a session")
    cleanup = note["cleanup"]
    if err:
        check(cleanup is None and note["etl_sha256"] is None, "trace retained after failed start")
    elif cleanup is not None:
        fields(cleanup, "stop_win32 retry_stop_win32 final_query_win32 events_lost file_buffers_lost buffers_written", "trace cleanup")
        for key, value in cleanup.items():
            if value is not None or key not in ("stop_win32", "retry_stop_win32"):
                uint(value, 0xffffffff)
    if note["directory_names"] is not None:
        source_names(note["directory_names"])
    for m in (note["open_marker"], note["close_marker"]):
        validate_marker(m)
    if note["schema"] in DELAY_SESSIONS:
        from io_rename_delay import validate
        validate(note["rename_delay"])
    return uid


def validate_marker(marker):
    if marker is None:
        return
    fields(marker, "before_qpc after_qpc win32 names", "file open marker")
    check(0 < decimal(marker["before_qpc"]) <= decimal(marker["after_qpc"]), "invalid marker time")
    if uint(marker["win32"], 0xffffffff):
        check(marker["names"] is None, "names after failed marker")
    else:
        source_names(marker["names"])


def context(package, pin, *, driver=False):
    live = rename.assess(package, pin)
    if live["relation"] not in rename.MATCHED_RELATIONS:
        return live, None
    waits = study.decode(original(package["wait_capture"], study.PACKAGE_LIMIT)[0])
    actor = study.decode(original(package["rename_actor"], rename.ACTOR_LIMIT)[0])
    raw, full = original(waits["producer"]["stdout"], study.IO["CHANGE_JOURNAL_LIMIT"])
    check(full, "incomplete native journal")
    lines = raw.splitlines(keepends=True)
    rows = [study.decode(line.removeprefix(b"\xef\xbb\xbf")) for line in lines]
    w = rows[live["native_wait_line"]-1]["event_witness"]
    ctx = dict(issuer=rows[0], actor=actor, wait_begin=int(w["wait_begin_qpc"]), wait_return=int(w["wait_return_qpc"]),
                      rename_begin=int(actor["call"]["begin_qpc"]), rename_end=int(actor["call"]["end_qpc"]),
                      returned=live["notification"]["returned_bytes"])
    basic = waits["schema"] in study.BASIC_CAPTURES
    if waits["schema"] in (study.BASIC_RESULT_CAPTURE, study.EXTENDED_RESULT_CAPTURE):
        from io_directory_results import compare
        ctx["directory_results"] = compare(rows, lines, live["request_generation"])
    if basic or driver:
        ctx["selected_generation"] = live["request_generation"]
        ctx["outcomes"] = [dict(kind=r["kind"], generation=r["generation"], ok=r["ok"], error=r["error"],
                                returned=r.get("bytes"), line=i+1, sha256=sha(lines[i]))
                           for i, r in enumerate(rows) if r["kind"] in ("result", "cancel")]
    if basic:
        ctx["submissions"] = [dict(generation=r["generation"], submit_line=i+1, line_sha256=sha(lines[i]),
                                   begin_qpc=r["submit_begin_qpc"], return_qpc=r["submit_return_qpc"])
                              for i, r in enumerate(rows) if r["kind"] == "submit" and r["ok"]]
    if driver:
        ctx["sampling_plan"] = {k: waits[k] for k in ("host", "request_count", "wait_ms", "interval_ms", "sample_limit")}
        ctx["journal_sha256"] = live["journal_sha256"]
        ctx["driver_submissions"] = [dict(generation=r["generation"], line=i+1, line_sha256=sha(lines[i]),
                                          begin_qpc=r.get("submit_begin_qpc"), return_qpc=r.get("submit_return_qpc"))
                                     for i, r in enumerate(rows) if r["kind"] == "submit" and r["ok"]]
        ctx["driver_admissions"] = [dict(generation=r["generation"], volume=r["volume"], file_id=r["file_id"],
                                         line=i+1, line_sha256=sha(lines[i])) for i, r in enumerate(rows) if r["kind"] == "admit"]
    return live, ctx


def basic_submissions(note, ctx, binding, index):
    calls = ctx["submissions"]
    result = dict(status="submission_clock_unqualified", calls=[])
    if [r["generation"] for r in calls] != [1, 2] or any(not r["begin_qpc"] or not r["return_qpc"] for r in calls):
        return result
    first, last = binding["open_record"], binding["close_record"]
    a, b, c, d = [int(r[k]) for r in calls for k in ("begin_qpc", "return_qpc")]
    if not int(first["raw_timestamp"]) < a <= b < c <= d < ctx["wait_begin"]:
        return result
    lo, hi = binding["clock_offset_bounds"]
    manifest_ok = (note["file_provider_win32"] == 0 and not index["manifest_unplaced"] and
                   index["manifest_matches"] == len(index["manifest_records"]))
    classic = [r["event"] for r in index["records"] if r["event"]["opcode"] == 77]
    manifest = [r for r in index["manifest_records"] if r["id"] == 25]
    for call in calls:
        comparison = dict(call)
        begin, end = int(call["begin_qpc"]), int(call["return_qpc"])
        for label, source in (("classic", classic), ("manifest", manifest)):
            covered = index["source_status"] == "read" and (label == "classic" or manifest_ok)
            eligible = [r for r in source if first["record_ordinal"] < r["record_ordinal"] < last["record_ordinal"] and
                        r["logger_id"] == first["logger_id"] and r["issuing_tid"] == ctx["issuer"]["tid"]]
            hits = [r for r in eligible if begin <= int(r["raw_timestamp"]) <= end]
            comparison[label+"_matches"] = len(hits) if covered else None
            record = hits[0] if covered and len(hits) == 1 else None
            comparison[label+"_record"] = record
            stable = None
            if record:
                tick = int(record["raw_timestamp"])
                possible = sum(begin-hi <= int(r["raw_timestamp"]) <= end-lo for r in eligible)
                stable = begin <= tick+lo and tick+hi <= end and possible == 1
            comparison[label+"_unique_for_all_marker_offsets"] = stable
        result["calls"].append(comparison)
    result["status"] = "compared"
    return result


def match_marker(note, index, marker, leaf):
    if not marker or marker["win32"]:
        return "file_marker_unavailable", None
    names = source_names(marker["names"])
    if not names or any(name.rpartition("\\")[2] != leaf for name, _ in names.values()):
        return "file_marker_identity_conflict", None
    directories = {form: path.rpartition("\\")[0] for form, (path, _) in names.items()}
    hashes = {pair[1] for pair in names.values()}
    matching = [r for r in index["records"] if r["event"]["opcode"] == 64 and
                r["event"]["issuing_tid"] == note["actor_tid"] and r["open_path_sha256"] in hashes]
    if len(matching) != 1:
        return "file_marker_missing_or_ambiguous", None
    row, = matching
    if row["header_pid"] not in (note["actor_pid"], 0xffffffff) or row["header_tid"] not in (note["actor_tid"], 0xffffffff):
        return "file_marker_emitter_conflict", None
    tick = int(row["event"]["raw_timestamp"])
    lo, hi = (int(marker[k]) for k in ("before_qpc", "after_qpc"))
    if not lo <= tick <= hi:
        return "file_marker_clock_conflict", None
    return "matched", (row, directories, lo-tick, hi-tick)


def anchor(note, ctx, index):
    if index["source_status"] != "read":
        return "directory_index_incomplete", None
    if (index["coverage"]["header_perf_frequency"] != note["qpc_frequency"] or
            note["qpc_frequency"] != ctx["actor"]["qpc_frequency"] or
            (note["actor_pid"], note["actor_tid"]) != (ctx["actor"]["process"]["pid"], ctx["actor"]["tid"])):
        return "actor_or_clock_conflict", None
    selected = []
    low, high = [], []
    directories = []
    for key, leaf in (("open_marker", "begin-"+note["session_id"]), ("close_marker", closing_leaf(note))):
        reason, matched = match_marker(note, index, note[key], leaf)
        if matched is None:
            return reason, None
        row, parents, lo, hi = matched
        directories.append(parents)
        low.append(lo)
        high.append(hi)
        selected.append(row)
    start, end = (r["event"] for r in selected)
    if (directories[0] != directories[1] or start["logger_id"] != end["logger_id"] or start["record_ordinal"] >= end["record_ordinal"] or
            not (int(note["open_marker"]["after_qpc"]) < ctx["wait_begin"] < ctx["wait_return"] < int(note["close_marker"]["before_qpc"]))):
        return "file_marker_order_conflict", None
    return "same_run", dict(open_record=start, close_record=end, clock_offset_bounds=[max(low), min(high)])


def kernel_wait(binding, ctx, view):
    if view["gaps"] or view["qpc_hz"] != ctx["actor"]["qpc_frequency"]:
        return dict(status="scheduler_coverage_incomplete", gaps=view["gaps"], span=None)
    left, right = binding["open_record"], binding["close_record"]
    candidates = []
    for span in view["spans"]:
        out, ready = int(span["qpc"][0])-1, int(span["qpc"][1])+1
        incoming = int(span["dispatch_qpc"])
        if (span["logger"] == left["logger_id"] and left["record_ordinal"] < span["switch_out"] < span["ready"] <
                span["switch_in"] < right["record_ordinal"] and ctx["wait_begin"] < out < ctx["rename_begin"] < ready <= incoming <= ctx["wait_return"]):
            candidates.append(span)
    if len(candidates) != 1:
        return dict(status="scheduler_span_missing_or_ambiguous", gaps=[], span=None)
    span, = candidates
    lo, hi = binding["clock_offset_bounds"]
    out, ready = int(span["qpc"][0])-1, int(span["qpc"][1])+1
    conservative = (ctx["wait_begin"] < out+lo and out+hi < ctx["rename_begin"] < ready+lo and
                    int(span["dispatch_qpc"])+hi <= ctx["wait_return"])
    return dict(status="waiting_ready_dispatched", span=span, ordering_for_all_marker_offsets=conservative, gaps=[])


def stack_at_wait(page, span, ctx, packets):
    """Compare the two scheduler readers before using the selected StackWalk records."""
    result = dict(status="scheduler_selection_unqualified", ready=None, stack=None, readying_context=None,
                  stack_context_matches_rename_caller=None, manifest_completion=None)
    ready = page.get("selected_ready") or {}
    target = page.get("target_dispatch") or {}
    out, incoming = (target.get(k) or {} for k in ("switch_out", "switch_in"))
    tid = ctx["issuer"]["tid"]
    if (page.get("status") != "read" or page.get("requested_ready_record") != span["ready"] or
            target.get("relation") != "waiting_ready_switch_in" or
            any((e.get("record_ordinal"), e.get("raw_timestamp"), e.get("logger_id"), e.get("payload_tid")) !=
                (ordinal, tick, span["logger"], tid) for e, ordinal, tick in (
                    (out, span["switch_out"], str(int(span["qpc"][0])-1)),
                    (ready, span["ready"], str(int(span["qpc"][1])+1)), (incoming, span["switch_in"], span["dispatch_qpc"])))):
        return result
    stack = page["ready_stack"]
    check(stack["trigger_record"] == span["ready"], "stack reader selected another trigger")
    result.update(status=stack["stack_relation"], ready=ready, stack=stack, readying_context=page["relationship"])
    if stack["stack_relation"] == "matched_inline_stack":
        row, = stack["stack_records"]
        result["stack_context_matches_rename_caller"] = (row["stack_pid"], row["stack_tid"]) == (
            ctx["actor"]["process"]["pid"], ctx["actor"]["tid"])
    if (packets or {}).get("status") == "completed_directory_notification":
        row, = [r for r in packets["requests"] if r["generation"] == packets["selected_generation"]]
        end = row["completion"]
        check(end["logger_id"] == span["logger"], "completion logger differs")
        delta = int(ready["raw_timestamp"]) - int(end["raw_timestamp"])
        ordinal = end["record_ordinal"]
        order = "same_qpc" if delta == 0 else "order_conflict"
        if delta > 0 and ordinal < span["ready"]:
            order = "completion_before_ready"
        elif delta < 0 and ordinal > span["ready"]:
            order = "completion_after_ready"
        result["manifest_completion"] = dict(generation=row["generation"], record_ordinal=ordinal,
            payload_sha256=end["payload_sha256"], raw_timestamp=end["raw_timestamp"], order=order, ready_minus_completion_qpc=str(delta))
    return result


def manifest_rename(note, ctx, binding, index):
    result = dict(status="file_provider_unqualified", operation=None, path_event=None, named_end=None)
    if (note["file_provider_win32"] != 0 or index["manifest_unplaced"] or
            index["manifest_matches"] != len(index["manifest_records"])):
        return result
    first, last = binding["open_record"], binding["close_record"]
    rows = [r for r in index["manifest_records"] if r["id"] in (19, 27) and r["info_class"] in (10, 65) and
            r["issuing_tid"] == note["actor_tid"] and r["logger_id"] == first["logger_id"] and
            first["record_ordinal"] < r["record_ordinal"] < last["record_ordinal"] and
            ctx["rename_begin"] <= int(r["raw_timestamp"]) <= ctx["rename_end"]]
    operations = [r for r in rows if r["id"] == 19]
    if len(operations) == 1:
        result["operation"], = operations
    result["status"] = "rename_call_recorded" if result["operation"] else "rename_operation_missing_or_ambiguous"
    aliases = source_names(note["directory_names"]) if note["directory_names"] else {}
    candidates = []
    for end in ("file_before", "file_final"):
        name = bytes.fromhex(ctx["actor"][end]["final_name_utf16le"]).decode("utf-16-le", "surrogatepass")
        leaf = name.rpartition("\\")[2]
        hashes = {sha((p+"\\"+leaf).encode("utf-16-le", "surrogatepass")) for p, _ in aliases.values()}
        candidates.extend((end, r) for r in rows if r["id"] == 27 and r["file_path_sha256"] in hashes)
    if len(candidates) == 1 and sum(r["id"] == 27 for r in rows) == 1:
        result["named_end"], result["path_event"] = candidates[0]
        result["status"] = "rename_path_recorded"
    return result


def distinct_native_outcomes(ctx):
    winner, other = ctx["selected_generation"], 3-ctx["selected_generation"]
    samples = ctx["outcomes"]
    results = [(r["generation"], r["ok"], r["error"], r["returned"]) for r in samples if r["kind"] == "result"]
    cancels = [(r["generation"], r["ok"]) for r in samples if r["kind"] == "cancel"]
    return (len(results) == 2 and (winner, True, None, ctx["returned"]) in results and (other, False, 995, None) in results and
            cancels == [(other, True)] and [r["kind"] for r in samples if r["generation"] == other] == ["cancel", "result"])


def manifest_packets(note, ctx, binding, pairs, submissions):
    result = dict(status="manifest_packet_unqualified", requests=[], selected_generation=None)
    calls = submissions["calls"]
    if len(pairs) != 2 or len(calls) != 2 or not note["directory_names"] or not distinct_native_outcomes(ctx):
        return result
    names = source_names(note["directory_names"])
    held = ctx["actor"]["parent_final"]["final_name_utf16le"]
    if not held or names.get("dos", (None, None))[1] != sha(bytes.fromhex(held)):
        return result
    aliases = {v[1] for v in names.values()}
    first, last = binding["open_record"], binding["close_record"]
    for call, (classic, page) in zip(calls, pairs):
        record = call["manifest_record"]
        bundle = page.get("manifest_directory_packet")
        if not call["classic_record"] or call["classic_record"]["record_ordinal"] != classic["record_ordinal"] or not record or not bundle:
            return result
        issue, history = bundle["issue"], bundle["history"]
        end = history["candidate_end"]
        if (page["source_status"] != "read" or not bundle["same_request_fields"] or bundle["selected_record"] != record["record_ordinal"] or
                not issue or any(issue[k] != record[k] for k in ("record_ordinal", "issuing_tid", "raw_timestamp", "logger_id", "payload_sha256")) or
                history["packet_status"] != "completed" or not end or history["start_record"] != issue["record_ordinal"] or
                issue["logger_id"] != first["logger_id"] or end["logger_id"] != first["logger_id"] or
                not first["record_ordinal"] < issue["record_ordinal"] < end["record_ordinal"] < last["record_ordinal"] or
                page["boundary_status"] != "candidate_interval" or page["open_path_status"] != "observed"):
            return result
        selected = call["generation"] == ctx["selected_generation"]
        on_path = sha(bytes.fromhex(page["open_path_utf16le"])) in aliases
        if (on_path != selected or end["ntstatus"] != (0 if selected else 0xc0000120) or
                not int(issue["raw_timestamp"]) < ctx["wait_begin"] or
                (selected and not ctx["rename_begin"] <= int(end["raw_timestamp"]) <= ctx["wait_return"])):
            return result
        result["requests"].append(dict(generation=call["generation"], issue=issue, completion=end,
                                        classic_issue=classic["record_ordinal"], classic_open=page["create_record"],
                                        open_path_matches=on_path, classic_open_status=page["open_completion"]["packet_status"],
                                        extra_matches_returned_bytes=(bundle["completion_extra"] == str(ctx["returned"])) if selected else None))
    result.update(status="completed_directory_notification", selected_generation=ctx["selected_generation"], native_outcomes=ctx["outcomes"])
    return result


def packet_match(note, ctx, binding, pairs, submissions=None):
    if not note["directory_names"]:
        return "directory_names_unavailable", None
    names = source_names(note["directory_names"])
    reported = ctx["actor"]["parent_final"]["final_name_utf16le"]
    if not reported or names.get("dos", (None, None))[1] != sha(bytes.fromhex(reported)):
        return "watched_directory_conflict", None
    if len(pairs) != 2:
        return "kernel_request_count_unqualified", None
    names = {pair[1] for pair in names.values()}
    candidates = []
    for indexed, page in pairs:
        start = page["file_start"]
        if (page["source_status"] != "read" or page["directory_request_kind"] != "directory_notification" or not start or
                any(start[k] != indexed[k] for k in ("record_ordinal", "payload_sha256", "logger_id", "raw_timestamp", "issuing_tid")) or
                start["issuing_tid"] != ctx["issuer"]["tid"] or start["logger_id"] != binding["open_record"]["logger_id"] or
                page["open_path_status"] != "observed" or page["lifetime_status"] != "bracketed"):
            return "kernel_directory_lifetime_unqualified", None
        if sha(bytes.fromhex(page["open_path_utf16le"])) in names:
            candidates.append(page)
    if len(candidates) != 1:
        return "kernel_directory_path_missing_or_ambiguous", None
    page, = candidates
    start, end = page["file_start"], page["io_completion"]["candidate_end"]
    basis = None
    if "submissions" in ctx:
        calls = submissions["calls"] if submissions else []
        if (len(calls) != 2 or not all(r["classic_record"] for r in calls) or
                [r["classic_record"]["record_ordinal"] for r in calls] != [indexed["record_ordinal"] for indexed, _ in pairs] or
                not any(r["generation"] == ctx["selected_generation"] and r["classic_record"]["record_ordinal"] == start["record_ordinal"]
                        for r in calls)):
            return "kernel_submission_unqualified", None
        if all(r["classic_unique_for_all_marker_offsets"] is True for r in calls):
            basis = "submission_clock"
        else:
            # Both successful opens bracket their operations. The held path identifies exactly one;
            # separate, opposite terminal results provide a second assignment independent of the clock.
            winner, other = ctx["selected_generation"], 3-ctx["selected_generation"]
            codes = [(r["generation"], (p["io_completion"]["candidate_end"] or {}).get("ntstatus"))
                     for r, (_, p) in zip(calls, pairs) if p["request_completion_observed"]]
            if not distinct_native_outcomes(ctx) or sorted(codes) != sorted([(winner, 0), (other, 0xc0000120)]):
                return "kernel_submission_unqualified", None
            basis = "held_path_and_distinct_outcomes"
    if (not page["request_completion_observed"] or not end or end["ntstatus"] != 0 or
            not (binding["open_record"]["record_ordinal"] < start["record_ordinal"] < end["record_ordinal"] <
                 binding["close_record"]["record_ordinal"]) or
            not (int(start["raw_timestamp"]) < ctx["wait_begin"] < ctx["rename_begin"] <= int(end["raw_timestamp"])) or
            (basis and int(end["raw_timestamp"]) > ctx["wait_return"])):
        return "kernel_completion_unqualified", None
    packet = dict(issue=start, completion=end, create_record=page["create_record"],
                cleanup_record=page["cleanup_record"], close_record=page["close_record"], dispatch=page["issuer_dispatch"],
                extra_matches_returned_bytes=page["completion_extra_info"] == str(ctx["returned"]))
    if basis:
        packet.update(generation_basis=basis, native_outcomes=ctx["outcomes"])
    return "completed_directory_notification", packet
