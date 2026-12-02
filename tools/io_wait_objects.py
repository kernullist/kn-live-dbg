"""Correlate kernel event state from retained read-only copies with the original directory wait."""
import io_wait_study as study
from owned_module_benchmark import check, decimal, fields, sha, uint
from saved_etl_comparison import DIAGNOSTIC, original


SOURCE_LIMIT = 64 * 1024
CAPTURES = ("kn.io_basic_object_rename_capture.v1", "kn.io_extended_object_rename_capture.v1")


def live_inputs(plan, journal, diagnostic):
    """Only a live, complete pair of pending submissions can authorize copying these specific handles."""
    parts = diagnostic.splitlines(keepends=True)
    if (len(diagnostic) > 2048 or len(parts) != 2 or parts[0].rstrip(b"\r\n") != b"kn-io-clear-sweep" or
            not parts[1].endswith(b"\n") or not journal or len(journal) > 16):
        return None
    roster = study.decode(parts[1])
    fields(roster, "schema run pid issuer_tid observer_tid wait_begin_qpc slots", "live directory wait inputs")
    rows = [study.decode(line.removeprefix(b"\xef\xbb\xbf")) for line in journal]
    if (roster["schema"] != "kn.io_live_wait_inputs.v1" or roster["run"] != plan["run"] or uint(roster["pid"], 0xffffffff) != plan["pid"] or
            uint(roster["issuer_tid"], 0xffffffff) != plan["tid"] or not uint(roster["observer_tid"], 0xffffffff) or roster["observer_tid"] == plan["tid"] or
            not decimal(roster["wait_begin_qpc"]) or rows[0] != plan or rows[-1]["kind"] != "monitor" or
            any(r["seq"] != i or r["schema"] != plan["schema"] or r["run"] != plan["run"] for i, r in enumerate(rows)) or
            [r["kind"] for r in rows] != ["plan"] + ["admit", "issue", "submit", "probe"]*2 + ["monitor"] or
            plan["requests"] != 2 or uint(plan["terminal_word_bytes"]) not in (4, 8) or
            type(roster["slots"]) is not list or len(roster["slots"]) != 2):
        return None
    handles, directories = set(), set()
    for i, slot in enumerate(roster["slots"]):
        fields(slot, "wait_input witness_handle", "live wait slot")
        a, issue, s, p = rows[1+4*i:5+4*i]
        if (any(uint(r["generation"]) != i+1 for r in (a, issue, s, p)) or a["stage"] != "ready" or s["ok"] is not True or
                p["ok"] is not False or p["error"] != 996 or p["event_result"] != 258 or
                not decimal(s["directory_handle"]) or not decimal(s["overlapped"]) or
                p["directory_handle"] != s["directory_handle"] or p["overlapped"] != s["overlapped"] or
                any(h != a["created_event"] for h in (s["operation_event"], p["operation_event"], p["checked_event"], slot["wait_input"]))):
            return None
        for h in slot.values():
            if not 0 < decimal(h) < 1 << (8*plan["terminal_word_bytes"]):
                return None
            handles.add(h)
        directories.add(s["directory_handle"])
    if len(handles) != 4 or len(directories) != 2 or not handles.isdisjoint(directories):
        return None
    return roster, parts[1], roster["slots"]


def phase(data, wanted, aliases, inputs, timeout, group):
    if data is None:
        return False
    fields(data, "begin_qpc end_qpc wait_inputs wait_all timeout_ms wait_result win32 states alias_probes", "held event sample")
    if (data["wait_inputs"] != aliases or data["wait_all"] is not False or uint(data["timeout_ms"]) != timeout or
            uint(data["wait_result"]) != group or uint(data["win32"]) or
            type(data["states"]) is not list or len(data["states"]) != 2 or
            type(data["alias_probes"]) is not list or len(data["alias_probes"]) != 2):
        return False
    for i, state in enumerate(wanted):
        query, probe = data["states"][i], data["alias_probes"][i]
        if (not event_state(query, inputs[i], state) or
                probe != dict(handle=aliases[i], result=0 if state else 258, win32=0) or
                type(probe["result"]) is not int or type(probe["win32"]) is not int):
            return False
    return True


def event_state(row, handle, state):
    fields(row, "handle ntstatus returned_length basic_hex", "native event state")
    return (row["handle"] == handle and type(row["ntstatus"]) is int and row["ntstatus"] == 0 and
            uint(row["returned_length"]) == 8 and row["basic_hex"] == ("0000000001000000" if state else "0000000000000000"))


def compare(source, source_pin, waits, actor, native, rows, lines):
    fields(source, "schema controller tid thread_created qpc_frequency issuer plan_line_sha256 monitor_line_sha256 roster_line_sha256 "
           "copies types comparisons initial_states before after exit_wait exited closes", "retained directory event source")
    check(source["schema"] == "kn.io_held_wait_objects.v1", "unexpected retained event source")
    report = dict(status="native_wait_unqualified", source_sha256=source_pin, objects=[], selected_object=None)
    if native["relation"] not in ("matched_rename", "matched_rename_names") or not rows:
        return report
    plan, g = rows[0], native["request_generation"]
    report["status"] = "source_identity_unqualified"
    if (source["controller"] != actor["process"] or source["tid"] != actor["tid"] or source["thread_created"] != actor["thread_created"] or
            source["controller"]["pid"] == plan["pid"] or source["qpc_frequency"] != plan["event_qpc_frequency"] or
            source["qpc_frequency"] != actor["qpc_frequency"] or source["issuer"] != dict(pid=plan["pid"], process_created=plan["process_created"]) or
            waits["producer"]["process_identity"] != source["issuer"] or waits["producer"]["state"] != "exited" or waits["producer"]["exit_code"] != 0 or
            source["plan_line_sha256"] != sha(lines[0]) or source["plan_line_sha256"] != actor["call"]["plan_line_sha256"]):
        return report
    report["status"] = "live_wait_inputs_unqualified"
    monitor = actor["call"]["monitor_line"]
    diagnostic, complete = original(waits["producer"]["stderr"], DIAGNOSTIC)
    if not complete or source["monitor_line_sha256"] != sha(lines[monitor-1]) or source["monitor_line_sha256"] != actor["call"]["monitor_line_sha256"]:
        return report
    evidence = live_inputs(plan, lines[:monitor], diagnostic)
    if evidence is None:
        return report
    roster, raw_roster, slots = evidence
    wi = native["native_wait_line"]-1
    wait = rows[wi]
    w = wait["event_witness"]
    later = [r for r in rows[wi+1:] if r["kind"] == "wait"]
    if (source["roster_line_sha256"] != sha(raw_roster) or roster["observer_tid"] != w["observer_tid"] or
            roster["wait_begin_qpc"] != w["wait_begin_qpc"] or wait["generations"] != [1, 2] or wait["result"] != g-1 or
            len(later) != 1 or later[0]["generations"] != [3-g] or later[0]["result"] != 258 or len(w["slots"]) != 2 or
            any(s != {k: native_slot[k] for k in ("wait_input", "witness_handle")} for s, native_slot in zip(slots, w["slots"], strict=True))):
        return report
    report["status"] = "retained_references_unqualified"
    copies = source["copies"]
    if type(copies) is not list or len(copies) != 4:
        return report
    tick = decimal(w["wait_begin_qpc"])
    retained = []
    for i, c in enumerate(copies):
        fields(c, "generation role source retained access win32 begin_qpc end_qpc", "retained handle")
        gen, role = i//2+1, ("wait_input", "witness_handle")[i%2]
        if (uint(c["generation"]) != gen or c["role"] != role or c["source"] != slots[gen-1][role] or
                uint(c["access"]) != (0x100001 if role == "wait_input" else 0x100000) or uint(c["win32"]) or
                not 0 < decimal(c["retained"]) < 1 << (8*plan["terminal_word_bytes"]) or c["retained"] in retained or
                not c["begin_qpc"] or not c["end_qpc"] or not tick <= decimal(c["begin_qpc"]) <= decimal(c["end_qpc"])):
            return report
        tick = decimal(c["end_qpc"])
        retained.append(c["retained"])
    inputs, aliases = retained[::2], retained[1::2]
    if any(type(source[key]) is not list or len(source[key]) != count for key, count in (("types", 2), ("comparisons", 4), ("initial_states", 2))):
        return report
    for i, value in enumerate(source["types"]):
        fields(value, "handle ntstatus returned_length event_name_hex", "kernel object type")
        if (value["handle"] != inputs[i] or type(value["ntstatus"]) is not int or value["ntstatus"] or
                not 10 <= uint(value["returned_length"]) <= 4096 or value["event_name_hex"] != "Event".encode("utf-16-le").hex() or
                not event_state(source["initial_states"][i], inputs[i], 0)):
            return report
    for i, comp in enumerate(source["comparisons"]):
        fields(comp, "witness original same win32", "kernel event comparison")
        same = i//2 == i%2
        if (comp["witness"] != aliases[i//2] or comp["original"] != inputs[i%2] or comp["same"] is not same or
                uint(comp["win32"]) not in ((0,) if same else (0, 1656))):
            return report
    report["status"] = "dispatcher_state_unqualified"
    before, after, exited = (source[k] for k in ("before", "after", "exited"))
    if (not phase(before, [0, 0], aliases, inputs, 0, 258) or
            not phase(after, [int(g == 1), int(g == 2)], aliases, inputs, 250, g-1) or not phase(exited, [1, 1], aliases, inputs, 0, 0)):
        return report
    call = actor["call"]
    exit_wait = source["exit_wait"]
    if not exit_wait:
        return report
    fields(exit_wait, "qpc pid result win32 exit_code", "retained child process wait")
    release = rows[-1]["rename_reference"]
    if (not release or exit_wait["pid"] != plan["pid"] or uint(exit_wait["result"]) != 0 or uint(exit_wait["win32"]) or
            type(exit_wait["exit_code"]) is not int or exit_wait["exit_code"] != 0):
        return report
    clocks = [before["begin_qpc"], before["end_qpc"], call["begin_qpc"], call["end_qpc"], after["begin_qpc"], after["end_qpc"],
              later[0]["event_witness"]["wait_return_qpc"], release["end_qpc"], exit_wait["qpc"], exited["begin_qpc"], exited["end_qpc"]]
    if any(v is None for v in clocks):
        return report
    times = [tick, *map(decimal, clocks)]
    if (times != sorted(times) or decimal(before["end_qpc"]) >= decimal(w["wait_return_qpc"]) or
            decimal(after["end_qpc"]) >= decimal(later[0]["event_witness"]["wait_return_qpc"])):
        return report
    report["status"] = "reference_release_unqualified"
    if type(source["closes"]) is not list or len(source["closes"]) != 4:
        return report
    tick = decimal(exited["end_qpc"])
    for h, close in zip(reversed(retained), source["closes"], strict=True):
        fields(close, "retained win32 qpc", "observer handle close")
        if close["retained"] != h or uint(close["win32"]) or not close["qpc"] or decimal(close["qpc"]) < tick:
            return report
        tick = decimal(close["qpc"])
    for i in range(2):
        a = 1+4*i
        report["objects"].append(dict(generation=i+1, admission_line=a+1, admission_sha256=sha(lines[a]), wait_line=wi+1,
                                      wait_line_sha256=sha(lines[wi]), wait_slot=i, type="NotificationEvent",
                                      before_rename=0, after_rename=int(i+1 == g), after_issuer_exit=1))
    report.update(status="both_dispatcher_events_observed", selected_object=report["objects"][g-1],
                  clear_sample_qpc=[before["begin_qpc"], before["end_qpc"]])
    return report


def selected_at_dispatch(ctx, report):
    held = report["held_wait_objects"] or {}
    wait = report["kernel_wait"] or {}
    pairs = report["dispatch_result_pairs"]
    if (held.get("status") != "both_dispatcher_events_observed" or report["run_relation"] != "same_run" or
            wait.get("status") != "waiting_ready_dispatched" or not pairs or
            [p["generation"] for p in pairs] != [1, 2]):
        return None
    results = report["directory_results"]
    if (results["status"] != "both_original_results_observed" or
            (results["source"] == "port" and results["port_status"] != "both_kernel_completion_packets_observed")):
        return None
    winner = ctx["selected_generation"]
    obj, admission, pair = held["selected_object"], ctx["driver_admissions"][winner-1], pairs[winner-1]
    if ((obj["generation"], obj["admission_line"], obj["admission_sha256"], obj["wait_line"], obj["wait_slot"]) !=
            (winner, admission["line"], admission["line_sha256"], report["native_wait_line"], winner-1)):
        return None
    span = wait["span"]
    out, ready = int(span["qpc"][0])-1, int(span["qpc"][1])+1
    lo, hi = report["run_evidence"]["clock_offset_bounds"]
    clear_begin, clear_end = map(decimal, held["clear_sample_qpc"])
    if not (lo <= hi and out+hi < clear_begin <= clear_end < ready+lo):
        return None
    return dict(source="retained_wait_input", generation=winner, wait_slot=obj["wait_slot"],
                held_source_sha256=held["source_sha256"], admission_sha256=obj["admission_sha256"],
                wait_line=obj["wait_line"], wait_line_sha256=obj["wait_line_sha256"],
                dispatch_record=pair["dispatch_record"], completion_return=pair["completion_return"],
                result=pair["result"], switch_out=span["switch_out"], ready=span["ready"], switch_in=span["switch_in"])
