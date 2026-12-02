"""Compare an original rename call with the NTFS records returned to a waiting request."""
import re
import struct

import io_wait_study as study
from owned_module_benchmark import check, decimal, fields, sha, uint
from saved_etl_comparison import digest, original


ACTOR_LIMIT = 2 << 20
PACKAGE_LIMIT = 6 << 20
MATCHED_RELATIONS = ("matched_rename", "matched_rename_names")


def octets(text, maximum, exact=None):
    check(type(text) is str and len(text) <= maximum*2 and len(text) % 2 == 0 and
          re.fullmatch(r"[0-9a-f]*", text), "invalid original hex field")
    data = bytes.fromhex(text)
    check(exact is None or len(data) == exact, "original field size mismatch")
    return data


def snapshot(r):
    fields(r, "file_id_info_hex id_win32 final_name_utf16le name_win32", "rename file snapshot")
    ident = name = None
    if uint(r["id_win32"], 0xffffffff):
        check(r["file_id_info_hex"] is None, "file ID on failed query")
    else:
        ident = octets(r["file_id_info_hex"], 24, 24)
    if uint(r["name_win32"], 0xffffffff):
        check(r["final_name_utf16le"] is None, "name on failed query")
    else:
        name = octets(r["final_name_utf16le"], 65534)
        check(name and len(name) % 2 == 0, "invalid Windows name extent")
        name = name.decode("utf-16-le", "surrogatepass")
        check("\0" not in name, "invalid normalized file name")
    return ident, name


def rename_argument(text, width):
    raw = octets(text, 65600)
    base = 2*width + 4
    if len(raw) < base+4 or any(raw[:2*width]) or raw[-2:] != b"\0\0":
        return None
    length = struct.unpack_from("<I", raw, 2*width)[0]
    if not length or length % 2 or len(raw) != base+length+2:
        return None
    return raw[base:-2].decode("utf-16-le", "surrogatepass")


def validate_actor(actor):
    fields(actor, "schema process tid thread_created qpc_frequency access share disposition inheritable file_handle thread_reference "
           "file_reference parent_before file_before call file_final parent_final", "rename actor")
    check(actor["schema"] == "kn.io_rename_actor.v1", "unexpected actor source")
    fields(actor["process"], "pid process_created", "actor process")
    check(uint(actor["process"]["pid"], 0xffffffff) and uint(actor["tid"], 0xffffffff) and
          decimal(actor["process"]["process_created"]) and decimal(actor["thread_created"]), "invalid actor generation")
    for key in ("file_handle", "thread_reference", "file_reference"):
        check(decimal(actor[key]), "invalid owned handle")
    for key in ("access", "share", "disposition"):
        uint(actor[key], 0xffffffff)
    check(type(actor["inheritable"]) is bool, "invalid file inheritance flag")
    if actor["qpc_frequency"] is not None:
        decimal(actor["qpc_frequency"])
    for key in ("parent_before", "file_before", "parent_final", "file_final"):
        snapshot(actor[key])
    c = actor["call"]
    if c is None:
        return
    fields(c, "run plan_line_sha256 monitor_line monitor_line_sha256 sample_slots tid handle info_class rename_info_hex "
           "begin_ms begin_qpc end_qpc end_ms win32 file_after", "rename call")
    check(type(c["run"]) is str and re.fullmatch("[0-9a-f]{32}", c["run"]), "invalid provider run")
    digest(c["plan_line_sha256"])
    digest(c["monitor_line_sha256"])
    check(uint(c["monitor_line"], 128) and uint(c["tid"], 0xffffffff) and decimal(c["handle"]), "invalid rename call context")
    check(type(c["sample_slots"]) is list and len(c["sample_slots"]) == 2 and
          all(uint(i, study.MAX_SAMPLES) for i in c["sample_slots"]), "invalid observed sample slots")
    for key in ("begin_ms", "end_ms", "begin_qpc", "end_qpc"):
        if c[key] is not None:
            decimal(c[key])
    uint(c["win32"], 0xffffffff)
    uint(c["info_class"], 0xffffffff)
    octets(c["rename_info_hex"], 65600)
    snapshot(c["file_after"])


def match(actor, package, wait, rows, result):
    basic = package["schema"] in study.BASIC_CAPTURES
    c = actor["call"]
    if c is None:
        return "rename_not_attempted"
    if c["win32"]:
        return "rename_failed"
    timing = wait["journal_timing"]
    if (not timing or wait["sources_status"] != "complete" or wait["thread_binding"] != "same_live_thread" or not rows or
            timing["trailing_bytes"] or len(rows) != len(timing["event_lines"]) or rows[-1]["kind"] != "end"):
        return "wait_capture_incomplete"
    lines = {e["line"]: e for e in timing["event_lines"]}
    monitor = lines.get(c["monitor_line"])
    if (not monitor or monitor["kind"] != "monitor" or c["monitor_line_sha256"] != monitor["line_sha256"] or
            c["plan_line_sha256"] != lines[1]["line_sha256"] or c["run"] != rows[0]["run"]):
        return "capture_identity_conflict"
    before, after = rows[0]["rename_reference"], rows[-1]["rename_reference"]
    refs = (before, after)
    if any(not r or r["win32"] or r["thread_handle"] != actor["thread_reference"] or
           r["file_handle"] != actor["file_reference"] for r in refs):
        return "actor_references_unavailable"
    ident = dict(**actor["process"], tid=actor["tid"], thread_created=actor["thread_created"])
    if (ident["pid"] == rows[0]["pid"] or c["tid"] != actor["tid"] or c["handle"] != actor["file_handle"] or len({
            actor["file_handle"], actor["thread_reference"], actor["file_reference"]}) != 3 or
            any(r["identity"]["thread_wait"] != 258 or any(r["identity"][k] != v for k, v in ident.items()) for r in refs)):
        return "actor_identity_conflict"
    if (actor["access"], actor["share"], actor["disposition"], actor["inheritable"], c["info_class"]) != (0x10080, 0, 1, False, 3):
        return "rename_ownership_unqualified"
    file_id, old = snapshot(actor["file_before"])
    new_id, new = snapshot(c["file_after"])
    parent, directory = snapshot(actor["parent_before"])
    if (not file_id or not parent or not directory or not old or not new or file_id != new_id or
            snapshot(actor["file_final"]) != (file_id, new) or snapshot(actor["parent_final"]) != (parent, directory) or
            parent[:8] != file_id[:8] or not any(file_id[8:16]) or not any(parent[8:16]) or parent == file_id or
            any(file_id[16:] + parent[16:])):
        return "file_identity_unqualified"
    for ref, name in zip(refs, (old, new), strict=True):
        if ref["identity"]["file_id_info_hex"] != file_id.hex() or ref["identity"]["normalized_name_sha256"] != sha(name.encode("utf-16-le", "surrogatepass")):
            return "independent_file_reference_conflict"
    dest = rename_argument(c["rename_info_hex"], package["host"]["pointer_bytes"])
    old_dir, _, old_leaf = old.rpartition("\\")
    new_dir, _, new_leaf = new.rpartition("\\")
    if dest != new or old_dir != directory or new_dir != directory or not old_leaf or not new_leaf or old_leaf == new_leaf:
        return "rename_name_conflict"

    matches = []
    if {r["generation"] for r in timing["notification_results"]} != {1, 2} or package["request_count"] != 2:
        return "notification_coverage_unqualified"
    for change in timing["notification_results"]:
        entries = change["entries"]
        if change["buffer_status"] not in ("decoded", "cancelled"):
            return "notification_coverage_unqualified"
        if [e["action"] for e in entries] != [4, 5]:
            continue
        same_names = all(e["name_utf16le"] == leaf.encode("utf-16-le", "surrogatepass").hex()
                         for e, leaf in zip(entries, (old_leaf, new_leaf), strict=True))
        if same_names and (basic or all(e["file_id_le"] == file_id[8:16].hex() and e["parent_file_id_le"] == parent[8:16].hex()
                                        for e in entries)):
            matches.append(change)
    if len(matches) != 1:
        return "notification_unmatched" if not matches else "notification_ambiguous"
    change, = matches
    gen, wait_line = change["generation"], change["satisfied_wait_line"]
    w = next((w for w in wait["wait_sets"] if w["wait_line"] == wait_line), None)
    if not w or w["waiting_with_sole_signaled_generation"] != gen or gen not in w["waiting_with_in_call_signals"]:
        return "wait_selection_unqualified"
    if {m["generation"] for m in w["members"]} != {1, 2} or any(not m["pending_probe_line"] for m in w["members"]):
        return "wait_selection_unqualified"
    directories = [rows[m["admit_line"]-1] for m in w["members"]]
    if len({(d["volume"], d["file_id"]) for d in directories}) != 2:
        return "watched_directory_conflict"
    member = next(m for m in w["members"] if m["generation"] == gen)
    admission = rows[member["admit_line"]-1]
    if (member["result_line"] != change["result_line"] or
            admission["volume"] != str(int.from_bytes(parent[:8], "little")) or admission["file_id"] != parent[8:].hex()):
        return "watched_directory_conflict"
    first, trigger = c["sample_slots"]
    samples = package["sampler"]["samples"]
    if first not in w["waiting_samples"] or trigger != first+1 or trigger > len(samples):
        return "waiting_sample_unqualified"
    trigger_link = wait["sample_links"][trigger-1]
    if (trigger_link["reported_thread_state"] != 5 or wait_line not in trigger_link["touching_wait_lines"] or
            int(samples[trigger-1]["start_tick_ms"]) <= int(w["start_tick_ms"])):
        return "waiting_sample_unqualified"
    witness = rows[wait_line-1]["event_witness"]
    roster = rows[wait_line-1]["generations"]
    slot = witness["slots"][roster.index(gen)]
    clear = slot["first_clear"]
    ticks = (before["begin_qpc"], before["end_qpc"], witness["wait_begin_qpc"],
             (clear or {}).get("begin_qpc"), (clear or {}).get("end_qpc"), c["begin_qpc"],
             witness["wait_return_qpc"], c["end_qpc"], after["begin_qpc"], after["end_qpc"])
    if (not all(ticks) or not actor["qpc_frequency"] or actor["qpc_frequency"] != rows[0]["event_qpc_frequency"] or
            not c["begin_ms"] or not c["end_ms"]):
        return "clock_unavailable"
    pre, held, begin, clear_lo, clear_hi, call, returned, finished, verify, through = map(int, ticks)
    call_ms = int(c["begin_ms"])
    if (not (0 < pre <= held < begin < clear_lo <= clear_hi <= call < returned <= verify <= through) or
            not (call <= finished <= verify) or call_ms > int(w["end_tick_ms"]) or
            not (int(samples[trigger-1]["end_tick_ms"]) <= call_ms <= int(c["end_ms"]))):
        return "clock_order_conflict"
    if any(probe and probe["wait_result"] == 0 and int(probe["end_qpc"]) <= call
           for probe in (slot["before"], slot["first_signal"], slot["after"])):
        return "signal_predates_rename"
    result.update(actor=ident, request_generation=gen, changed_file_id_info_hex=file_id.hex(), parent_id_info_hex=parent.hex(),
                  wait_event_handle=slot["wait_input"], native_wait_line=wait_line, rename_sample_slots=[first, trigger],
                  journal_records=[lines[i] for i in sorted({1, c["monitor_line"], member["admit_line"], member["submit_line"],
                    member["pending_probe_line"], wait_line, change["result_line"], len(rows)})], notification=change)
    if basic:
        result["file_identity_source"] = "held_handles"
        return "matched_rename_names"
    return "matched_rename"


def assess(package, pin):
    from io_wait_objects import CAPTURES, SOURCE_LIMIT, compare
    object_mode = isinstance(package, dict) and package.get("schema") in CAPTURES
    fields(package, "schema wait_capture rename_actor" + (" wait_objects" if object_mode else ""), "directory rename capture")
    basic = package["schema"] in ("kn.io_basic_rename_capture.v1", "kn.io_basic_result_rename_capture.v1", CAPTURES[0])
    result_mode = object_mode or package["schema"] in ("kn.io_basic_result_rename_capture.v1", "kn.io_extended_result_rename_capture.v1")
    timed = package["schema"] == "kn.io_timed_rename_capture.v1"
    check(basic or timed or result_mode or package["schema"] == "kn.io_rename_capture.v1", "unexpected rename package")
    wait_raw, full_wait = original(package["wait_capture"], study.PACKAGE_LIMIT)
    actor_raw, full_actor = original(package["rename_actor"], ACTOR_LIMIT)
    check(full_actor and full_wait, "incomplete original rename sources")
    waits, actor = study.decode(wait_raw), study.decode(actor_raw)
    expected = study.TIMED_ANY_CAPTURE if timed else study.BASIC_ANY_CAPTURE if basic else study.CHANGE_ANY_CAPTURE
    if result_mode:
        expected = study.BASIC_RESULT_CAPTURE if basic else study.EXTENDED_RESULT_CAPTURE
    check(waits["schema"] == expected,
          "rename source and wait-any capture disagree")
    validate_actor(actor)
    report = study.assess(waits, sha(wait_raw))
    data, full = original(waits["producer"]["stdout"], study.IO["CHANGE_JOURNAL_LIMIT"])
    rows = [study.decode(line.removeprefix(b"\xef\xbb\xbf")) for line in data.split(b"\n")[:-1]] if full and report["journal_timing"] else []
    result = dict(schema="kn.io_rename_comparison.v1", capture_sha256=pin, wait_capture_sha256=sha(wait_raw),
                  rename_actor_sha256=sha(actor_raw), journal_sha256=report["journal_sha256"], actor=None,
                  request_generation=None, native_wait_line=None, notification=None, journal_records=[],
                  kernel_signaling_thread=None, kernel_irp_generation=None)
    if basic:
        result.update(schema="kn.io_basic_rename_comparison.v1", notification_api="ReadDirectoryChangesW", file_identity_source=None)
    result["relation"] = match(actor, waits, report, rows, result)
    if object_mode:
        raw, full_source = original(package["wait_objects"], SOURCE_LIMIT)
        check(full_source, "incomplete retained event source")
        result.update(schema="kn.io_directory_object_comparison.v1",
                      held_wait_objects=compare(study.decode(raw), sha(raw), waits, actor, result, rows, data.splitlines(keepends=True)))
    return result
