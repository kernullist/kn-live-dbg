"""Adversarial replay checks for captured directory event references."""
from copy import deepcopy

import io_rename_evidence as rename
import io_wait_study as study
from io_wait_objects import SOURCE_LIMIT, compare, selected_at_dispatch
from owned_module_benchmark import check, encoded, sha
from saved_etl_comparison import original


def check_objects(package, report, live, slot):
    waits = study.decode(original(package["wait_capture"], study.PACKAGE_LIMIT)[0])
    actor = study.decode(original(package["rename_actor"], rename.ACTOR_LIMIT)[0])
    raw, full = original(package["wait_objects"], SOURCE_LIMIT)
    source = study.decode(raw)
    lines = original(waits["producer"]["stdout"], study.IO["CHANGE_JOURNAL_LIMIT"])[0].splitlines(keepends=True)
    rows = [study.decode(line.removeprefix(b"\xef\xbb\xbf")) for line in lines]
    observed = live["held_wait_objects"]
    check(full and observed == report["held_wait_objects"] and observed == compare(source, sha(raw), waits, actor, live, rows, lines) and
          observed["status"] == "both_dispatcher_events_observed", "retained event references unavailable")
    objects = observed["objects"]
    check([o["generation"] for o in objects] == [1, 2] and [o["wait_slot"] for o in objects] == [0, 1] and
          all(o["before_rename"] == 0 and o["after_issuer_exit"] == 1 and o["after_rename"] == int(o["generation"] == slot)
              and o["type"] == "NotificationEvent" for o in objects) and observed["selected_object"] == objects[slot-1],
          "original wait slots or dispatcher states differ")
    cases = [
        (("issuer", "process_created"), "0"), (("thread_created",), "0"), (("tid",), 0),
        (("plan_line_sha256",), "0"*64), (("monitor_line_sha256",), "0"*64), (("roster_line_sha256",), "0"*64),
        (("copies", 1, "source"), source["copies"][3]["source"]), (("copies", 3, "retained"), source["copies"][0]["retained"]),
        (("copies", 1, "access"), 0x100001), (("copies", 0, "begin_qpc"), "0"), (("types", 1, "event_name_hex"), None),
        (("comparisons", 1, "same"), True), (("comparisons", 2, "win32"), 6),
        (("initial_states", 1, "basic_hex"), "0100000000000000"), (("before", "wait_result"), 0),
        (("after", "states", slot-1, "basic_hex"), "0000000000000000"), (("after", "alias_probes", 2-slot, "result"), 0),
        (("after", "wait_inputs"), source["after"]["wait_inputs"][::-1]), (("after", "end_qpc"), source["exit_wait"]["qpc"]),
        (("exit_wait", "result"), 258), (("exited", "states", 2-slot, "basic_hex"), "0000000000000000"),
        (("closes", 0, "win32"), 6), (("closes", 0, "qpc"), "0")
    ]
    def reject(data, journal=rows):
        value = compare(data, sha(encoded(data)), waits, actor, live, journal, lines)
        check(value["status"] != observed["status"] and not value["objects"] and value["selected_object"] is None,
              "unqualified event reference accepted")
    for path, value in cases:
        bad = deepcopy(source)
        field = bad
        for key in path[:-1]:
            field = field[key]
        field[path[-1]] = value
        reject(bad)
    bad_rows = deepcopy(rows)
    slots = bad_rows[live["native_wait_line"]-1]["event_witness"]["slots"]
    slots[0]["witness_handle"], slots[1]["witness_handle"] = slots[1]["witness_handle"], slots[0]["witness_handle"]
    reject(source, bad_rows)
    print("retained events", len(objects), "selected slot", slot, "state and identity rejection controls", len(cases)+1, flush=True)


def check_link(ctx, report, slot):
    link = report["kernel_dispatcher_object"]
    held = report["held_wait_objects"]
    obj, pair = held["objects"][slot-1], report["dispatch_result_pairs"][slot-1]
    span = report["kernel_wait"]["span"]
    check(link == selected_at_dispatch(ctx, report) and link and link["generation"] == slot and link["wait_slot"] == slot-1 and
          (link["wait_line"], link["wait_line_sha256"], link["admission_sha256"], link["held_source_sha256"]) ==
          (obj["wait_line"], obj["wait_line_sha256"], obj["admission_sha256"], held["source_sha256"]) and
          (link["dispatch_record"], link["completion_return"], link["result"]) ==
          (pair["dispatch_record"], pair["completion_return"], pair["result"]) and
          all(link[k] == span[k] for k in ("switch_out", "ready", "switch_in")) and report["kernel_signaling_thread"] is None,
          "selected event does not correspond to the original wait and kernel records")
    wrong = dict(held, selected_object=held["objects"][2-slot])
    for changes in (dict(run_relation="foreign"), dict(kernel_wait=None), dict(dispatch_result_pairs=None),
                    dict(held_wait_objects=wrong), dict(held_wait_objects=dict(held, clear_sample_qpc=["1", "2"])),
                    dict(directory_results=dict(report["directory_results"], status="incomplete"))):
        check(selected_at_dispatch(ctx, dict(report, **changes)) is None, "unqualified scheduler link accepted")
    print("selected event, scheduler wait and original completion linked; 6 link rejection controls", flush=True)
