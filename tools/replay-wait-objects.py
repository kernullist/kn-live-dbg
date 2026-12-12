"""Replay a pinned Windows event and semaphore journal."""
import argparse
import hashlib
import json
import os
import re
import stat
import sys

from owned_module_benchmark import check, decimal, encoded, fields, sha, uint
from saved_etl_comparison import digest, local_path, outputs_safe, write_result
from wait_object_claims import MAX_PROPOSAL, finish_investigation, plan_investigation
from journal_followup import plan_followup, wait_candidates


DWORD = 0xffffffff
TIMEOUT = 258
NO_MORE_ITEMS = 259
LIMIT = 128 * 1024
MAX_LINES = 32
SCHEMA = "kn.wait_objects.v1"
COLLECT = "kn.wait_objects.v2"
COLLECT_EXTRA = dict(plan=" collection", end=" snapshot_attempts observations_attempted")
COLLECT_ACTIONS = ["check_inherited_type_and_access", "retain_and_compare_duplicates",
                   "self_pss_handle_snapshot", "close_duplicates"]
COLLECT_EFFECTS = ["handles_may_extend_object_lifetime", "self_snapshot_includes_other_handles"]
LAB = "kn.wait_objects.v3"
LAB_ACCESS = 0x100001
LAB_ACTIONS = ["check_unnamed_type_and_access", "retain_and_compare_duplicates", "self_pss_handle_snapshot",
               "request_wait_approval", "one_conditional_wait", "close_duplicates"]
LAB_EFFECTS = COLLECT_EFFECTS + ["successful_wait_may_consume_signal_or_permit"]
LAB_ORDERS = [["plan", "handles", "snapshot", *middle, "close", "end"] for middle in (
    ["wait_skipped"], ["wait_offer", "wait_decision", "wait_skipped"],
    ["wait_offer", "wait_decision", "wait_intent", "wait_return", "snapshot"])]
COMMON = "schema run seq kind qpc "
EXTRA = dict(plan="mode samples spacing_ms timeout_ms pid process_created tid thread_created qpc_hz boot_id selectors",
             handles="admissions comparisons", snapshot="phase begin_qpc end_qpc capture_win32 marker_win32 walk_win32 marker_free_win32 snapshot_free_win32 objects",
             wait_intent="wait_all timeout_ms slots", wait_return="begin_qpc end_qpc result win32",
             wait_skipped="", close="close_win32", end="")
LAB_FIELDS = dict(EXTRA, plan=EXTRA["plan"] + " lab", wait_offer="challenge possible_effects",
                  wait_decision="for_challenge status elapsed_ms win32 begin_qpc end_qpc", end=COLLECT_EXTRA["end"])


def unique(pairs):
    obj = dict(pairs)
    check(len(obj) == len(pairs), "duplicate journal key")
    return obj


def optional(value, parse):
    return None if value is None else parse(value)


def items(value, count):
    check(type(value) is list and len(value) == count, "unexpected slot or comparison count")
    return value


def win32(value):
    return uint(value, DWORD)


def token(value):
    return type(value) is str and re.fullmatch("[0-9a-f]{32}", value) and int(value, 16) != 0


def read(raw, pin):
    check(len(raw) <= LIMIT and hashlib.sha256(raw).hexdigest() == digest(pin), "journal size or SHA-256 mismatch")
    *lines, tail = raw.split(b"\n")
    check(1 <= len(lines) <= MAX_LINES and len(tail) <= 24576, "missing plan or oversized journal")
    prefix, missing = [], []
    lab_orders = LAB_ORDERS
    last_seq, last_tick = -1, 0
    for i, data in enumerate(lines):
        check(0 < len(data) <= 24576, "invalid journal line size")
        row = json.loads(data.decode("utf-8-sig" if i == 0 else "utf-8"), object_pairs_hook=unique)
        check(type(row) is dict and row.get("schema") in (SCHEMA, COLLECT, LAB) and
              type(row.get("kind")) is str, "unknown journal record")
        kind = row["kind"]
        collected = row["schema"] == COLLECT
        layout = LAB_FIELDS if row["schema"] == LAB else EXTRA
        check(kind in layout, "unknown journal record")
        fields(row, COMMON + layout[kind] + (COLLECT_EXTRA.get(kind, "") if collected else ""), kind)
        seq = uint(row["seq"], 31)
        check(seq > last_seq and token(row["run"]), "invalid sequence or run identity")
        if not i:
            check(seq == 0 and kind == "plan", "missing initial plan")
        else:
            check(row["schema"] == prefix[0]["schema"] and row["run"] == prefix[0]["run"] and kind != "plan",
                  "changed provider run, schema or repeated plan")
        if collected:
            if not i:
                plan_fields(row)
                order = ["plan", "handles"] + ["snapshot"] * row["samples"] + ["close", "end"]
            check(seq < len(order) and kind == order[seq], "invalid collect sequence")
            if kind == "end":
                plan = prefix[0]
                check(uint(row["snapshot_attempts"], 8) == plan["samples"] and
                      uint(row["observations_attempted"], 128) == plan["collection"]["requested_observations"],
                      "collection charges differ from the plan")
        if row["schema"] == LAB:
            if not i:
                plan_fields(row)
            lab_orders = [path for path in lab_orders if seq < len(path) and kind == path[seq]]
            check(lab_orders, "invalid lab sequence")
            if kind == "end":
                attempts = lab_orders[0].count("snapshot")
                check(uint(row["snapshot_attempts"], 2) == attempts and
                      uint(row["observations_attempted"], 32) == attempts * len(prefix[0]["selectors"]),
                      "lab charges differ from the operation")
        if seq > last_seq + 1:
            missing.append([last_seq+1, seq-1])
        tick = optional(row["qpc"], decimal)
        if kind in ("snapshot", "wait_return", "wait_decision"):
            for field in ("begin_qpc", "end_qpc"):
                bound = optional(row[field], decimal)
                if bound is not None:
                    check(bound >= last_tick, "native clock interval regressed")
                    last_tick = bound
        if tick is not None:
            check(tick >= last_tick, "journal clock regressed")
            last_tick = tick
        if kind == "end":
            check(i == len(lines)-1 and not tail, "data after journal end")
        if not missing:
            prefix.append(row)
        last_seq = seq
    return prefix, missing, len(lines), len(tail)


def plan_fields(p):
    check(p["mode"] in ("sample", "any", "all") and uint(p["samples"], 8) and
          (p["boot_id"] is None or token(p["boot_id"])), "invalid wait plan")
    uint(p["spacing_ms"], 5000)
    uint(p["timeout_ms"], 30000)
    if p["mode"] == "sample":
        check(not p["timeout_ms"], "timeout on a passive sample")
    else:
        check(p["samples"] == 1 and not p["spacing_ms"], "sample series on a wait")
    check(win32(p["pid"]) and win32(p["tid"]) and all(decimal(p[k]) for k in ("process_created", "thread_created", "qpc_hz")),
          "missing issuing thread identity or clock frequency")
    slots = p["selectors"]
    check(type(slots) is list and 1 <= len(slots) <= 16, "invalid wait slot count")
    for slot in slots:
        fields(slot, "type source name_utf16le", "selector")
        check(slot["type"] in ("event", "semaphore") and slot["source"] in ("inherited", "named"), "invalid selector")
        name = slot["name_utf16le"]
        if slot["source"] == "named":
            check(type(name) is str and re.fullmatch(r"(?:[0-9a-f]{4}){1,260}", name) and
                  "\0" not in bytes.fromhex(name).decode("utf-16-le", "surrogatepass"), "invalid selected name")
        else:
            check(name is None, "name on inherited selection")
    if p["schema"] == COLLECT:
        c = p["collection"]
        fields(c, "mode allow_capture query_access max_observations requested_observations "
               "preflight_begin_qpc preflight_end_qpc observer_actions observer_effects", "collection approval")
        check(p["mode"] == "sample" and all(s["source"] == "inherited" for s in slots) and
              c["mode"] == "collect" and c["allow_capture"] is True and win32(c["query_access"]) == 1 and
              c["observer_actions"] == COLLECT_ACTIONS and c["observer_effects"] == COLLECT_EFFECTS,
              "invalid collection scope")
        check(len(slots) * p["samples"] == uint(c["requested_observations"], 128) <= uint(c["max_observations"], 128),
              "invalid collection budget")
        check(decimal(c["preflight_begin_qpc"]) <= decimal(c["preflight_end_qpc"]) <= decimal(p["qpc"]),
              "invalid collection preflight interval")
    if p["schema"] == LAB:
        lab = p["lab"]
        fields(lab, "mode allow_capture allow_consume unnamed_only wait_access max_satisfied max_observations "
               "approval_timeout_ms preflight_begin_qpc preflight_end_qpc observer_actions observer_effects", "lab scope")
        check(p["mode"] in ("any", "all") and all(s["source"] == "inherited" for s in slots) and
              lab["mode"] == "lab" and lab["allow_capture"] is True and lab["allow_consume"] is True and
              lab["unnamed_only"] is True and win32(lab["wait_access"]) == LAB_ACCESS and
              lab["observer_actions"] == LAB_ACTIONS and lab["observer_effects"] == LAB_EFFECTS, "invalid lab scope")
        check((len(slots) if p["mode"] == "all" else 1) <= uint(lab["max_satisfied"], 16) and
              uint(lab["max_observations"], 32) == 2 * len(slots) and uint(lab["approval_timeout_ms"]) == 5000,
              "invalid lab limits")
        check(decimal(lab["preflight_begin_qpc"]) <= decimal(lab["preflight_end_qpc"]) <= decimal(p["qpc"]),
              "invalid lab preflight interval")
    return slots


def lab_offer(plan, states, row):
    check(token(row["challenge"]) and row["challenge"] != plan["run"], "invalid wait challenge")
    effects = ["semaphore_decrement" if s["type"] == "semaphore" else
               "manual_event_satisfied" if obj["state"]["manual_reset"] else "auto_event_reset"
               for s, obj in zip(plan["selectors"], states)]
    check(row["possible_effects"] == effects, "offered effects disagree with retained object types")


def lab_decision(plan, offer, row):
    check(row["for_challenge"] == offer["challenge"], "decision belongs to another offer")
    status = row["status"]
    elapsed = uint(row["elapsed_ms"])
    timed = row["begin_qpc"] is not None and row["end_qpc"] is not None
    check(status in ("approved", "declined", "invalid_reply", "pipe_error", "expired", "clock_unavailable") and
          (win32(row["win32"]) != 0) == (status == "pipe_error"), "invalid wait approval result")
    if status != "pipe_error":
        check(timed == (status != "clock_unavailable"), "invalid wait approval clock")
        if timed:
            check((elapsed >= plan["lab"]["approval_timeout_ms"]) == (status == "expired"), "invalid wait approval interval")
    return status == "approved"


def bindings(row, slots):
    admissions = items(row["admissions"], len(slots))
    for slot, a in zip(slots, admissions):
        fields(a, "status win32", "handle admission")
        allowed = ("opened", "open_failed") if slot["source"] == "named" else (
            "opened", "flags_failed", "not_inheritable", "duplicate_failed", "standard_handle")
        check(a["status"] in allowed and bool(win32(a["win32"])) == a["status"].endswith("_failed"), "invalid handle admission")
    pairs = items(row["comparisons"], len(slots)*(len(slots)-1)//2)
    relations = []
    for i in range(len(slots)):
        for k in range(i):
            pair = pairs[len(relations)]
            if admissions[i]["status"] != "opened" or admissions[k]["status"] != "opened":
                check(pair is None, "comparison without two open handles")
                relation = "unavailable"
            else:
                fields(pair, "same win32", "handle comparison")
                same, error = pair["same"], win32(pair["win32"])
                check((same is None and error != 0) or type(same) is bool, "invalid object comparison")
                check(same is not True or error == 0, "error on equal handles")
                relation = "same" if same is True else "distinct" if same is False and error in (0, 1656) else "unavailable"
            relations.append(dict(slots=[k, i], relation=relation, native=pair))
    return admissions, relations


def slot_state(value, selector, admission, walk_ok):
    if value is None:
        return dict(status="no_handle" if admission["status"] != "opened" else "row_missing",
                    state=None, can_wait=False, pss_type=None, granted_access=None)
    check(admission["status"] == "opened", "snapshot row without an open handle")
    fields(value, "pss_type pss_flags capture_filetime granted_access state", "PSS row")
    kind, flags = win32(value["pss_type"]), win32(value["pss_flags"])
    stamp = decimal(value["capture_filetime"])
    access = optional(value["granted_access"], win32)
    check((access is not None) == bool(flags & 4), "access mask without basic handle information")
    expected = 4 if selector["type"] == "event" else 6
    typed = flags & 9 == 9 and bool((access or 0) & 1) and kind == expected
    state = value["state"]
    if not typed:
        check(state is None, "state without matching PSS type, access and flags")
        status = ("type_unavailable" if not flags & 1 or not kind else "type_mismatch" if kind != expected else
                  "query_access_unavailable" if not (access or 0) & 1 else "type_information_unavailable")
    elif kind == 4:
        fields(state, "manual_reset signaled", "event state")
        check(all(type(b) is bool for b in state.values()), "invalid event state")
        status = "observed"
    else:
        fields(state, "current_count maximum_count", "semaphore state")
        check(all(type(n) is int and -(1 << 31) <= n < (1 << 31) for n in state.values()), "invalid semaphore count width")
        status = "observed" if 0 <= state["current_count"] <= state["maximum_count"] and state["maximum_count"] > 0 else "invalid_count"
    if not walk_ok or not stamp:
        status = "snapshot_incomplete"
    return dict(status=status, state=state if status == "observed" else None, can_wait=bool((access or 0) & 0x100000),
                pss_type=kind if walk_ok and flags & 1 and kind else None, granted_access=access if walk_ok else None)


def snapshot(row, line, phase, slots, admissions):
    check(row["phase"] == phase, "unexpected snapshot phase")
    capture = win32(row["capture_win32"])
    marker, walk, free_marker, free_snapshot = [optional(row[k], win32) for k in
        ("marker_win32", "walk_win32", "marker_free_win32", "snapshot_free_win32")]
    check((marker is not None) == (capture == 0) and (free_snapshot is not None) == (capture == 0) and
          (walk is not None) == (marker == 0) and (free_marker is not None) == (marker == 0), "invalid PSS call sequence")
    values = items(row["objects"], len(slots))
    check(walk is not None or not any(v is not None for v in values), "rows without a handle walk")
    ok = (capture == marker == free_marker == free_snapshot == 0 and walk == NO_MORE_ITEMS and
          row["begin_qpc"] is not None and row["end_qpc"] is not None)
    states = [slot_state(v, s, a, ok) for v, s, a in zip(values, slots, admissions)]
    return dict(evidence_line=line, phase=phase, begin_qpc=row["begin_qpc"], end_qpc=row["end_qpc"], slots=states)


def changes(samples, slots):
    transitions, conflicts = [], []
    for i, slot in enumerate(slots):
        fixed, changing = ("manual_reset", "signaled") if slot["type"] == "event" else ("maximum_count", "current_count")
        first = {}
        previous = None
        observed = []
        for sample in samples:
            row = sample["slots"][i]
            point, line = row["state"], sample["evidence_line"]
            properties = {"pss_type": row["pss_type"], "granted_access": row["granted_access"]}
            if point is not None:
                properties[fixed] = point[fixed]
            for key, value in properties.items():
                if value is not None:
                    original, at = first.setdefault(key, (value, line))
                    if value != original:
                        conflicts.append(dict(slot=i, property=key, evidence_lines=[at, line]))
            if point is None:
                previous = None
                continue
            value = point[changing]
            if previous and previous[0] != value:
                observed.append(dict(slot=i, property=changing, before=previous[0], after=value, from_qpc=previous[2],
                                     through_qpc=sample["end_qpc"], evidence_lines=[previous[1], line]))
            previous = (value, line, sample["begin_qpc"])
        if not any(c["slot"] == i for c in conflicts):
            transitions.extend(observed)
    return transitions, conflicts


def alias_conflicts(comparisons, samples, count):
    # Equality is transitive while all selected handles are retained.
    groups = [{i} for i in range(count)]
    for pair in comparisons:
        if pair["relation"] == "same":
            a, b = pair["slots"]
            joined = groups[a] | groups[b]
            for i in joined:
                groups[i] = joined
    conflicts = []
    for index, group in enumerate(groups):
        if len(group) < 2 or index != min(group):
            continue
        edges = [n for n, pair in enumerate(comparisons) if set(pair["slots"]) <= group]
        same = [n for n in edges if comparisons[n]["relation"] == "same"]
        distinct = [n for n in edges if comparisons[n]["relation"] == "distinct"]
        source = dict(slots=sorted(group), comparison_line=2, comparison_indices=same)
        if distinct:
            conflicts.append(dict(source, reason="inconsistent_handle_comparisons", distinct_indices=distinct))
            continue
        seen, reported = {}, set()
        for sample in samples:
            for slot in sorted(group):
                row = sample["slots"][slot]
                state = row["state"] or {}
                # Access rights belong to each handle. Only object properties are shared.
                props = (("pss_type", row["pss_type"]), ("manual_reset", state.get("manual_reset")),
                         ("maximum_count", state.get("maximum_count")))
                for key, value in props:
                    if value is None or key in reported:
                        continue
                    observed = [sample["evidence_line"], slot]
                    witnesses = seen.setdefault(key, {})
                    other = next((where for (peer, prior), where in witnesses.items() if peer != slot and prior != value), None)
                    if other is not None:
                        conflicts.append(dict(source, reason="inconsistent_object_property", property=key,
                                              first_observation=other, other_observation=observed))
                        reported.add(key)
                    witnesses.setdefault((slot, value), observed)
    return conflicts


class PrefixEnded(Exception):
    pass


def slot_report(raw, rows, view, slot):
    # Each pointer is relative to its complete original JSONL record.
    pointers = {"plan": f"/selectors/{slot}", "handles": f"/admissions/{slot}", "snapshot": f"/objects/{slot}",
                "wait_offer": f"/possible_effects/{slot}", "wait_decision": "/status",
                "wait_intent": f"/slots/{slot}", "wait_return": "/result", "wait_skipped": "",
                "close": f"/close_win32/{slot}", "end": ""}
    sources, comparisons = [], []
    start = 0
    for line, row in enumerate(rows, 1):
        end = raw.index(b"\n", start) + 1
        sources.append(dict(line=line, kind=row["kind"], byte_offset=start, byte_length=end-start,
                            line_sha256=sha(raw[start:end]), json_pointer=pointers[row["kind"]]))
        if row["kind"] == "handles":
            comparisons = [dict(line=line, json_pointer=f"/comparisons/{i}", **pair)
                           for i, pair in enumerate(view["comparisons"]) if slot in pair["slots"]]
        start = end
    wait = view["wait"]
    selected = None
    effect = None
    if wait and wait["status"] == "satisfied":
        selected = slot in wait["native_satisfied_slots"]
        effect = next((item for item in wait["effects"] if item["slot"] == slot), None)
    observations = [dict(line=s["evidence_line"], phase=s["phase"], begin_qpc=s["begin_qpc"], end_qpc=s["end_qpc"],
                         **s["slots"][slot]) for s in view["snapshots"]]
    report = dict(schema="kn.wait_object_slot.v1", receipt_sha256=view["receipt_sha256"], status=view["status"],
                slot=slot, selector=view["selectors"][slot], issuer=view["issuer"], mode=view["mode"],
                wait_status=wait["status"] if wait else None, selected_by_wait=selected, effect=effect,
                comparisons=comparisons, observations=observations,
                observed_changes=[c for c in view["observed_changes"] if c["slot"] == slot],
                property_conflicts=[c for c in view["property_conflicts"] if c["slot"] == slot],
                alias_conflicts=[c for c in view["alias_conflicts"] if slot in c["slots"]],
                journal_complete=view["journal_complete"], committed_lines=view["committed_lines"],
                missing_sequences=view["missing_sequences"], trailing_bytes=view["trailing_bytes"], sources=sources)
    if "collection" in view:
        report["collection"] = view["collection"]
    if "lab" in view:
        report["lab"] = view["lab"]
    return report


def issuing_thread(plan):
    return {k: plan[k] for k in ("run", "pid", "process_created", "tid", "thread_created", "qpc_hz", "boot_id")}


def replay(raw, pin, slot, rows, missing, total, tail):
    p = rows[0]
    slots = plan_fields(p)
    if slot is not None:
        uint(slot, len(slots)-1)
    roster = list(range(len(slots)))
    pos = 1
    def take(kind):
        nonlocal pos
        if pos == len(rows):
            raise PrefixEnded
        check(rows[pos]["kind"] == kind, "journal record differs from the planned operation")
        pos += 1
        return rows[pos-1], pos
    comparisons, samples = [], []
    admissions = closing = None
    lab = None if p["schema"] != LAB else dict(p["lab"], offer_line=None, possible_effects=None,
                                               decision_line=None, decision=None)
    passive = p["mode"] == "sample"
    wait = None if passive else dict(mode=p["mode"], timeout_ms=p["timeout_ms"], slots=roster, status="unobserved", call_relation=None, intent_line=None,
                                     return_line=None, result=None, win32=None, native_satisfied_slots=[], effects=[])
    ended = False
    try:
        bound, _ = take("handles")
        admissions, comparisons = bindings(bound, slots)
        for _ in range(p["samples"]):
            row, line = take("snapshot")
            samples.append(snapshot(row, line, "sample" if passive else "before", slots, admissions))
            if p["schema"] in (COLLECT, LAB):
                access = LAB_ACCESS if lab else 1
                check(all(obj is None or obj["granted_access"] in (None, access) for obj in row["objects"]),
                      "restricted snapshot access differs from the plan")
        if not passive:
            ready = (all(s["status"] == "observed" and s["can_wait"] for s in samples[0]["slots"]) and
                     all(pair["relation"] == "distinct" for pair in comparisons))
            if ready and lab:
                offer, line = take("wait_offer")
                lab_offer(p, samples[0]["slots"], offer)
                lab.update(offer_line=line, possible_effects=offer["possible_effects"])
                decision, line = take("wait_decision")
                ready = lab_decision(p, offer, decision)
                lab.update(decision_line=line, decision={k: decision[k] for k in
                           ("status", "elapsed_ms", "win32", "begin_qpc", "end_qpc")})
            if ready:
                intent, line = take("wait_intent")
                order = items(intent["slots"], len(slots))
                check([uint(i, 15) for i in order] == roster and intent["wait_all"] is (p["mode"] == "all") and
                      win32(intent["timeout_ms"]) == p["timeout_ms"], "wait operands differ from the plan")
                wait.update(intent_line=line, status="return_unobserved")
                returned, line = take("wait_return")
                result = win32(returned["result"])
                error = optional(returned["win32"], win32)
                check((error is not None) == (result == DWORD), "invalid wait error")
                status = ("satisfied" if result < len(slots) else "timeout" if result == TIMEOUT else
                          "failed" if result == DWORD else "unexpected_return")
                selected = (roster if p["mode"] == "all" else [result]) if status == "satisfied" else []
                if status in ("satisfied", "timeout"):
                    wait["call_relation"] = "waits_for_all_of" if p["mode"] == "all" else "waits_for_any_of"
                wait.update(return_line=line, status=status, result=result, win32=error, begin_qpc=returned["begin_qpc"],
                            end_qpc=returned["end_qpc"], native_satisfied_slots=selected)
                row, line = take("snapshot")
                samples.append(snapshot(row, line, "after", slots, admissions))
                if lab:
                    check(all(obj is None or obj["granted_access"] in (None, LAB_ACCESS) for obj in row["objects"]),
                          "post-wait access differs from the lab plan")
            else:
                _, line = take("wait_skipped")
                wait.update(status="skipped", skip_line=line)
        row, _ = take("close")
        closing = [optional(v, win32) for v in items(row["close_win32"], len(slots))]
        check(all((v is not None) == (a["status"] == "opened") for v, a in zip(closing, admissions)), "close without admitted handle")
        take("end")
        check(pos == len(rows), "unexpected records after end")
        ended = True
    except PrefixEnded:
        pass
    transitions, conflicts = changes(samples, slots)
    aliases = alias_conflicts(comparisons, samples, len(slots))
    disputed = {c["slot"] for c in conflicts} | {i for c in aliases for i in c["slots"]}
    if wait and wait["status"] == "satisfied":
        for i in wait["native_satisfied_slots"]:
            if i in disputed:
                continue
            state = samples[0]["slots"][i]["state"]
            action = ("semaphore_decrement" if slots[i]["type"] == "semaphore" else
                      "manual_event_satisfied" if state["manual_reset"] else "auto_event_reset")
            approval = [lab["offer_line"], lab["decision_line"]] if lab else []
            wait["effects"].append(dict(slot=i, action=action, evidence_lines=[
                samples[0]["evidence_line"], *approval, wait["intent_line"], wait["return_line"]]))
    complete = (ended and not disputed and all(v == 0 for v in closing) and all(p["relation"] != "unavailable" for p in comparisons) and
                all(s["status"] == "observed" for sample in samples for s in sample["slots"]) and
                (passive or wait["status"] in ("satisfied", "timeout")) and all(row["qpc"] is not None for row in rows) and
                (passive or (wait.get("begin_qpc") is not None and wait.get("end_qpc") is not None)))
    view = dict(schema="kn.wait_object_assessment.v1", receipt_sha256=pin, status="complete" if complete else "partial",
                journal_complete=ended, qualified_prefix_lines=len(rows), committed_lines=total, missing_sequences=missing,
                trailing_bytes=tail, issuer=issuing_thread(p),
                mode=p["mode"], selectors=slots, admissions=admissions, comparisons=comparisons, snapshots=samples,
                wait=wait, observed_changes=[change for change in transitions if change["slot"] not in disputed],
                property_conflicts=conflicts, alias_conflicts=aliases, close_win32=closing)
    if p["schema"] == COLLECT:
        # Count all attempts in the contiguous prefix, including failed PSS
        # calls. A torn journal cannot establish the total cost or cleanup.
        view["collection"] = dict(p["collection"], recorded_snapshot_attempts=len(samples),
                                  recorded_observations=len(slots) * len(samples), totals_confirmed=ended,
                                  close_win32=closing)
    if lab:
        view["lab"] = dict(lab, recorded_snapshot_attempts=len(samples), recorded_observations=len(slots) * len(samples),
                           totals_confirmed=ended, close_win32=closing, wait_intent_line=wait["intent_line"],
                           wait_return_line=wait["return_line"])
    return view if slot is None else slot_report(raw, rows, view, slot)


def assess(raw, pin, slot=None):
    return replay(raw, pin, slot, *read(raw, pin))


def graph(raw, pin, expected=None, *, records=(), scope=None, head=None):
    import wait_object_graph
    operation = None
    if records or scope is not None or head is not None:
        # An operation summary is not evidence. Derive every parent fact
        # from this exact independently pinned history, including on replay.
        from wait_lab_journal import evaluate
        check(records and scope is not None and head and sha(records[-1]) == digest(head), "different graph head")
        operation, journal_bytes = evaluate(records, scope)
        check(journal_bytes == raw, "operation and child journal differ")
    journal = read(raw, pin)
    view = replay(raw, pin, None, *journal)
    result = wait_object_graph.build(raw, view, journal[0], operation=operation, records=records)
    return wait_object_graph.result(result, expected)


def investigate(raw, pin, slot, budget, proposal_stream=None):
    journal = read(raw, pin)
    rows, _, committed, _ = journal
    plan = rows[0]
    uint(slot, len(plan_fields(plan)) - 1)
    uint(budget, MAX_LINES)
    proposal = proposal_hash = None
    if proposal_stream is not None:
        data = proposal_stream.read(MAX_PROPOSAL + 1)
        check(0 < len(data) <= MAX_PROPOSAL, "invalid proposal size")
        proposal = json.loads(data.decode("utf-8-sig"), object_pairs_hook=unique)
        proposal_hash = sha(data)
    report, proposed = plan_investigation(pin, plan, issuing_thread(plan), slot, committed, budget, proposal, proposal_hash)
    if plan["schema"] == COLLECT:
        report["collection"] = plan["collection"]
    if plan["schema"] == LAB:
        report["lab"] = plan["lab"]
    if committed > budget:
        return plan_followup(report, (), MAX_LINES, LIMIT)
    view = replay(raw, pin, None, *journal)
    if "collection" in view:
        report["collection"] = view["collection"]
    if "lab" in view:
        report["lab"] = view["lab"]
    finish_investigation(report, proposed, plan, slot_report(raw, rows, view, slot), view["wait"])
    candidates = wait_candidates(view, slot, report["coverage"]["planned_snapshots"])
    return plan_followup(report, candidates, MAX_LINES, LIMIT)


def main():
    # argparse can print usage before a proposal on stdin is read.
    proposal_input = sys.stdin if any(a.split("=", 1)[0] == "--check-claims" for a in sys.argv[1:]) else None
    if not outputs_safe(sys.argv[1:], proposal_input):
        return 2
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("journal")
    parser.add_argument("--sha256", action="append", required=True)
    parser.add_argument("--slot", type=int, action="append", help="report one zero-based slot with byte ranges in the original journal")
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--graph", action="count", help="replay the complete wait expression and retained object identities")
    parser.add_argument("--check-graph", action="append", help="compare --graph output with an independently saved SHA-256")
    modes.add_argument("--check-report", help="compare the reproduced slot report with its saved SHA-256")
    modes.add_argument("--investigate", action="store_true", help="evaluate historical claims about the selected slot")
    modes.add_argument("--check-claims", action="store_true", help="verify a UTF-8 proposal from standard input against the selected slot")
    parser.add_argument("--max-lines", type=int, action="append", help="investigation budget in committed lines (0 to 32)")
    args = parser.parse_args()
    try:
        if args.graph or args.check_graph:
            check(args.graph == 1 and len(args.sha256) == 1 and not args.slot and len(args.check_graph or []) <= 1,
                  "expected one graph over one pinned journal")
        investigation = args.investigate or args.check_claims
        if investigation:
            check(len(args.sha256) == 1 and args.slot and len(args.slot) == 1, "expected one journal digest and one slot")
        if args.max_lines:
            check(investigation and len(args.max_lines) == 1, "expected one investigation line budget")
        slot = args.slot[-1] if args.slot else None
        path, pin = local_path(args.journal), digest(args.sha256[-1].lower())
        expected = digest(args.check_report.lower()) if args.check_report is not None else None
        check(expected is None or slot is not None, "a saved slot report requires --slot")
        check(stat.S_ISREG(path.stat().st_mode), "regular journal required")
        flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NONBLOCK", 0)
        with os.fdopen(os.open(path, flags), "rb") as stream:
            if not outputs_safe(sys.argv[1:], stream):
                return 2
            check(stat.S_ISREG(os.fstat(stream.fileno()).st_mode), "regular journal required")
            raw = stream.read(LIMIT+1)
            if args.graph:
                report, code = graph(raw, pin, args.check_graph[0] if args.check_graph else None)
                return write_result(encoded(report)) or code
            if investigation:
                budget = args.max_lines[0] if args.max_lines else MAX_LINES
                check(not args.check_claims or sys.stdin is not None, "expected a proposal on standard input")
                report = investigate(raw, pin, slot, budget, sys.stdin.buffer if args.check_claims else None)
                ok = report["status"] == "evaluated" and report["replay_status"] == "complete"
                return write_result(encoded(report)) or int(not ok)
            report = assess(raw, pin, slot)
            payload = encoded(report)
            if expected is not None:
                actual = sha(payload)
                result = dict(schema="kn.wait_object_slot_check.v1", receipt_sha256=pin, slot=slot,
                              report_sha256=actual, matched=expected == actual, status=report["status"])
                return write_result(encoded(result)) or int(not result["matched"] or report["status"] != "complete")
            return write_result(payload) or int(report["status"] != "complete")
    except (OSError, ValueError, KeyError, TypeError, RecursionError) as exc:
        if outputs_safe(sys.argv[1:]):
            print(f"Wait object replay failed: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
