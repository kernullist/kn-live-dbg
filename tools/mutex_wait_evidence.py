"""Replay cooperative mutex lifetimes against the original two-root Windows wait traversals."""
import io
import json
from pathlib import Path
import re
import runpy

from owned_module_benchmark import check, fields, sha, uint
from saved_etl_comparison import DIAGNOSTIC, digest, original


WCT = runpy.run_path(str(Path(__file__).with_name("replay-wait-chain.py")))
ACTOR_LIMIT, JOURNAL_LIMIT, SERIES_LIMIT, PACKAGE_LIMIT = 16 << 10, 96 << 10, WCT["CAPTURE_LIMIT"], 1 << 20
ACQUIRED, ABANDONED, TIMEOUT, FAILED = 0, 128, 258, 0xffffffff
RESULTS = {ACQUIRED: "acquired", ABANDONED: "abandoned_acquired", TIMEOUT: "timed_out", FAILED: "failed"}
SCENARIOS = ("one-way", "reciprocal", "retry", "abandoned", "interrupted")
LOCAL_SCENARIOS = (*SCENARIOS, "serial")


def decode(raw):
    return json.loads(raw.decode("utf-8"), object_pairs_hook=WCT["unique_object"])


def token(value):
    check(type(value) is str and re.fullmatch(r"[0-9a-f]{32}", value) and value != "0" * 32, "invalid run or boot identity")
    return value


def tick(value):
    n = WCT["qpc"](value)
    check(n is not None and n > 0, "missing QPC witness")
    return n


def identity(value):
    fields(value, "pid process_created", "launched process")
    check(uint(value["pid"], FAILED) > 0 and WCT["creation"](value["process_created"]), "unbound launched process")


def result(row):
    n = uint(row["result"], FAILED)
    check(n in RESULTS, "unknown wait result")
    WCT["check_result"](n != FAILED, row["error"])
    return n


def read_actor(record, slot, *, launched=False):
    fields(record, "process terminated_by_coordinator exit_code stdout stderr", "mutex participant")
    identity(record["process"])
    killed = record["terminated_by_coordinator"]
    check(type(killed) is bool and type(record["exit_code"]) is int, "invalid participant disposition")
    data, intact = original(record["stdout"], ACTOR_LIMIT)
    err, err_intact = original(record["stderr"], DIAGNOSTIC)
    exited = not killed and record["exit_code"] == 0 and intact and err_intact and not err
    lines = data.split(b"\n")
    tail = lines.pop()
    check(not exited or not tail, "incomplete final participant line")
    check(2 <= len(lines) <= 32, "missing participant admission or excess records")
    header, acquisition, *events = (decode(line) for line in lines)
    fields(header, "schema event witness_id slot boot_id qpc_hz root same_objects" + (" command_utf16le_sha256" if launched else ""), "mutex participant start")
    check(header["event"] == "start" and header["schema"] == ("kn.mutex_actor.v2" if launched else "kn.mutex_actor.v1") and uint(header["slot"], 1) == slot,
          "wrong participant admission")
    token(header["witness_id"])
    if header["boot_id"] is not None:
        token(header["boot_id"])
    tick(header["qpc_hz"])
    WCT["requested_generation"](header["root"])
    check(all(header["root"][k] == val for k, val in record["process"].items()), "actor differs from launched process")
    matches = header["same_objects"]
    check(type(matches) is list and len(matches) == 2 and all(type(m) is bool for m in matches), "missing object comparisons")
    fields(acquisition, "event object begin end result error", "initial mutex acquisition")
    check(acquisition["event"] == "acquire" and uint(acquisition["object"], 1) == slot and result(acquisition) == ACQUIRED
          and tick(acquisition["begin"]) <= tick(acquisition["end"]), "invalid initial ownership")
    cursor = tick(acquisition["end"])
    own, peer_owned, pending, finish = True, False, None, None
    owner = dict(object=slot, acquired_qpc=acquisition["end"], acquired_line=2, until_qpc=None, until_line=None, end=None)
    waits, release_failures = [], []
    for line, row in enumerate(events, 3):
        check(type(row) is dict and finish is None, "journal continued after exit")
        event = row.get("event")
        if event == "wait_begin":
            fields(row, "event attempt object timeout_ms qpc", event)
            check(own and not peer_owned and pending is None and uint(row["attempt"], 8) == len(waits) + 1 and
                  uint(row["object"], 1) == 1 - slot and uint(row["timeout_ms"], 30000) > 0, "ambiguous mutex wait instance")
            stamp = tick(row["qpc"])
            pending = dict(attempt=row["attempt"], object=row["object"], timeout_ms=row["timeout_ms"], begin_qpc=row["qpc"],
                           begin_line=line, return_qpc=None, return_line=None, outcome="unobserved", win32_error=None,
                           sightings=[], outstanding_interval_qpc=None)
            waits.append(pending)
        elif event == "wait_end":
            fields(row, "event attempt qpc result error", event)
            check(pending is not None and uint(row["attempt"], 8) == pending["attempt"], "return outside the recorded wait")
            stamp = tick(row["qpc"])
            n = result(row)
            pending.update(return_qpc=row["qpc"], return_line=line, outcome=RESULTS[n], win32_error=row["error"])
            peer_owned = n in (ACQUIRED, ABANDONED)
            pending = None
        elif event == "release":
            fields(row, "event object begin end ok error", event)
            obj = uint(row["object"], 1)
            check(pending is None and (own if obj == slot else peer_owned), "release without ownership")
            check(cursor <= tick(row["begin"]) <= tick(row["end"]), "reversed release")
            stamp = tick(row["end"])
            WCT["check_result"](row["ok"], row["error"])
            if not row["ok"]:
                release_failures.append(line)
            else:
                if obj == slot:
                    check(not peer_owned, "primary mutex released before acquired peer mutex")
                    own = False
                    owner.update(until_qpc=row["begin"], until_line=line, end="explicit_release")
                else:
                    peer_owned = False
        elif event == "finish":
            fields(row, "event qpc owning", event)
            check(pending is None and not peer_owned and type(row["owning"]) is bool and row["owning"] == own,
                  "finish contradicts outstanding wait or ownership")
            stamp = tick(row["qpc"])
            finish = line
            if own:
                owner.update(until_qpc=row["qpc"], until_line=line, end="still_owned_at_last_actor_marker")
        else:
            raise ValueError("unknown participant event")
        check(cursor <= stamp, "participant clock regressed")
        cursor = stamp
    check(not exited or finish is not None, "successful participant omitted its finish")
    if own and owner["until_qpc"] is None:
        # The last complete line brackets earlier ownership even if a later return or exit was lost.
        owner.update(until_qpc=str(cursor), until_line=len(lines), end="still_owned_at_last_actor_marker")
    actor = dict(root=header["root"], transcript_sha256=record["stdout"]["original_sha256"], complete=bool(exited and finish),
                witness_id=header["witness_id"], boot_id=header["boot_id"], qpc_hz=header["qpc_hz"],
                same_objects=matches, owner=owner, waits=waits, release_failures=release_failures, last_qpc=cursor, finish_line=finish)
    if launched:
        actor["command_utf16le_sha256"] = digest(header["command_utf16le_sha256"])
    return actor


def object_spelling(info):
    fields(info, "ntstatus utf16le", "retained native mutex name")
    status = uint(info["ntstatus"], FAILED)
    raw = info["utf16le"]
    if raw is None:
        return None
    check(status == 0 and type(raw) is str and 0 < len(raw) <= 2048 and len(raw) % 4 == 0 and
          re.fullmatch(r"[0-9a-f]+", raw), "invalid retained UTF-16 mutex name")
    return bytes.fromhex(raw).decode("utf-16-le")


def correlate(wct, assessed, actors, names, unmatched):
    for i, a in enumerate(actors):
        owner = actors[1-i]["owner"]
        for raw, row in zip(wct["rounds"], assessed["rounds"]):
            view = row["views"][i]
            path = view["peer_path"]
            if len(path) != 1 or path[0]["semantics"] != "mutex":
                continue
            native = raw["views"][i]
            timing = native["timing"]
            if None in (timing["begin"], timing["end"], raw["begin_qpc"], raw["end_qpc"]):
                continue
            lo, hi = tick(timing["begin"]), tick(timing["end"])
            if not (tick(owner["acquired_qpc"]) + 1 < lo and hi + 1 < tick(owner["until_qpc"])):
                continue
            # A mutex type and an owner TID alone cannot select one of several mutexes held by the same thread.
            comparison = native["mutex_names"][0]
            name_pointer = f"/rounds/{row['round']-1}/views/{i}/mutex_names/0"
            if (comparison["node"] != 1 or comparison["slot"] != 1-i or
                    comparison["name_utf16le"] != names[1-i].encode("utf-16-le").hex()):
                unmatched.append(dict(round=row["round"], actor=i, name_comparison=name_pointer,
                                      retained_name=f"/objects/{1-i}/native_name"))
                continue
            for call in a["waits"]:
                if call["return_qpc"] is not None and tick(call["begin_qpc"]) + 1 < lo and hi + 1 < tick(call["return_qpc"]):
                    call["sightings"].append(dict(round=row["round"], query_qpc=[str(lo), str(hi)],
                          timing=f"/rounds/{row['round']-1}/views/{i}/timing", name_comparison=name_pointer,
                          retained_name=f"/objects/{1-i}/native_name", evidence=path[0]["evidence"]))
                    break
        for call in a["waits"]:
            seen = call["sightings"]
            if (call["outcome"] in ("acquired", "abandoned_acquired") and
                    (seen or tick(owner["acquired_qpc"]) + 1 < tick(call["begin_qpc"]))):
                check(tick(call["return_qpc"]) + 1 >= tick(owner["until_qpc"]),
                      "acquisition completed while the selected peer still owned the mutex")
            if len(seen) >= 2:
                # The unknown instants of the first and last observations lie inside their call brackets.
                lo, hi = tick(seen[0]["query_qpc"][1]) + 1, tick(seen[-1]["query_qpc"][0]) - 1
                if lo < hi:
                    call["outstanding_interval_qpc"] = [str(lo), str(hi)]
    intersections = []
    for left in actors[0]["waits"]:
        for right in actors[1]["waits"]:
            a, b = left["outstanding_interval_qpc"], right["outstanding_interval_qpc"]
            if a and b:
                lo, hi = max(tick(a[0]), tick(b[0])), min(tick(a[1]), tick(b[1]))
                if lo < hi:
                    witnesses = []
                    for slot, call in enumerate((left, right)):
                        actor, peer = actors[slot], actors[1-slot]
                        witnesses.append(dict(actor=slot, actor_sha256=actor["transcript_sha256"],
                              wait_lines=[call["begin_line"], call["return_line"]], owner_sha256=peer["transcript_sha256"],
                              owner_lines=[peer["owner"]["acquired_line"], peer["owner"]["until_line"]],
                              object_name=f"/objects/{1-slot}/native_name",
                              wct_names=[call["sightings"][k]["name_comparison"] for k in (0, -1)]))
                    intersections.append(dict(attempts=[left["attempt"], right["attempt"]], qpc=[str(lo), str(hi)],
                                              lower_bound_ticks=str(hi-lo), evidence=witnesses))
    return intersections


def unpack(package):
    fields(package, "schema journal wct", "mutex wait capture")
    check(package["schema"] == "kn.mutex_wait_capture.v1", "unsupported mutex capture")
    result = {}
    for name, limit in (("wct", SERIES_LIMIT), ("journal", JOURNAL_LIMIT)):
        result[name], intact = original(package[name], limit)
        check(intact, "capture omitted original bytes")
    return result


def assess(data, journal):
    check(len(data) <= SERIES_LIMIT and len(journal) <= JOURNAL_LIMIT, "wait evidence exceeds bound")
    package = decode(journal)
    launched = isinstance(package, dict) and package.get("schema") == "kn.mutex_lifetimes.v2"
    fields(package, "schema scenario wct_sha256 witness_id boot_id qpc_hz objects held_until collector actors" +
           (" actor_launches" if launched else ""), "mutex journal")
    check((launched or package["schema"] == "kn.mutex_lifetimes.v1") and package["scenario"] in (*LOCAL_SCENARIOS, "cooperative"), "unknown mutex journal")
    wct_pin = sha(data)
    check(digest(package["wct_sha256"]) == wct_pin, "journal bound to different WCT bytes")
    run, hz, until = token(package["witness_id"]), tick(package["qpc_hz"]), tick(package["held_until"])
    boot = package["boot_id"]
    if boot is not None:
        token(boot)
    objects = package["objects"]
    check(type(objects) is list and len(objects) == 2, "two retained objects required")
    last, names = 0, []
    for i, obj in enumerate(objects):
        fields(obj, "slot held_from create_error native_name", "retained coordinator handle")
        start = tick(obj["held_from"])
        check(uint(obj["slot"], 1) == i and uint(obj["create_error"], FAILED) != 183 and last <= start <= until,
              "mutex was reused or outside its retention interval")
        last = start
        names.append(object_spelling(obj["native_name"]))
    check(names[0] is None or names[0] != names[1], "the two slots identify the same mutex")
    c = package["collector"]
    fields(c, "process exe_sha256 image_binding begin end exit_code stderr control", "WCT child")
    identity(c["process"])
    digest(c["exe_sha256"])
    fields(c["image_binding"], "status win32_status", "WCT process image")
    check(c["image_binding"] == dict(status="matched", win32_status=0) and type(c["image_binding"]["win32_status"]) is int and
          type(c["exit_code"]) is int and c["control"] in ("completed", "incomplete") and
          last <= tick(c["begin"]) <= tick(c["end"]) <= until,
          "unbound WCT launch")
    check(type(package["actors"]) is list and len(package["actors"]) == 2, "two actor transcripts required")
    actors = [read_actor(item, i, launched=launched) for i, item in enumerate(package["actors"])]
    if launched:
        launches = package["actor_launches"]
        check(type(launches) is list and len(launches) == 2, "two actor launches required")
        for a, launch in zip(actors, launches):
            fields(launch, "command_utf16le_sha256 before_qpc admitted_qpc retired_by_qpc", "actor launch")
            check(digest(launch["command_utf16le_sha256"]) == a["command_utf16le_sha256"], "actor command differs from its launch")
            check(last <= tick(launch["before_qpc"]) <= tick(a["owner"]["acquired_qpc"]) + 1 and
                  tick(a["owner"]["acquired_qpc"]) <= tick(launch["admitted_qpc"]) + 1 and
                  tick(launch["admitted_qpc"]) <= tick(c["begin"]) <= tick(launch["retired_by_qpc"]) <= until and
                  a["last_qpc"] <= tick(launch["retired_by_qpc"]) + 1, "invalid actor launch or retirement bracket")
        check(launches[0]["command_utf16le_sha256"] != launches[1]["command_utf16le_sha256"], "reused actor command")
    check(actors[0]["root"]["pid"] != actors[1]["root"]["pid"] and actors[0]["root"]["tid"] != actors[1]["root"]["tid"] and
          all(a["root"]["pid"] != c["process"]["pid"] for a in actors), "mutex study requires distinct participants")
    err, err_intact = original(c["stderr"], DIAGNOSTIC)
    coverage, intersections, gaps, unmatched, unresolved = None, [], [], [], []
    check(all(a["witness_id"] == run for a in actors), "participant from a different acquisition")
    check(all(tick(a["qpc_hz"]) == hz for a in actors), "different participant QPC domains")
    actor_boots = {b for b in (boot, *(a["boot_id"] for a in actors)) if b is not None}
    check(len(actor_boots) <= 1, "participants from different boots")
    if not all(a["complete"] for a in actors):
        gaps.append("participant_incomplete")
    if any(a["release_failures"] for a in actors):
        gaps.append("mutex_release_failed")
    if c["control"] != "completed" or c["exit_code"] != 0 or err or not err_intact:
        gaps.append("collector_incomplete")
    else:
        cap, _ = WCT["read_capture"](io.BytesIO(data), wct_pin)
        check(type(cap) is dict and cap.get("schema") == WCT["WITNESSED_SERIES"], "expected a witnessed WCT series")
        views = WCT["series"](cap, wct_pin)
        coverage = views["coverage"]
        for row in views["rounds"]:
            for i, view in enumerate(row["views"]):
                path = view["peer_path"]
                if len(path) != 1 or path[0]["semantics"] != "mutex":
                    unresolved.append(dict(round=row["round"], actor=i, receipt=view["receipt"],
                                           reason="not_a_direct_mutex_wait" if path else view["peer_path_reason"]))
        roots = [v["requested"] for v in views["rounds"][0]["views"]]
        check(roots == [a["root"] for a in actors] and cap["collector"]["pid"] == c["process"]["pid"],
              "WCT roots or collector differ from launched generations")
        if cap["collector"]["created"] is None:
            gaps.append("collector_generation_unavailable")
        else:
            check(cap["collector"]["created"] == c["process"]["process_created"], "collector process generation conflict")
        check(cap["witness_id"] == run, "WCT from a different acquisition")
        check(cap["boot_id"] is None or not actor_boots or cap["boot_id"] in actor_boots, "records from different boots")
        if None in (boot, cap["boot_id"], *(a["boot_id"] for a in actors)):
            gaps.append("boot_unavailable")
        if cap["qpc_hz"] is None:
            gaps.append("collector_clock_unavailable")
        else:
            check(tick(cap["qpc_hz"]) == hz, "different QPC domains")
        if not all(all(a["same_objects"]) for a in actors):
            gaps.append("mutex_alias_unconfirmed")
        if cap["session_id"] is None or None in names:
            gaps.append("mutex_namespace_unavailable")
        if not coverage["successful_queries"]:
            gaps.append("no_successful_wct_queries")
        if not any(gap != "participant_incomplete" for gap in gaps):
            for a in actors:
                check(last <= tick(a["owner"]["acquired_qpc"]) + 1 and a["last_qpc"] <= until + 1,
                      "actor outside coordinator object lifetime")
            for row in cap["rounds"]:
                for name in ("begin_qpc", "end_qpc"):
                    if row[name] is not None:
                        check(tick(c["begin"])-1 <= tick(row[name]) <= tick(c["end"])+1, "WCT round outside collector lifetime")
            intersections = correlate(cap, views, actors, names, unmatched)
    if package["scenario"] == "serial":
        left, right = (actor["waits"] for actor in actors)
        if not (len(left) == len(right) == 1 and left[0]["outcome"] == "timed_out" and
                right[0]["outcome"] == "acquired" and tick(left[0]["return_qpc"]) + 1 < tick(right[0]["begin_qpc"]) - 1 and
                left[0]["outstanding_interval_qpc"] and right[0]["outstanding_interval_qpc"]):
            gaps.append("serial_control_unconfirmed")
    lifetimes = [dict(slot=i, held_from_qpc=o["held_from"], held_until_qpc=package["held_until"],
                      name_evidence=f"/objects/{i}/native_name") for i, o in enumerate(objects)]
    report = dict(schema="kn.mutex_wait_assessment.v1", journal_sha256=sha(journal), witness_id=run, scenario=package["scenario"],
                boot_id=boot, retained_objects=lifetimes,
                qpc_hz=package["qpc_hz"], collector_sha256=c["exe_sha256"], wct_sha256=wct_pin,
                actors=actors, wct_coverage=coverage, scope_gaps=gaps, unmatched_mutex_observations=unmatched, intersections=intersections,
                unqualified_wct_views=unresolved,
                status="partial" if gaps else "evaluated", mutual_outstanding_wait_observed=bool(intersections),
                previous_owner_at_wait_return_established=False, continuous_scheduler_blocking_established=False,
                deadlock_established=False, collector_authenticated=False)
    if launched:
        report.update(schema="kn.mutex_wait_assessment.v2", actor_launches=launches)
    return report
