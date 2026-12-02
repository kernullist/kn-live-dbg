"""Independent checks for the four file markers and the SDK-observed blocked interval."""
from copy import deepcopy
from fractions import Fraction
import hashlib
import json
import os
import subprocess

from owned_module_benchmark import check


def file_opens(typed, trace, issuer, actor):
    reader = subprocess.run([typed, trace, "--rename-threads", str(issuer), str(actor)], capture_output=True, timeout=120)
    check(reader.returncode == 0 and not reader.stderr, "independent TraceEvent directory reader failed")
    rows = (json.loads(line) for line in reader.stdout.splitlines())
    return [r for r in rows if r["op"] == 64 and r["tid"] == actor]


def original_marker(opens, marker):
    spellings = {hashlib.sha256(bytes.fromhex(n["utf16le"])).hexdigest() for n in marker["names"].values() if n["win32"] == 0}
    matches = [r for r in opens if r["name"] in spellings]
    check(len(matches) == 1, "independent file marker missing or ambiguous")
    return matches[0]


def values(folder, note, ctx, page, requested, typed, measured):
    pause, observed = note["rename_delay"], page["rename_delay"]
    check(pause["requested_ms"] == observed["requested_ms"] == requested and
          observed["call_qpc"] == [pause["call_begin_qpc"], pause["call_end_qpc"]], "delay plan or original call changed")
    if ctx is not None:
        first, last = pause["before_marker"], pause["after_marker"]
        begin, end = map(int, observed["call_qpc"])
        hz = int(note["qpc_frequency"])
        check(first["win32"] == last["win32"] == 0 and int(first["after_qpc"]) <= begin <= end <= int(last["before_qpc"]) and
              (end-begin)*1000 >= requested*hz and int(last["after_qpc"]) <= ctx["rename_begin"],
              "delay call was short or outside its two marker calls")
    if not measured:
        check(observed["interval"] is None, "unmeasured scheduler interval supplied an attributed delay")
        return {}
    check(observed["status"] == "verified_in_blocked_interval", "delay was not verified: "+observed["status"])
    trace, = folder.glob("scheduler-*.etl")
    opens = file_opens(typed, trace, ctx["issuer"]["tid"], note["actor_tid"])
    source = [note["open_marker"], first, last, note["close_marker"]]
    native = [page["run_evidence"]["open_record"], *(r["event"] for r in observed["markers"]), page["run_evidence"]["close_record"]]
    ticks, lows, highs = [], [], []
    for marker, event in zip(source, native, strict=True):
        row = original_marker(opens, marker)
        check(row["digest"] == event["payload_sha256"] and row["tick"] == int(event["raw_timestamp"]),
              "independent file marker differs from native bytes")
        ticks.append(row["tick"])
        lows.append(int(marker["before_qpc"])-row["tick"])
        highs.append(int(marker["after_qpc"])-row["tick"])
    lo, hi = max(lows), min(highs)
    cpu = page["wait_latency"]["sdk_query"]["projection"]
    activity, = cpu["activity_rows"]
    ready_row, = cpu["ready_rows"]
    ready = int(ready_row["key"].split(",")[2])
    out = int(activity["previous_out"])
    check(ticks[0] < out < ticks[1] < ticks[2] < ready < ticks[3] and lo <= 0 <= hi and
          [lo, hi] == observed["clock_offset_bounds"] and out+hi < begin <= end < ready+lo,
          "original delay was not enclosed by the independently decoded wait")
    measured_ticks = dict(rename_delay_call=end-begin, delay_marker_span=ticks[2]-ticks[1], blocked_outside_delay=(begin-out)+(ready-end))
    recorded = observed["interval"]
    check(int(recorded["qpc_frequency"]) == hz and all(int(recorded[k+"_ticks"]) == v for k, v in measured_ticks.items()),
          "independent duration differs from delay replay")
    return {k: (Fraction(v*1_000_000_000, hz),)*2 for k, v in measured_ticks.items()}


def reject_altered_markers(note, ctx, page):
    from io_rename_delay import locate, match_markers, observation
    markers = page["rename_delay"]["markers"]
    for change in ("duplicate", "missing", "foreign_thread", "foreign_logger", "reversed", "wrong_clock", "wrong_name"):
        rows = deepcopy(markers)
        if change == "duplicate":
            rows.append(rows[0])
        elif change == "missing":
            rows.pop()
        elif change == "foreign_thread":
            rows[0]["event"]["issuing_tid"] += 1
        elif change == "foreign_logger":
            rows[0]["event"]["logger_id"] += 1
        elif change == "reversed":
            rows[1]["event"]["record_ordinal"] = rows[0]["event"]["record_ordinal"]
        elif change == "wrong_clock":
            rows[0]["event"]["raw_timestamp"] = "1"
        else:
            rows[1]["open_path_sha256"] = "0"*64
        observed = observation(note["rename_delay"])
        match_markers(note, {"records": rows}, page["run_evidence"], observed)
        check(observed["markers"] is None and observed["interval"] is None, "altered delay marker accepted")
    for changed in ("outside_wait", "short_duration"):
        altered = dict(page, rename_delay=dict(page["rename_delay"], interval=None))
        plan = dict(note, rename_delay=dict(note["rename_delay"]))
        if changed == "outside_wait":
            altered["rename_delay"]["call_qpc"] = [str(ctx["wait_begin"])]*2
        else:
            elapsed = int(page["rename_delay"]["interval"]["rename_delay_call_ticks"])
            plan["rename_delay"]["requested_ms"] = elapsed*1000//int(note["qpc_frequency"])+1
        locate(plan, ctx, altered)
        check(altered["rename_delay"]["interval"] is None and altered["rename_delay"]["status"] in
              ("delay_outside_selected_wait", "delay_shorter_than_requested"), "unsupported delay duration accepted")


def altered_session(folder, cli, common, original, run, pin, denied):
    modified = folder/"changed-delay"
    modified.mkdir()
    case, _ = original
    note = json.loads((case/"session.json").read_bytes())
    note["rename_delay"]["requested_ms"] += 1
    for path in (case/"owner.json", case/"rename.json", *case.glob("scheduler-*.etl")):
        os.link(path, modified/path.name)
    note_path = modified/"session.json"
    note_path.write_text(json.dumps(note), encoding="utf-8")
    output = modified/"report.json"
    run("replay changed delay declaration", [*cli, "replay", *common, "--directory", modified,
        "--session-sha256", pin(note_path), "--output", output], (1,))
    page = json.loads(output.read_bytes())
    check(page["rename_delay"]["interval"] is None and (denied or page["run_relation"] == "file_marker_identity_conflict"),
          "changed delay declaration survived original marker binding")


def late_rename(folder, cli, common, typed, denied, run, pin):
    import io_rename_evidence as rename
    import io_wait_study as study
    from saved_etl_comparison import original
    case = folder/"expired-wait"
    attempt = run("capture expired wait", [*cli, "capture", *common[:4], "--directory", case, "--wait-objects", "--slot", "1",
                  "--wait-ms", "1200", "--rename-delay-ms", "1800"], (1,))
    note = json.loads((case/"session.json").read_bytes())
    check(pin(case/"session.json") == attempt["session_sha256"] and pin(case/"rename.json") == note["capture_sha256"] and
          note["start_win32"] == (5 if denied else 0), "timeout source or trace start differs")
    cleanup = run("clean up expired wait", [*cli, "cleanup", "--directory", case, "--owner-sha256", attempt["owner_sha256"]])
    check(cleanup["query_win32"] == 4201 and not list(case.glob(".kn-rename-*")), "timeout case did not clean up")
    package = json.loads((case/"rename.json").read_bytes())
    waits = study.decode(original(package["wait_capture"], study.PACKAGE_LIMIT)[0])
    actor = study.decode(original(package["rename_actor"], rename.ACTOR_LIMIT)[0])
    data, full = original(waits["producer"]["stdout"], study.IO["CHANGE_JOURNAL_LIMIT"])
    rows = [study.decode(line.removeprefix(b"\xef\xbb\xbf")) for line in data.splitlines()]
    wait, = [r for r in rows if r["kind"] == "wait" and r["generations"] == [1, 2]]
    returned = int(wait["event_witness"]["wait_return_qpc"])
    pause = note["rename_delay"]
    check(full and wait["result"] == 258 and int(pause["call_begin_qpc"]) < returned <= int(pause["call_end_qpc"]) <=
          int(actor["call"]["begin_qpc"]), "original two-event wait did not expire during the delay")
    if not denied:
        trace, = case.glob("scheduler-*.etl")
        check(pin(trace) == note["etl_sha256"] and note["cleanup"]["events_lost"] == note["cleanup"]["file_buffers_lost"] == 0,
              "timeout trace digest or loss differs")
        opens = file_opens(typed, trace, rows[0]["tid"], note["actor_tid"])
        markers = [pause["before_marker"], pause["after_marker"]]
        ticks = [original_marker(opens, m)["tick"] for m in markers]
        lo = max(int(m["before_qpc"])-tick for m, tick in zip(markers, ticks))
        hi = min(int(m["after_qpc"])-tick for m, tick in zip(markers, ticks))
        check(lo <= 0 <= hi and ticks[0]+hi < returned < ticks[1]+lo,
              "independent file markers did not bracket the recorded timeout")
    output = case/"expired.json"
    run("replay expired wait", [*cli, "replay", *common, "--directory", case, "--session-sha256", attempt["session_sha256"],
        "--output", output], (1,))
    page = json.loads(output.read_bytes())
    check(page["rename_delay"]["interval"] is None and page["wait_latency"]["interval"] is None, "expired wait attributed a blocked interval")
    print("original two-event wait returned 258 before the rename; no attributed delay", flush=True)
