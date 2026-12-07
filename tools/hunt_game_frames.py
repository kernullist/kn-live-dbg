"""Reconcile game presentation calls and OS display endpoints inside one registered QPC window."""
from collections import Counter, defaultdict
import csv
from decimal import Decimal
import io
import re
from statistics import median

from game_frame_session import INSTANCE_NOT_FOUND, PROVIDERS, marker_text
from hunt_game_cost import DEMO_SHA, PACKAGES, rendering
from hunt_workload_process import hunt_result, process_cost
from owned_module_benchmark import arm_order, check, decimal, fields, uint
from saved_etl_comparison import digest


PRESENTMON = "809c339627136cb618b1c702a330045614d90bed42a9a4c74f0d817d8142845a"
PLAN = "kn.game_frames_plan.v1"
ARM = "kn.game_frames_arm.v1"
STUDY = "kn.game_frames_study.v1"
REPORT = "kn.game_frames_replay.v1"
LOGS = {"game.stdout.log": 65536, "game.stderr.log": 65536, "hunt.json": 1 << 20,
        "receipt.json": 16384, "reader.stderr.log": 16384}
BEGIN_IDS = {("DXGI", 42), ("DXGI", 55), ("D3D9", 1)}
END_IDS = {("DXGI", 43), ("DXGI", 56), ("D3D9", 2)}
ENDPOINTS = {17: "vsync", 273: "vsync", 382: "hsync", 116: "flip", 259: "flip", 180: "queue"}


def schedule(plan):
    fields(plan, "schema run pairs rounds pause_ms timeout_ms window_ms renderer reader_sha256 source_reader_sha256 "
           "presentmon_sha256 packages demo_sha256 qpc_hz os_build boot_id collector_pid collector_created", "frame plan")
    check(plan["schema"] == PLAN and re.fullmatch("[0-9a-f]{32}", plan["run"]) and
          re.fullmatch("[0-9a-f]{32}", plan["boot_id"]) and plan["renderer"] in ("direct3d11", "dummy") and
          1 <= uint(plan["pairs"], 16) and 1 <= uint(plan["rounds"], 64) and uint(plan["pause_ms"], 60000) >= 0 and
          50 <= uint(plan["timeout_ms"], 600000) and 50 <= uint(plan["window_ms"], 120000) and
          0 < decimal(plan["qpc_hz"]) <= (1 << 32) and uint(plan["os_build"], 0xffffffff) > 0 and
          uint(plan["collector_pid"], 0xffffffff) > 4 and decimal(plan["collector_created"]) > 0,
          "invalid game frame registration")
    check(plan["packages"] == {name: spec[1] for name, spec in PACKAGES.items()} and
          plan["demo_sha256"] == DEMO_SHA and plan["presentmon_sha256"] == PRESENTMON, "different game or decoder")
    digest(plan["reader_sha256"])
    digest(plan["source_reader_sha256"])
    return [(pair, arm) for pair in range(1, plan["pairs"] + 1) for arm in arm_order(plan["run"], "game", pair)]


def raw_source(data):
    calls, pending, endpoints, markers = {}, defaultdict(list), defaultdict(list), []
    malformed = 0
    lines = data.decode("ascii").splitlines()
    check(0 < len(lines) <= 500001, "missing or oversized native frame source")
    tail = lines.pop().split(",")
    check(len(tail) == 6 and tail[0] == "clock", "missing terminal ETL clock")
    clock, hz, lost, buffers, limited = map(int, tail[1:])
    for line in lines:
        values = line.split(",")
        kind = values[0]
        if kind == "marker":
            check(len(values) == 3, "invalid original marker")
            markers.append((int(values[1]), values[2]))
        elif kind == "invalid-marker":
            malformed += 1
        elif kind == "endpoint":
            _, event_id, qpc = values
            endpoints[int(qpc)].append(ENDPOINTS[int(event_id)])
        else:
            check(kind == "call" and len(values) == 9, "unknown native graphics record")
            runtime = values[1]
            event_id, tid, tick, chain, flags, status, decoded = map(int, values[2:])
            key = runtime, event_id
            stack_key = runtime, tid, event_id in (55, 56)
            if key in BEGIN_IDS:
                identity = runtime, chain, tick
                overlapping = pending[stack_key]
                entry = dict(start=tick, flags=flags, stop=None, status=None,
                             valid=bool(decoded and chain and not overlapping))
                if identity in calls:
                    entry["valid"] = calls[identity]["valid"] = False
                if overlapping:
                    overlapping[-1]["valid"] = False
                overlapping.append(entry)
                calls[identity] = entry
            elif key in END_IDS:
                if pending[stack_key]:
                    entry = pending[stack_key].pop()
                    entry.update(stop=tick, status=status, valid=bool(entry["valid"] and decoded and tick >= entry["start"]))
            else:
                raise ValueError("unexpected graphics runtime event ID")
    return dict(calls=calls, endpoints=endpoints, markers=markers, frequency=hz, clock=clock,
                events_lost=lost, buffers_lost=buffers, limited=limited, invalid_markers=malformed)


def csv_rows(data, pid, *, display):
    if not data:
        return []
    reader = csv.DictReader(io.StringIO(data.decode("utf-8-sig"), newline=""))
    names = reader.fieldnames or []
    required = {"ProcessID", "Runtime", "SwapChainAddress", "PresentFlags", "QPCTime", "msInPresentAPI", "msBetweenPresents"}
    if display:
        required.update(("Dropped", "msUntilDisplayed", "PresentMode"))
    check(len(names) == len(set(names)) and required <= set(names), "invalid PresentMon frame columns")
    rows = []
    for row in reader:
        check(None not in row and len(rows) < 250000 and int(row["ProcessID"]) == pid, "wrong or oversized frame stream")
        key = row["Runtime"], int(row["SwapChainAddress"], 16), int(row["QPCTime"])
        check(key[1] >= 0 and 0 < key[2] < (1 << 63), "invalid submitted frame identity")
        rows.append((key, row))
    return rows


def number(text):
    check(isinstance(text, str) and re.fullmatch(r"-?[0-9]{1,13}(?:\.[0-9]{1,16})?", text), "invalid frame timing")
    return Decimal(text)


def matches_ms(ticks, value, hz):
    return abs(Decimal(ticks) * 1000 / hz - number(value)) <= Decimal("0.000001")


def distribution(values, hz):
    ordered = sorted(values)
    if not ordered:
        return dict(samples=0, median_ms=None, p95_ms=None)
    return dict(samples=len(ordered), median_ms=median(ordered)*1000/hz,
                p95_ms=ordered[(95*len(ordered)-1)//100]*1000/hz)


def render_backend(log):
    prefix = b"INFO: Created renderer: "
    names = [line[len(prefix):].rstrip(b"\r") for line in log.split(b"\n")[:-1] if line.startswith(prefix)]
    return names[0].decode("ascii") if len(names) == 1 and re.fullmatch(rb"[a-z0-9_]{1,32}", names[0]) else None


def trace_window(plan, pin, slot, game, marks, source):
    hz = int(plan["qpc_hz"])
    if source["clock"] != 1 or source["frequency"] != hz or source["events_lost"] or source["buffers_lost"] or source["limited"]:
        return None, "clock_or_loss"
    if not marks or set(marks) != {"open", "close"}:
        return None, "window_unwitnessed"
    start = int(marks["open"]["after"])
    end = start + (plan["window_ms"] * hz + 999) // 1000
    for phase in ("open", "close"):
        witness = marks[phase]
        token = marker_text(pin, slot, game["pid"], game["created_100ns"], phase)
        hits = [qpc for qpc, payload in source["markers"] if payload == token]
        if (uint(witness["win32"], 0xffffffff) or witness["live"] is not True or len(hits) != 1 or
                not decimal(witness["before"]) <= hits[0] <= decimal(witness["after"])):
            return None, "window_unwitnessed"
    if end > int(marks["close"]["before"]) or source["invalid_markers"]:
        return None, "window_unwitnessed"
    return (start, end), "verified"


def display_endpoint(row, tick, end, source, hz):
    if row is None:
        return "unreported", None
    check(row["Dropped"] in ("0", "1"), "invalid display disposition")
    if row["Dropped"] == "1":
        return "reported_dropped", None
    reported = row["msUntilDisplayed"]
    if reported in ("", "NA") or number(reported) <= 0 or row["PresentMode"] in ("", "Unknown"):
        return "time_unavailable", None
    delay = int((number(reported)*hz/1000).to_integral_value())
    endpoint = tick + delay
    if delay <= 0 or not matches_ms(delay, reported, hz):
        return "time_unwitnessed", None
    if endpoint > end:
        return "after_window", None
    witnesses = source["endpoints"].get(endpoint, [])
    if len(witnesses) != 1:
        return "time_unwitnessed", None
    return witnesses[0], delay


def frame_metrics(source, submissions, display_rows, window):
    low, high = window
    hz = source["frequency"]
    displays = defaultdict(list)
    for key, row in display_rows:
        if low <= key[2] <= high:
            displays[key].append(row)
    streams = {}
    used = set()
    for key, row in submissions:
        runtime, chain, tick = key
        if not low <= tick <= high:
            continue
        stream = streams.setdefault((runtime, chain), dict(rows=0, verified=0, missing=0, bad_intervals=0, last=None,
                                    intervals=[], delays=[], dispositions=Counter()))
        stream["rows"] += 1
        original = source["calls"].get(key)
        valid = bool(key not in used and original and original["valid"] and original["stop"] is not None and
                     original["status"] == 0 and original["flags"] == int(row["PresentFlags"]) and
                     not (runtime == "DXGI" and original["flags"] & 1) and
                     matches_ms(original["stop"] - tick, row["msInPresentAPI"], hz))
        used.add(key)
        if not valid:
            stream["missing"] += 1
            stream["last"] = None
            continue
        stream["verified"] += 1
        last = stream["last"]
        if last is not None:
            if tick > last and matches_ms(tick-last, row["msBetweenPresents"], hz):
                stream["intervals"].append(tick-last)
            else:
                stream["bad_intervals"] += 1
        stream["last"] = tick
        entries = displays.get(key, [])
        if len(entries) > 1:
            disposition, delay = "ambiguous_display", None
        elif entries and (int(entries[0]["PresentFlags"]) != original["flags"] or
                          not matches_ms(original["stop"] - tick, entries[0]["msInPresentAPI"], hz)):
            disposition, delay = "inconsistent_display", None
        else:
            disposition, delay = display_endpoint(entries[0] if entries else None, tick, high, source, hz)
        stream["dispositions"][disposition] += 1
        if disposition in ("vsync", "hsync"):
            stream["delays"].append(delay)
    summaries = []
    for (runtime, chain), stream in streams.items():
        summaries.append(dict(runtime=runtime, swap_chain=str(chain), submitted=stream["rows"], verified=stream["verified"],
                              unmatched=stream["missing"], inconsistent_intervals=stream["bad_intervals"],
                              submission=distribution(stream["intervals"], hz), display_sync=distribution(stream["delays"], hz),
                              display_states=dict(stream["dispositions"])))
    source_only = sum(1 for key, call in source["calls"].items() if low <= key[2] <= high and key not in used and
                      not (key[0] == "DXGI" and call["flags"] & 1) and call["status"] in (None, 0))
    return dict(streams=summaries, source_calls_without_submission=source_only,
                display_rows_without_submission=sum(len(v) for k, v in displays.items() if k not in used))


def review_arm(plan, pin, slot, row, raw, seen, previous, decode):
    result = dict(pair=row["pair"], arm=row["arm"], state=row["state"], admission=row["admission"],
                  reason=row["state"], backend=None, render_seconds=None, game_seconds=None, hunt=None, graphics=None,
                  submission=None, display_sync=None)
    admitted = row["admission"]
    fields(admitted, "start marker", "graphics admission")
    uint(admitted["start"], 0xffffffff)
    check(row["state"] in ("unavailable", "acquisition_error", "timed_out", "exited"), "invalid graphics arm state")
    if admitted["start"]:
        check(admitted["marker"] is None and row["state"] == "unavailable" and row["cleanup"] is None and
              row["etl"] is None and not raw and not row["marks"] and row["reader"] is None and
              "game" not in row, "game work on a rejected session")
        return result, previous
    cleanup = row["cleanup"]
    good_session = (uint(admitted["marker"], 0xffffffff) == 0 and cleanup["stop_win32"] == 0 and
                    cleanup["retry_stop_win32"] is None and cleanup["final_query_win32"] == INSTANCE_NOT_FOUND and
                    not uint(cleanup["events_lost"]) and not uint(cleanup["file_buffers_lost"]) and
                    uint(cleanup["buffers_written"]) > 0)
    if row["state"] in ("unavailable", "acquisition_error"):
        return result, previous
    start, end = map(decimal, row["qpc"])
    check(previous <= start < end and {"game.stdout.log", "game.stderr.log"} <= raw.keys(), "missing game chronology")
    game, hz = row["game"], int(plan["qpc_hz"])
    process_cost(game, seen)
    result["game_seconds"] = (end-start)/hz
    game_log = raw["game.stderr.log"]
    result["backend"] = render_backend(game_log)
    marker = row["render"]
    if marker:
        rendered = decimal(marker["qpc"])
        prefix = game_log[:uint(marker["bytes"], len(game_log))]
        check(start <= rendered < end and rendering(prefix),
              "render witness does not match original game output")
        result["render_seconds"] = (rendered-start)/hz
    expected = (b"Crispy Doom 7.2.0", b"Freedoom: Phase 2", b"couldn't open demo2.lmp", b"Playing demo demo2.lmp.")
    titles = [line.strip() for line in raw["game.stdout.log"].splitlines()]
    complete_game = (row["state"] == "exited" and type(row["exit_code"]) is int and row["exit_code"] == 0 and
                     rendering(game_log) and all(titles.count(t) == 1 for t in expected) and
                     (end-start)*1000 <= plan["timeout_ms"]*hz)
    reader, after = row["reader"], row["after_reader"]
    observer = row["arm"] == "observe"
    if not observer or reader is None:
        check(reader is None and after is None and not (raw.keys() - {"game.stdout.log", "game.stderr.log"}),
              "unregistered reader output")
    else:
        process_cost(reader["process"], seen)
        launch, done = map(decimal, reader["qpc"])
        post = decimal(after["qpc"])
        check(marker and rendered <= launch < done <= post <= end and type(after["live"]) is bool,
              "invalid reader chronology")
        native = hunt_result(plan, reader, game, raw, launch, done, "game")
        if native:
            check(native["boot_id"] == plan["boot_id"], "native hunt belongs to another boot")
            result["hunt"] = {k: v for k, v in native.items() if k != "boot_id"}
    if not good_session or row["etl"] is None or set(row["providers"]) != set(PROVIDERS) or any(row["providers"].values()):
        result["reason"] = "graphics_source_unavailable"
        return result, end
    if not marker or not complete_game:
        result["reason"] = "game_incomplete"
        return result, end
    expected_backend = "software" if plan["renderer"] == "dummy" else plan["renderer"]
    if render_backend(prefix) != expected_backend or result["backend"] != expected_backend:
        result["reason"] = "renderer_unconfirmed"
        return result, end
    source, submissions, displays = decode(game["pid"])
    marks = row["marks"]
    window, reason = trace_window(plan, pin, slot, game, marks, source)
    if window is None:
        result["reason"] = reason
        return result, end
    check(rendered <= decimal(marks["open"]["before"]) and decimal(marks["close"]["after"]) <= end,
          "graphics interval outside game lifetime")
    graphics = frame_metrics(source, submissions, displays, window)
    result["graphics"] = graphics
    if observer and (not result["hunt"] or not result["hunt"]["complete"] or not after["live"] or
                     not window[0] <= launch < done <= post <= window[1]):
        result["reason"] = "reader_outside_window_or_incomplete"
        return result, end
    result["submission"], result["display_sync"] = eligible_stream(plan["renderer"], graphics)
    result["reason"] = "verified" if result["submission"] else "submission_unavailable"
    return result, end


def eligible_stream(renderer, graphics):
    streams = graphics["streams"]
    if (renderer != "direct3d11" or len(streams) != 1 or streams[0]["runtime"] != "DXGI" or
            graphics["source_calls_without_submission"] or streams[0]["unmatched"] or
            streams[0]["inconsistent_intervals"] or not streams[0]["submission"]["samples"]):
        return None, None
    stream = streams[0]
    synced = stream["display_sync"]["samples"] and not graphics["display_rows_without_submission"]
    return stream["submission"], stream["display_sync"] if synced else None


def compare(plan, arms):
    pairs = []
    values = defaultdict(list)
    for pair in range(1, plan["pairs"]+1):
        baseline, observed = sorted(arms[(pair-1)*2:pair*2], key=lambda r: r["arm"])
        deltas = {}
        for metric in ("submission", "display_sync"):
            a, b = baseline[metric], observed[metric]
            if a and b and a["samples"] and b["samples"]:
                deltas[metric] = {k: b[k]-a[k] for k in ("median_ms", "p95_ms")}
                for stat, difference in deltas[metric].items():
                    values[(metric, stat)].append(difference)
            else:
                deltas[metric] = None
        pairs.append(dict(pair=pair, **deltas))
    matched = sum(p["submission"] is not None for p in pairs)
    displayed = sum(p["display_sync"] is not None for p in pairs)
    return dict(schema=REPORT, registered_pairs=plan["pairs"], matched_submission_pairs=matched,
                matched_display_sync_pairs=displayed, submission_complete=matched == plan["pairs"],
                display_sync_complete=displayed == plan["pairs"], complete=matched == displayed == plan["pairs"],
                pairs=pairs, arms=arms,
                median_paired_deltas={metric: {k: median(v) if (v := values.get((metric, k))) else None
                                              for k in ("median_ms", "p95_ms")} for metric in ("submission", "display_sync")})
