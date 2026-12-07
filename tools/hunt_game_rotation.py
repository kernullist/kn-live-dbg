"""Reconcile a single-generation Freedoom rotation, original map diagnostics and native hunt rounds."""
from statistics import median
import re
import struct

from game_frame_session import INSTANCE_NOT_FOUND, PROVIDERS
from hunt_game_cost import DEMO_SHA, PACKAGES
from hunt_game_frames import PRESENTMON, eligible_stream, frame_metrics, render_backend, trace_window
from hunt_workload_process import BURDEN, accounting_values, hunt_result, process_cost
from owned_module_benchmark import IO_FIELDS, arm_order, check, decimal, fields, sha, uint
from saved_etl_comparison import digest


PLAN = "kn.game_rotation_plan.v1"
ARM = "kn.game_rotation_arm.v1"
STUDY = "kn.game_rotation_study.v1"
CHECKPOINT = "kn.game_rotation_checkpoint.v1"
MAX_PAIRS, MAX_INTERVALS = 16, 32
ENGINE_PIN = "3e8d50b10c5594e4326cf21043b414864dea546c491f742a5f75f6745777685c"
WAD_PIN = "a8772e088847032510d97ba2312406a6998f21cbab44d4ff10696faa9c0ecd4b"
DEMOS = {"demo1.lmp": "937d136174b16ddb30015567faa6aed435e43c20a9bcdf54c3d5dc67c6bbb17a",
         "demo2.lmp": DEMO_SHA, "demo3.lmp": "4a085d0eba8c9c47fad3a6f8ffb9640ed9fad82df155be633a5a5d7287de6357",
         "demo4.lmp": "1d1f91da5900b4e9e639a467f00158fc13d1bc88a7e64bceddea79e30378621a"}
MAPS = ("MAP03", "MAP10", "MAP22", "MAP23")
SETUP = re.compile(rb"(?m)^P_SetupLevel:([^\r\n]*)\r?\n")
SETTINGS = {f" {name} (freedoom2.wad) {skill} 0:00:00/0:00:00".encode(): name
            for name, skill in zip(MAPS, ("Normal", "Hard", "Hard", "Hard"))}
STOP = {"rotation_complete": 0x4b4e7101, "deadline": 0x4b4e7102, "map_mismatch": 0x4b4e7103}
COUNTERS = ("user_100ns", "kernel_100ns", *IO_FIELDS, "peak_working_set_bytes")


def demo_originals(wad):
    check(sha(wad) == WAD_PIN, "unexpected original rotation IWAD")
    kind, count, directory = struct.unpack_from("<4sII", wad)
    check(kind == b"IWAD" and 12 <= directory <= len(wad)-count*16, "invalid rotation IWAD directory")
    result = {}
    for at, length, name in struct.iter_unpack("<II8s", wad[directory:directory+16*count]):
        if name.rstrip(b"\0") in (b"DEMO1", b"DEMO2", b"DEMO3", b"DEMO4"):
            filename = name.rstrip(b"\0").decode().lower()+".lmp"
            check(filename not in result and 12 <= at <= len(wad)-length, "ambiguous rotation demo")
            result[filename] = wad[at:at+length]
    check(result.keys() == DEMOS.keys(), "incomplete rotation IWAD")
    return result


def demo_info(name, raw):
    check(sha(raw) == DEMOS[name], "rotation demo changed")
    players = sum(raw[9:13])
    terminator = next((i for i in range(13, len(raw), 4) if raw[i] == 0x80), None)
    check(raw[0] == 109 and players in (1, 2) and terminator is not None, "invalid rotation demo commands")
    ticks, remainder = divmod(terminator-13, 4*players)
    check(ticks and not remainder and f"MAP{raw[3]:02}" == MAPS[list(DEMOS).index(name)], "incomplete demo tic")
    return dict(map=f"MAP{raw[3]:02}", players=players, source_tics=ticks, trailing_bytes=len(raw)-terminator-1)


def schedule(plan):
    fields(plan, "schema run pairs intervals rounds pause_ms timeout_ms window_ms renderer qpc_hz os_build boot_id "
           "collector_pid collector_created reader_sha256 source_reader_sha256 presentmon_sha256 packages engine_sha256 "
           "iwad_sha256 demos", "rotation plan")
    check(plan["schema"] == PLAN and re.fullmatch("[0-9a-f]{32}", plan["run"]) and
          re.fullmatch("[0-9a-f]{32}", plan["boot_id"]) and plan["renderer"] in ("dummy", "direct3d11") and
          1 <= uint(plan["pairs"], MAX_PAIRS) and 2 <= uint(plan["intervals"], MAX_INTERVALS) and
          1 <= uint(plan["rounds"], 64) and uint(plan["pause_ms"], 60000) >= 0 and
          50 <= uint(plan["timeout_ms"], 7200000) and 0 < decimal(plan["qpc_hz"]) <= 1 << 32 and
          uint(plan["os_build"], 0xffffffff) > 0 and uint(plan["collector_pid"], 0xffffffff) > 4 and
          decimal(plan["collector_created"]) > 0, "invalid game rotation registration")
    check(plan["packages"] == {k: v[1] for k, v in PACKAGES.items()} and plan["demos"] == DEMOS and
          plan["engine_sha256"] == ENGINE_PIN and plan["iwad_sha256"] == WAD_PIN, "different rotation assets")
    digest(plan["reader_sha256"])
    if uint(plan["window_ms"], 30000):
        check(plan["window_ms"] >= 100 and plan["presentmon_sha256"] == PRESENTMON, "invalid graphics registration")
        digest(plan["source_reader_sha256"])
    else:
        check(plan["source_reader_sha256"] is None and plan["presentmon_sha256"] is None, "unregistered decoders")
    return [(pair, arm) for pair in range(1, plan["pairs"]+1) for arm in arm_order(plan["run"], "game", pair)]


def expected_maps(intervals):
    return [MAPS[i % len(MAPS)] for i in range(intervals+1)]


def map_entries(raw):
    # A partial line is not an entry. Preserve foreign or malformed setup lines as mismatches.
    return [SETTINGS.get(m[1], "unknown") for m in SETUP.finditer(raw)]


def elapsed_bounds(first, last, hz):
    lo = max(0, decimal(last["lower"])-decimal(first["upper"]))
    hi = decimal(last["upper"])-decimal(first["lower"])
    return [lo*10**9//hz, (hi*10**9+hz-1)//hz]


def subtract_bounds(observed, baseline):
    return [observed[0]-baseline[1], observed[1]-baseline[0]]


def differences(after, before):
    return {k: None if v is None or before[k] is None else v-before[k] for k, v in after.items()}


def check_monotone(before, after):
    for key in COUNTERS:
        check(before[key] is None or after[key] is None or before[key] <= after[key], "game counter went backwards")


def review_marks(plan, row, raw, terminal, start, end):
    marks, costs = row["marks"], []
    known = dict.fromkeys(COUNTERS)
    wanted = expected_maps(plan["intervals"])
    last_lower, last_sample, previous_size = start, start, 0
    check(type(marks) is list and len(marks) <= len(wanted), "too many game entries")
    for i, mark in enumerate(marks):
        fields(mark, "map lower upper previous_bytes bytes sample_qpc process working_set_bytes", "game map witness")
        lower, upper = decimal(mark["lower"]), decimal(mark["upper"])
        before, after = uint(mark["previous_bytes"], len(raw)), uint(mark["bytes"], len(raw))
        sampled, sampled_end = map(decimal, mark["sample_qpc"])
        check(last_lower <= lower <= upper <= sampled <= sampled_end <= end and last_sample <= upper and
              previous_size <= before < after and
              map_entries(raw[:before]) == wanted[:i] and map_entries(raw[:after]) == wanted[:i+1] and
              mark["map"] == wanted[i], "game map witness differs from original log or clock")
        process = mark["process"]
        fields(process, "pid created_100ns exited_100ns user_100ns kernel_100ns io peak_working_set_bytes", "live game")
        check(uint(process["pid"], 0xffffffff) == row["game"]["pid"] and
              process["created_100ns"] == row["game"]["created_100ns"] and process["exited_100ns"] == "0",
              "map snapshot belongs to a different or exited game")
        cost = accounting_values(process)
        check_monotone(known, cost)
        known.update({k: v for k, v in cost.items() if v is not None})
        check_monotone(cost, terminal)
        ws = mark["working_set_bytes"]
        cost["working_set_bytes"] = None if ws is None else decimal(ws)
        costs.append(cost)
        last_lower, last_sample, previous_size = lower, sampled_end, after
    return costs


def verified_rounds(plan, reader, game, raw, seen, marks, end):
    if reader is None:
        check(not (raw.keys() & {"hunt.json", "receipt.json", "reader.stderr.log"}), "reader output without launch")
        return None, [], None
    fields(reader, "state exit_code process qpc", "rotation reader")
    check(marks and reader["state"] in ("exited", "timed_out") and type(reader["exit_code"]) is int, "invalid reader state")
    begin, done = map(decimal, reader["qpc"])
    check(decimal(marks[0]["upper"]) <= begin < done <= end, "reader outside arm")
    cost = process_cost(reader["process"], seen)
    cost["elapsed_ns"] = (done-begin)*10**9//int(plan["qpc_hz"])
    native = hunt_result(plan, reader, game, raw, begin, done, "rotating game")
    if not native:
        return native, [], cost
    check(native["boot_id"] in ("", plan["boot_id"]), "rotation hunt belongs to another boot")
    result = {k: v for k, v in native.items() if k != "boot_id"}
    if not native["boot_id"]:
        result["identity_error"] = "boot_unavailable"
    rounds = []
    if native["complete"]:
        for item in BURDEN["decode"](raw["hunt.json"])["rounds"]:
            q = item["qpc_window"]
            rounds.append((decimal(q["begin"][0]), decimal(q["end"][1])))
        check(len(rounds) == plan["rounds"] == native["rounds"], "native rotation rounds missing")
    return result, rounds, cost


def review_graphics(plan, plan_pin, slot, row, mark, next_mark, item, rounds, decode):
    result = dict(reason="graphics_unavailable", submission=None, display_sync=None, graphics=None, native_rounds=None)
    fields(item, "slot admission providers marks cleanup etl", "rotation graphics sample")
    admission = item["admission"]
    fields(admission, "start marker", "graphics admission")
    if uint(admission["start"], 0xffffffff):
        check(admission["marker"] is None and item["cleanup"] is None and item["etl"] is None and
              not item["providers"] and not item["marks"], "graphics work after denied start")
        result["start_win32"] = admission["start"]
        return result
    cleanup = item["cleanup"]
    fields(cleanup, "stop_win32 retry_stop_win32 final_query_win32 events_lost file_buffers_lost buffers_written",
           "graphics session cleanup")
    if (uint(admission["marker"], 0xffffffff) or cleanup["stop_win32"] != 0 or cleanup["retry_stop_win32"] is not None or
            cleanup["final_query_win32"] != INSTANCE_NOT_FOUND or uint(cleanup["events_lost"]) or
            uint(cleanup["file_buffers_lost"]) or not uint(cleanup["buffers_written"]) or item["etl"] is None or
            set(item["providers"]) != set(PROVIDERS) or any(uint(v, 0xffffffff) for v in item["providers"].values())):
        return result
    if next_mark is None:
        result["reason"] = "map_end_unwitnessed"
        return result
    source, submitted, displayed = decode(slot, row["game"]["pid"])
    window, result["reason"] = trace_window(plan, plan_pin, slot, row["game"], item["marks"], source)
    if window is None:
        return result
    if not decimal(mark["sample_qpc"][1]) <= decimal(item["marks"]["open"]["before"]) <= window[0] < window[1] <= decimal(next_mark["lower"]):
        result["reason"] = "window_outside_map_interval"
        return result
    result["graphics"] = frame_metrics(source, submitted, displayed, window)
    if row["arm"] == "observe":
        result["native_rounds"] = sum(window[0] <= begin and done <= window[1] for begin, done in rounds)
        if not result["native_rounds"]:
            result["reason"] = "no_verified_round_in_frame_window"
            return result
    result["submission"], result["display_sync"] = eligible_stream(plan["renderer"], result["graphics"])
    result["reason"] = "verified" if result["submission"] else "submission_unavailable"
    return result


def empty_arm(pair, arm, reason):
    return dict(pair=pair, arm=arm, reason=reason, qualified=False, backend=None, hunt=None, reader_cost=None,
                game_cost=None, elapsed_ns=None, intervals=[], pending_interval=None, observed_maps=[], unassigned_rounds=None)


def review_arm(plan, pin, row, raw, seen, previous, decode):
    fields(row, "schema plan_sha256 pair arm marks reader samples state stop game_done_qpc game exit_code qpc logs",
           "rotation arm")
    pair, arm = row["pair"], row["arm"]
    result = empty_arm(pair, arm, row["state"])
    state = row["state"]
    check(state in (*STOP, "early_exit", "stop_raced") and {"game.stdout.log", "game.stderr.log"} <= raw.keys(),
          "invalid rotation stop or missing game original")
    start, end = map(decimal, row["qpc"])
    check(previous <= start < end, "game arms overlap")
    game = row["game"]
    terminal = process_cost(game, seen)
    marks = row["marks"]
    log = raw["game.stderr.log"]
    costs = review_marks(plan, row, log, terminal, start, end)
    stop = row["stop"]
    fields(stop, "reason before after live win32", "rotation stop")
    before, after = decimal(stop["before"]), decimal(stop["after"])
    cutoff = start + (plan["timeout_ms"]*int(plan["qpc_hz"])+999)//1000
    check((decimal(marks[-1]["sample_qpc"][1]) if marks else start) <= before <= after <= decimal(row["game_done_qpc"]) <= end and
          type(stop["live"]) is bool and type(row["exit_code"]) is int, "invalid game stop witness")
    if state in STOP:
        check(stop["reason"] == state and stop["live"] and uint(stop["win32"]) == 0 and row["exit_code"] == STOP[state],
              "game exit does not confirm requested stop")
        if state == "deadline":
            check(before >= cutoff, "game stopped before its registered deadline")
        if state == "map_mismatch":
            entries = map_entries(log)
            check(entries != expected_maps(plan["intervals"])[:len(entries)] or len(entries) > len(marks)+1,
                  "game diagnostic does not support a map mismatch")
    elif state == "early_exit":
        check(not stop["live"] and stop["reason"] == state and stop["win32"] is None, "unconfirmed natural game exit")
    else:
        check(stop["reason"] in STOP and stop["live"] and uint(stop["win32"]) > 0, "unconfirmed stop race")
    if arm == "idle":
        check(row["reader"] is None, "observer on rotation baseline")
    hunt, rounds, reader_cost = verified_rounds(plan, row["reader"], game, raw, seen, marks, end)
    backend = render_backend(log)
    expected = "software" if plan["renderer"] == "dummy" else "direct3d11"
    result.update(backend=backend, observed_maps=[m["map"] for m in marks], hunt=hunt, reader_cost=reader_cost,
                  exit_code=row["exit_code"], stop_reason=stop["reason"], terminal_cost=terminal)
    complete = (state == "rotation_complete" and len(marks) == plan["intervals"]+1 and
                map_entries(log) == expected_maps(plan["intervals"]) and backend == expected and
                render_backend(log[:marks[0]["bytes"]]) == expected and decimal(marks[-1]["sample_qpc"][1]) <= cutoff)
    if state == "rotation_complete":
        check(len(marks) == plan["intervals"]+1, "registered stop before last map")
    samples = row["samples"]
    check(type(samples) is list and len(samples) <= min(len(marks), plan["intervals"]) and
          (plan["window_ms"] or not samples), "unexpected rotation graphics samples")
    graphics = []
    for i, sample in enumerate(samples):
        slot = f"{pair:02}-{arm}-m{i+1:03}"
        check(sample["slot"] == slot, "different map graphics slot")
        graphics.append(review_graphics(plan, pin, slot, row, marks[i], marks[i+1] if i+1 < len(marks) else None,
                                        sample, rounds, decode))
    for i, (a, b) in enumerate(zip(marks, marks[1:])):
        lo, hi = decimal(a["upper"]), decimal(b["lower"])
        count = sum(lo <= begin and done <= hi for begin, done in rounds)
        result["intervals"].append(dict(ordinal=i+1, first=a["map"], next=b["map"],
                                        elapsed_ns=elapsed_bounds(a, b, int(plan["qpc_hz"])),
                                        game_cost=differences(costs[i+1], costs[i]),
                                        rounds=count if hunt and hunt["complete"] else None,
                                        frames=graphics[i] if i < len(graphics) else None))
    if 0 < len(marks) <= plan["intervals"]:
        n = len(marks)
        result["pending_interval"] = dict(ordinal=n, first=marks[-1]["map"], next=expected_maps(plan["intervals"])[n],
                                          frames=graphics[n-1] if n <= len(graphics) else None)
    if hunt and hunt["complete"]:
        result["unassigned_rounds"] = len(rounds)-sum(r["rounds"] for r in result["intervals"])
    if not complete:
        if state == "rotation_complete":
            result["reason"] = "rotation_unconfirmed"
        return result, end
    if arm == "observe":
        # A post-stop reader cannot establish exposure in the baseline's registered lifetime.
        if (not hunt or not hunt["complete"] or decimal(row["reader"]["qpc"][1]) > decimal(marks[-1]["lower"]) or
                not all(r["rounds"] for r in result["intervals"])):
            result["reason"] = "incomplete_rotation_hunt"
            return result, end
    result.update(qualified=True, reason="verified", elapsed_ns=elapsed_bounds(marks[0], marks[-1], int(plan["qpc_hz"])),
                  game_cost=differences(costs[-1], costs[0]))
    return result, end


def compare(plan, rows):
    pairs = []
    requested = plan["pairs"]*plan["intervals"] if plan["window_ms"] else 0
    matched = 0
    counts = dict(submission=0, display_sync=0)
    elapsed, cost_deltas = [], []
    for n in range(plan["pairs"]):
        baseline, observed = sorted(rows[2*n:2*n+2], key=lambda r: r["arm"])
        pair = dict(pair=n+1, elapsed_delta_ns=None, game_cost_delta=None, intervals=[])
        if baseline["qualified"] and observed["qualified"]:
            matched += 1
            pair["elapsed_delta_ns"] = subtract_bounds(observed["elapsed_ns"], baseline["elapsed_ns"])
            pair["game_cost_delta"] = differences(observed["game_cost"], baseline["game_cost"])
            elapsed.append(pair["elapsed_delta_ns"])
            cost_deltas.append(pair["game_cost_delta"])
            for a, b in zip(baseline["intervals"], observed["intervals"]):
                delta = dict(ordinal=a["ordinal"], first=a["first"], next=a["next"],
                             elapsed_delta_ns=subtract_bounds(b["elapsed_ns"], a["elapsed_ns"]),
                             game_cost_delta=differences(b["game_cost"], a["game_cost"]))
                for metric in counts:
                    left = a["frames"] and a["frames"][metric]
                    right = b["frames"] and b["frames"][metric]
                    delta[metric] = None
                    if left and right:
                        counts[metric] += 1
                        delta[metric] = {k: right[k]-left[k] for k in ("median_ms", "p95_ms")}
                pair["intervals"].append(delta)
        pairs.append(pair)
    hunts = [r["hunt"] for r in rows if r["qualified"] and r["arm"] == "observe"]
    exposure = sum(h["exposure_100ns"] for h in hunts)
    investigations = sum(h["investigations"] for h in hunts)
    cost_summary = {}
    for k in (*COUNTERS, "working_set_bytes"):
        values = [d[k] for d in cost_deltas if d[k] is not None]
        cost_summary[k] = dict(pairs=len(values), median=median(values) if values else None)
    return dict(schema="kn.game_rotation_replay.v1", registered_pairs=plan["pairs"], matched_pairs=matched,
                intervals_per_arm=plan["intervals"], renderer=plan["renderer"], frame_window_ms=plan["window_ms"],
                registered_frame_comparisons=requested, matched_submission_intervals=counts["submission"],
                matched_display_sync_intervals=counts["display_sync"], rotation_complete=matched == plan["pairs"],
                complete=matched == plan["pairs"] and counts["submission"] == counts["display_sync"] == requested,
                median_elapsed_delta_ns=[median(v) for v in zip(*elapsed)] if elapsed else None, game_cost_summary=cost_summary,
                hunt_totals=dict(qualified_arms=len(hunts), rounds=sum(h["rounds"] for h in hunts), exposure_100ns=exposure,
                                 investigations=investigations, finding_rows=sum(h["finding_rows"] for h in hunts),
                                 investigations_per_observed_process_hour=investigations*36000000000/exposure if exposure else None),
                pairs=pairs, arms=rows)
