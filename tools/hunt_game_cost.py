"""Reconcile a paired Freedoom timedemo with its original engine output and native hunt."""
from pathlib import Path
import re
import runpy
from statistics import median
import struct

from hunt_observation_latency import observations
from owned_module_benchmark import IO_FIELDS, arm_order, check, decimal, fields, sha, uint
from saved_etl_comparison import digest


BURDEN = runpy.run_path(str(Path(__file__).with_name("replay-hunt-process-burden.py")))
ENGINE = "crispy-doom-7.2.0-win64.zip"
GAME = "freedoom-0.13.0.zip"
PACKAGES = {ENGINE: (9924686, "c04feca63c00fd4c381c53cce8444a2bb520020be38368ce80da60484c94f2ab"),
            GAME: (24143781, "3f9b264f3e3ce503b4fb7f6bdcb1f419d93c7b546f4df3e874dd878db9688f59")}
DEMO_SHA = "3fcada8a038dd987244b7d7133809bd63d0f625a20c05703dbbc6f1a0d213a82"
RENDER = b"R_StoreWallRange: Hit MAXDRAWSEGS limit at 256, raised to 512."
MAP = b"P_SetupLevel: MAP10 (freedoom2.wad) Hard 0:00:00/0:00:00"
TIMED = re.compile(rb"timed ([1-9][0-9]{0,8}) gametics in ([1-9][0-9]{0,8}) realtics \(([0-9]+\.[0-9]{6}) fps\)")
LOG_LIMITS = {"game.stdout.log": 65536, "game.stderr.log": 65536, "receipt.json": 16384, "hunt.json": 1 << 20, "reader.stderr.log": 16384}
COUNTERS = ("user_100ns", "kernel_100ns", *IO_FIELDS, "peak_working_set_bytes")


def demo_from_wad(wad):
    header, count, table = struct.unpack_from("<4sII", wad)
    check(header == b"IWAD" and 0 < count <= 65536 and 12 <= table <= len(wad) - count * 16, "invalid IWAD directory")
    matches = [(offset, size) for offset, size, name in struct.iter_unpack("<II8s", wad[table:table + count * 16])
               if name.rstrip(b"\0") == b"DEMO2"]
    check(len(matches) == 1, "expected one built-in DEMO2")
    offset, size = matches[0]
    check(12 <= offset <= len(wad) - size, "invalid DEMO2 extent")
    return wad[offset:offset + size]


def game_ticks(demo):
    check(sha(demo) == DEMO_SHA and len(demo) >= 14 and demo[:4] == bytes([109, 3, 1, 10]) and
          demo[9:13] == bytes([1, 1, 0, 0]) and demo[-1] == 0x80, "unexpected original two-player MAP10 demo")
    # Vanilla records one four-byte movement command per active player per tic.
    ticks, remainder = divmod(len(demo) - 14, 4 * sum(demo[9:13]))
    check(ticks and not remainder and 0x80 not in demo[13:-1:4], "early or misaligned demo terminator")
    return ticks


def schedule(plan):
    fields(plan, "schema run pairs rounds pause_ms timeout_ms qpc_hz os_build reader_sha256 packages demo_sha256", "game plan")
    check(plan["schema"] == "kn.hunt_game_plan.v1" and re.fullmatch(r"[0-9a-f]{32}", plan["run"]) and
          plan["packages"] == {k: v[1] for k, v in PACKAGES.items()} and plan["demo_sha256"] == DEMO_SHA and
          1 <= uint(plan["pairs"], 32) and 1 <= uint(plan["rounds"], 64) and
          50 <= uint(plan["timeout_ms"], 180000) and decimal(plan["qpc_hz"]) and uint(plan["os_build"], 0xffffffff),
          "invalid timedemo registration")
    digest(plan["reader_sha256"])
    uint(plan["pause_ms"], 60000)
    return [(pair, arm) for pair in range(1, plan["pairs"] + 1) for arm in arm_order(plan["run"], "game", pair)]


def rendering(prefix):
    # Only complete diagnostic lines are witnesses when polling a file still being written.
    lines = [line.rstrip(b"\r") for line in prefix.split(b"\n")[:-1]]
    return lines.count(MAP) == lines.count(RENDER) == 1 and lines.index(MAP) < lines.index(RENDER) and b"timed " not in prefix


def engine_result(stdout, stderr, ticks):
    lines = stderr.rstrip().splitlines()
    terminal = TIMED.fullmatch(lines[-1]) if lines else None
    expected = (b"Crispy Doom 7.2.0", b"Freedoom: Phase 2", b"couldn't open demo2.lmp", b"Playing demo demo2.lmp.")
    titles = [line.strip() for line in stdout.splitlines()]
    if not terminal or not all(titles.count(line) == 1 for line in expected) or stderr.count(b"timed ") != 1:
        return None
    gametics, realtics = map(int, terminal.groups()[:2])
    fps, = struct.unpack("<f", struct.pack("<f", gametics * 35 / realtics))
    if gametics != ticks or terminal[3] != f"{fps:.6f}".encode() or not rendering(stderr[:stderr.index(b"timed ")]):
        return None
    return dict(gametics=gametics, realtics=realtics, gametics_per_second=fps)


def process_cost(record, seen):
    fields(record, "pid created_100ns exited_100ns user_100ns kernel_100ns io peak_working_set_bytes", "terminal process")
    identity = (uint(record["pid"], 0xffffffff), decimal(record["created_100ns"]))
    check(identity[0] > 4 and identity[1] and identity not in seen, "missing or reused process generation")
    seen.add(identity)
    # UTC can be adjusted. QPC measures elapsed time, FILETIME binds the handle to the launch.
    check(decimal(record["exited_100ns"]) > 0, "missing terminal process time")
    counters = {k: decimal(record[k]) for k in ("user_100ns", "kernel_100ns")}
    if record["io"] is None:
        counters.update(dict.fromkeys(IO_FIELDS))
    else:
        fields(record["io"], " ".join(IO_FIELDS), "I/O counters")
        counters.update({k: decimal(record["io"][k]) for k in IO_FIELDS})
    peak = record["peak_working_set_bytes"]
    counters["peak_working_set_bytes"] = None if peak is None else decimal(peak)
    return counters


def hunt_result(plan, row, raw, launch_tick, done_tick):
    reader = row["reader"]
    if reader is None or reader["state"] != "exited" or reader["exit_code"] not in (0, 1):
        return None
    if not raw.get("hunt.json") or not raw.get("receipt.json") or raw.get("reader.stderr.log") != b"":
        return None
    source = BURDEN["decode"](raw["hunt.json"])
    receipt = BURDEN["decode"](raw["receipt.json"])
    pin = sha(raw["hunt.json"])
    verified = BURDEN["replay"](source)
    latency = observations(source, verified, pin, receipt)
    target, = source["targets"]
    check(receipt["schema"] == "kn.hunt_process_burden_capture.v1" and reader["exit_code"] == int(not verified["complete"]) and
          (source["scope"], source["planned_rounds"], source["pause_ms"], target["pid"], target["creation_filetime"]) ==
          ("hunt_image_path", plan["rounds"], plan["pause_ms"], row["game"]["pid"], row["game"]["created_100ns"]),
          "hunt does not identify the registered game and schedule")
    clock = latency.get("qpc_clock")
    if clock and clock["available"]:
        check(clock["frequency"] == plan["qpc_hz"] and
              launch_tick <= decimal(clock["begin"][0]) <= decimal(clock["rounds"][-1]["end"][1]) <= done_tick,
              "native scan outside the witnessed reader interval")
    return dict(complete=bool(latency["complete"] and clock and clock["available"]), capture_failure=source["capture_failure"],
                boot_id=source["boot_id"], rounds=target["observed_rounds"], exposure_100ns=int(target["verified_minimum_100ns"]),
                investigations=verified["linked_investigations"], finding_rows=verified["linked_finding_rows"])


def review_arm(plan, row, raw, ticks, seen, previous):
    pair, arm = row["pair"], row["arm"]
    check(type(row["state"]) is str and row["state"] in ("acquisition_error", "exited", "timed_out"), "invalid game outcome")
    result = dict(pair=pair, arm=arm, state=row["state"], game_exit_code=None, engine=None, game_cost=None, render_witnessed=False,
                  within_deadline=None, reader_state=None, reader_exit_code=None, reader_cost=None, hunt=None, qualified=False)
    if row["state"] == "acquisition_error":
        return result, previous
    start, end = map(decimal, row["qpc"])
    check(previous <= start < end and {"game.stdout.log", "game.stderr.log"} <= raw.keys(), "missing original output or arm chronology")
    counters = process_cost(row["game"], seen)
    counters["arm_elapsed_ns"] = (end - start) * 10**9 // int(plan["qpc_hz"])
    sample = row["marker_working_set_bytes"]
    counters["marker_working_set_bytes"] = None if sample is None else decimal(sample)
    result["game_cost"] = counters
    code = row["exit_code"]
    check(type(code) is int and -(1 << 31) <= code <= 0xffffffff, "invalid game exit status")
    result["game_exit_code"] = code
    if row["state"] == "exited" and code in (-1, 0xffffffff):
        result["engine"] = engine_result(raw["game.stdout.log"], raw["game.stderr.log"], ticks)
    marker, after = row["render_marker"], row["after_reader"]
    if marker is not None:
        offset, tick = uint(marker["bytes"], len(raw["game.stderr.log"])), decimal(marker["qpc"])
        check(start <= tick <= end and rendering(raw["game.stderr.log"][:offset]), "invalid rendering witness")
        result["render_witnessed"] = True
    if arm == "idle":
        check(row["reader"] is None and after is None and not (raw.keys() - {"game.stdout.log", "game.stderr.log"}), "observer on baseline arm")
    elif row["reader"] is not None:
        check(result["render_witnessed"] and after is not None, "observer without a rendering witness")
        reader = row["reader"]
        result["reader_state"] = reader["state"]
        check(reader["state"] in ("timed_out", "exited") and type(reader["exit_code"]) is int, "unexpected reader outcome")
        result["reader_exit_code"] = reader["exit_code"]
        result["reader_cost"] = process_cost(reader["process"], seen)
        stop_offset, stop = uint(after["bytes"], len(raw["game.stderr.log"])), decimal(after["qpc"])
        launch, exit_tick = map(decimal, reader["qpc"])
        check(tick <= launch < exit_tick <= stop <= end and offset <= stop_offset and type(after["live"]) is bool,
              "invalid post-reader witness")
        result["reader_cost"]["launch_to_exit_ns"] = (exit_tick - launch) * 10**9 // int(plan["qpc_hz"])
        native = hunt_result(plan, row, raw, launch, exit_tick)
        if native is not None:
            native["finished_during_rendered_demo"] = after["live"] and rendering(raw["game.stderr.log"][:stop_offset])
            result["hunt"] = native
    else:
        check(after is None, "post-reader witness without a launch")
    result["within_deadline"] = (end - start) * 1000 <= plan["timeout_ms"] * int(plan["qpc_hz"])
    result["qualified"] = bool(result["engine"] and result["within_deadline"] and result["render_witnessed"] and
                               (arm == "idle" or result["hunt"] and result["hunt"]["complete"] and
                                result["hunt"]["finished_during_rendered_demo"]))
    return result, end


def summarize(plan, rows):
    pairs = []
    metrics = ("realtics", "arm_elapsed_ns", "marker_working_set_bytes", *COUNTERS)
    for i in range(0, len(rows), 2):
        arms = {r["arm"]: r for r in rows[i:i+2]}
        deltas = None
        if all(r["qualified"] for r in arms.values()):
            costs = {key: dict(row["game_cost"], realtics=row["engine"]["realtics"]) for key, row in arms.items()}
            deltas = {k: costs["observe"][k] - costs["idle"][k] if all(v[k] is not None for v in costs.values()) else None
                      for k in metrics}
        pairs.append(dict(pair=i//2 + 1, observed_minus_baseline=deltas))
    matched = [p["observed_minus_baseline"] for p in pairs if p["observed_minus_baseline"] is not None]
    summaries = {}
    for metric in metrics:
        values = [p[metric] for p in matched if p[metric] is not None]
        summaries[metric] = dict(pairs=len(values), median=median(values) if values else None)
    published = [r["hunt"] for r in rows if r["hunt"] is not None]
    check(len({h["boot_id"] for h in published if h["boot_id"]}) <= 1, "mixed boot generations in one run")
    hunts = [r["hunt"] for r in rows if r["qualified"] and r["arm"] == "observe"]
    totals = {key: sum(h[key] for h in hunts) if hunts else None for key in ("rounds", "exposure_100ns", "investigations", "finding_rows")}
    rate = BURDEN["ratio"](totals["investigations"] * BURDEN["HOUR"], totals["exposure_100ns"]) if totals["exposure_100ns"] else None
    return dict(schema="kn.hunt_game_cost_replay.v1", os_build=plan["os_build"], registered_pairs=plan["pairs"],
                matched_pairs=len(matched), completed_games=sum(r["engine"] is not None for r in rows),
                published_hunts=len(published), published_investigations=sum(h["investigations"] for h in published) if published else None,
                qualified_observed_arms=len(hunts), hunt_totals=totals, incidents_per_observed_process_hour=rate,
                delta_summary=summaries, pairs=pairs, arms=rows, complete=len(matched) == plan["pairs"])
