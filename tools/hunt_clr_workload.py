"""Join private CLR method declarations to independently timed arithmetic requests and a native hunt."""
from collections import Counter, defaultdict
import re
import xml.etree.ElementTree as ET

from hunt_observation_latency import observation_windows, observations
from hunt_workload_process import process_cost
from owned_module_benchmark import check, decimal, fields, identity, uint
from saved_etl_comparison import digest


STUDY = "kn.hunt_clr_workload.v2"
RESULTS = {"kn.hunt_clr_workload.v1": "kn.hunt_clr_workload_replay.v1", STUDY: "kn.hunt_clr_workload_replay.v2"}
RUNTIME = "e13c0d23-ccbc-4e12-931b-d9cc2eee27e4"
TRACE = "9e814aad-3204-11d2-9a82-006008a86939"
NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"
PRIVATE_FILE = 0x20801


def settings(rounds, pause, per_gap):
    check(2 <= uint(rounds, 64) and 100 <= uint(pause, 60000) and
          1 <= uint(per_gap, 254) and (rounds - 1) * per_gap <= 254, "invalid arithmetic work registration")
    return (rounds - 1) * per_gap + 2


def recorded_events(path, cfg):
    ns = NS
    count, headers, loads = 0, [], 0
    named = defaultdict(list)
    prefix = "KnArithmetic_" + cfg["run"] + "_"
    for _, event in ET.iterparse(path, events=("end",)):
        if event.tag != ns + "Event":
            continue
        count += 1
        check(count <= 65536, "private CLR trace exceeds the event limit")
        system = event.find(ns + "System")
        provider = system.find(ns + "Provider").get("Guid", "").strip("{}").lower()
        event_id = int(system.findtext(ns + "EventID"))
        opcode = int(system.findtext(ns + "Opcode"))
        actor = system.find(ns + "Execution")
        pid = int(actor.attrib["ProcessID"])
        if provider == TRACE and event_id == opcode == 0:
            headers.append((pid, {p.attrib["Name"]: p.text for p in event.findall(ns + "EventData/" + ns + "Data")}))
        if provider == RUNTIME:
            check(pid == cfg["pid"], "unexpected CLR process in private session")
            loads += event_id in (141, 143) and opcode in (33, 37)
            if event_id in (143, 145):
                payload = {p.tag.rsplit("}", 1)[-1]: p.text for p in event.findall(ns + "UserData/*/*")}
                name = payload.get("MethodName") or ""
                if name.startswith(prefix):
                    serial = name[len(prefix):]
                    check(re.fullmatch("[1-9][0-9]{0,2}", serial), "invalid workload declaration name")
                    row = dict(ordinal=count, id=event_id, version=int(system.findtext(ns + "Version")), opcode=opcode,
                               task=int(system.findtext(ns + "Task")), tid=int(actor.attrib["ThreadID"]),
                               qpc=int(system.find(ns + "TimeCreated").attrib["RawTime"]),
                               method=int(payload["MethodID"], 0), module=int(payload["ModuleID"], 0),
                               token=int(payload["MethodToken"], 0), instance=int(payload["ClrInstanceID"], 0))
                    if event_id == 143:
                        row.update(start=int(payload["MethodStartAddress"], 0), size=int(payload["MethodSize"], 0),
                                   flags=int(payload["MethodFlags"], 0),
                                   rejit=int(payload["ReJITID"], 0) if "ReJITID" in payload else None)
                    named[int(serial)].append(row)
        event.clear()
    check(len(headers) == 1, "missing or ambiguous private ETL header")
    return count, headers[0], loads, named


def match(events, qlo, qhi):
    if not events:
        return "declaration_missing", None
    if [row["id"] for row in events] != [145, 143]:
        return "jit_pair_incomplete_or_ambiguous", None
    start, load = events
    # The .NET Framework provider manifest maps Dynamic and Jitted to bits 0 and 3.
    if (start["version"] != 1 or load["version"] not in (1, 2) or
        (start["task"], start["opcode"], load["task"], load["opcode"]) != (9, 42, 9, 37) or
        any(start[k] != load[k] for k in ("method", "module", "token", "instance", "tid")) or
        not all(load[k] for k in ("method", "module")) or not 0 < load["tid"] < 0xffffffff or load["token"] or
        load["flags"] & 9 != 9 or not (0x10000 <= load["start"] < 1 << 47) or
        not (0 < load["size"] <= (1 << 47) - load["start"])):
        return "declaration_conflict", None
    if not (qlo + 1 < start["qpc"] < load["qpc"] and load["qpc"] + 1 < qhi):
        return "qpc_order_unconfirmed", None
    return "paired", dict(jit_start_record=start["ordinal"], load_record=load["ordinal"],
                          jit_start_qpc=str(start["qpc"]), load_qpc=str(load["qpc"]),
                          method_id=hex(load["method"]), module_id=hex(load["module"]), clr_instance=load["instance"],
                          rejit_id=load["rejit"], method_start=hex(load["start"]), method_size=load["size"],
                          method_flags=load["flags"])


def position(lo, hi, first, last, skew=0):
    if hi + skew < first[0]:
        return "before"
    if last[1] + skew < lo:
        return "after"
    if first[1] + skew < lo and hi + skew < last[0]:
        return "inside"
    return "boundary_uncertain"


def terminal_cost(cfg, points=()):
    """Bind the handle sampled after process exit to the launch, independently of stdout."""
    reader = cfg["clr_reader"]
    fields(reader, "launch process qpc exit_code", "CLR reader")
    pid, created = identity(reader["launch"])
    proc = reader["process"]
    values = process_cost(proc, set())
    check(pid != cfg["pid"] and (pid, created) == (proc["pid"], proc["created_100ns"]),
          "CLR reader generation mismatch")
    bounds = reader["qpc"]
    check(type(bounds) is list and len(bounds) == 2, "invalid CLR reader QPC bounds")
    begin, end = map(decimal, bounds)
    check(0 < begin < end < (1 << 63) and all(begin <= tick <= end for _, low, high in points for tick in (low, high) if tick),
          "native scan outside CLR reader QPC bounds")
    values["cpu_100ns"] = values["user_100ns"] + values["kernel_100ns"]
    values["reader_elapsed_ns"] = (end - begin) * 1_000_000_000 // decimal(cfg["qpc_frequency"])
    return values


def reader_cost(cfg, receipt, points):
    values = terminal_cost(cfg, points)
    reader = cfg["clr_reader"]
    check(receipt["schema"] == "kn.hunt_process_burden_capture.v1" and
          uint(reader["exit_code"], 1) == int(not receipt["complete"]), "CLR reader exit mismatch")
    begin, end = map(decimal, reader["qpc"])
    awake_begin, awake_end = map(decimal, cfg["reader_bounds"])
    published = decimal(receipt["publication"]["end_100ns"])
    check(not published or published <= awake_end, "publication outside CLR reader lifetime")
    # The first and last calls are controls. The controller issues all others between launch and wait.
    calls = cfg["requests"]
    for clock, lo, hi in (("100ns", awake_begin, awake_end), ("qpc", begin, end)):
        check(decimal(calls[0]["end_" + clock]) <= lo <= decimal(calls[1]["begin_" + clock]) and
              decimal(calls[-2]["end_" + clock]) <= hi <= decimal(calls[-1]["begin_" + clock]),
              "arithmetic requests contradict CLR reader bounds")
    return values


def verify_trace(cfg, profile, xml, total, n, losses, expected_boot=None):
    count, (pid, header), loads, named = recorded_events(xml, cfg)
    session = header["SessionNameString"]
    boot = session.split("-")[2] if session.count("-") == 3 else ""
    expected_name = "KnArithmetic-{}-{}-{}".format(cfg["run"], boot, cfg["created"])
    check(pid == cfg["pid"] and session == expected_name and re.fullmatch("[0-9a-f]{32}", boot) and
          (expected_boot is None or boot == expected_boot), "ETL workload generation mismatch")
    clock, log, clr = profile["clock"], profile["log_header"], profile["clr_source"]
    check(profile["schema"] == "kn.etl_profile.v8" and profile["source_sha256"] == cfg["etl_sha256"] and
          int(header["LogFileMode"], 0) == log["log_mode"] == PRIVATE_FILE and
          int(header["ReservedFlags"], 0) == clock["raw_type"] == 1 and clock["kind"] == "qpc" and
          int(header["PerfFreq"]) == decimal(clock["header_perf_frequency"]) == n, "private ETL clock or scope conflict")
    check(decimal(cfg["created"]) <= int(header["StartTime"]) == decimal(log["start_filetime"]) and
          int(header["EndTime"]) == decimal(log["end_filetime"]) >= int(header["StartTime"]), "ETL lifetime conflict")
    check(count == profile["records_seen"] and loads == clr["load_events"], "Windows and native event counts differ")
    coverage = (profile["status"] == "read" and profile["buffer_comparison"] == "matched" and
                profile["buffers_processed"] > 0 and not any(losses) and not any((log["events_lost"], log["buffers_lost"],
                profile["loss_marker_records"], clr["unsupported_events"], clr["unknown_pid_events"], clr["clock_reversed"])) and
                clr["retained_events"] == clr["load_events"] + clr["unload_events"] + clr["rundown_events"])
    check(type(cfg["requests"]) is list and len(cfg["requests"]) == total and all(1 <= i <= total for i in named),
          "workload population differs from registration")
    return coverage, loads, count, named, boot


def verified_calls(cfg, named):
    prev_awake = prev_qpc = 0
    for i, call in enumerate(cfg["requests"], 1):
        fields(call, "serial sum begin_100ns end_100ns begin_qpc end_qpc", "arithmetic request")
        check(uint(call["serial"]) == i and uint(call["sum"]) == 7 * i * (i + 1) // 2 + 9 * i, "arithmetic response mismatch")
        a, b, qlo, qhi = (decimal(call[k]) for k in ("begin_100ns", "end_100ns", "begin_qpc", "end_qpc"))
        check(0 < a <= b and prev_awake <= a and 0 < qlo <= qhi and prev_qpc <= qlo, "reversed workload clocks")
        prev_awake, prev_qpc = b, qhi
        state, evidence = match(named.get(i, []), qlo, qhi)
        yield i, a, b, qlo, qhi, state, evidence


def adjudicate(cfg, source, receipt, burden, profile, xml):
    version = cfg["schema"]
    check(version in RESULTS, "unknown CLR study")
    extra = " clr_reader" if version == STUDY else ""
    fields(cfg, "schema run pid created qpc_frequency reader_sha256 worker_sha256 workload_source_sha256 "
           "hunt_sha256 receipt_sha256 etl_sha256 rounds pause_ms per_gap provider_requested reader_bounds requests stop_loss" + extra, "CLR study")
    check(re.fullmatch("[0-9a-f]{32}", cfg["run"]) and
          type(cfg["provider_requested"]) is bool, "invalid CLR study")
    total = settings(cfg["rounds"], cfg["pause_ms"], cfg["per_gap"])
    check(uint(cfg["pid"], 0xffffffff) > 4 and decimal(cfg["created"]) > 0, "invalid arithmetic process generation")
    for key in ("reader_sha256", "worker_sha256", "workload_source_sha256", "hunt_sha256", "receipt_sha256", "etl_sha256"):
        digest(cfg[key])
    n = decimal(cfg["qpc_frequency"])
    check(n > 0 and type(cfg["stop_loss"]) is list and len(cfg["stop_loss"]) == 3, "invalid trace clock or final counters")
    losses = [uint(value, 0xffffffff) for value in cfg["stop_loss"]]
    check(source["scope"] == "hunt_image_path" and source["planned_rounds"] == cfg["rounds"] and
          source["pause_ms"] == cfg["pause_ms"] and len(source["targets"]) == 1, "unexpected hunt target or configuration")
    target = source["targets"][0]
    check((target["pid"], target["creation_filetime"]) == (cfg["pid"], cfg["created"]) and source["boot_id"],
          "hunt generation differs from the workload")
    verified = burden["replay"](source)
    timing = observations(source, verified, cfg["hunt_sha256"], receipt)
    check(timing["report_publication_witnessed"], "missing native hunt publication")
    windows = observation_windows(source, True)
    native = timing["qpc_clock"]
    hz = decimal(native["frequency"])
    check(not hz or hz == n, "native and private ETL QPC frequencies differ")
    native_clock_available = native["available"]
    points = [(decimal(source["begin_100ns"]), *map(decimal, native["begin"]))]
    for (start, stop, _, _), bounds in zip(windows, native["rounds"]):
        points.extend(((start, *map(decimal, bounds["begin"])), (stop, *map(decimal, bounds["end"]))))
    check(type(cfg["reader_bounds"]) is list and len(cfg["reader_bounds"]) == 2, "invalid reader lifetime")
    outer_begin, outer_end = map(decimal, cfg["reader_bounds"])
    begin, end = decimal(source["begin_100ns"]), decimal(source["end_100ns"])
    check(0 < outer_begin <= begin <= end <= outer_end, "hunt falls outside reader lifetime")

    coverage, loads, count, named, _ = verify_trace(cfg, profile, xml, total, n, losses, source["boot_id"])
    rows, status, locations = [], Counter(), Counter()
    for i, a, b, qlo, qhi, state, evidence in verified_calls(cfg, named):
        request_position = position(a, b, (begin, begin), (end, end))
        event_position, overlap = None, None
        if evidence and native_clock_available:
            first, last = int(evidence["jit_start_qpc"]), int(evidence["load_qpc"])
            event_position = position(first, last, points[0][1:], points[-1][1:], skew=1)
            overlap = [k for k, (left, right) in enumerate(zip(points[1::2], points[2::2]), 1)
                       if last + 1 >= left[1] and first <= right[2] + 1]
            # The controller reads awake, QPC, performs the request, then reads QPC, awake.
            # A native QPC bracket around an awake timestamp can disprove that nesting.
            if any((b < awake and qlo > high + 1) or (awake < a and qhi + 1 < low) for awake, low, high in points):
                state = "clock_scope_conflict"
            elif request_position != event_position and request_position != "boundary_uncertain":
                state = "clock_scope_unconfirmed"
        elif evidence:
            state = "native_qpc_unavailable"
        if not coverage:
            state = "trace_coverage_incomplete"
        if not cfg["provider_requested"]:
            check(not named and not loads, "unrequested CLR provider produced method declarations")
            state = "provider_not_requested"
        if not timing["complete"] and state == "paired":
            state = "hunt_coverage_incomplete"
        status[state] += 1
        if state == "paired":
            locations[event_position] += 1
        rows.append(dict(serial=i, request_position=request_position, declaration_position=event_position, state=state,
                         possible_scan_rounds=overlap, declaration=evidence))
    # The two outer commands check the clock boundary independently of the planned middle commands.
    controls = rows[0]["request_position"] == "before" and rows[-1]["request_position"] == "after"
    complete = (coverage and timing["complete"] and controls and status["paired"] == total and
                locations["inside"] == total - 2)
    counters = dict(clr_reader_cost=reader_cost(cfg, receipt, points)) if version == STUDY else {}
    return dict(schema=RESULTS[version], complete=bool(complete), study_run=cfg["run"], etl_sha256=cfg["etl_sha256"],
                hunt_sha256=cfg["hunt_sha256"], registered_requests=total, states=dict(status),
                paired_inside=locations["inside"], paired_before=locations["before"], paired_after=locations["after"],
                native_method_loads=loads, trace_records=count, trace_read_complete=coverage,
                native_qpc_available=native_clock_available, provider_requested=cfg["provider_requested"],
                observed_process_100ns=target["verified_minimum_100ns"], image_rounds=len(windows),
                image_path_investigations=verified["linked_investigations"], requests=rows, **counters)
