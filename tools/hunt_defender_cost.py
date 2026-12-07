"""Reconcile a Windows Defender custom scan, its retained EVTX and an image-path hunt of its client."""
from contextlib import closing
from collections import Counter
import io
from pathlib import PureWindowsPath
import re
from statistics import median
from xml.etree import ElementTree as ET
import zipfile

from hunt_workload_process import BURDEN, hunt_result, process_cost
from owned_module_benchmark import arm_order, check, decimal, fields, uint
from retained_windows_events import (GUID, NS, READER_VERSION, allocated_count, event_filetime, event_system, one,
                                     origin, recorded_event_id, recorded_provider)
from saved_etl_comparison import digest


CHANNEL = "Microsoft-Windows-Windows Defender/Operational"
PROVIDER = "11cd958a-c507-4ef3-b3f2-5fd9dfbd2c78"
EVENTS = (1000, 1001, 1002, 1005)
LIMITS = {"start.xml": 65536, "finish.xml": 65536, "scan.evtx": 2 << 20,
          "client.stdout.log": 65536, "client.stderr.log": 65536, "reader.stderr.log": 16384,
          "receipt.json": 16384, "hunt.json": 1 << 20}
# PDH raw counter types from winperf.h. Elapsed Time's numerator identifies the process instance.
COUNTERS = {"pid": ("ID Process", 0x10000), "instance_start": ("Elapsed Time", 0x30240500),
            "user_100ns": ("% User Time", 0x20510500), "kernel_100ns": ("% Privileged Time", 0x20510500),
            "read_bytes": ("IO Read Bytes/sec", 0x10410500), "written_bytes": ("IO Write Bytes/sec", 0x10410500),
            "working_set_bytes": ("Working Set", 0x10100)}
METRICS = ("scan_elapsed_100ns", "client_elapsed_100ns", "client_user_100ns", "client_kernel_100ns",
           "engine_user_100ns", "engine_kernel_100ns", "engine_read_bytes", "engine_written_bytes",
           "engine_working_set_change_bytes")


def csv_document(i, j):
    return "".join(f"{i:03},{j:03},{k:04},normal calibration reading {i*j+k:06}\n" for k in range(96)).encode("ascii")


def benign_archive(i):
    """A fixed set of ordinary numeric CSV documents, with reproducible ZIP dates and names."""
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w") as bundle:
        for j in range(96):
            member = zipfile.ZipInfo(f"readings-{j:03}.csv", (2020, 1, 1, 0, 0, 0))
            bundle.writestr(member, csv_document(i, j), zipfile.ZIP_DEFLATED)
    return stream.getvalue()


def verify_archive(data, i):
    with zipfile.ZipFile(io.BytesIO(data)) as bundle:
        members = bundle.infolist()
        check(len(members) == 96, "unexpected input document count")
        for j, member in enumerate(members):
            expected = csv_document(i, j)
            check(member.filename == f"readings-{j:03}.csv" and member.file_size == len(expected) and
                  member.compress_type == zipfile.ZIP_DEFLATED and member.flag_bits == 0 and
                  bundle.read(member) == expected, "scan input differs from registered CSV contents")


def schedule(plan):
    keys = "schema run root pairs rounds pause_ms timeout_ms qpc_hz os_build reader_sha256 corpus"
    if plan["schema"] == "kn.defender_scan_plan.v3":
        fields(plan, keys + " layout start_trigger", "scan plan")
        check(plan["layout"] in ("archives", "archives_and_csv") and plan["start_trigger"] == "event_or_service_read",
              "unknown scan layout or start trigger")
    elif plan["schema"] == "kn.defender_scan_plan.v2":
        fields(plan, keys + " layout", "scan plan")
        check(plan["layout"] == "archives_and_csv", "unknown scan input layout")
    else:
        fields(plan, keys, "scan plan")
        check(plan["schema"] == "kn.defender_scan_plan.v1", "unknown scan plan")
    check(re.fullmatch("[0-9a-f]{32}", plan["run"]) and
          PureWindowsPath(plan["root"]).is_absolute() and 1 <= uint(plan["pairs"], 16) and 1 <= uint(plan["rounds"], 32) and
          50 <= uint(plan["timeout_ms"], 120000) and decimal(plan["qpc_hz"]) and uint(plan["os_build"], 0xffffffff),
          "invalid Defender scan registration")
    uint(plan["pause_ms"], 10000)
    digest(plan["reader_sha256"])
    corpus = plan["corpus"]
    check(type(corpus) is dict and 1 <= len(corpus) <= 64 and set(corpus) ==
          {f"observations-{i:03}.zip" for i in range(len(corpus))}, "invalid registered scan inputs")
    for pin in corpus.values():
        digest(pin)
    return [(n, arm) for n in range(1, plan["pairs"] + 1) for arm in arm_order(plan["run"], "defender", n)]


def loose_documents(plan):
    if plan.get("layout") == "archives_and_csv":
        for i in range(len(plan["corpus"])):
            for j in range(96):
                yield f"reading-{i:03}-{j:03}.csv", i, j


def slot(n, arm):
    return f"{n:02}-{arm[0]}"


def event(raw):
    xml = ET.fromstring(raw)
    system, number = event_system(xml)
    kind = recorded_event_id(system)
    check(recorded_provider(system) == PROVIDER and one(system, "Channel").text == CHANNEL and kind in EVENTS,
          "unexpected Defender event source")
    values = {}
    for item in one(xml, "EventData").findall(NS + "Data"):
        key = item.get("Name")
        check(key and key not in values, "ambiguous Defender event field")
        values[key] = item.text or ""
    scan = values["Scan ID"]
    check(scan.startswith("{") and scan.endswith("}") and GUID.fullmatch(scan[1:-1].lower()), "invalid Defender scan ID")
    return dict(kind=kind, record=int(number), origin=origin(system, number), clock=event_filetime(system),
                host=one(system, "Computer").text.casefold(), pid=int(one(system, "Execution").get("ProcessID")),
                scan=scan.lower(), version=values["Product Version"], scan_type=values["Scan Type Index"],
                parameters=values["Scan Parameters Index"], resource=values.get("Scan Resources"))


def matches_resource(e, root):
    resource = e["resource"] or ""
    return (e["kind"] == 1000 and e["parameters"] == "3" and resource[:8].casefold() == "folder:_" and
            PureWindowsPath(resource[8:]) == PureWindowsPath(root))


def exported(data):
    import pyevtx
    check(pyevtx.get_version() == READER_VERSION, "unexpected EVTX decoder version")
    src = io.BytesIO(data)
    count = allocated_count(src)
    check(1 <= count <= 8, "unexpected custom-scan EVTX population")
    src.seek(0)
    with closing(pyevtx.file()) as log:
        log.open_file_object(src)
        check(not log.is_corrupted() and log.number_of_records == count, "incomplete Defender EVTX")
        rows = [event(log.get_record(i).xml_string) for i in range(count)]
        check(not log.is_corrupted(), "corrupt Defender EVTX")
    return rows


def scan_source(raw, row, path, seen):
    opening = event(raw["start.xml"]) if "start.xml" in raw else None
    closing = event(raw["finish.xml"]) if "finish.xml" in raw else None
    source = exported(raw["scan.evtx"]) if "scan.evtx" in raw else None
    if opening is None:
        check(closing is None and source is None, "terminal evidence without a scan start")
        return None, None, "start_missing"
    check(matches_resource(opening, path) and opening["record"] > uint(row["watermark"]) and
          opening["scan"] not in seen and opening["pid"] == row["before"]["pid"] and
          opening["version"] == row["before"]["product"], "start event differs from the registered scan")
    seen.add(opening["scan"])
    if closing is not None:
        keys = ("scan", "pid", "host", "scan_type", "parameters", "version")
        check(closing["kind"] in EVENTS[1:] and all(closing[k] == opening[k] for k in keys) and
              closing["record"] > opening["record"], "terminal event belongs to a different scan")
    live = [opening] + ([closing] if closing else [])
    if source is None:
        return opening, closing, "export_missing"
    primary = [e for e in source if e["scan"] == opening["scan"]]
    check(primary == live, "live Defender events disagree with the original EVTX")
    if len(primary) != len(source):
        check(all(matches_resource(e, path) and e["host"] == opening["host"] and e["record"] > row["watermark"] and
                  (closing is None or e["record"] <= closing["record"]) for e in source if e["scan"] != opening["scan"]),
              "unrelated event in registered scan export")
        return opening, closing, "ambiguous_resource"
    if closing is None:
        return opening, None, "terminal_missing"
    if closing["clock"] < opening["clock"]:
        return opening, closing, "clock_reversed"
    return opening, closing, {1001: "completed", 1002: "cancelled", 1005: "failed"}[closing["kind"]]


def service_key(status):
    if status is None or status["running"] is not True:
        return None
    check(uint(status["pid"], 0xffffffff) > 4 and PureWindowsPath(status["image"]).name.lower() == "msmpeng.exe" and
          all(isinstance(status[k], str) and re.fullmatch(r"\d+(?:\.\d+){2,3}", status[k])
              for k in ("engine", "product", "definitions")), "invalid Defender service identity")
    return (status["pid"], status["image"].casefold(), status["engine"], status["product"], status["definitions"])


def engine_delta(pair, pid, start, end):
    check(type(pair) is list and len(pair) == 2, "missing engine counter endpoint")
    blank = dict.fromkeys(METRICS[4:])
    samples = []
    for index, sample in enumerate(pair):
        if sample is None:
            return blank, None, None
        low, high = map(decimal, sample["qpc"])
        check(0 < low <= high and (high <= start if index == 0 else end <= low), "service sample outside its bracket")
        values = {}
        for name, (_, kind) in COUNTERS.items():
            field = sample["values"][name]
            values[name] = decimal(field["value"]) if field is not None and field["type"] == kind else None
        samples.append(values)
    first, last = samples
    if first["pid"] != pid or last["pid"] != pid or not first["instance_start"] or not last["instance_start"]:
        return blank, None, None
    if first["instance_start"] != last["instance_start"]:
        return blank, None, False
    for name in list(COUNTERS)[2:]:
        a, b = first[name], last[name]
        if a is not None and b is not None and (b >= a or name == "working_set_bytes"):
            metric = "engine_working_set_change_bytes" if name == "working_set_bytes" else "engine_" + name
            blank[metric] = b - a
    return blank, first["instance_start"], True


def service_read_progress(first, last, pid):
    if first is None or last is None:
        return False
    left, right = decimal(first["qpc"][1]), decimal(last["qpc"][0])
    check(left <= right, "overlapping service-read samples")
    costs, _, stable = engine_delta([first, last], pid, left, right)
    return stable is True and (costs["engine_read_bytes"] or 0) > 0


def review(plan, row, raw, seen_scans, seen_processes):
    state = row["state"]
    check(state in ("exited", "client_timed_out", "unavailable", "acquisition_error", "not_run"), "unknown scan outcome")
    result = dict(pair=row["pair"], arm=row["arm"], state=state, scan_state="unobserved", version=None, engine_instance=None,
                  engine_sample_window_ns=None, client_cost=None,
                  client_exit_code=None, within_deadline=None, scan_inside_client=None, stable_service=None, export_error=None,
                  reader_state=None, reader_exit_code=None, reader_cost=None, hunt=None, metrics=dict.fromkeys(METRICS), qualified=False)
    if state in ("unavailable", "acquisition_error", "not_run"):
        check(state == "acquisition_error" or not raw, "unlaunched scan has process or event evidence")
        result["reason"] = row["reason"]
        result["retained_artifacts"] = sorted(raw)
        return result
    start, end = map(decimal, row["client_qpc"])
    check(0 < start < end and {"client.stdout.log", "client.stderr.log"} <= raw.keys(), "invalid client interval or missing output")
    hz = decimal(plan["qpc_hz"])
    before, after = service_key(row["before"]), service_key(row["after"])
    check(before is not None and row["arm"] in ("idle", "observe"), "unidentified scanning service")
    result["version"] = [*before, digest(row["client_sha256"])]
    costs, instance, same_generation = engine_delta(row["engine_samples"], before[0], start, end)
    result["engine_instance"] = instance
    if all(sample is not None for sample in row["engine_samples"]):
        first, last = [list(map(decimal, sample["qpc"])) for sample in row["engine_samples"]]
        result["engine_sample_window_ns"] = dict(lower=(last[0]-first[1])*10**9//hz, upper=(last[1]-first[0])*10**9//hz)
    client = process_cost(row["client"], seen_processes)
    result["client_cost"] = client
    born, exited = (decimal(row["client"][k]) for k in ("created_100ns", "exited_100ns"))
    result["metrics"].update(costs, client_user_100ns=client["user_100ns"], client_kernel_100ns=client["kernel_100ns"],
                             client_elapsed_100ns=exited-born if exited >= born else None)
    result["client_exit_code"] = row["client_exit_code"]
    result["export_error"] = row.get("export_error")
    if result["export_error"] is not None:
        check(uint(result["export_error"], 0xffffffff) > 0 and "scan.evtx" not in raw, "inconsistent Defender export status")
    expected = PureWindowsPath(plan["root"]) / slot(row["pair"], row["arm"]) / "corpus"
    opening, closing, result["scan_state"] = scan_source(raw, row, expected, seen_scans)
    completed = result["scan_state"] == "completed"
    if completed:
        result["metrics"]["scan_elapsed_100ns"] = closing["clock"] - opening["clock"]
    result["scan_inside_client"] = (born <= opening["clock"] <= closing["clock"] <= exited) if completed else None
    result["stable_service"] = before == after and same_generation is not False
    result["within_deadline"] = (end-start)*1000 <= plan["timeout_ms"]*hz
    policy = row.get("folder_check_exit")
    if "folder_check_exit" in row:
        if policy is not None:
            uint(policy, 0xffffffff)
        result["folder_exclusion"] = {0: "excluded", 1: "not_excluded"}.get(policy, "unknown")
    ready = (completed and policy != 0 and state == "exited" and type(row["client_exit_code"]) is int and row["client_exit_code"] == 0 and
             result["scan_inside_client"] and result["stable_service"] and result["within_deadline"])
    reader = row["reader"]
    signal = None
    if "start_trigger" in plan:
        gate = row["start_signal"]
        if gate is not None:
            signal = gate["kind"]
            if signal == "service_read":
                fields(gate, "kind samples", "service-read trigger")
                first, last = gate["samples"]
                bound = decimal(row["reader_marks"][0][0]) if reader else end
                check(start <= decimal(first["qpc"][0]) and decimal(last["qpc"][1]) <= bound and
                      service_read_progress(first, last, before[0]), "unverified service-read trigger")
                check(instance is None or decimal(first["values"]["instance_start"]["value"]) == instance,
                      "service-read trigger belongs to a different engine generation")
            else:
                fields(gate, "kind", "event trigger")
                check(signal == "event" and opening is not None, "missing provider start trigger")
        check(reader is None or signal is not None, "reader without an admission signal")
        result["start_signal"] = signal
    else:
        check("start_signal" not in row, "unregistered scan start trigger")
    if reader is None:
        check(row["reader_marks"] is None and not ({"receipt.json", "hunt.json", "reader.stderr.log"} & raw.keys()),
              "unexpected native hunt evidence")
        result["qualified"] = ready and row["arm"] == "idle"
        return result
    check(row["arm"] == "observe" and (opening is not None or signal == "service_read"), "observer without a registered scan start")
    first, last = [list(map(decimal, mark)) for mark in row["reader_marks"]]
    a, b = map(decimal, reader["qpc"])
    check(start <= first[0] <= first[2] <= a < b <= last[0] <= last[2] <= end, "reader outside controller QPC boundaries")
    check(reader["state"] in ("exited", "timed_out") and type(reader["exit_code"]) is int, "invalid reader outcome")
    result["reader_state"], result["reader_exit_code"] = reader["state"], reader["exit_code"]
    result["reader_cost"] = process_cost(reader["process"], seen_processes)
    result["reader_cost"]["elapsed_ns"] = (b-a)*10**9//hz
    native = hunt_result(plan, reader, row["client"], raw, a, b, "scan client")
    if native is not None:
        # The FILETIME readings are inside the QPC brackets. Allow 2 ms of clock discipline across the reader.
        elapsed = (last[1]-first[1])*hz
        stable = ((last[0]-first[2])*10_000_000 - 20000*hz <= elapsed <= (last[2]-first[0])*10_000_000 + 20000*hz)
        native["inside_provider_scan"] = bool(stable and completed and opening["clock"] <= first[1] <= last[1] and
                                              last[1] + 20000 <= closing["clock"])
        result["hunt"] = native
        result["qualified"] = bool(ready and native["complete"] and native["inside_provider_scan"])
    return result


def summarize(plan, rows):
    pairs, summary = [], {}
    for index in range(0, len(rows), 2):
        arms = {r["arm"]: r for r in rows[index:index + 2]}
        baseline, observed = arms["idle"], arms["observe"]
        deltas = None
        known_instances = {r["engine_instance"] for r in (baseline, observed) if r["engine_instance"] is not None}
        if baseline["qualified"] and observed["qualified"] and baseline["version"] == observed["version"] and len(known_instances) <= 1:
            deltas = {}
            for name in METRICS:
                a, b = baseline["metrics"][name], observed["metrics"][name]
                deltas[name] = b-a if a is not None and b is not None else None
        pairs.append(dict(pair=index//2+1, observed_minus_baseline=deltas))
    matched = [p["observed_minus_baseline"] for p in pairs if p["observed_minus_baseline"] is not None]
    for name in METRICS:
        values = [p[name] for p in matched if p[name] is not None]
        summary[name] = dict(pairs=len(values), median=median(values) if values else None)
    published = [r["hunt"] for r in rows if r["hunt"] is not None]
    check(len({h["boot_id"] for h in published if h["boot_id"]}) <= 1, "mixed boots")
    hunts = [r["hunt"] for r in rows if r["qualified"] and r["arm"] == "observe"]
    totals = {key: sum(h[key] for h in hunts) if hunts else None for key in ("rounds", "exposure_100ns", "investigations")}
    rate = BURDEN["ratio"](totals["investigations"]*BURDEN["HOUR"], totals["exposure_100ns"]) if totals["exposure_100ns"] else None
    return dict(schema="kn.defender_scan_replay.v1", registered_pairs=plan["pairs"], matched_pairs=len(matched),
                arm_states=dict(Counter(r["state"] for r in rows)), scan_states=dict(Counter(r["scan_state"] for r in rows)),
                deadline_exceeded_arms=sum(r["within_deadline"] is False for r in rows),
                completed_scans=sum(r["scan_state"] == "completed" for r in rows), published_hunts=len(published),
                published_investigations=sum(h["investigations"] for h in published) if published else None,
                hunt_totals=totals, incidents_per_observed_client_hour=rate, delta_summary=summary, pairs=pairs, arms=rows,
                complete=len(matched) == plan["pairs"])
