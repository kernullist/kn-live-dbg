"""Resolve the first recorded finding and its published source in a verified hunt report."""
from owned_module_benchmark import check, decimal, fields, uint
from saved_etl_comparison import digest


BIRTH_CLOCK = "ProcessTelemetryIdInformation.CreateUnbiasedInterruptTime"


def interval(start, end, origin):
    if not (origin and start and end and origin <= start <= end):
        return None
    return dict(lower_100ns=str(start - origin), upper_100ns=str(end - origin))


def creation(target, timed, first_tick):
    if not timed:
        check("process_birth" not in target, "unexpected creation telemetry")
        return "not_recorded", None
    value = target["process_birth"]
    status = value["status"]
    if status == "returned":
        fields(value, "status header_bytes returned_bytes pid creation_filetime creation_tick_100ns", "creation telemetry")
        check(40 <= uint(value["header_bytes"]) <= uint(value["returned_bytes"], 1 << 20), "invalid creation header")
        pid = uint(value["pid"], 0xffffffff)
        ft = decimal(value["creation_filetime"])
        born = decimal(value["creation_tick_100ns"])
        check(target["opening"] == "live", "creation telemetry on unenrolled target")
        if (pid, ft) != (target["pid"], decimal(target["creation_filetime"])):
            return "generation_mismatch", None
        if not born or (first_tick and born > first_tick):
            return "creation_clock_unconfirmed", None
        return "matched", born
    if status == "query_failed":
        fields(value, "status nt_status", "failed creation query")
        check(type(value["nt_status"]) is int and -(1 << 31) <= value["nt_status"] < 0, "invalid creation query error")
    else:
        fields(value, "status", "unavailable creation origin")
        check(status in ("not_enrolled", "api_unavailable", "invalid_header"), "unknown creation origin")
    check((status == "not_enrolled") == (target["opening"] != "live"), "creation telemetry enrollment conflict")
    return status, None


def publication_window(receipt, pin, complete, last_precise, last_tick):
    if receipt is None:
        return None
    if receipt["schema"] == "kn.hunt_process_burden_capture.v1":
        fields(receipt, "schema source_sha256 complete publication", "capture receipt")
        check(digest(receipt["source_sha256"]) == pin and receipt["complete"] is complete, "different native capture")
        receipt = receipt["publication"]
    fields(receipt, "schema source_sha256 begin_100ns end_100ns begin_tick_100ns end_tick_100ns", "publication window")
    check(receipt["schema"] == "kn.hunt_observation_publication.v1" and digest(receipt["source_sha256"]) == pin,
          "publication does not identify the reopened source")
    start, end, coarse_start, coarse_end = (decimal(receipt[k]) for k in
                                           ("begin_100ns", "end_100ns", "begin_tick_100ns", "end_tick_100ns"))
    check((not start or not end or last_precise <= start <= end) and
          (not coarse_start or not coarse_end or last_tick <= coarse_start <= coarse_end), "publication precedes acquisition")
    return start, end, coarse_start, coarse_end


def observation_windows(rec, timed):
    begin = decimal(rec["begin_100ns"])
    previous, last_tick = begin, 0
    result = []
    for number, batch in enumerate(rec["rounds"]):
        stop = decimal(batch["before_fence_100ns"])
        if timed:
            raw = batch["observation_window"]
            fields(raw, "begin_100ns begin_tick_100ns end_tick_100ns", "sampling window")
            start, low, high = (decimal(raw[k]) for k in ("begin_100ns", "begin_tick_100ns", "end_tick_100ns"))
            minimum = previous + (rec["pause_ms"] * 10000 if number and previous else 0)
            check(not start or not stop or minimum <= start <= stop, "sampling window contradicts the registered pause")
            if rec["scope"] == "selected_hunt_findings":
                check(start == begin, "full hunt sampling window must begin before inventory")
            check(not low or not high or last_tick <= low <= high, "reversed sampling clock ticks")
            if low and high:
                last_tick = high
        else:
            check("observation_window" not in batch, "unexpected round timing")
            start, low, high = previous, 0, 0
        result.append((start, stop, low, high))
        previous = stop
    return result


def relative_times(window, enrolled, born):
    start, stop, low, high = window
    return dict(since_enrollment=interval(start, stop, enrolled), since_process_creation_ticks=interval(low, high, born))


def native_qpc(source, windows):
    if "qpc_clock" not in source:
        check(all("qpc_window" not in row for row in source["rounds"]), "native QPC clock missing")
        return None
    check(source["scope"] == "hunt_image_path" and "birth_clock" in source, "unexpected native QPC clock")
    clock = source["qpc_clock"]
    fields(clock, "frequency begin", "native QPC clock")
    hz = decimal(clock["frequency"])
    check(hz <= (1 << 63) - 1, "invalid native QPC frequency")
    anchors = [(decimal(source["begin_100ns"]), clock["begin"])]
    for record, (start, end, _, _) in zip(source["rounds"], windows):
        bounds = record["qpc_window"]
        fields(bounds, "begin end", "native QPC window")
        anchors.extend(((start, bounds["begin"]), (end, bounds["end"])))
    points, previous, available = [], 0, bool(hz and windows)
    for awake, pair in anchors:
        check(type(pair) is list and len(pair) == 2, "invalid native QPC boundary")
        lo, hi = map(decimal, pair)
        check(max(lo, hi) <= (1 << 63) - 1 and (not lo or not hi or lo <= hi), "invalid native QPC bracket")
        for tick in (lo, hi):
            if tick:
                check(previous <= tick, "reversed native QPC sequence")
                previous = tick
        points.append((awake, lo, hi))
        available &= bool(awake and lo and hi)
    return hz, points, available


def observations(document, verified, source_pin, receipt=None):
    rec = document.get("process_burden", document)
    timed = "birth_clock" in rec
    check(not timed or rec["birth_clock"] == BIRTH_CLOCK, "unknown creation clock")
    windows = observation_windows(rec, timed)
    begin, end = decimal(rec["begin_100ns"]), decimal(rec["end_100ns"])
    first_tick = next((w[2] for w in windows if w[2]), 0)
    publish = publication_window(receipt, source_pin, verified["complete"], end, windows[-1][3] if windows else 0)
    check(timed or publish is None, "publication timing requires a timing-enabled capture")
    rows = []
    for index, target in enumerate(rec["targets"]):
        origin, born = creation(target, timed, first_tick)
        outcomes, gaps = [], []
        first = last_negative = None
        for number, (batch, window) in enumerate(zip(rec["rounds"], windows), 1):
            view = batch["targets"][index]
            matches = [m for m in view["finding_rows"] if m["linked"]]
            if matches:
                outcome = "finding_recorded"
                if first is None:
                    first = dict(round=number, original_rows=[m["index"] for m in matches],
                                 finding_classes=sorted({m["class"] for m in matches}), earlier_unresolved_rounds=gaps.copy(),
                                 **relative_times(window, begin, born))
            elif (view["source_generation_matches"] and not view["finding_rows"] and
                  (rec["scope"] == "hunt_image_path" or batch["source_complete"])):
                outcome = "no_finding_in_sample"
                last_negative = dict(round=number, **relative_times(window, begin, born))
            else:
                outcome = "source_incomplete"
                gaps.append(number)
            outcomes.append(outcome)
        if first is not None:
            state = "finding_recorded"
        elif rec["capture_failure"] or gaps or len(outcomes) != rec["planned_rounds"]:
            state = "incomplete_observation"
        else:
            state = "no_finding_in_sampled_rounds"
        rows.append(dict(pid=target["pid"], creation_filetime=target["creation_filetime"], origin_status=origin,
                         state=state, rounds=outcomes, first_finding=first, last_negative_sample=last_negative,
                         finding_report_publication=relative_times(publish, begin, born) if first and publish else None))
    origins = sum(r["origin_status"] == "matched" for r in rows)
    clocks = bool(windows and begin and all(s and e and lo and hi for s, e, lo, hi in windows))
    complete = bool(verified["complete"] and origins == len(rows) and clocks and (publish is None or all(publish)))
    result = dict(schema="kn.hunt_observation_latency.v1", source_sha256=source_pin, scope=rec["scope"], complete=complete,
                hunt_mode=verified["hunt_mode"], precise_clock=rec["clock"], process_age_clock=BIRTH_CLOCK if timed else None,
                sampling_window="native_scan" if timed else "retained_round_envelope",
                report_publication_witnessed=publish is not None, capture_failure=rec["capture_failure"],
                planned_rounds=rec["planned_rounds"], recorded_rounds=len(windows), enrolled_targets=len(rows), matched_creation_origins=origins,
                targets_with_finding=sum(r["first_finding"] is not None for r in rows), targets=rows)
    native = native_qpc(rec, windows)
    if native is not None:
        hz, _, available = native
        result["qpc_clock"] = dict(frequency=str(hz), available=available, begin=rec["qpc_clock"]["begin"],
                                   rounds=[r["qpc_window"] for r in rec["rounds"]])
        result["complete"] = complete and available
    return result
