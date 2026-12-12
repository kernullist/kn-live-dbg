"""Bind observed system-memory counters to qualified scheduler windows in the same saved ETL."""
import base64
from bisect import bisect_right
import struct

import etl_traceprocessor as sdk
from mutex_wait_evidence import decode, tick
from owned_module_benchmark import check, decimal, fields, uint


MANIFEST = "d1d93ef7-e1f2-4f45-9943-03d245fe6c00"
CLASSIC = "3d6fa8d3-fe05-11d0-9dda-00c04fd7ba7c"
TABLES = ["IMemoryUtilizationDataSource.Snapshots", MANIFEST + "/1/v1", CLASSIC + "/112/v3"]
COUNTERS = "zero_bytes free_bytes standby_bytes modified_bytes modified_no_write_bytes bad_bytes commit_bytes"
MAX_ROWS = 512


def corresponds(at, row, reference, origin, hz):
    """An SDK relative timestamp may lose a fraction of a nanosecond."""
    distance = abs((at-reference)*10**9 - (uint(row["relative_ns"])-origin)*hz)
    if distance >= hz:
        return False
    if row["counter_qpc"] is not None:
        return uint(row["counter_qpc"]) == at
    # The nearest adjacent QPC tick must fall outside the same rounding tolerance.
    return 10**9 - distance >= hz


def align(doc, report, logger):
    """Match every raw memory event to one typed SDK row, in table order."""
    check(doc["schema"] == "kn.system_memory_rows.v1" and doc["source_sha256"] == report["etl_sha256"] and
          uint(doc["source_bytes"]) == report["etl_bytes"], "memory trace identity mismatch")
    sdk.verify_modules(doc["loaded_processing_modules"], ("Memory", "Processing"))
    if doc["reason"] is not None:
        check(doc["reason"] in ("trace_loss", "clock_unqualified", "memory_table_limit", "unsupported_memory_record",
                                "memory_samples_unavailable", "memory_row_count_mismatch", "memory_timestamp_unavailable"),
              "unknown memory coverage")
        return dict(status="partial", reason=doc["reason"])
    hz = uint(doc["qpc_hz"], 1_000_000_000)
    check(hz == tick(report["qpc_hz"]) and
          not any(uint(doc[k]) for k in ("lost_events", "lost_buffers", "unsupported_count")),
          "unqualified memory trace")
    reference = uint(doc["reference_qpc"])
    origin = uint(doc["reference_ns"])
    records, rows = doc["records"], doc["snapshots"]
    check(type(records) is list and type(rows) is list and
          0 < len(records) == uint(doc["memory_record_count"], MAX_ROWS) == len(rows) == uint(doc["snapshot_count"]),
          "incomplete memory projection")

    previous_tick = previous_ns = -1
    for index, (raw, row) in enumerate(zip(records, rows, strict=True), 1):
        fields(raw, "memory_record provider code version logger_id raw_qpc relative_ns page_counts", "memory event")
        fields(row, "snapshot_row relative_ns counter_qpc "+COUNTERS, "memory snapshot")
        at, ns = uint(raw["raw_qpc"]), uint(raw["relative_ns"])
        # A relative SDK timestamp cannot supply a missing QPC. Require the original event,
        # the SDK conversion and the same uniquely ordered counter coordinate.
        check(uint(raw["memory_record"]) == uint(row["snapshot_row"]) == index and
              uint(raw["logger_id"], 65535) == logger and 0 < at and previous_tick < at and previous_ns < ns and
              ns == row["relative_ns"] and corresponds(at, row, reference, origin, hz),
              "memory timestamp or row mismatch")
        previous_tick, previous_ns = at, ns
        payload = base64.b64decode(raw["page_counts"], validate=True)
        key = raw["provider"], uint(raw["code"]), uint(raw["version"])
        if key == (MANIFEST, 1, 1):
            check(payload[:1] == b"\x08", "memory priority list mismatch")
            payload = payload[1:]
        else:
            check(key == (CLASSIC, 112, 3), "unsupported memory provider")
        check(len(payload) == 208, "unexpected memory payload width")
        counts = struct.unpack("<26Q", payload)
        # Qualify the 4 KiB layout against the independently converted byte counts.
        pages = (counts[0], counts[1], sum(counts[5:13]), counts[2], counts[3], counts[4], counts[25])
        check(all(uint(row[name]) == n*4096 for name, n in zip(COUNTERS.split(), pages, strict=True)),
              "memory page counts and SDK bytes disagree")
    return observations(records, rows, hz)


def observations(records, rows, hz):
    """Count matching dual-provider observations once. Never pair on equal values alone."""
    both = len({r["provider"] for r in records}) == 2
    samples = []
    width = 2 if both else 1
    for start in range(0, len(records), width):
        first, last = records[start], records[min(start+width-1, len(records)-1)]
        a, b = first["raw_qpc"], last["raw_qpc"]
        if both and (first["provider"] == last["provider"] or (b-a)*1000 > hz or
                     base64.b64decode(first["page_counts"])[-208:] != base64.b64decode(last["page_counts"])[-208:]):
            return dict(status="partial", reason="memory_provider_pair_unresolved")
        row = rows[start]
        available = uint(row["zero_bytes"] + row["free_bytes"] + row["standby_bytes"])
        samples.append(dict(memory_records=[r["memory_record"] for r in records[start:start+width]],
                            snapshot_rows=[r["snapshot_row"] for r in rows[start:start+width]],
                            observed_qpc=[str(a), str(b)], available_bytes=str(available),
                            modified_bytes=str(row["modified_bytes"]), commit_bytes=str(row["commit_bytes"])))
    return dict(status="matched", reason=None, samples=samples)


def summarize(matches, threshold):
    result = dict(sample_count=len(matches))
    for key in ("available_bytes", "modified_bytes", "commit_bytes"):
        values = [decimal(m[key]) for m in matches]
        result[key] = dict(minimum=str(min(values)), maximum=str(max(values)),
                           first=str(values[0]), last=str(values[-1]))
    if threshold is not None:
        result["below_threshold"] = sum(decimal(m["available_bytes"]) < decimal(threshold) for m in matches)
    return result


def attach(samples, windows, threshold):
    starts = [tick(w["qpc"][0]) for w in windows]
    groups = {}
    for sample in samples:
        a, b = map(tick, sample["observed_qpc"])
        index = bisect_right(starts, a)-1
        if index < 0 or b >= tick(windows[index]["qpc"][1]):
            sample["phase_window"] = None
            continue
        sample["phase_window"] = index
        groups.setdefault(index, []).append(sample)
    return [dict(phase_window=index, **summarize(items, threshold)) for index, items in groups.items()]


def measure(report, threshold, runtime, etl, folder, files):
    phases = report["scheduler_phases"]
    windows = phases["windows"]
    gaps = set(phases["scope_gaps"])
    query = totals = unsampled = None
    by_window = []
    if not windows:
        gaps.add("no_guarded_phase_window")
    else:
        logger = report["actors"][0]["episodes"][0]["switch_in"]["logger_id"]
        query = sdk.read_query([str(etl), report["etl_sha256"], "--system-memory"], None, runtime,
                               folder, 60000, files, decode, lambda doc: align(doc, report, logger))
        link = query["correspondence"]
        if link is None or query["reader"]["stderr_bytes"]:
            gaps.add("memory_query_unavailable")
        elif link["status"] != "matched":
            gaps.add(link["reason"])
        else:
            samples = link["samples"]
            by_window = attach(samples, windows, threshold)
            unsampled = len(windows)-len(by_window)
            inside = [s for s in samples if s["phase_window"] is not None]
            if inside:
                totals = summarize(inside, threshold)
                point = phases["point"]
                if (point and point["phase_window"] is not None and
                        not any(g["phase_window"] == point["phase_window"] for g in by_window)):
                    gaps.add("point_window_without_sample")
            else:
                gaps.add("no_memory_sample_in_window")
    return dict(status="partial" if gaps else "evaluated", scope_gaps=sorted(gaps),
                adapter=dict(runtime[2], tables=TABLES), memory_query=query, window_samples=by_window,
                available_below_bytes=threshold, sampled_totals=totals, unsampled_windows=unsampled,
                sustained_pressure_established=False, wait_cause_established=False)
