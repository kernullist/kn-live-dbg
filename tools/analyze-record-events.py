"""Replay private consumer stage clocks, queue outcomes and synthetic JSONL bytes."""
import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import runpy
import subprocess
import sys

DRAIN = runpy.run_path(str(Path(__file__).with_name("analyze-diagnostic-drain.py")))
LOAD = DRAIN["LOAD"]
CHECK = DRAIN["CHECK"]
unsigned = DRAIN["unsigned"]
distribution = DRAIN["distribution"]
STAGES = ("prepare", "state_lock", "state_copy", "watch_lock", "watch_copy", "filter",
          "ring_lock", "ring_store", "log_probe", "encode", "log_lock", "log_open",
          "write", "flush", "log_return", "output", "return")
RING = ("ring_prepare", "ring_lock", "ring_publish", "ring_detach", "ring_unlock", "ring_retire")
PUBLISHED = STAGES[:6] + RING + STAGES[8:]
STATES = ("filtered", "inactive", "closed", "failed", "written")
FIXTURE = dict(idle=256, logging=256, stop_open=32, stop_closed=32, rotate=8, open_failed=4,
               write_failed=4, display=16, quiet=16, throttled=16, evict=12, filtered=4)
LOGGED = ("logging", "stop_open", "rotate")


def stages(oracle, row, version=1):
    published = version >= 3
    cost = row["record_cost"]
    ticks = cost["record_stage_ends_us"]
    state = cost["log_state"]
    seq = unsigned(cost["event_sequence"])
    printed, flushed = cost["print_queued"], cost["flush_succeeded"]
    oracle.check(state in STATES and isinstance(ticks, dict) and type(printed) is bool and
                 (type(flushed) is bool if "flush" in ticks else flushed is None),
                 "record result, print and flush have explicit types")
    required = set(STAGES[:6]) | {"return"}
    if version == 4:
        snapshot = cost["watch_snapshot"]
        oracle.check(type(snapshot) is bool and (snapshot or state != "filtered"),
                     "a rejected event always used the watch filter")
        if not snapshot:
            required.difference_update(("watch_lock", "watch_copy"))
    elif "watch_snapshot" in cost:
        raise ValueError("watch decision requires record cost v4")
    if state != "filtered":
        if published:
            required.update(("ring_prepare", "ring_lock", "ring_publish", "ring_unlock", "log_return"))
            if "ring_detach" in ticks:
                required.update(("ring_detach", "ring_retire"))
        else:
            required.update(("ring_lock", "ring_store", "log_return"))
        if "output" in ticks:
            required.add("output")
        if state == "inactive" or "log_probe" in ticks:
            required.add("log_probe")
        if state != "inactive":
            required.add("encode")
            if state != "failed" or "log_lock" in ticks:
                required.add("log_lock")
                if state != "closed":
                    required.add("log_open")
                    if state == "written" or "write" in ticks:
                        required.add("write")
                    if state == "written" and "flush" in ticks:
                        required.add("flush")
    oracle.check((seq == 0) == (state == "filtered") and set(ticks) == required and
                 (not printed or "output" in ticks), "only reached stages can have samples")
    last = unsigned(row["record_begin_us"])
    elapsed = {}
    for key in (PUBLISHED if published else STAGES):
        if key in ticks:
            end = unsigned(ticks[key])
            oracle.check(end >= last, "stage endpoints cannot move backwards")
            elapsed[key] = end - last
            last = end
    oracle.check(last == unsigned(row["record_end_us"]), "recording ends at the consumer clock")
    return elapsed


PARTS = ("identity", "observation", "classification", "display_policy", "watch_write")


def record_version(trial):
    summaries = [trial["drain_summary"][phase]["record_cost"] for phase in ("normal", "shutdown")]
    versions = {s["schema"] for s in summaries}
    if versions == {"kn.record_cost.v4"}:
        return 4
    if versions == {"kn.record_cost.v3"}:
        return 3
    if versions == {"kn.record_cost.v2"}:
        return 2
    if versions != {"kn.record_cost.v1"} or any("prepare_parts" in s or "record_cpu_samples" in s for s in summaries):
        raise ValueError("inconsistent record cost schemas")
    return 1


def detailed(trial):
    return record_version(trial) >= 2


def preparation(oracle, row, limit, last_tick):
    cost = row["record_cost"]
    ends = cost["prepare_ends_us"]
    cpu = cost["record_thread_cpu"]
    check = oracle.check
    check(isinstance(ends, dict) and set(ends) == set(PARTS) and isinstance(cpu, dict) and
          set(cpu) == {"start_us", "finish_us", "before_100ns", "after_100ns"},
          "complete preparation and consumer thread sample")
    cursor = unsigned(row["record_begin_us"])
    entry, exit_us = unsigned(cpu["start_us"]), unsigned(cpu["finish_us"])
    check(unsigned(row["removed_us"]) <= entry <= cursor <= unsigned(row["record_end_us"]) <= exit_us <= limit,
          "CPU readings bracket only one recording within the drain")
    before, after = (None if cpu[k] is None else unsigned(cpu[k]) for k in ("before_100ns", "after_100ns"))
    for tick in (before, after):
        if tick is not None:
            check(tick >= last_tick, "consumer CPU readings stay ordered across drain calls")
            last_tick = tick
    delta = after - before if before is not None and after is not None else None
    parts = {}
    for key in PARTS:
        end = unsigned(ends[key])
        check(end >= cursor, "preparation boundaries cannot move backwards")
        parts[key] = end - cursor
        cursor = end
    check(ends["watch_write"] == cost["record_stage_ends_us"]["prepare"],
          "preparation ends at the outer endpoint")
    return parts, delta, exit_us - entry, last_tick


def preparation_metrics(oracle, calls, summary, total, last_tick=0):
    durations = {key: [] for key in PARTS}
    ticks, brackets = [], []
    longest = None
    for batch in calls:
        rows = batch["removals"]
        for i, row in enumerate(rows):
            limit = unsigned(rows[i + 1]["removed_us"] if i + 1 < len(rows) else batch["drain_end_us"])
            parts, cpu, wall, last_tick = preparation(oracle, row, limit, last_tick)
            for key, us in parts.items():
                durations[key].append(us)
            if cpu is not None:
                ticks.append(cpu)
            brackets.append(wall)
            elapsed = sum(parts.values())
            if longest is None or elapsed > longest["prepare_us"]:
                longest = dict(pop=unsigned(row["pop_number"]), prepare_us=elapsed, parts_us=parts,
                               record_us=unsigned(row["record_end_us"]) - unsigned(row["record_begin_us"]),
                               bracket_us=wall, thread_100ns=cpu)
    expected = {k: dict(samples=str(len(v)), elapsed_us=str(sum(v))) for k, v in durations.items()}
    oracle.check(summary["prepare_parts"] == expected and sum(map(sum, durations.values())) == total,
                 "preparation parts exactly partition each phase")
    totals = dict(measured=len(ticks), unavailable=len(brackets) - len(ticks), elapsed_100ns=sum(ticks),
                  bracket_us=sum(brackets))
    oracle.check(summary["record_cpu_samples"] == {k: str(v) for k, v in totals.items()},
                 "missing CPU readings excluded from measured totals")
    return dict(prepare_part_metrics={k: distribution(v) for k, v in durations.items()},
                record_cpu_samples=dict(**totals, zero_delta=ticks.count(0)),
                longest_prepare=longest), last_tick


def classification_metrics(oracle, rows, expected):
    durations = {key: [] for key in DRAIN["CLASSIFICATION"]}
    longest = None
    for row in rows:
        spans = DRAIN["classification_spans"](row["record_cost"])
        parts = {k: end - start for k, (start, end) in spans.items()}
        for key, us in parts.items():
            durations[key].append(us)
        elapsed = sum(parts.values())
        if longest is None or elapsed > longest["elapsed_us"]:
            longest = dict(pop=unsigned(row["pop_number"]), elapsed_us=elapsed, parts_us=parts)
    oracle.check(sum(map(sum, durations.values())) == expected["sum_us"] and len(rows) == expected["samples"],
                 "classification partitions the parent for every record in this phase")
    return dict(classification_metrics={k: distribution(v) for k, v in durations.items()},
                longest_classification=longest)


def first_budget_check(calls):
    # The first collector timestamp follows the uptime check in v2.
    # In v3 it is also the exact sample used for admission.
    before, to_pop, to_return = [], [], []
    for batch in calls:
        tick = unsigned(batch["first_check_us"])
        before.append(tick - unsigned(batch["prepared_us"]))
        if batch["removals"]:
            to_pop.append(unsigned(batch["removals"][0]["removed_us"]) - tick)
        elif batch["exit_reason"] == "budget":
            to_return.append(unsigned(batch["drain_end_us"]) - tick)
    return dict(calls=len(calls), nonempty=len(to_pop), first_budget_exits=len(to_return),
                from_prepared=distribution(before), to_first_pop=distribution(to_pop),
                budget_to_return=distribution(to_return))


def recording(oracle, trial, fixture):
    version = record_version(trial)
    split = version >= 2
    published = version >= 3
    # Periodic status and captured-region records can take intervening
    # ring slots. Only the private, prefilled queue has contiguous slots.
    previous = 0
    for batch in trial["drain_batches"]:
        for row in batch["removals"]:
            if not split and ("prepare_ends_us" in row["record_cost"] or "record_thread_cpu" in row["record_cost"]):
                raise ValueError("detail requires record cost v2")
            sequence = unsigned(row["record_cost"]["event_sequence"])
            if sequence:
                oracle.check(sequence > previous, "consumer ring sequences increase across batches")
                previous = sequence
    results = {}
    # One owned consumer issues all calls, including the final drain.
    last_tick = 0
    for phase in ("normal", "shutdown"):
        calls = [b for b in trial["drain_batches"] if b["shutdown"] == (phase == "shutdown")]
        rows = [r for b in calls for r in b["removals"]]
        metrics = {k: [] for k in (PUBLISHED if published else STAGES)}
        lock_spans, publication_spans = [], []
        counts = dict.fromkeys(STATES, 0)
        printed = flushed = 0
        lengths = []
        for row in rows:
            costs = stages(oracle, row, version)
            cost = row["record_cost"]
            if version == 4:
                # Owned workers emit coverage records. Only the explicit
                # rejection trial supplies an empty kind to the filter.
                oracle.check(cost["watch_snapshot"] == (fixture and trial["name"] == "filtered"),
                             "watch snapshot agrees with the independent workload")
            if published:
                # The evict fixture retains four. The other owned rings
                # all exceed the entire population of their trial.
                evicts = fixture and trial["name"] == "evict" and unsigned(row["pop_number"]) > 4
                oracle.check(("ring_detach" in costs) == evicts, "only a full ring can retire an event")
                if "ring_publish" in costs:
                    lock_spans.append(costs["ring_publish"] + costs.get("ring_detach", 0) + costs["ring_unlock"])
                    publication_spans.append(sum(costs.get(k, 0) for k in RING))
            counts[cost["log_state"]] += 1
            printed += cost["print_queued"]
            flushed += cost["flush_succeeded"] is True
            if fixture:
                check_fixture_record(oracle, trial["name"], row, costs)
            else:
                oracle.check(cost["log_state"] == "inactive" and "output" not in costs,
                             "worker fixture has neither a log nor live output")
            for key, value in costs.items():
                metrics[key].append(value)
            lengths.append(sum(costs.values()))
        group = trial["drain_summary"][phase]
        summary = group["record_cost"]
        oracle.check(unsigned(summary["invalid_timelines"]) == 0 and
                     unsigned(group["events_popped"]) == len(rows) and
                     unsigned(group["record_elapsed_us"]) == sum(lengths) and
                     unsigned(summary["print_queued"]) == printed and unsigned(summary["flush_succeeded"]) == flushed and
                     summary["log_states"] == {k: str(n) for k, n in counts.items()},
                     "all valid calls, log outcomes, prints and flushes reconcile")
        expected = {k: dict(samples=str(len(v)), elapsed_us=str(sum(v))) for k, v in metrics.items()}
        oracle.check(summary["record_stages"] == expected, "stage counts and elapsed times by phase")
        timed = [unsigned(b["drain_end_us"]) - unsigned(b["drain_start_us"])
                 for b in calls if unsigned(b["budget_ms"]) == 10]
        results[phase] = dict(log_states=counts, print_queued=printed, flush_succeeded=flushed,
                              record_stage_metrics={k: distribution(v) for k, v in metrics.items()},
                              record_time=distribution(lengths), ten_ms_calls=len(timed),
                              over_ten_ms=sum(t > 10000 for t in timed),
                              long_records=sum(t > 10000 for t in lengths))
        if trial["drain_summary"]["schema"] in ("kn.diagnostic_drain.v2", "kn.diagnostic_drain.v3"):
            results[phase]["first_budget_check"] = first_budget_check(calls)
        if published:
            results[phase]["ring_publication"] = {
                **{key: distribution(metrics[key]) for key in RING},
                "lock_to_unlock": distribution(lock_spans), "filter_to_release": distribution(publication_spans)}
        if split:
            values, last_tick = preparation_metrics(oracle, calls, summary, sum(metrics["prepare"]), last_tick)
            results[phase].update(values)
            if "classification_schema" in trial:
                parent = values["prepare_part_metrics"]["classification"]
                results[phase].update(classification_metrics(oracle, rows, parent))
    return results


def check_fixture_record(oracle, name, row, costs):
    item = row["record_cost"]
    number = unsigned(row["pop_number"])
    state = ("filtered" if name == "filtered" else "written" if name in LOGGED else
             "failed" if name in ("open_failed", "write_failed") else "inactive")
    oracle.check(item["log_state"] == state and unsigned(item["event_sequence"]) ==
                 (0 if state == "filtered" else number), "fixture outcome and sequence match FIFO order")
    oracle.check(("output" in costs) == (name in ("display", "throttled")) and
                 item["print_queued"] is (name == "display"), "suppression and print attempts are distinct")
    oracle.check(("log_probe" in costs) == (state == "inactive" or name == "stop_open") and
                 ("log_open" in costs) == (state in ("written", "failed")) and
                 ("write" in costs) == (state == "written" or name == "write_failed"),
                 "shutdown, open failure and write failure have distinct stages")
    if state == "written":
        oracle.check(item["flush_succeeded"] is not False and
                     (item["flush_succeeded"] is True or (number > 1 and name != "rotate")),
                     "first write to each file attempts and completes a flush")


def fixture_bytes(oracle, trial, retained, evicted):
    name = trial["name"]
    encoded = trial["first_utf8_hex"]
    if not retained:
        oracle.check(encoded == "" and trial["saved_sha256"] is None, "filtered input has no saved bytes")
        return []
    first = bytes.fromhex(encoded)
    event = json.loads(first.decode("utf-8"), object_pairs_hook=LOAD["unique_object"])
    fields = event.pop("evidence")
    expected = dict(ts="1970-01-01T00:00:00.000Z", seq=evicted + 1,
                    kind="coverage.pipeline" if name == "quiet" else "coverage.capture",
                    pid=7, target_pid=8, image='\uac00\\image".exe', target_image="second\tline",
                    driver="", task=f"row/{evicted}", summary="owned \U0001f642\r\n")
    evidence = dict(address_space_legacy_assumed="true", assessment_policy="evidence_v1",
                    boot_id="owned-recording", compared_bytes="0", compared_ranges="",
                    coverage_denominator="declared_byte_count", coverage_reason="not_measured",
                    coverage_status="unknown", dependency_group="unspecified", eprocess="0",
                    event_category="coverage", failed_bytes="0", failed_ranges="", lost_events="0",
                    maliciousness="not_established", mapping_generation="0", observation_schema="kmon.observation.v1",
                    observed_at="116444736000000000", observed_tick_ms="0", ownership="unknown",
                    payload="x" * 2048 + '{"nested":"value"}', process_create_time="0", ranges_truncated="false",
                    reference_source="unverified", requested_bytes="0", resume_address="0", session_id="unknown",
                    skipped_bytes="0", skipped_ranges="", source="fixture", unique_compared_bytes="0",
                    virtual_address_bits="48")
    evidence['all"controls'] = "".join(map(chr, range(32)))
    if name == "quiet":
        evidence["display_suppressed"] = "true"
    oracle.check(list(event) == list(expected) and event == expected and
                 all(type(event[k]) is type(value) for k, value in expected.items()) and
                 fields == evidence and list(fields) == sorted(evidence),
                 "expected synthetic fields, evidence, Unicode and all C0 controls")
    event["evidence"] = fields
    lines = []
    for i in range(evicted, evicted + retained):
        event.update(seq=i + 1, task=f"row/{i}")
        # The only backspace/form feed escapes in this fixture occur in
        # the C0 string. The native writer uses six-character escapes.
        line = json.dumps(event, ensure_ascii=False, separators=(",", ":"))
        line = line.replace(r"\b", r"\u0008").replace(r"\f", r"\u000c")
        lines.append((line + "\n").encode("utf-8"))
    oracle.check(lines[0].hex() == encoded and
                 hashlib.sha256(b"".join(lines)).hexdigest() == trial["saved_sha256"],
                 "regenerated ordered UTF-8 lines match the reopened ring export")
    return lines


def fixture_trial(oracle, trial):
    name = trial["name"]
    count = FIXTURE[name]
    matched = 0 if name == "filtered" else count
    evicted = count - 4 if name == "evict" else 0
    retained = matched - evicted
    lines = fixture_bytes(oracle, trial, retained, evicted)
    written = count if name in LOGGED else 0
    sizes = ([0] + list(map(len, lines)) if name == "rotate" else [sum(map(len, lines))] if written else [])
    expected = dict(offered=count, matched=matched, evicted=evicted, ring_size=retained, logged=written,
                    print_count=count if name == "display" else 0, suppressed=count if name == "throttled" else 0,
                    rotations=written if name == "rotate" else 0, dropped=0, log_bytes=sum(sizes))
    oracle.check(all(unsigned(trial[k]) == v for k, v in expected.items()) and
                 trial["file_sizes"] == list(map(str, sizes)) and
                 trial["event_log_sha256"] == (trial["saved_sha256"] if written else None),
                 "record, ring, output and file counters match all reopened bytes")
    cid = trial["drain_summary"]["collection_id"]
    oracle.check(unsigned(cid) > 0, "fixture collection is identified")
    runs, pops = DRAIN["drains"](oracle, trial, cid, False, record_fixture=True)
    oracle.check([p[1] for p in pops] == list(range(count, 0, -1)) and
                 all(r["reason"] == "budget" for r in runs[:-1]) and
                 sum(r["count"] for r in runs[:-1]) < count, "fixed queue drains once in full")
    report = dict(name=name, events_popped=len(pops), **DRAIN["pop_handoffs"](oracle, trial, []))
    for key in ("reference_format_us", "current_format_us"):
        values = trial[key]
        oracle.check(isinstance(values, list) and len(values) == retained, "paired samples for each retained row")
        report[key] = distribution(map(unsigned, values))
    return report


LIVE_KINDS = ("ring_create", "ring_exit", "ring_other", "label_create", "label_exit", "label_other", "other_source")
LIVE_COLUMNS = ("assigned", "read", "missing", "deferred", "queued", "ingested", "drain_ingested",
                "hints", "drain_hints")


def live_count(value):
    return type(value) is int and 0 <= value < 1 << 64


def live_flow(oracle, flow):
    oracle.check(type(flow) is dict and set(flow) == {"scope", "balanced", "groups"} and
                 flow["scope"] == "timeline_ids" and flow["balanced"] is True and
                 type(flow["groups"]) is dict and set(flow["groups"]) == set(LIVE_KINDS),
                 "one balanced breakdown of assigned timeline IDs")
    groups = flow["groups"]
    for key in LIVE_KINDS:
        row = groups[key]
        oracle.check(type(row) is dict and set(row) == set(LIVE_COLUMNS) and all(map(live_count, row.values())),
                     "each source group has nine unsigned counts")
        oracle.check(row["assigned"] == row["read"] + row["missing"] + row["deferred"] and
                     row["drain_ingested"] <= row["ingested"] <= row["queued"] <= row["read"],
                     "one disposition per ID and ordered analysis counts")
        oracle.check((key != "other_source" or row["queued"] == 0) and
                     (key.endswith("_create") or row["hints"] == 0) and
                     row["drain_hints"] <= row["drain_ingested"] and
                     0 <= row["hints"] - row["drain_hints"] <= row["ingested"] - row["drain_ingested"],
                     "only eligible creates reach the matching hint phase")
    totals = {name: sum(row[name] for row in groups.values()) for name in LIVE_COLUMNS}
    oracle.check(live_count(totals["assigned"]), "aggregate assignment fits the source counter")
    return dict(totals=totals, groups=groups)


# Each nonempty bucket includes its right endpoint. No allocation or
# iteration in the reader depends on an untrusted observation count.
DRAIN_LIMITS = (0, *(4 ** k for k in range(13)), (1 << 64) - 1)
DRAIN_STAGES = ("wait", "read", "failed_read", "publish", "gaps")


def drain_distribution(oracle, group, count, known=()):
    oracle.check(type(group) is dict and set(group) == {"count", "sum", "max", "bins"}
                 and live_count(group["count"]) and group["count"] == count and live_count(group["sum"]),
                 "timing population and total")
    buckets = group["bins"]
    maximum = group["max"]
    oracle.check(type(buckets) is list and len(buckets) == len(DRAIN_LIMITS)
                 and all(map(live_count, buckets)) and sum(buckets) == count, "complete timing histogram")
    if not count:
        oracle.check(maximum is None and group["sum"] == 0 and not known, "no measured durations")
        return
    oracle.check(live_count(maximum), "measured maximum")
    # Reserve each independently known observation once, then bound
    # the attainable sum of all remaining observations by their bins.
    fixed = list(known)
    if maximum not in fixed:
        fixed.append(maximum)
    remaining = buckets.copy()
    for value in fixed:
        oracle.check(live_count(value) and value <= maximum, "known timing must fit maximum")
        index = next(i for i, cap in enumerate(DRAIN_LIMITS) if value <= cap)
        remaining[index] -= 1
        oracle.check(remaining[index] >= 0, "timing histogram must contain known observations")
    low = high = sum(fixed)
    floor = 0
    for cap, amount in zip(DRAIN_LIMITS, remaining):
        oracle.check(not amount or floor <= maximum, "maximum must occupy the highest nonempty bin")
        low += amount * floor
        high += amount * min(cap, maximum)
        floor = cap + 1
    oracle.check(low <= group["sum"] <= high, "timing sum must fit bucket counts and observed maximum")


def drain_timing(oracle, data):
    t = data["timing"]
    scalar = {"duration", "before_arm", "valid", "empty", "longest_start", "longest_failures", "longest_invalid"}
    oracle.check(type(t) is dict and set(t) == scalar | {"clock", "first", "last", *DRAIN_STAGES}
                 and t["clock"] == "store_steady_us" and all(live_count(t[k]) for k in scalar),
                 "closed controller timing window")
    samples, failed, invalid = data["samples"], data["failures"], data["invalid"]
    valid, attempts = samples - invalid, samples + failed
    duration, start, first, last = t["duration"], t["longest_start"], t["first"], t["last"]
    oracle.check(t["valid"] == valid and t["empty"] <= valid and t["before_arm"] <= attempts
                 and t["longest_failures"] <= failed and t["longest_invalid"] <= invalid,
                 "timing observations match read outcomes")
    points = []
    if samples:
        points.append(data["end"])
        if samples > 1 and data["baseline"] == "first":
            points.append(data["begin"])
    known = [p for p in points if p["valid"]]
    empty = sum(p["rows"] == 0 for p in known)
    other_rows = data["rows"] - sum(p["rows"] for p in points)
    other_nonempty = valid - t["empty"] - (len(known) - empty)
    unknown_invalid = invalid - (len(points) - len(known))
    oracle.check(empty <= t["empty"] and 0 <= other_nonempty <= other_rows
                 <= 1024 * (other_nonempty + unknown_invalid), "empty replies match row population")
    for key, count in (("wait", attempts), ("publish", attempts), ("read", samples), ("failed_read", failed)):
        drain_distribution(oracle, t[key], count)
        if count and not t["before_arm"]:
            oracle.check(t[key]["max"] <= duration, "in-window calls fit observation time")
    oracle.check(t["before_arm"] <= sum(t[k]["sum"] for k in DRAIN_STAGES[:-1]),
                 "a call queued before arm spans at least one clock tick")
    gaps = t["gaps"]
    oracle.check(type(gaps) is dict and live_count(gaps["max"]) and gaps["sum"] == duration,
                 "gaps exactly cover the measured window")
    maximum = gaps["max"]
    finish = start + maximum
    if not valid:
        oracle.check(first is None and last is None and start == 0 and maximum == duration
                     and t["longest_failures"] == failed and t["longest_invalid"] == invalid,
                     "no valid reply leaves the whole interval unobserved")
        fixed = [duration]
    else:
        oracle.check(live_count(first) and live_count(last) and first <= last <= duration
                     and (valid > 1 or first == last), "ordered reply boundaries")
        tail = duration - last
        # The first maximum wins, even if several publications shared a
        # clock tick. Invalid endpoint replies belong to the outer gaps.
        leading = first == maximum
        trailing = not leading and start == last
        initial = data["begin"] if data["baseline"] == "first" else None
        left_bad = int(initial is not None and not initial["valid"])
        right_bad = int(not data["end"]["valid"])
        inside = t["longest_invalid"]
        minimum = left_bad if leading else right_bad if trailing else 0
        outside = left_bad + right_bad - minimum
        oracle.check(minimum <= inside <= invalid - outside
                     and (not leading or initial is None or left_bad or not inside)
                     and (not trailing or right_bad or not inside), "invalid replies respect the known endpoints")
        if valid == 1 and (not right_bad or (initial is not None and not left_bad)):
            # With just one usable reply and one end fixed at that reply,
            # all invalid samples are known to be on its other side.
            oracle.check(inside == (invalid if leading == (not right_bad) else 0),
                         "one usable response splits the invalid samples")
        fixed = [first, tail]
        if first == maximum:
            oracle.check(start == 0, "earliest maximum includes the leading gap")
        elif start == last:
            oracle.check(tail == maximum and last - first <= (valid - 1) * (maximum - 1),
                         "trailing maximum follows shorter internal gaps")
        else:
            oracle.check(valid >= 2 and first <= start and finish <= last and maximum > 0,
                         "longest interval cannot straddle a known reply")
            before, after = start - first, last - finish
            oracle.check(not before or maximum > 1, "only strictly shorter gaps precede the first maximum")
            left = (before + maximum - 2) // (maximum - 1) if before else 0
            right = (after + maximum - 1) // maximum
            oracle.check(left + right <= valid - 2, "enough observations around the longest internal gap")
            fixed.append(maximum)
            if valid == 3:
                fixed.append(before + after)
        if valid == 2 and len(fixed) == 2:
            fixed.append(last - first)
    drain_distribution(oracle, gaps, valid + 1, fixed)


def drain_percentiles(timing):
    # Nearest-rank upper bounds, never point estimates within a bucket.
    result = {}
    for name in DRAIN_STAGES:
        dist = timing[name]
        summary = {}
        for rank in (50, 95, 99):
            target = (dist["count"] * rank + 99) // 100
            value = None
            if target:
                for cap, amount in zip(DRAIN_LIMITS, dist["bins"]):
                    target -= amount
                    if target <= 0:
                        value = min(cap, dist["max"])
                        break
            summary[f"p{rank}"] = value
        result[name] = summary
    return result


def apply_drain_budget(reports, require, limit):
    if not require and limit is None:
        return True
    if not reports or any("timing" not in r.get("admission", {}) for r in reports):
        raise ValueError("drain timing unavailable")
    passed = True
    if limit is not None:
        for report in reports:
            timing = report["admission"]["timing"]
            met = timing["valid"] > 0 and timing["gaps"]["max"] <= limit
            report["drain_gap_budget"] = dict(limit_us=limit, passed=met)
            passed &= met
    return passed


def driver_interval(oracle, data, change, gaps):
    # Counter snapshots cover the same rows as each drain header. A
    # missing receipt inside the window invalidates cross-epoch arithmetic
    # even when both endpoints and the two old scalar counters look fine.
    driver = data["driver"]
    names = {"samples", "discontinuities", "begin", "end", "thread_shed", "overwritten", "unseen_rows"}
    oracle.check(type(driver) is dict and set(driver) == names and live_count(driver["samples"])
                 and live_count(driver["discontinuities"]), "driver counter coverage")
    samples, covered, breaks = data["samples"], driver["samples"], driver["discontinuities"]
    prior = data["baseline"] == "prior"
    first, last = driver["begin"], driver["end"]
    points = samples + int(prior)
    receipts = covered + int(prior and first is not None)
    oracle.check(covered <= samples - data["invalid"], "valid driver observations only")
    for key in ("begin", "end"):
        point, header = driver[key], data[key]
        if point is None:
            continue
        oracle.check(header is not None and header["valid"] and type(point) is dict
                     and set(point) == {"connection", "generation", "thread_shed", "overwritten", "drained"}
                     and all(map(live_count, point.values())) and point["connection"] and point["generation"],
                     "a driver observation requires its connection and generation")
        oracle.check(header["remaining"] <= 16384 and point["drained"] >= header["rows"]
                     and point["thread_shed"] + point["overwritten"] == header["dropped"]
                     and point["drained"] + point["overwritten"] + header["remaining"] + 1 == header["next"],
                     "driver counters reconcile with the same response")
    shed = overwritten = unseen = None
    if points < 2:
        oracle.check(first == last and not breaks and receipts == int(last is not None),
                     "at most one driver reading")
    else:
        ends = int(first is not None) + int(last is not None)
        oracle.check(ends <= receipts <= points - 2 + ends, "endpoint receipt population")
        # A transition into or out of legacy mode always breaks the
        # interval. Two adjacent legacy samples never cause a break.
        minimum = 0 if receipts in (0, points) else 1 if ends == 1 else 2
        maximum = min(points - 1, 2 * receipts - ends)
        oracle.check(minimum <= breaks <= maximum, "driver continuity transitions")
        if first is not None and last is not None:
            rows = data["rows"] - (0 if prior else data["begin"]["rows"])
            other = last["drained"] - first["drained"] - rows
            removed = last["overwritten"] - first["overwritten"]
            skipped = last["thread_shed"] - first["thread_shed"]
            interrupted = (first["connection"] != last["connection"] or first["generation"] != last["generation"]
                           or min(other, removed, skipped) < 0)
            oracle.check((not interrupted or breaks) and (points != 2 or breaks == int(interrupted)),
                         "reported discontinuities must include observed driver restarts")
            if not breaks and change is not None:
                oracle.check(receipts == points and skipped + removed == change and removed + other == gaps,
                             "thread shedding and unobserved drains overlap only through overwrites")
                shed, overwritten, unseen = skipped, removed, other
    for key, expected in (("thread_shed", shed), ("overwritten", overwritten), ("unseen_rows", unseen)):
        value = driver[key]
        oracle.check((value is None or live_count(value)) and value == expected,
                     "inconsistent driver loss breakdown")
    return (None, None) if breaks else (change, gaps)


def has_driver_counters(report):
    data = report.get("admission", {})
    driver = data.get("driver", {})
    return (driver.get("samples", 0) > 0 and driver["samples"] == data["samples"]
            and driver["begin"] is not None and driver["end"] is not None)


def admission(oracle, data, groups):
    counters = ("samples", "failures", "rows", "pending_begin", "pending_end",
                "abandoned", "direct", "invalid", "regressions")
    fields = {"scope", "balanced", "duplicates", "baseline", "begin", "end",
              "dropped_change", "sequence_gaps", *counters}
    if type(data) is dict and "driver" in data:
        fields.add("driver")
    if type(data) is dict and "timing" in data:
        fields.add("timing")
    oracle.check(type(data) is dict and set(data) == fields and data["scope"] == "timeline_admission"
                 and data["balanced"] is True and all(live_count(data[k]) for k in counters),
                 "balanced live admission counters")
    duplicates = data["duplicates"]
    oracle.check(type(duplicates) is dict and set(duplicates) == set(LIVE_KINDS)
                 and all(map(live_count, duplicates.values())), "duplicates by stored origin")
    available = data["pending_begin"] + data["rows"] + data["direct"]
    used = sum(groups[k]["assigned"] + duplicates[k] for k in LIVE_KINDS if k.startswith("ring_"))
    oracle.check(live_count(available) and available == used + data["abandoned"] + data["pending_end"],
                 "account for returned rows crossing both boundaries")
    samples, rows = data["samples"], data["rows"]
    baseline, first, last = data["baseline"], data["begin"], data["end"]
    invalid, resets = data["invalid"], data["regressions"]
    oracle.check(rows <= 1024 * samples and invalid + resets <= samples, "bounded successful drains")
    change = gaps = None
    if not samples:
        oracle.check(baseline == "none" and first is None and last is None, "no fresh driver readings")
    else:
        oracle.check(baseline in ("prior", "first"), "driver baseline origin")
        for point in (first, last):
            oracle.check(type(point) is dict and set(point) == {"next", "remaining", "dropped", "rows", "valid"}
                         and type(point["valid"]) is bool and all(live_count(point[k]) for k in point if k != "valid")
                         and point["rows"] <= 1024 and point["remaining"] < 1 << 32
                         and (not point["valid"] or point["next"] > point["remaining"] + point["rows"])
                         and (point["valid"] or point["rows"] or point["next"] <= point["remaining"]),
                         "bounded response and nonzero first sequence")
        within = baseline == "first"
        oracle.check(not within or data["pending_begin"] == 0, "no pending rows before the first successful read")
        pairs = samples - int(within)
        known = [last] + ([first] if within and pairs else [])
        unknown = samples - len(known)
        known_bad = sum(not p["valid"] for p in known)
        known_rows = sum(p["rows"] for p in known)
        oracle.check((pairs or first == last) and known_rows <= rows <= known_rows + 1024 * unknown
                     and known_bad <= invalid <= known_bad + unknown, "endpoint samples contribute once")
        valid_points = samples - invalid + int(not within and first["valid"])
        oracle.check(resets <= max(0, valid_points - 1), "only adjacent valid readings can regress")
        if pairs and first["valid"] and not invalid:
            start = first["next"] - first["remaining"]
            stop = last["next"] - last["remaining"]
            observed = rows - (first["rows"] if within else 0)
            regression = (last["next"] < first["next"] or last["dropped"] < first["dropped"]
                          or stop - start < observed)
            oracle.check((not regression or resets) and (pairs != 1 or resets == int(regression)),
                         "a counter restart cannot certify an interval")
            if not resets:
                change = last["dropped"] - first["dropped"]
                gaps = stop - start - observed
    if "driver" in data:
        change, gaps = driver_interval(oracle, data, change, gaps)
    for key, value in (("dropped_change", change), ("sequence_gaps", gaps)):
        oracle.check((data[key] is None or live_count(data[key])) and data[key] == value,
                     "driver counter and sequence observations are separate and nullable")
    if "timing" in data:
        drain_timing(oracle, data)
    return data


def fixture_admission(oracle, mixed, data, groups):
    # Fixed device replies at the read boundary, independent of the ID ledger.
    actual = admission(oracle, data, groups)
    duplicates = dict.fromkeys(LIVE_KINDS, 0)
    if mixed:
        duplicates.update(ring_other=1, label_other=1)
        expected = dict(samples=8, failures=1, rows=7, pending_begin=2, pending_end=1,
                        abandoned=2, direct=1, invalid=0, regressions=0, baseline="prior",
                        begin=dict(next=6, remaining=2, dropped=5, rows=2, valid=True),
                        end=dict(next=15, remaining=2, dropped=8, rows=1, valid=True),
                        dropped_change=3, sequence_gaps=2)
    else:
        expected = dict(samples=2, failures=0, rows=0, pending_begin=0, pending_end=0,
                        abandoned=0, direct=0, invalid=0, regressions=1, baseline="first",
                        begin=dict(next=10, remaining=0, dropped=5, rows=0, valid=True),
                        end=dict(next=1, remaining=0, dropped=0, rows=0, valid=True),
                        dropped_change=None, sequence_gaps=None)
    if "driver" in data:
        def snapshot(generation, shed, overwritten, drained):
            return dict(connection=17, generation=generation, thread_shed=shed,
                        overwritten=overwritten, drained=drained)

        if mixed:
            expected["driver"] = dict(samples=8, discontinuities=0, begin=snapshot(4, 5, 0, 3),
                                      end=snapshot(4, 7, 1, 11), thread_shed=2, overwritten=1, unseen_rows=1)
        else:
            expected.update(regressions=0, end=dict(next=21, remaining=0, dropped=8, rows=0, valid=True))
            expected["driver"] = dict(samples=2, discontinuities=1, begin=snapshot(4, 4, 1, 8),
                                      end=snapshot(5, 6, 2, 18), thread_shed=None, overwritten=None, unseen_rows=None)
    if "timing" in data:
        t = data["timing"]
        oracle.check("driver" in data and t["before_arm"] == 0 and t["empty"] == (1 if mixed else 2),
                     "native timing covers only calls after arming")
        if mixed:
            # The only failure is between the penultimate and final valid
            # replies. Equal publication times can hide a zero-length gap.
            gaps = t["gaps"]
            eligible = (t["first"] != gaps["max"] and t["longest_start"] < t["last"] and
                        t["longest_start"] + gaps["max"] == t["last"])
            oracle.check((eligible or not t["longest_failures"]) and
                         (not eligible or gaps["bins"][0] or t["longest_failures"]),
                         "scripted failure immediately precedes the last reply")
        expected["timing"] = t
    oracle.check(actual == dict(expected, scope="timeline_admission", balanced=True, duplicates=duplicates),
                 "known read, abandonment, deduplication and reset schedule")
    return actual


def live_cases(oracle, cases):
    # Independent counts from the two linked reset schedules. Each triple
    # gives assignments, rows read and rows ingested during the stop drain.
    expected = [
        dict(label_create=(8, 4, 2), label_exit=(1, 1, 0), other_source=(1, 1, 0)),
        dict(ring_create=(3, 2, 1), ring_exit=(2, 1, 0), ring_other=(1, 1, 0),
             label_create=(3, 2, 1), label_exit=(2, 1, 0), label_other=(1, 1, 0), other_source=(1, 1, 0)),
    ]
    oracle.check(type(cases) is list and len(cases) == len(expected), "both reset schedules")
    reports = []
    keys = {"flow", "hints"}
    if "admission" in cases[0]:
        keys.add("admission")
    for index, case in enumerate(cases):
        oracle.check(type(case) is dict and set(case) == keys, "source and hint pair with consistent admission")
        report = live_flow(oracle, case["flow"])
        if "admission" in keys:
            report["admission"] = fixture_admission(oracle, index, case["admission"], report["groups"])
            oracle.check(("driver" in report["admission"]) == ("driver" in cases[0]["admission"]),
                         "both fixture schedules use the same driver receipt format")
            oracle.check(("timing" in report["admission"]) == ("timing" in cases[0]["admission"]),
                         "both fixture schedules use the same timing format")
            if "timing" in report["admission"]:
                report["drain_percentile_upper_us"] = drain_percentiles(report["admission"]["timing"])
        for key, row in report["groups"].items():
            assigned, read, late = expected[index].get(key, (0, 0, 0))
            queued = 0 if key == "other_source" else read
            create = key.endswith("_create")
            oracle.check(row == dict(assigned=assigned, read=read, missing=assigned - read, deferred=0,
                                      queued=queued, ingested=queued, drain_ingested=late,
                                      hints=queued if create else 0, drain_hints=late if create else 0),
                         "stored acquisition path and disposition agree with the arrival schedule")
        hints = case["hints"]
        oracle.check(type(hints) is dict and hints["scope"] == "ingested_create_hints" and
                     hints["phase"] == "shutdown" and live_count(hints["received"]) and
                     live_count(hints["drain_received"]) and hints["received"] == report["totals"]["hints"] and
                     hints["drain_received"] == report["totals"]["drain_hints"],
                     "source groups reconcile to the separate shutdown hint receipt")
        for key in ("resolved", "unresolved", "replaced", "evicted", "expired", "pending"):
            row = hints[key]
            oracle.check(live_count(row["count"]) and live_count(row["with_exit_hint"]) and
                         row["count"] == (4 if key == "pending" else 0) and
                         row["with_exit_hint"] == (index + 1 if key == "pending" else 0),
                         "unresolved session tail retains the expected exit hints")
        reports.append(report)
    return reports


def invalid_constant(_):
    raise ValueError("non-finite number")


def live_log(path):
    # A retained log can begin after rotation. Only the final row carries
    # an arm-to-fence population. Never sum rows or join by proximity.
    oracle = CHECK["Oracle"]()
    digest = hashlib.sha256()
    report = None
    offset = number = 0
    limit = 8 << 20
    if not path.is_file():
        raise ValueError("expected a closed log file")
    def version(info):
        return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns
    with path.open("rb") as stream:
        original = version(os.fstat(stream.fileno()))
        if original[2] > 256 << 20:
            raise ValueError("log exceeds input limit")
        while line := stream.readline(limit + 1):
            number += 1
            offset += len(line)
            if len(line) > limit or offset > 256 << 20 or not line.endswith(b"\n"):
                raise ValueError("oversized or torn log")
            digest.update(line)
            event = json.loads(line.decode("utf-8-sig" if number == 1 else "utf-8"),
                               object_pairs_hook=LOAD["unique_object"], parse_constant=invalid_constant)
            oracle.check(type(event) is dict and type(event["kind"]) is str and
                         type(event.get("evidence", {})) is dict and live_count(event["seq"]) and event["seq"] > 0,
                         "KMON event envelope")
            if event["kind"] != "coverage.pipeline":
                continue
            fields = event["evidence"]
            oracle.check(fields.get("final_drain") in ("true", "false"), "explicit pipeline phase")
            if fields["final_drain"] == "false":
                oracle.check(not any(k.startswith("live_source_") for k in fields),
                             "source counts belong only to a terminal pipeline record")
                continue
            oracle.check(report is None, "a single terminal pipeline record")
            flow = json.loads(fields["live_source_groups_json"], object_pairs_hook=LOAD["unique_object"],
                              parse_constant=invalid_constant)
            report = live_flow(oracle, flow)
            if "live_source_admission_json" in fields:
                data = json.loads(fields["live_source_admission_json"], object_pairs_hook=LOAD["unique_object"],
                                  parse_constant=invalid_constant)
                report["admission"] = admission(oracle, data, report["groups"])
                if "timing" in data:
                    report["drain_percentile_upper_us"] = drain_percentiles(data["timing"])
            for column in ("assigned", "read", "missing", "deferred"):
                oracle.check(unsigned(fields["live_source_" + column]) == report["totals"][column],
                             "source groups match the independent pipeline total")
            report.update(line=number, sequence=event["seq"], clears=unsigned(fields["live_source_clears"]))
        if offset != original[2] or original != version(os.fstat(stream.fileno())) or original != version(path.stat()):
            raise ValueError("log changed during the read")
    oracle.check(report is not None, "a terminal pipeline record is required")
    return dict(schema="kn.kmon_live_sources.v1", receipt_sha256=digest.hexdigest(), checks=oracle.checks, **report)


def candidate_cases(oracle, cases):
    gaps = runpy.run_path(str(Path(__file__).with_name("analyze-candidate-gaps.py")))
    oracle.check(type(cases) is list and len(cases) == 2, "both candidate sessions")
    results = []
    operations = set()
    expected = ["coverage.process_reads"] * 2 + ["coverage.pipeline", "coverage.process_session_end"]
    for faults, case in zip((False, True), cases):
        oracle.check(type(case) is dict and set(case) == {"faults", "events", "sha256", "jsonl_hex"}
                     and case["faults"] is faults and live_count(case["events"]), "candidate fixture identity")
        encoded = case["jsonl_hex"]
        oracle.check(type(encoded) is str and 0 < len(encoded) <= 512 * 1024, "candidate file bound")
        raw = bytes.fromhex(encoded)
        oracle.check(raw.hex() == encoded and hashlib.sha256(raw).hexdigest() == case["sha256"],
                     "candidate log digest")
        report = gaps["read_session"](io.BytesIO(raw), len(raw), require_initial_revisit=True, require_outcomes=True)
        rows = [gaps["decode"](line.decode("utf-8")) for line in io.BytesIO(raw)]
        oracle.check(len(rows) == case["events"] == 4 and [row["seq"] for row in rows] == [1, 2, 3, 4]
                     and [r["kind"] for r in rows] == expected and rows[2]["evidence"]["final_drain"] == "true"
                     and all(row["evidence"]["display_suppressed"] == "true" for row in rows), "candidate file order")
        for key in ("boot_id", "session_id"):
            bindings = [row["evidence"][key] for row in rows]
            oracle.check(all(type(x) is str and x for x in bindings) and len(set(bindings)) == 1,
                         "consistent candidate recording context")
        for i, row in enumerate(rows[:2]):
            fields = row["evidence"]
            b = gaps["evidence"](fields, "candidate_batch_json")
            reads = gaps["evidence"](fields, "process_reads_json")
            d = gaps["evidence"](fields, "discovery_json")
            closed = gaps["evidence"](fields, "candidate_outcomes_json")["completed"]
            timed = 2 - i if faults else 3
            oracle.check(reads["source_id"] == "synthetic-candidate-recording"
                         and reads["consistency"] == "synthetic_non_atomic" and reads["allow_residency_changes"] is False
                         and reads["payload_exported"] is False and reads["receipts"] is None
                         and all(live_count(reads[k]) and not reads[k] for k in ("recorded", "refused", "invoked", "accepted", "lookups"))
                         and reads["operation_id"] not in operations and d["observed"] == 4
                         and d["eligible_by_mask"][8] == 3 and d["reserved_by_mask"][7] == 1,
                         "synthetic candidate discovery")
            operations.add(reads["operation_id"])
            oracle.check(b["batch"] == i + 1 and b["started_ms"] == b["finished_ms"] == 0
                         and b["candidates"] == b["attempted"] == b["completed_boundaries"] == 3
                         and b["timed_successes"] == closed["discrepancy"] == timed
                         and closed["identity_unavailable"] == 3 - timed
                         and b["success_revisits"] == i * timed, "controlled boundary outcomes")
        b, g, v = report["batches"], report["gaps"], report["initial_revisit"]
        oracle.check(b["batch_rows"] == b["outcomes"]["rows"] == 2 and b["outcomes"]["boundaries"] == 6
                     and b["candidate_slots"] == 6 and b["candidate_ms"] == 3 * g["cutoff_ms"]
                     and g["no_device"] == int(faults) and g["no_inventory"] == g["failed"] == g["incomplete"] == 0,
                     "candidate session accounting")
        oracle.check(v["retained"] == 3 and v["waiting_for_first"] == v["observed_once"] == int(faults)
                     and v["revisited"] == (1 if faults else 3) and v["passed"] == b["outcomes"]["passed"] == (not faults),
                     "positive and partial candidate sessions")
        results.append(dict(status=g["status"], events=len(rows), sha256=report["receipt_sha256"],
                            boundaries=b["outcomes"]["boundaries"], candidate_ms=b["candidate_ms"],
                            first=b["first"], revisit=b["revisit"], revisited=v["revisited"],
                            outcomes_passed=b["outcomes"]["passed"], revisit_passed=v["passed"]))
    return results


def analyze(data, *, analysis_budgets=None, mixed_page_limit=384, mixed_requests=1, writer_first=False):
    oracle = CHECK["Oracle"]()
    fixture = data["schema"] == "kn.record_events_test.v1"
    if fixture:
        trials = data["trials"]
        oracle.check(data["driver_loaded"] is False and data["passed"] is True and
                     data["clock_domain"] == "collector_steady_us" and isinstance(trials, list) and
                     [t["name"] for t in trials] == list(FIXTURE), "complete set of ordered synthetic workloads")
        result = dict(checks=0, all_receipts_present=True, trials=[fixture_trial(oracle, t) for t in trials])
        if "live_sources" in data:
            result["live_sources"] = live_cases(oracle, data["live_sources"])
        if "candidate_sessions" in data:
            result["candidate_sessions"] = candidate_cases(oracle, data["candidate_sessions"])
        oracle.check(trials[0]["saved_sha256"] == trials[1]["saved_sha256"] and
                     trials[2]["saved_sha256"] == trials[3]["saved_sha256"],
                     "same retained bytes with logging enabled and disabled")
    else:
        result = DRAIN["analyze"](data, analysis_budgets=analysis_budgets, mixed_page_limit=mixed_page_limit,
                                  mixed_requests=mixed_requests, writer_first=writer_first)
        trials = data["runs" if data["schema"] == "kn.publication_load_test.v1" else "trials"]
    oracle.check(len(trials) == len(result["trials"]), "every workload contributes one report")
    if len({(record_version(t), t["drain_summary"]["schema"], t.get("classification_schema"),
             t.get("pop_handoff_schema")) for t in trials}) != 1:
        raise ValueError("one record format per executable run")
    for trial, out in zip(trials, result["trials"]):
        out.update(recording(oracle, trial, fixture))
        if "classification_schema" in trial:
            out["classification_schema"] = trial["classification_schema"]
    result.update(schema="kn.record_events_analysis.v1", checks=result["checks"] + oracle.checks)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--input", type=Path, help="private UTF-8 JSON from record-events, page-reporting or publication-load")
    source.add_argument("--exe", type=Path, help="run an owned KnLiveDbg executable")
    source.add_argument("--live-log", type=Path, help="check a private KMON JSONL file with one terminal pipeline row")
    parser.add_argument("--require-drain-timing", action="store_true",
                        help="require arm-to-fence latency and observation gap measurements")
    parser.add_argument("--max-drain-gap-us", type=int, metavar="N",
                        help="require measured gaps and exit 3 above N microseconds or without a valid reply")
    parser.add_argument("--require-driver-counters", action="store_true",
                        help="require driver counters for every successful sample and the baseline")
    parser.add_argument("--require-admission", action="store_true",
                        help="require drain and admission counts in both fixture schedules or the terminal log row")
    parser.add_argument("--require-live-sources", action="store_true",
                        help="require both timeline source controls in a record-events fixture")
    parser.add_argument("--require-candidate-sessions", action="store_true",
                        help="require both private candidate recording controls in a record-events fixture")
    parser.add_argument("--require-complete", action="store_true",
                        help="exit 3 if any raw page receipts are missing")
    args = parser.parse_args()
    if args.max_drain_gap_us is not None and not live_count(args.max_drain_gap_us):
        parser.error("--max-drain-gap-us requires an unsigned 64-bit value")
    if args.live_log:
        if args.require_live_sources or args.require_candidate_sessions or args.require_complete:
            parser.error("fixture requirements cannot be used with --live-log")
        report = live_log(args.live_log)
        if args.require_driver_counters and not has_driver_counters(report):
            raise ValueError("driver counters unavailable")
        if args.require_admission and "admission" not in report:
            raise ValueError("admission evidence unavailable")
        met = apply_drain_budget([report], args.require_drain_timing, args.max_drain_gap_us)
        print(json.dumps(report, separators=(",", ":")))
        return 0 if met else 3
    binary = None
    if args.exe:
        exe = args.exe.resolve(strict=True)
        binary = hashlib.sha256(exe.read_bytes()).hexdigest()
        raw = subprocess.check_output([str(exe), "--self-test", "record-events"], timeout=300)
        if hashlib.sha256(exe.read_bytes()).hexdigest() != binary:
            raise ValueError("executable changed during the run")
    else:
        raw = args.input.read_bytes()
    result = analyze(json.loads(raw.decode("utf-8-sig"), object_pairs_hook=LOAD["unique_object"]))
    if args.require_driver_counters and ("live_sources" not in result or
                                         not all(map(has_driver_counters, result["live_sources"]))):
        raise ValueError("driver counter controls unavailable")
    if args.require_admission and ("live_sources" not in result or
                                   not all("admission" in item for item in result["live_sources"])):
        raise ValueError("admission controls unavailable")
    if args.require_live_sources and "live_sources" not in result:
        raise ValueError("timeline controls unavailable")
    if args.require_candidate_sessions and "candidate_sessions" not in result:
        raise ValueError("candidate recording controls unavailable")
    met = apply_drain_budget(result.get("live_sources"), args.require_drain_timing, args.max_drain_gap_us)
    result.update(receipt_sha256=hashlib.sha256(raw).hexdigest(), binary_sha256=binary)
    print(json.dumps(result, ensure_ascii=True, separators=(",", ":")))
    return 3 if not met or (args.require_complete and not result["all_receipts_present"]) else 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (AssertionError, IndexError, KeyError, TypeError, ValueError, AttributeError, OSError,
            RecursionError, subprocess.SubprocessError) as error:
        reason = str(error) if isinstance(error, AssertionError) else type(error).__name__
        print(f"record event analysis failed ({reason})", file=sys.stderr)
        sys.exit(1)
