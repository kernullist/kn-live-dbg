"""Controls for diagnostic recording stages and optional native, private workloads."""
import argparse
from copy import deepcopy
import hashlib
import json
import random
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile

SCRIPT = Path(__file__).with_name("analyze-record-events.py")
M = runpy.run_path(str(SCRIPT))
Oracle = M["CHECK"]["Oracle"]


def reject(oracle, fn, message):
    try:
        fn()
    except (AssertionError, IndexError, KeyError, TypeError, ValueError):
        oracle.check(True, message)
    else:
        raise AssertionError(f"accepted {message}")


def classification_controls(oracle):
    ends = dict(category_lookup="9", event_category="12", maliciousness="12")
    outer = dict(observation="7", classification="13")
    cost = dict(prepare_ends_us=outer, classification_ends_us=ends)
    rows = [dict(pop_number=str(p), record_cost=cost) for p in (4, 5)]
    metrics = M["classification_metrics"]
    expected = dict(category_lookup=2, event_category=3, maliciousness=0, assessment_policy=1)
    parent = dict(samples=2, sum_us=12)
    out = metrics(oracle, rows, parent)
    oracle.check(out["classification_metrics"] == {k: M["distribution"]([v, v]) for k, v in expected.items()}
                 and out["longest_classification"] == dict(pop=4, elapsed_us=6, parts_us=expected),
                 "equal endpoints, first longest and event count")
    empty = metrics(oracle, [], dict(samples=0, sum_us=0))
    oracle.check(empty["longest_classification"] is None and
                 all(v == M["distribution"]([]) for v in empty["classification_metrics"].values()),
                 "empty phase has no maximum")
    for bad in (dict(parent, samples=1), dict(parent, sum_us=11)):
        reject(oracle, lambda: metrics(Oracle(), rows, bad), "inconsistent classification total")
    for key in ends:
        cost["classification_ends_us"] = {k: v for k, v in ends.items() if k != key}
        reject(oracle, lambda: metrics(Oracle(), rows, parent), "missing " + key)
    for bad in (None, {}, dict(ends, assessment_policy="13"), dict(ends, category_lookup="6"),
                dict(ends, event_category="8"), dict(ends, maliciousness="11"), dict(ends, maliciousness="14"),
                dict(ends, category_lookup=True), dict(ends, category_lookup=9), dict(ends, category_lookup="09")):
        cost["classification_ends_us"] = bad
        reject(oracle, lambda: metrics(Oracle(), rows, parent), "invalid classification endpoints")


def preparation_controls(oracle):
    # Four event calls. A missing counter on either side differs from a
    # measured zero, and the clock is allowed to advance in coarse ticks.
    def record(i, before, after):
        a = 20 * i
        cpu = dict(start_us=str(a + 1), finish_us=str(a + 19),
                   before_100ns=before, after_100ns=after)
        parts = dict(identity=str(a + 5), observation=str(a + 8), classification=str(a + 8),
                     display_policy=str(a + 9), watch_write=str(a + 12))
        cost = dict(record_thread_cpu=cpu, prepare_ends_us=parts, record_stage_ends_us={"prepare": str(a + 12)})
        return dict(removed_us=str(a), record_begin_us=str(a + 3), record_end_us=str(a + 17),
                    record_cost=cost, pop_number=str(i + 1))

    rows = [record(0, "0", "0"), record(1, "1", "200"), record(2, None, "202"), record(3, "204", None)]
    calls = [dict(removals=rows, drain_end_us="79")]
    expected = dict(identity=2, observation=3, classification=0, display_policy=1, watch_write=3)
    parts = {k: dict(samples="4", elapsed_us=str(v * 4)) for k, v in expected.items()}
    counters = dict(measured="2", unavailable="2", elapsed_100ns="199", bracket_us="72")
    summary = dict(prepare_parts=parts, record_cpu_samples=counters)

    def verify():
        return M["preparation_metrics"](Oracle(), calls, summary, 36)[0]

    result = verify()
    oracle.check(result["record_cpu_samples"] == dict(measured=2, unavailable=2, elapsed_100ns=199,
                                                      bracket_us=72, zero_delta=1) and
                 result["longest_prepare"] == dict(pop=1, prepare_us=9, parts_us=expected, record_us=14,
                                                   bracket_us=18, thread_100ns=0),
                 "missing, equal, and nonzero thread readings with first longest tie")
    oracle.check(result["prepare_part_metrics"] == {k: M["distribution"]([v] * 4) for k, v in expected.items()},
                 "independently partitioned preparation with an instantaneous component")
    detail = rows[1]["record_cost"]
    ends, cpu = detail["prepare_ends_us"], detail["record_thread_cpu"]
    for obj in (ends, cpu, parts, counters):
        for key in list(obj):
            original = obj.pop(key)
            reject(oracle, verify, "missing " + key)
            obj[key] = original
        obj["invented"] = "0"
        reject(oracle, verify, "extra nested field")
        del obj["invented"]
    for obj, key, bad in ((cpu, "start_us", "19"), (cpu, "start_us", "24"), (cpu, "finish_us", "36"),
                          (cpu, "finish_us", "41"), (cpu, "after_100ns", "0"), (cpu, "before_100ns", 1),
                          (cpu, "after_100ns", None), (ends, "identity", "22"), (ends, "observation", "24"),
                          (ends, "watch_write", "33"), (counters, "elapsed_100ns", "0"),
                          (parts["identity"], "samples", "1"), (parts["observation"], "elapsed_us", "13")):
        original, obj[key] = obj[key], bad
        reject(oracle, verify, "invalid " + key)
        obj[key] = original
    # Keep all deltas and summaries identical while moving one bracket
    # across the next removal, or moving the CPU clock backwards.
    cpu.update(start_us="23", finish_us="41")
    reject(oracle, verify, "measurement runs into an adjacent record")
    cpu.update(start_us="21", finish_us="39")
    rows[2]["record_cost"]["record_thread_cpu"]["after_100ns"] = "199"
    reject(oracle, verify, "a partial counter still follows the preceding sample")
    calls[:] = [dict(removals=rows[:2], drain_end_us="39"), dict(removals=rows[2:], drain_end_us="79")]
    reject(oracle, verify, "a new drain cannot reset the same thread's CPU clock")
    rows[2]["record_cost"]["record_thread_cpu"]["after_100ns"] = "202"
    reject(oracle, lambda: M["preparation_metrics"](Oracle(), calls, summary, 36, 1),
           "the last reading of the previous phase bounds the first shutdown reading")
    oracle.check(verify() == result, "all original values restored")


def publication_controls(oracle):
    # A zero-length unlock is a real sample. Detach and retire are
    # both absent, or both present on opposite sides of that unlock.
    for full in (False, True):
        steps = list(M["STAGES"][:6]) + ["ring_prepare", "ring_lock", "ring_publish"]
        if full:
            steps.append("ring_detach")
        steps.append("ring_unlock")
        if full:
            steps.append("ring_retire")
        steps.extend(("log_probe", "log_return", "return"))
        ticks = {k: str(i) for i, k in enumerate(steps)}
        ticks["ring_unlock"] = ticks["ring_detach" if full else "ring_publish"]
        row = dict(record_begin_us="0", record_end_us=ticks["return"],
                   record_cost=dict(record_stage_ends_us=ticks, event_sequence="1", log_state="inactive",
                                    print_queued=False, flush_succeeded=None))
        costs = M["stages"](oracle, row, 3)
        oracle.check(list(costs) == steps and costs["ring_unlock"] == 0 and
                     sum(costs.values()) == int(ticks["return"]), "ordered publication partition")
        reject(oracle, lambda: M["stages"](Oracle(), row), "new endpoints in a legacy record")
        for key in (*M["RING"], "ring_store"):
            changed = deepcopy(row)
            ends = changed["record_cost"]["record_stage_ends_us"]
            if key in ends:
                del ends[key]
            else:
                ends[key] = ticks["ring_unlock"]
            reject(oracle, lambda: M["stages"](Oracle(), changed, 3), "wrong stage set " + key)
        for key in steps[6:-3]:
            old, ticks[key] = ticks[key], "0"
            reject(oracle, lambda: M["stages"](Oracle(), row, 3), "reversed " + key)
            ticks[key] = old
        decision = row["record_cost"]
        reject(oracle, lambda: M["stages"](Oracle(), row, 4), "omitted v4 snapshot decision")
        for invalid in (0, 1, None, "false"):
            decision["watch_snapshot"] = invalid
            reject(oracle, lambda: M["stages"](Oracle(), row, 4), "non-boolean snapshot decision")
        decision["watch_snapshot"] = True
        oracle.check(M["stages"](oracle, row, 4) == costs, "v4 snapshot keeps the earlier stage intervals")
        reject(oracle, lambda: M["stages"](Oracle(), row, 3), "watch decision on v3")
        decision["watch_snapshot"] = False
        reject(oracle, lambda: M["stages"](Oracle(), row, 4), "unexpected snapshot measurements")
        for key in ("watch_lock", "watch_copy"):
            old = ticks.pop(key)
            reject(oracle, lambda: M["stages"](Oracle(), row, 4), "half a watch snapshot")
            ticks[key] = old
        del ticks["watch_lock"], ticks["watch_copy"]
        direct = M["stages"](oracle, row, 4)
        oracle.check(direct["filter"] == 3 and sum(direct.values()) == int(ticks["return"]) and
                     not {"watch_lock", "watch_copy"}.intersection(direct), "no samples on the direct path")
        decision["watch_snapshot"] = True
        reject(oracle, lambda: M["stages"](Oracle(), row, 4), "snapshot with both measurements missing")
        del decision["watch_snapshot"]
        reject(oracle, lambda: M["stages"](Oracle(), row, 3), "missing snapshot on v3")
    rejected = dict(record_begin_us="0", record_end_us="0",
                    record_cost=dict(record_stage_ends_us=dict.fromkeys(
                        ("prepare", "state_lock", "state_copy", "filter", "return"), "0"),
                        event_sequence="0", log_state="filtered", print_queued=False, flush_succeeded=None,
                        watch_snapshot=False))
    reject(oracle, lambda: M["stages"](Oracle(), rejected, 4), "filtered without reading the watch lists")


def controls(oracle):
    preparation_controls(oracle)
    classification_controls(oracle)
    publication_controls(oracle)
    keys = M["STAGES"]
    prefix = list(keys[:6])
    base = prefix + ["ring_lock", "ring_store"]
    write = base + ["encode", "log_lock", "log_open", "write"]
    samples = [
        ("filtered", prefix),
        ("inactive", base + ["log_probe", "log_return"]),
        ("failed", base + ["encode", "log_return"]),
        ("closed", base + ["log_probe", "encode", "log_lock", "log_return"]),
        ("failed", write[:-1] + ["log_return"]),
        ("failed", write + ["log_return"]),
        ("written", write + ["flush", "log_return", "output"]),
    ]
    for state, before in samples:
        ends = before + ["return"]
        ticks = {k: str(i) for i, k in enumerate(ends)}
        cost = dict(log_state=state, print_queued="output" in ends,
                    event_sequence="0" if state == "filtered" else "1",
                    flush_succeeded=False if "flush" in ends else None, record_stage_ends_us=ticks)
        row = dict(record_cost=cost, record_begin_us="0", record_end_us=ticks["return"])
        elapsed = M["stages"](oracle, row)
        oracle.check(list(elapsed) == ends and elapsed["prepare"] == 0 and
                     sum(elapsed.values()) == len(ends) - 1, "only observed costs are sampled")
        for key in ends:
            original = ticks[key]
            for bad in ("-1", "00", "18446744073709551616", 1, True, None, str(len(ends))):
                ticks[key] = bad
                reject(oracle, lambda: M["stages"](Oracle(), row), "bad or reversed stage endpoint")
            ticks[key] = original
        for key in keys:
            altered = deepcopy(row)
            t = altered["record_cost"]["record_stage_ends_us"]
            if key in t:
                if key == "log_probe" and state == "closed":
                    continue
                del t[key]
            else:
                if key == "log_probe" and state in ("written", "failed"):
                    continue
                t[key] = "0"
            # A failed open and failed write are both possible.
            if state == "failed" and key == "write" and key in ticks:
                continue
            reject(oracle, lambda: M["stages"](Oracle(), altered), f"invalid {key} on {state}")
        for key, bad in (("flush_succeeded", 1), ("print_queued", 0), ("log_state", "unknown"),
                         ("event_sequence", "1" if state == "filtered" else "0")):
            altered = deepcopy(row)
            altered["record_cost"][key] = bad
            reject(oracle, lambda: M["stages"](Oracle(), altered), f"invalid {key}")
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "private.json"
        for raw in (b'{"x":1,"x":2}', b'[]', b'"\xff"', b'{}'):
            path.write_bytes(raw)
            result = subprocess.run([sys.executable, "-B", "-I", str(SCRIPT), "--input", str(path)],
                                    capture_output=True, timeout=60)
            oracle.check(result.returncode == 1 and not result.stdout and
                         result.stderr.startswith(b"record event analysis failed ("), "malformed CLI input")


def driver_controls(oracle, groups, sample):
    read = M["admission"]
    before = dict(connection=7, generation=2, thread_shed=98, overwritten=2, drained=9)
    after = dict(connection=7, generation=2, thread_shed=106, overwritten=3, drained=16)
    detail = dict(samples=2, discontinuities=0, begin=before, end=after, thread_shed=8, overwritten=1, unseen_rows=1)
    current = dict(sample, driver=detail)
    oracle.check(read(oracle, current, groups) == current, "one overwrite contributes to both observations")
    broken = dict(detail, discontinuities=1, thread_shed=None, overwritten=None, unseen_rows=None)
    for end in (dict(after, generation=3), dict(after, connection=8)):
        reset = dict(current, dropped_change=None, sequence_gaps=None, driver=dict(broken, end=end))
        oracle.check(read(oracle, reset, groups) == reset, "reset or reconnect with monotone counters")
        reject(oracle, lambda: read(Oracle(), dict(reset, dropped_change=9), groups), "restart with a claimed delta")
        reject(oracle, lambda: read(Oracle(), dict(current, driver=dict(detail, end=end)), groups),
               "missing reported restart")
    mixed = dict(current, samples=3, driver=dict(broken, discontinuities=2), dropped_change=None, sequence_gaps=None)
    oracle.check(read(oracle, mixed, groups) == mixed and not M["has_driver_counters"](dict(admission=mixed)),
                 "an intermediate legacy sample breaks both adjacent intervals")
    for key in detail:
        bad = detail.copy()
        del bad[key]
        reject(oracle, lambda: read(Oracle(), dict(current, driver=bad), groups), "incomplete counters")
    for point in ("begin", "end"):
        for key in before:
            for value in (0, False, "1", -1, 1 << 64):
                bad = deepcopy(current)
                bad["driver"][point][key] = value
                reject(oracle, lambda: read(Oracle(), bad, groups), "inconsistent driver reading")
    for bad in (None, {}, dict(detail, samples=1), dict(detail, samples=True), dict(detail, end=None),
                dict(detail, discontinuities=1), dict(detail, discontinuities=False), dict(detail, overwritten=True),
                dict(detail, thread_shed=9), dict(detail, unseen_rows=2), dict(detail, unseen_rows=None),
                dict(detail, extra=1), dict(detail, begin=dict(before, generation=0))):
        reject(oracle, lambda: read(Oracle(), dict(current, driver=bad), groups), "invalid driver breakdown")
    # Both old scalar differences are still valid if the split changes.
    # Only the driver fields identify how many of the two gaps were overwrites.
    alternate = dict(detail, end=dict(after, thread_shed=105, overwritten=4, drained=15),
                     thread_shed=7, overwritten=2, unseen_rows=0)
    oracle.check(read(oracle, dict(current, driver=alternate), groups)["driver"] == alternate,
                 "same aggregate gap with no unobserved drain")
    return current


def driver_schedules(oracle):
    # Replay a deterministic set of small queues. Count each action as it
    # happens without deriving losses from the endpoint counter equations.
    rng = random.Random(210212)
    resets = caught_up = comparable = 0
    for prior in (False, True):
        for _ in range(450):
            sequence = generation = 1
            shed = overwritten = drained = returned = regressions = 0
            missing = skipped = unseen = 0
            queue = []
            points = rng.randint(1 + int(prior), 13)
            for t in range(points):
                if t > 1 and rng.randrange(17) == 0:
                    generation += 1
                    sequence = 1
                    queue.clear()
                    shed = overwritten = drained = 0
                for _ in range(rng.randrange(10)):
                    if rng.randrange(6) == 0:
                        shed += 1
                        skipped += int(t > 0)
                        continue
                    queue.append(sequence)
                    sequence += 1
                    if len(queue) > 6:
                        queue.pop(0)
                        overwritten += 1
                        missing += int(t > 0)
                for _ in range(rng.randrange(3)):
                    if queue:
                        queue.pop(0)
                        drained += 1
                        unseen += int(t > 0)
                count = min(len(queue), rng.randint(1, 6))
                del queue[:count]
                drained += count
                end = dict(next=sequence, remaining=len(queue), dropped=shed + overwritten, rows=count, valid=True)
                counters = dict(connection=1, generation=generation, thread_shed=shed,
                                overwritten=overwritten, drained=drained)
                if t == 0:
                    begin, first = end, counters
                elif (sequence < previous["next"] or end["dropped"] < previous["dropped"]
                      or sequence - len(queue) - count < previous["next"] - previous["remaining"]):
                    regressions += 1
                if t or not prior:
                    returned += count
                previous = end
            known = points > 1 and generation == 1
            resets += int(generation > 1)
            caught_up += int(generation > 1 and not regressions)
            comparable += int(known)
            samples = points - int(prior)
            driver = dict(samples=samples, discontinuities=generation - 1, begin=first, end=counters,
                          thread_shed=skipped if known else None, overwritten=missing if known else None,
                          unseen_rows=unseen if known else None)
            groups = {kind: dict(assigned=0) for kind in M["LIVE_KINDS"]}
            groups["ring_other"]["assigned"] = returned
            value = dict(scope="timeline_admission", balanced=True, duplicates=dict.fromkeys(groups, 0),
                         baseline="prior" if prior else "first", begin=begin, end=end, driver=driver,
                         dropped_change=skipped + missing if known else None,
                         sequence_gaps=missing + unseen if known else None, samples=samples, failures=0,
                         rows=returned, pending_begin=0, pending_end=0, abandoned=0, direct=0,
                         invalid=0, regressions=regressions)
            oracle.check(M["admission"](oracle, value, groups) == value, "independent queue history")
    oracle.check((comparable, resets, caught_up) == (657, 216, 4), "exercise resets with and without a regression")


def admission_controls(oracle, groups):
    read = M["admission"]
    zeros = dict.fromkeys(groups, 0)
    empty = dict(scope="timeline_admission", balanced=True, samples=0, failures=1, rows=0, pending_begin=0,
                 pending_end=0, abandoned=0, direct=9, invalid=0, regressions=0, duplicates=zeros,
                 baseline="none", begin=None, end=None, dropped_change=None, sequence_gaps=None)
    oracle.check(read(oracle, empty, groups) == empty, "no successful IO is not a zero driver delta")
    first = dict(next=14, remaining=2, rows=4, dropped=100, valid=True)
    last = dict(next=23, remaining=3, rows=6, dropped=109, valid=True)
    sample = dict(empty, samples=2, rows=10, direct=0, baseline="first", begin=first, end=last,
                  duplicates=dict(zeros, ring_create=1, label_other=7), dropped_change=9, sequence_gaps=2)
    oracle.check(read(oracle, sample, groups) == sample, "first reading excludes its own rows")
    single = dict(sample, samples=1, rows=4, direct=6, end=first, dropped_change=None, sequence_gaps=None)
    oracle.check(read(oracle, single, groups) == single, "one drain alone gives no interval")
    prior = dict(sample, baseline="prior", samples=1, rows=6, pending_begin=5, pending_end=1)
    oracle.check(read(oracle, prior, groups) == prior, "prior pending and final pending need not match")
    reset = dict(prior, end=dict(last, dropped=1), regressions=1, dropped_change=None, sequence_gaps=None)
    malformed = dict(reset, end=dict(last, valid=False), invalid=1, regressions=0)
    oracle.check(read(oracle, reset, groups) == reset and read(oracle, malformed, groups) == malformed,
                 "resets and uninterpretable sequences keep the received rows visible")
    for key in sample:
        bad = sample.copy()
        del bad[key]
        reject(oracle, lambda: read(Oracle(), bad, groups), "incomplete admission")
    for key in ("samples", "failures", "rows", "pending_begin", "pending_end", "direct", "abandoned",
                "invalid", "regressions", "dropped_change", "sequence_gaps"):
        for value in (True, 1.0, -1, str(sample[key]), 1 << 64):
            reject(oracle, lambda: read(Oracle(), dict(sample, **{key: value}), groups), "unsigned admission counter")
    for key in zeros:
        reject(oracle, lambda: read(Oracle(), dict(sample, duplicates=dict(zeros, **{key: False})), groups),
               "typed duplicate counts")
    for wrong in (dict(sample, extra=0), dict(sample, balanced=1), dict(sample, scope="timeline_ids"),
                  dict(sample, dropped_change=109), dict(sample, sequence_gaps=9), dict(sample, pending_end=1),
                  dict(sample, duplicates=zeros), dict(sample, direct=1), dict(sample, regressions=1),
                  dict(sample, invalid=1), dict(sample, pending_begin=1, abandoned=1),
                  dict(sample, end=dict(last, next=0)), dict(sample, end=dict(last, remaining=1 << 32)),
                  dict(sample, begin=dict(first, valid=1)), dict(sample, begin=dict(first, rows=2)),
                  dict(single, end=last), dict(single, sequence_gaps=0), dict(reset, regressions=0),
                  dict(prior, regressions=1, dropped_change=None, sequence_gaps=None),
                  dict(reset, dropped_change=0), dict(malformed, sequence_gaps=2),
                  dict(empty, end=first), dict(empty, rows=1, pending_end=1),
                  dict(empty, pending_begin=(1 << 64) - 1, pending_end=(1 << 64) - 1)):
        reject(oracle, lambda: read(Oracle(), wrong, groups), "unsubstantiated admission balance or driver interval")
    return sample


def timing_controls(oracle, groups, sample, cmd, path, prefix, fields, line):
    def dist(values):
        bins = [0] * 15
        for n in values:
            bins[0 if not n else 1 if n == 1 else 2 if n <= 4 else 3 if n <= 16 else 4] += 1
        return dict(count=len(values), sum=sum(values), max=max(values, default=None), bins=bins)

    def run(data, options, code, message):
        path.write_bytes(prefix + line(dict(fields, live_source_admission_json=json.dumps(data))))
        proc = subprocess.run(cmd + options, timeout=60, capture_output=True)
        oracle.check(proc.returncode == code and bool(proc.stdout) == (code in (0, 3)), message)
        if proc.stdout:
            report = json.loads(proc.stdout)
            oracle.check(report["admission"] == data and report["receipt_sha256"] ==
                         hashlib.sha256(path.read_bytes()).hexdigest(), "closed log replay and input digest")
            return report

    read = M["admission"]
    timing = dict(clock="store_steady_us", duration=50, before_arm=0, valid=2, empty=0, first=4, last=30,
                  longest_start=4, longest_failures=1, longest_invalid=0, wait=dist([0, 2, 1]),
                  read=dist([2, 1]), failed_read=dist([7]), publish=dist([1, 0, 2]), gaps=dist([4, 26, 20]))
    current = dict(sample, timing=timing)
    strict = ["--require-drain-timing"]
    budget = ["--max-drain-gap-us"]
    run(sample, strict, 1, "legacy timing unavailable")
    run(sample, budget + ["30"], 1, "no SLO claim for an earlier format")
    output = run(current, strict + ["--require-driver-counters"] + budget + ["26"], 0, "inclusive gap limit")
    bounds = output["drain_percentile_upper_us"]
    oracle.check(bounds["gaps"] == dict(p50=26, p95=26, p99=26) and bounds["wait"]["p50"] == 1
                 and output["drain_gap_budget"] == dict(limit_us=26, passed=True), "bounded ranks and threshold")
    output = run(current, budget + ["25"], 3, "measured gap beyond budget")
    oracle.check(output["drain_gap_budget"] == dict(limit_us=25, passed=False), "failed SLO retains evidence")
    for value in ("-1", "0.5", str(1 << 64)):
        run(current, budget + [value], 2, "invalid limit")
    run(dict(current, timing=dict(timing, longest_start=5)), [], 1, "gap overlapping a valid reply")

    no_reads = dict(sample, samples=0, rows=0, direct=9, duplicates=dict.fromkeys(groups, 0),
                    baseline="none", begin=None, end=None, dropped_change=None, sequence_gaps=None)
    del no_reads["driver"]
    miss = dict(timing, valid=0, first=None, last=None, longest_start=0, wait=dist([0]), read=dist([]),
                publish=dist([1]), gaps=dist([50]))
    failed = dict(no_reads, timing=miss)
    output = run(failed, strict + budget + ["1000"], 3, "no valid reply is never a met target")
    oracle.check(output["drain_percentile_upper_us"]["read"] == dict.fromkeys(("p50", "p95", "p99"), None)
                 and not output["drain_gap_budget"]["passed"], "no observations do not become zero read time")
    quiet = dict(failed, failures=0, timing=dict(miss, longest_failures=0, wait=dist([]),
                 failed_read=dist([]), publish=dist([])))
    run(quiet, strict, 0, "no requests still yields a measured gap")
    for field, value in (("first", 0), ("last", 0), ("longest_failures", 0), ("longest_start", 1)):
        reject(oracle, lambda: read(Oracle(), dict(failed, timing=dict(miss, **{field: value})), groups),
               "impossible all-failed window")
    alone = dict(timing, last=4, first=4, valid=1, longest_start=4, longest_invalid=1, gaps=dist([4, 46]))
    malformed = dict(sample, end=dict(sample["end"], valid=False), invalid=1, timing=alone,
                     dropped_change=None, sequence_gaps=None)
    del malformed["driver"]
    oracle.check(read(oracle, malformed, groups) == malformed, "unusable reply cannot split the last gap")
    run(malformed, budget + ["45"], 3, "trailing gap participates in limit")
    reject(oracle, lambda: read(Oracle(), dict(malformed, timing=dict(alone, longest_invalid=0)), groups),
           "invalid last reply missing from the trailing maximum")
    reject(oracle, lambda: read(Oracle(), dict(current, timing=dict(timing, before_arm=1,
           wait=dist([0] * 3), read=dist([0] * 2), failed_read=dist([0]), publish=dist([0] * 3))), groups),
           "a call spanning arm cannot have all zero durations")
    leading = dict(alone, first=46, last=46, longest_start=0, longest_invalid=0)
    run(dict(malformed, timing=leading), budget + ["45"], 3, "first response delay participates in limit")
    from_before = dict(current, timing=dict(timing, before_arm=1, wait=dist([61, 2, 1])))
    oracle.check(read(oracle, from_before, groups) == from_before, "keep whole wait on a call spanning arm")
    for invalid in (dict(timing, valid=1), dict(timing, before_arm=4), dict(timing, empty=1),
                    dict(timing, wait=from_before["timing"]["wait"]), dict(timing, longest_invalid=1),
                    dict(timing, longest_failures=2), dict(timing, longest_start=0), dict(timing, first=3),
                    dict(timing, clock="wall_clock"), dict(timing, last=None), dict(timing, duration=49),
                    dict(timing, read=timing["failed_read"]), {}, None):
        reject(oracle, lambda: read(Oracle(), dict(current, timing=invalid), groups), "inconsistent drain timing")
    for key in timing:
        bad = deepcopy(current)
        del bad["timing"][key]
        reject(oracle, lambda: read(Oracle(), bad, groups), "partial timing record")
        for value in (True, -1, 1 << 64, 0.0, "0", None):
            bad["timing"][key] = value
            reject(oracle, lambda: read(Oracle(), bad, groups), "mistyped drain timing")
    for stage in M["DRAIN_STAGES"]:
        d = timing[stage]
        for altered in (dict(d, bins=d["bins"][:-1]), dict(d, count=True), dict(d, sum=False),
                        dict(d, max=None), dict(d, max=d["max"] - 1, sum=0),
                        dict(d, bins=[False] + d["bins"][1:]), dict(d, sum=1 << 63),
                        dict(d, bins=[d["count"]] + [0] * 14)):
            invalid = dict(timing, **{stage: altered})
            reject(oracle, lambda: read(Oracle(), dict(current, timing=invalid), groups), "impossible histogram")


def live_controls(oracle):
    row = dict(assigned=0, read=0, missing=0, deferred=0, queued=0, ingested=0,
               drain_ingested=0, hints=0, drain_hints=0)
    groups = {k: row.copy() for k in M["LIVE_KINDS"]}
    groups["ring_create"].update(assigned=9, read=6, missing=2, deferred=1, queued=5, ingested=4,
                                 drain_ingested=2, hints=3, drain_hints=1)
    groups["label_exit"].update(assigned=2, read=2, queued=2, ingested=1)
    groups["other_source"].update(assigned=3, read=2, deferred=1)
    admission = admission_controls(oracle, groups)
    flow = dict(scope="timeline_ids", balanced=True, groups=groups)
    totals = M["live_flow"](oracle, flow)["totals"]
    oracle.check(totals == dict(assigned=14, read=10, missing=2, deferred=2, queued=7, ingested=5,
                                drain_ingested=2, hints=3, drain_hints=1), "partial boundaries stay visible")
    for invalid in (dict(flow, balanced=False), dict(flow, groups=None), dict(flow, balanced=1),
                    dict(flow, groups=dict(groups, other={})), dict(flow, scope="process_ids")):
        reject(oracle, lambda: M["live_flow"](Oracle(), invalid), "unsupported source breakdown")
    for key in row:
        for value in (True, 0.0, "1", -1, 1 << 64, None):
            bad = deepcopy(flow)
            bad["groups"]["ring_create"][key] = value
            reject(oracle, lambda: M["live_flow"](Oracle(), bad), "wrong source counter type or range")
    for kind, key, value in (("ring_create", "read", 7), ("ring_create", "queued", 7),
                             ("ring_create", "ingested", 6), ("ring_create", "drain_ingested", 5),
                             ("ring_create", "hints", 4), ("ring_create", "drain_hints", 3),
                             ("label_exit", "hints", 1), ("other_source", "queued", 1)):
        bad = deepcopy(flow)
        bad["groups"][kind][key] = value
        reject(oracle, lambda: M["live_flow"](Oracle(), bad), "impossible flow or drain split")

    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "source.jsonl"
        fields = dict(final_drain="true", live_source_assigned="14", live_source_read="10",
                      live_source_missing="2", live_source_deferred="2", live_source_clears="1",
                      live_source_groups_json=json.dumps(flow))
        def line(evidence):
            return json.dumps(dict(seq=5, kind="coverage.pipeline", evidence=evidence)).encode() + b"\n"

        prefix = b'\xef\xbb\xbf' + line(dict(final_drain="false"))
        prefix += json.dumps(dict(seq=4, kind="ordinary")).encode() + b"\n"
        raw = prefix + line(fields)
        path.write_bytes(raw)
        cmd = [sys.executable, "-I", "-B", str(SCRIPT), "--live-log", str(path)]
        result = subprocess.run(cmd, capture_output=True, timeout=60)
        report = json.loads(result.stdout)
        oracle.check(result.returncode == 0 and report["line"] == 3 and report["sequence"] == 5 and
                     report["receipt_sha256"] == hashlib.sha256(raw).hexdigest() and
                     report["groups"] == groups and report["totals"] == totals and report["clears"] == 1,
                     "read a private final row without adding any periodic samples")
        strict = cmd + ["--require-admission"]
        result = subprocess.run(strict, capture_output=True, timeout=60)
        oracle.check(result.returncode == 1 and not result.stdout, "legacy rows fail when admission is mandatory")
        joined = dict(fields, live_source_admission_json=json.dumps(admission))
        path.write_bytes(prefix + line(joined))
        result = subprocess.run(strict, capture_output=True, timeout=60)
        oracle.check(result.returncode == 0 and json.loads(result.stdout)["admission"] == admission,
                     "terminal log reader joins admission with ring-assigned IDs")
        current = driver_controls(oracle, groups, admission)
        strict_driver = cmd + ["--require-driver-counters"]
        result = subprocess.run(strict_driver, capture_output=True, timeout=60)
        oracle.check(result.returncode == 1 and not result.stdout, "no legacy downgrade in strict driver mode")
        joined["live_source_admission_json"] = json.dumps(current)
        path.write_bytes(prefix + line(joined))
        result = subprocess.run(strict_driver, capture_output=True, timeout=60)
        oracle.check(result.returncode == 0 and json.loads(result.stdout)["admission"] == current,
                     "strict driver log with complete observations")
        timing_controls(oracle, groups, current, cmd, path, prefix, fields, line)
        for broken in ('{"rows":0,"rows":1}', json.dumps(dict(admission, rows=9)), json.dumps(None)):
            path.write_bytes(line(dict(fields, live_source_admission_json=broken)))
            reject(oracle, lambda: M["live_log"](path), "no silent downgrade for malformed admission")
        for key in ("assigned", "read", "missing", "deferred", "clears"):
            wrong = dict(fields)
            wrong["live_source_" + key] = "01" if key == "clears" else "0"
            path.write_bytes(line(wrong))
            reject(oracle, lambda: M["live_log"](path), "inconsistent terminal scalar")
        for bad in (prefix, raw[:-1], raw + line(fields), line(dict(fields, final_drain="false")),
                    line(dict(final_drain="true")), line(dict(fields, live_source_groups_json='{"a":0,"a":1}')),
                    line(fields).replace(b'"seq": 5', b'"seq": 3,"seq": 5'), b"x" * (8 << 20) + b"\n"):
            path.write_bytes(bad)
            reject(oracle, lambda: M["live_log"](path), "missing, torn, duplicate or oversized record")
        # Changing a bound pathname between parsing and the final stat
        # cannot bless either set of bytes.
        class ReplacedPath:
            def is_file(self):
                return path.is_file()

            def open(self, mode):
                return path.open(mode)

            def stat(self):
                return (path.parent / "different").stat()

        path.write_bytes(raw)
        (path.parent / "different").write_bytes(raw)
        reject(oracle, lambda: M["live_log"](ReplacedPath()), "different file at end of read")
        path.write_bytes(raw + line(fields))
        result = subprocess.run(cmd, capture_output=True, timeout=60)
        oracle.check(result.returncode == 1 and not result.stdout and b"record event analysis failed" in result.stderr,
                     "ambiguous terminal rows have no CLI result")


def check_live_fixture(oracle, data, report):
    cases = data["live_sources"]
    oracle.check(report["live_sources"] == M["live_cases"](Oracle(), cases), "replay both source schedules")
    for bad in ([], list(reversed(cases)), cases * 2, [cases[0]]):
        reject(oracle, lambda: M["live_cases"](Oracle(), bad), "wrong source schedule sequence")
    for i, case in enumerate(cases):
        if "admission" in case:
            wrong = deepcopy(cases)
            del wrong[i]["admission"]
            reject(oracle, lambda: M["live_cases"](Oracle(), wrong), "mixed admission versions")
            for key, value in case["admission"].items():
                for sub in list(value) if isinstance(value, dict) else [None]:
                    wrong = deepcopy(cases)
                    where = wrong[i]["admission"] if sub is None else wrong[i]["admission"][key]
                    field = key if sub is None else sub
                    old = where[field]
                    if key == "timing" and sub in ("first", "last", "longest_start", "longest_failures"):
                        # These vary by execution. A nearby value can be another valid clock history.
                        where[field] = (1 << 64) - 1
                    else:
                        where[field] = old + 1 if type(old) is int else 0
                    reject(oracle, lambda: M["live_cases"](Oracle(), wrong), "mutated admission evidence")
        if "timing" in case.get("admission", {}):
            if i == 1:
                # A known leading maximum with only the last two replies
                # straddling the failed call. Move that failure to the front.
                pair = deepcopy(cases)
                t = pair[i]["admission"]["timing"]
                n = max(10, t["duration"])
                buckets = [0] * 15
                buckets[1] = 8
                buckets[next(k for k, cap in enumerate(M["DRAIN_LIMITS"]) if n <= cap)] += 1
                t.update(duration=n + 8, first=n, last=n + 7, longest_start=0, longest_failures=0,
                         gaps=dict(count=9, sum=n + 8, max=n, bins=buckets))
                M["live_cases"](oracle, pair)
                t["longest_failures"] = 1
                reject(oracle, lambda: M["live_cases"](Oracle(), pair), "failure moved to the leading gap")
            wrong = deepcopy(cases)
            del wrong[i]["admission"]["timing"]
            reject(oracle, lambda: M["live_cases"](Oracle(), wrong), "mixed timing receipt versions")
        if "driver" in case.get("admission", {}):
            wrong = deepcopy(cases)
            del wrong[i]["admission"]["driver"]
            reject(oracle, lambda: M["live_cases"](Oracle(), wrong), "mixed driver receipt versions")
            for point in ("begin", "end"):
                for key in case["admission"]["driver"][point]:
                    wrong = deepcopy(cases)
                    wrong[i]["admission"]["driver"][point][key] += 1
                    reject(oracle, lambda: M["live_cases"](Oracle(), wrong), "changed driver endpoint")
        for key, group in case["flow"]["groups"].items():
            for column in group:
                wrong = deepcopy(cases)
                wrong[i]["flow"]["groups"][key][column] += 1
                reject(oracle, lambda: M["live_cases"](Oracle(), wrong), "mutated source count")
        for key in ("received", "drain_received"):
            wrong = deepcopy(cases)
            wrong[i]["hints"][key] += 1
            reject(oracle, lambda: M["live_cases"](Oracle(), wrong), "disagreement with hint receipt")
    # Internally balanced and same totals, but the acquisition paths are reversed.
    wrong = deepcopy(cases)
    groups = wrong[0]["flow"]["groups"]
    groups["ring_create"], groups["label_create"] = groups["label_create"], groups["ring_create"]
    reject(oracle, lambda: M["live_cases"](Oracle(), wrong), "source labels cannot grant ring provenance")


def check_candidate_fixture(oracle, data, report):
    cases = data["candidate_sessions"]
    result = report["candidate_sessions"]
    oracle.check([(r["status"], r["boundaries"], r["first"], r["revisit"], r["revisited"],
                   r["outcomes_passed"], r["revisit_passed"]) for r in result] ==
                 [("measured", 6, 3, 3, 3, True, True), ("partial", 6, 2, 1, 1, False, False)],
                 "preserve positive and missing-device controls")
    read = M["candidate_cases"]
    for bad in (cases[:1], cases[::-1], cases + cases[:1], [], None):
        reject(oracle, lambda: read(Oracle(), bad), "candidate session set")
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "candidates.jsonl"
        for index, case in enumerate(cases):
            raw = bytes.fromhex(case["jsonl_hex"])
            path.write_bytes(raw)
            proc = subprocess.run([sys.executable, "-I", "-B", str(SCRIPT.with_name("analyze-candidate-gaps.py")),
                                   "--live-log", str(path), "--require-outcomes", "--require-initial-revisit"],
                                  capture_output=True, timeout=60)
            parsed = json.loads(proc.stdout)
            oracle.check(proc.returncode == (3 if index else 0) and not proc.stderr
                         and parsed["receipt_sha256"] == result[index]["sha256"]
                         and parsed["batches"]["candidate_ms"] == result[index]["candidate_ms"],
                         "closed candidate bytes with the independent file reader")
            for key, bad in (("events", True), ("faults", index), ("sha256", "0" * 64),
                             ("jsonl_hex", case["jsonl_hex"] + " "), ("jsonl_hex", "01" * 262145)):
                edited = cases.copy()
                edited[index] = dict(case, **{key: bad})
                reject(oracle, lambda: read(Oracle(), edited), "invalid candidate receipt")

            def reject_lines(lines):
                changed = b"".join(json.dumps(row).encode() + b"\n" for row in lines)
                edited = cases.copy()
                edited[index] = dict(case, events=len(lines), jsonl_hex=changed.hex(),
                                     sha256=hashlib.sha256(changed).hexdigest())
                reject(oracle, lambda: read(Oracle(), edited), "altered candidate log with a new digest")

            rows = [json.loads(line) for line in raw.splitlines()]
            for i in range(4):
                reject_lines(rows[:i] + rows[i + 1:])
            reject_lines(rows + rows[-1:])
            for i, key, bad in ((2, "final_drain", "false"), (1, "session_id", "changed"),
                                (3, "boot_id", "changed"), (0, "display_suppressed", "false")):
                edited = deepcopy(rows)
                edited[i]["evidence"][key] = bad
                reject_lines(edited)
            for name in ("candidate_outcomes_json", "candidate_batch_json", "inventory_queries_json"):
                edited = deepcopy(rows)
                del edited[0]["evidence"][name]
                reject_lines(edited)
            for name, key, bad in (("process_reads_json", "invoked", True),
                                   ("process_reads_json", "source_id", "changed"),
                                   ("candidate_batch_json", "deferred", 1)):
                edited = deepcopy(rows)
                fields = edited[0]["evidence"]
                fields[name] = json.dumps(dict(json.loads(fields[name]), **{key: bad}))
                reject_lines(edited)
            edited = deepcopy(rows)
            fields = edited[0]["evidence"]
            outcomes = json.loads(fields["candidate_outcomes_json"])
            outcomes["completed"]["discrepancy"] -= 1
            outcomes["completed"]["reconciled"] += 1
            fields["candidate_outcomes_json"] = json.dumps(outcomes)
            reject_lines(edited)
            edited = deepcopy(rows)
            for name in ("process_reads_json", "process_budget_json", "inventory_queries_json"):
                edited[1]["evidence"][name] = edited[0]["evidence"][name]
            reject_lines(edited)


def replay(oracle, path):
    raw = path.read_bytes()
    data = json.loads(raw.decode("utf-8-sig"), object_pairs_hook=M["LOAD"]["unique_object"])
    report = M["analyze"](data)
    if "live_sources" in data:
        check_live_fixture(oracle, data, report)
    if "candidate_sessions" in data:
        check_candidate_fixture(oracle, data, report)
    fixture = data["schema"] == "kn.record_events_test.v1"
    trials = data.get("trials", data.get("runs"))
    result = subprocess.run([sys.executable, "-B", "-I", str(SCRIPT), "--input", str(path), "--require-complete"],
                            capture_output=True, timeout=180)
    expected = dict(report, receipt_sha256=hashlib.sha256(raw).hexdigest(), binary_sha256=None)
    oracle.check(result.returncode == (0 if report["all_receipts_present"] else 3) and
                 json.loads(result.stdout) == expected, "CLI hash and partial reporting coverage")
    oracle.check(len(trials) == len(report["trials"]), "one report per trial")
    if "pop_handoff_schema" in trials[0]:
        unmarked = deepcopy(data)
        trial = unmarked.get("runs", unmarked.get("trials"))[-1]
        trial.pop("pop_handoff_schema")
        reject(oracle, lambda: M["analyze"](unmarked), "undeclared handoff traces")
        for batch in trial["drain_batches"]:
            del batch["exit_space_notice"]
            batch.pop("empty_pop_lock", None)
            for r in batch["removals"]:
                del r["pop_handoff"]
                r.pop("pop_lock", None)
        if len(trials) > 1:
            reject(oracle, lambda: M["analyze"](unmarked), "mixed handoff formats")
            if trials[0]["pop_handoff_schema"] == "kn.pop_handoff.v2":
                mixed = deepcopy(data)
                old = mixed.get("runs", mixed.get("trials"))[-1]
                old["pop_handoff_schema"] = "kn.pop_handoff.v1"
                for batch in old["drain_batches"]:
                    del batch["empty_pop_lock"]
                    for row in batch["removals"]:
                        del row["pop_lock"]
                reject(oracle, lambda: M["analyze"](mixed), "complete v1 and v2 trials cannot mix")
    if "classification_schema" in trials[0]:
        trial = trials[-1]
        cost = next(r["record_cost"] for b in trial["drain_batches"] for r in b["removals"])
        ends = cost.pop("classification_ends_us")
        reject(oracle, lambda: M["analyze"](data), "missing endpoints on one event")
        cost["classification_ends_us"] = ends
        tag = trial.pop("classification_schema")
        reject(oracle, lambda: M["analyze"](data), "undeclared classification times")
        if len(trials) > 1:
            untagged = deepcopy(data)
            for b in untagged.get("runs", untagged.get("trials"))[-1]["drain_batches"]:
                for r in b["removals"]:
                    del r["record_cost"]["classification_ends_us"]
            reject(oracle, lambda: M["analyze"](untagged), "mixed receipts in one run")
        if len(trials) > 1 and trial.get("pop_handoff_schema") == "kn.pop_handoff.v2":
            trial["classification_schema"] = ("kn.record_classification.v1" if tag == "kn.record_classification.v2"
                                              else "kn.record_classification.v2")
            reject(oracle, lambda: M["analyze"](data), "eager and compact classification cannot mix")
        trial["classification_schema"] = "kn.record_classification.v3"
        reject(oracle, lambda: M["analyze"](data), "unknown classification format")
        trial["classification_schema"] = tag
        for row in trials:
            row["classification_schema"] = "kn.record_classification.v3"
        reject(oracle, lambda: M["analyze"](data), "uniform unknown classification format")
        for row in trials:
            row["classification_schema"] = tag
        oracle.check(M["analyze"](data) == report, "restored receipt is unchanged")
    for trial, out in zip(trials, report["trials"]):
        oracle.check(out.get("classification_schema") == trial.get("classification_schema"),
                     "classification policy accompanies the measured intervals")
        rows = [r for b in trial["drain_batches"] for r in b["removals"]]
        oracle.check(("pop_handoff_metrics" in out) == ("pop_handoff_schema" in trial), "handoff format round trip")
        if "pop_handoff_schema" in trial:
            metrics = out["pop_handoff_metrics"]
            total = sum(int(r["record_begin_us"]) - int(r["removed_us"]) for r in rows)
            oracle.check(sum(v["sum_us"] for v in metrics["entry_parts"].values()) == total and
                         all(v["samples"] == len(rows) for v in metrics["entry_parts"].values()),
                         "all pop-to-entry times include equal clocks")
            locked = trial["pop_handoff_schema"] == "kn.pop_handoff.v2"
            oracle.check(("pop_lock_parts_us" in metrics) == ("empty_lock_parts_us" in metrics) == locked,
                         "only declared lock samples")
            if locked:
                parts = metrics["pop_lock_parts_us"]
                oracle.check(sum(v["sum_us"] for v in parts.values()) ==
                             sum(int(r["removed_us"]) - int(r["pop_check_us"]) for r in rows)
                             and all(v["samples"] == len(rows) for v in parts.values()),
                             "all check to removal durations accounted for")
                count = sum(b["exit_reason"] == "empty" for b in trial["drain_batches"])
                oracle.check(all(v["samples"] == count for v in metrics["empty_lock_parts_us"].values()),
                             "empty clocks have their own population")
            if fixture:
                oracle.check(not metrics["writer_handoffs"] and not metrics["deferred_crossings"] and
                             not sum(metrics["notice_counts"].values()), "no writer in prefilled fixture")
        times = [int(r["record_end_us"]) - int(r["record_begin_us"]) for r in rows]
        oracle.check(sum(times) == sum(out[p]["record_time"]["sum_us"] for p in ("normal", "shutdown")),
                     "raw record time reconciles across phases")
        first = rows[0]
        if M["detailed"](trial):
            for phase in ("normal", "shutdown"):
                selected = [r for b in trial["drain_batches"] if b["shutdown"] == (phase == "shutdown")
                            for r in b["removals"]]
                view = out[phase]
                parts = view["prepare_part_metrics"]
                tagged = "classification_schema" in trial
                oracle.check(("classification_metrics" in view) == tagged == ("longest_classification" in view),
                             "classification detail is absent on older receipts")
                if tagged:
                    totals_us = [int(r["record_cost"]["prepare_ends_us"]["classification"]) -
                                 int(r["record_cost"]["prepare_ends_us"]["observation"]) for r in selected]
                    peak = view["longest_classification"]
                    oracle.check(sum(v["sum_us"] for v in view["classification_metrics"].values()) == sum(totals_us)
                                 and ((peak is None) if not selected else
                                      (peak["elapsed_us"] == max(totals_us) == sum(peak["parts_us"].values()) and
                                       peak["pop"] == int(selected[totals_us.index(max(totals_us))]["pop_number"]))),
                                 "native classification matches outer endpoints")
                totals = view["record_cpu_samples"]
                oracle.check(sum(v["sum_us"] for v in parts.values()) == view["record_stage_metrics"]["prepare"]["sum_us"]
                             and totals["measured"] + totals["unavailable"] == len(selected)
                             and totals["bracket_us"] >= view["record_time"]["sum_us"], "all native costs accounted for")
                if M["record_version"](trial) >= 3:
                    stages = [r["record_cost"]["record_stage_ends_us"] for r in selected
                              if r["record_cost"]["log_state"] != "filtered"]
                    timing = view["ring_publication"]
                    oracle.check(timing["lock_to_unlock"] == M["distribution"](
                        int(s["ring_unlock"]) - int(s["ring_lock"]) for s in stages) and
                        timing["filter_to_release"] == M["distribution"](
                            int(s.get("ring_retire", s["ring_unlock"])) - int(s["filter"]) for s in stages),
                        "publication intervals from outer endpoints")
                longest = view["longest_prepare"]
                if not selected:
                    oracle.check(longest is None, "no call in this phase")
                    continue

                def span(r):
                    return int(r["record_cost"]["record_stage_ends_us"]["prepare"]) - int(r["record_begin_us"])

                row = max(selected, key=span)
                oracle.check(int(row["pop_number"]) == longest["pop"] and span(row) == longest["prepare_us"],
                             "longest preparation comes from the right phase")
            summary = trial["drain_summary"]["normal"]["record_cost"]
            for obj, key, bad in ((first["record_cost"], "prepare_ends_us", {}),
                                  (first["record_cost"], "record_thread_cpu", {}),
                                  (summary, "schema", "kn.record_cost.v1"), (summary, "prepare_parts", {}),
                                  (summary, "record_cpu_samples", {})):
                original, obj[key] = obj[key], bad
                reject(oracle, lambda: M["recording"](Oracle(), trial, fixture), "malformed " + key)
                obj[key] = original
        for obj, key, bad in ((first, "pop_number", "2"), (first, "record_cost", {}),
                              (first["record_cost"], "event_sequence", "1" if trial["name"] == "filtered" else "0"),
                              (first["record_cost"]["record_stage_ends_us"], "return", "0"),
                              (trial["drain_summary"]["normal"]["record_cost"], "invalid_timelines", "1"),
                              (trial["drain_summary"]["shutdown"]["record_cost"], "log_states", {})):
            old = obj[key]
            obj[key] = bad
            reject(oracle, lambda: M["recording"](Oracle(), trial, fixture) if key != "pop_number" else
                   M["DRAIN"]["drains"](Oracle(), trial, trial["drain_summary"]["collection_id"],
                                        data["schema"] == "kn.page_reporting_test.v1", record_fixture=fixture),
                   f"mutated {key}")
            obj[key] = old
        if not fixture:
            # These workers have no live output, even if all aggregate
            # counters agree with a spurious zero-length print attempt.
            changed = deepcopy(trial)
            sample = next(r for b in changed["drain_batches"] for r in b["removals"])
            stamps = sample["record_cost"]["record_stage_ends_us"]
            stamps["output"] = stamps["log_return"]
            phase = next("shutdown" if b["shutdown"] else "normal" for b in changed["drain_batches"] if b["removals"])
            summary = changed["drain_summary"][phase]["record_cost"]["record_stages"]
            summary["output"]["samples"] = "1"
            reject(oracle, lambda: M["recording"](Oracle(), changed, False), "invented print and matching summary")
            old = first["record_cost"]["event_sequence"]
            first["record_cost"]["event_sequence"] = rows[1]["record_cost"]["event_sequence"]
            reject(oracle, lambda: M["recording"](Oracle(), trial, False), "duplicate ring sequence")
            first["record_cost"]["event_sequence"] = old
    if fixture:
        by_name = {t["name"]: t for t in trials}
        if M["record_version"](by_name["evict"]) >= 3:
            # Keep the same number and total duration of retirements.
            # A matching phase summary cannot justify eviction on row 4.
            changed = deepcopy(by_name["evict"])
            rows = [r for b in changed["drain_batches"] for r in b["removals"]]
            fourth, fifth = [r["record_cost"]["record_stage_ends_us"] for r in rows[3:5]]
            totals = changed["drain_summary"]["normal"]["record_cost"]["record_stages"]
            for key, prior, following in (("ring_detach", "ring_publish", "ring_unlock"),
                                          ("ring_retire", "ring_unlock", "log_probe")):
                fourth[key] = fourth[prior]
                dt = int(fifth.pop(key)) - int(fifth[prior])
                totals[key]["elapsed_us"] = str(int(totals[key]["elapsed_us"]) - dt)
                totals[following]["elapsed_us"] = str(int(totals[following]["elapsed_us"]) + dt)
            for row in rows:
                M["stages"](Oracle(), row, M["record_version"](changed))
            reject(oracle, lambda: M["recording"](Oracle(), changed, True), "shifted eviction with matching totals")
        if M["record_version"](by_name["idle"]) == 4:
            # Consistent zero-duration measurements still do not belong
            # to an unconditional event in the fixed workload.
            changed = deepcopy(by_name["idle"])
            row = next(r for b in changed["drain_batches"] for r in b["removals"])
            cost = row["record_cost"]
            cost["watch_snapshot"] = True
            ends = cost["record_stage_ends_us"]
            for stage in ("watch_lock", "watch_copy"):
                ends[stage] = ends["state_copy"]
                changed["drain_summary"]["normal"]["record_cost"]["record_stages"][stage]["samples"] = "1"
            M["stages"](Oracle(), row, 4)
            reject(oracle, lambda: M["recording"](Oracle(), changed, True), "invented snapshot and matching totals")
        # Recompute the export digest after replacing the synthetic source.
        forged = deepcopy(by_name["idle"])
        first_line = bytes.fromhex(forged["first_utf8_hex"]).replace(b'"fixture"', b'"changed"')
        digest = hashlib.sha256()
        for i in range(256):
            digest.update(first_line.replace(b'"seq":1,', f'"seq":{i+1},'.encode())
                          .replace(b'"row/0"', f'"row/{i}"'.encode()))
        forged.update(first_utf8_hex=first_line.hex(), saved_sha256=digest.hexdigest())
        reject(oracle, lambda: M["fixture_trial"](Oracle(), forged), "forged source with recomputed hash")
        for name, key, bad in (("logging", "event_log_sha256", None), ("rotate", "file_sizes", []),
                               ("idle", "first_utf8_hex", "00"), ("display", "print_count", "0"),
                               ("stop_closed", "logged", "32"), ("stop_open", "log_bytes", "0"),
                               ("quiet", "suppressed", "16"), ("throttled", "print_count", "16"),
                               ("filtered", "ring_size", "4"), ("evict", "evicted", "0"),
                               ("open_failed", "saved_sha256", "0" * 64), ("write_failed", "dropped", "1"),
                               ("idle", "current_format_us", []), ("logging", "reference_format_us", ["-1"] * 256)):
            trial = by_name[name]
            old = trial[key]
            trial[key] = bad
            reject(oracle, lambda: M["fixture_trial"](Oracle(), trial), f"{name} {key}")
            trial[key] = old
        # A legal log outcome on the wrong path is still a fixture failure.
        for name, wrong in (("stop_open", "logging"), ("write_failed", "open_failed"),
                            ("throttled", "quiet"), ("stop_closed", "stop_open")):
            row = next(r for b in by_name[name]["drain_batches"] for r in b["removals"])
            costs = M["stages"](Oracle(), row, M["record_version"](by_name[name]))
            reject(oracle, lambda: M["check_fixture_record"](Oracle(), wrong, row, costs),
                   f"swapped {name} and {wrong}")
        for key in ("driver_loaded", "passed"):
            data[key] = not data[key]
            reject(oracle, lambda: M["analyze"](data), f"wrong {key}")
            data[key] = not data[key]
    oracle.check(M["analyze"](data) == report, "restored data replays without side effects")
    return report["checks"]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, action="append", default=[], help="optional native JSON to replay")
    args = parser.parse_args()
    oracle = Oracle()
    controls(oracle)
    live_controls(oracle)
    driver_schedules(oracle)
    extra = sum(replay(oracle, path) for path in args.input)
    print(f"record-events controls={oracle.checks} replay_checks={extra} files={len(args.input)}")


if __name__ == "__main__":
    main()
