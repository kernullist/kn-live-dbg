"""Replay owned idle windows and compare first reads without crossing clock domains."""
import argparse
import hashlib
import json
from pathlib import Path
import runpy
import subprocess
import sys

HERE = Path(__file__).resolve().parent
SCHED = runpy.run_path(str(HERE / "test-analysis-scheduling.py"))
PREP = runpy.run_path(str(HERE / "test-image-reference-preparation.py"))
LOAD = runpy.run_path(str(HERE / "analyze-publication-load.py"))
u = LOAD["unsigned"]
dist = LOAD["distribution"]


def wait_totals(check, row, interrupted, signals, writers=0, fills=0):
    """Check counts shared by the live aggregate and the owned replay."""
    names = ("for_due", "for_notice", "for_end", "timeouts", "notices", "stops", "expired_at_entry")
    tracked = row["schema"] == "kn.analysis_waits.v4"
    separate = tracked or row["schema"] == "kn.analysis_waits.v3"
    if tracked:
        names += ("fill_wakes",)
    if separate or row["schema"] == "kn.analysis_waits.v2":
        names += ("writer_interrupts",)
    phases = ("end_wait_us", "end_relock_us") if separate else ()
    check(set(row) == {"schema", *names, "blocked_us", "return_lag_us", *phases} and
          row["schema"] in ("kn.analysis_waits.v1", "kn.analysis_waits.v2", "kn.analysis_waits.v3", "kn.analysis_waits.v4"),
          "complete condition wait summary")
    counts = {key: u(row[key]) for key in names}
    n = sum(counts[key] for key in names[:3])
    interrupts = counts.get("writer_interrupts", 0)
    check(n == sum(counts[key] for key in names[3:]) and counts["stops"] <= interrupted and
          interrupts <= min(counts["for_due"], writers) and
          counts.get("fill_wakes", 0) <= fills and
          counts["notices"] <= min(counts["for_notice"] - counts.get("fill_wakes", 0), signals - interrupts),
          "each request has one outcome, notices and stops need a source")
    started = n - counts["expired_at_entry"]
    populations = {"blocked_us": started, "return_lag_us": n}
    if separate:
        calls = u(row["end_wait_us"]["samples"])
        wait, relock = (u(row[k]["max_us"]) for k in phases)
        longest = u(row["blocked_us"]["max_us"])
        check(counts["for_end"] - counts["expired_at_entry"] <= calls <=
              min(counts["for_end"], counts["timeouts"] + counts["stops"], started) and
              max(wait, relock) <= longest and (calls != 1 or wait + relock <= longest) and
              (calls != started or longest <= wait + relock),
              "each attempted end wait has two bounded parts and only timeout or stop can end it")
        populations.update(dict.fromkeys(phases, calls))
    for name, samples in populations.items():
        h = row[name]
        percentiles = ("p50_upper_us", "p95_upper_us", "p99_upper_us")
        high = u(h["max_us"])
        check(set(h) == {"samples", "max_us", *percentiles} and u(h["samples"]) == samples and
              (samples or not high), "skipped calls count only toward return lag")
        last = 0
        for key, rank in zip(percentiles, (50, 95, 99)):
            upper = u(h[key])
            ceiling = (1 << high.bit_length()) - 1
            check(last <= upper <= ceiling and not upper & (upper + 1) and
                  ((samples * rank + 99) // 100 != samples or upper == ceiling),
                  "ordered histogram buckets and nearest-rank maximum")
            last = upper
    return counts


def ordinary_return(row):
    enabled = row.get("schema") == "kn.analysis_idle.v4"
    if ("backlog_policy" in row) != enabled or (enabled and row["backlog_policy"] != "ordinary_return"):
        raise ValueError("entry policy must match the idle ledger")
    return enabled


def idle(check, row, active=False, writer=False, backlog=False, fill=False):
    tracked = ordinary_return(row) or row["schema"] == "kn.analysis_idle.v3"
    retry = tracked or row["schema"] == "kn.analysis_idle.v2"
    if tracked:
        check(u(row["fill_windows"]) == u(row["fill_turns"]) == int(fill) and
              row["blocking_waits"]["schema"] == "kn.analysis_waits.v4",
              "only the waiting consumer fixture accepts a new crossing")
    elif fill or "fill_windows" in row or "fill_turns" in row or "fill_wakes" in row.get("blocking_waits", {}):
        raise ValueError("unexpected fill accounting")
    if retry:
        check(u(row["backlog_windows"]) == u(row["backlog_turns"]) == int(backlog),
              "only the backlog fixture retries locally")
    elif backlog or "backlog_windows" in row or "backlog_turns" in row:
        raise ValueError("unexpected backlog ledger")
    check((retry or row["schema"] == "kn.analysis_idle.v1") and row["clock_domain"] == "GetTickCount64_ms" and
          row["hard_deadline_enforced"] is False and row["maximum_extra_turns_per_window"] == "1" and
          row["waiting"] is False, "bounded idle policy")
    names = ("windows", "completed", "interrupted", "suppressed", "turns", "claims", "faults", "overruns",
             "metadata_signals", "content_signals", "coalesced", "stale", "late", "cancelled")
    v = {key: u(row[key]) for key in names}
    signals = v["metadata_signals"] + v["content_signals"]
    if writer or "page_pressure" in row:
        expected = "1" if writer else "0"
        check(row["page_pressure"] == dict(signals=expected, claims=expected, replaced="0", page_only_turns=expected),
              "only the writer fixture may supply pressure")
        signals += int(writer)
    check(v["completed"] + v["interrupted"] + active == v["windows"] and v["turns"] <= v["windows"] and
          v["claims"] + int(backlog) + int(fill) == v["turns"] + v["stale"] + v["late"] + v["cancelled"] and
          v["claims"] + v["coalesced"] <= signals,
          "idle windows, outcomes and notification counts")
    check(not any(v[key] for key in ("faults", "stale", "suppressed", "coalesced", "cancelled")) and
          v["overruns"] <= v["turns"], "normal fixture completion")
    for key, count in (("service", v["turns"] - active), ("signal_to_claim", v["claims"]),
                       ("wait", v["windows"] - active)):
        hist = row[key]
        high, p95 = u(hist["max_ms"]), u(hist["p95_upper_ms"])
        check(u(hist["samples"]) == count and (count != 0 or not (high or p95)) and
              p95 & (p95 + 1) == 0 and p95 <= (1 << high.bit_length()) - 1 and
              (count != 1 or p95 == (1 << high.bit_length()) - 1), "separate wait, claim and service populations")
    if "blocking_waits" in row:
        wait_totals(check, row["blocking_waits"], v["interrupted"], signals, fills=int(fill))
    return v


def verify_pair(oracle, trial, notify):
    check = oracle.check
    check(trial["notify"] is notify and type(trial["ordinary"]) is bool, "fixed pair order")
    ordinary = trial["ordinary"]
    v = idle(check, trial["idle"])
    check(v["windows"] == v["completed"] == 1 and v["content_signals"] == int(notify) and
          not v["metadata_signals"] and (notify or ordinary), "content notification is the sole difference")
    begin, due, end, hit, allowance, returned = (u(trial[k + "_ms"]) for k in
        ("begin", "due", "deadline", "selected", "allowance", "return"))
    check(due == begin + 50 and returned >= begin + 200 and hit >= due and 0 < allowance <= 25,
          "image due, original idle duration and allowance")
    if v["turns"]:
        check(notify and begin + 200 <= end <= returned and not v["late"], "no fresh idle budget")
    else:
        check(not end and ordinary, "no dispatch attributed to an absent offer")
    ready, start, resume, taken, first, last, queued = (u(trial[k + "_us"]) for k in
        ("ready", "start", "ordinary", "taken", "first_read", "last_read", "queued"))
    check(0 < ready <= start <= taken <= first <= last <= queued and
          (start <= resume <= taken if ordinary else queued <= resume), "lease, first read and recording order")
    report = trial["scheduler"]
    SCHED["report"](oracle, report)
    stage = report["stages"][8]
    check(report["clock_domain"] == "GetTickCount64_ms" and report["active_stage"] is None and
          report["stopped_turns"] == report["invalid_clocks"] == report["reentrant_calls"] == "0" and
          u(report["turns"]) == v["turns"] + ordinary and
          u(report["deadline_limited_turns"]) == v["turns"], "only wake turns use the idle deadline")
    check(sum(u(s["dispatches"]) for s in report["stages"]) == 1 and
          stage["dispatches"] == stage["returned"] == "1" and stage["faults"] == "0",
          "one real owned comparison")
    selected = u(stage["last_dispatch_ms"])
    check(due <= selected <= hit <= u(stage["last_return_ms"]) and
          (selected >= returned and allowance == 25 if ordinary else
           selected < end and allowance == min(25, end - selected)), "scheduler honors remaining time")
    return dict(ordinary=ordinary, after_ready_us=first - ready, from_wait_us=first - start,
                ready_to_take_us=taken - ready, scan_to_queue_us=queued - taken,
                wait_to_return_us=resume - start, overrun=v["overruns"])


def writer_idle(check, trial):
    v = idle(check, trial["idle"], writer=True)
    h = trial["idle"]["blocking_waits"]
    check(v["windows"] == v["interrupted"] == v["claims"] == v["turns"] == 1 and not
          (v["metadata_signals"] or v["content_signals"]) and u(h["notices"]) == u(h["stops"]) == 1,
          "writer wakes a waiting consumer once before the final wait is interrupted")
    cursor = trial["consumer_wait"]
    check(u(cursor["wait_depth"]) == 384 and u(cursor["wait_pops"]) == u(cursor["wait_crossings"]) == 0 and
          u(cursor["relief_pop"]) == u(cursor["resume_crossings"]) == 1 and
          0 < u(cursor["resume_pops"]) <= 384 and u(cursor["resume_pops"]) + u(cursor["resume_depth"]) == 384 and
          u(trial["first_wait_us"]) <= u(cursor["relief_us"]) <= u(cursor["resumed_us"]) <= u(trial["push_us"]),
          "the real consumer makes room before the sole writer resumes")


def backlog_idle(check, trial):
    v = idle(check, trial["idle"], backlog=True)
    waits = trial["idle"]["blocking_waits"]
    check(set(trial) == {"idle", "before", "after", "removed"} and
          u(trial["before"]) == 256 == u(trial["after"]) + u(trial["removed"]) and u(trial["removed"]) > 0,
          "half-full queue makes progress without a producer")
    check(v["windows"] == v["interrupted"] == v["turns"] == 1 and not
          (v["claims"] or v["metadata_signals"] or v["content_signals"]) and
          u(waits["for_end"]) >= 1 and u(waits["stops"]) == 1 and
          u(waits["end_wait_us"]["samples"]) >= 1 and u(waits["for_due"]) == u(waits["for_notice"]) == 0,
          "the sole local turn precedes an interrupted stop-only wait")


def entry_backlog_idle(check, trials):
    # One empty poll and one drain to empty, each followed by the
    # same three queue depths. No file or writer claim can supply work.
    cases = [(removed, depth) for removed in (0, 1) for depth in (255, 256, 257)]
    check(isinstance(trials, list) and len(trials) == len(cases), "complete entry boundary matrix")
    for trial, (ordinary, depth) in zip(trials, cases, strict=True):
        check(set(trial) == {"ordinary_pops", "before", "after", "removed", "idle"} and
              u(trial["ordinary_pops"]) == ordinary and u(trial["before"]) == depth and
              u(trial["after"]) + u(trial["removed"]) == depth, "ordered entry control and conserved queue")
        local = depth >= 256
        v = idle(check, trial["idle"], backlog=local)
        waits = trial["idle"]["blocking_waits"]
        check(v["windows"] == v["interrupted"] == u(waits["stops"]) == 1 and
              not (v["metadata_signals"] or v["content_signals"] or v["claims"]) and
              v["turns"] == int(local) and (u(trial["removed"]) > 0) == local and
              u(waits["for_due"]) == 0 and u(waits["for_end"]) == int(local) and
              u(waits["for_notice"]) == int(not local), "only half-full entries take the single idle turn")


def fill_idle(check, trial):
    v = idle(check, trial["idle"], fill=True)
    waits = trial["idle"]["blocking_waits"]
    check(set(trial) == {"idle", "before", "after", "removed", "refilled"} and
          u(trial["before"]) + 1 == u(trial["refilled"]) == 256 ==
          u(trial["after"]) + u(trial["removed"]) and u(trial["removed"]) > 0,
          "one push reaches half capacity, removal makes room for another crossing")
    check(v["windows"] == v["interrupted"] == v["turns"] == 1 and not
          (v["claims"] or v["metadata_signals"] or v["content_signals"] or u(waits["for_due"])) and
          u(waits["fill_wakes"]) == u(waits["stops"]) == 1 and u(waits["end_wait_us"]["samples"]) >= 1,
          "one wake before the local turn, no second turn or producer claim")


def verify(data):
    oracle = SCHED["Oracle"]()
    check = oracle.check
    entry = data["schema"] == "kn.analysis_idle_test.v4"
    tracked = entry or data["schema"] == "kn.analysis_idle_test.v3"
    if ("entry_backlog_idle" in data) != entry:
        raise ValueError("entry controls must match the test version")
    retry = tracked or data["schema"] == "kn.analysis_idle_test.v2"
    if ("fill_idle" in data) != tracked:
        raise ValueError("crossing control must match the test version")
    check((retry or data["schema"] == "kn.analysis_idle_test.v1") and data["driver_loaded"] is False and
          data["owned_pages_only"] is True, "isolated owned input")
    worker = idle(check, data["worker"])
    check(worker["turns"] == worker["content_signals"] == worker["claims"] == 1 and
          not worker["metadata_signals"], "real worker observed the file queue once")
    during = idle(check, data["pipeline"], active=True)
    final = idle(check, data["stopped"])
    check(during["metadata_signals"] == during["turns"] == during["windows"] == 1 and
          not during["content_signals"] and final["windows"] == final["interrupted"] == final["turns"] ==
          final["metadata_signals"] == final["content_signals"] == final["claims"] == 1,
          "interrupt after second notification without another turn")
    reset = idle(check, data["reset"])
    check(reset["windows"] == reset["completed"] == 1 and not reset["claims"] and
          not reset["content_signals"] and not reset["metadata_signals"], "session reset clears hints")
    PREP["contract"](check, data["metadata"])
    check(data["metadata"]["applied"] == "0" and data["metadata"]["stale_completions"] == "1" and
          data["metadata"]["preparation_delivery"]["prepared"]["samples"] == "1",
          "unbound metadata consumed but never applied")
    scheduler = data["dispatch"]
    SCHED["report"](oracle, scheduler)
    check(scheduler["turns"] == "1" and scheduler["stages"][5]["returned"] == "1" and
          sum(u(s["dispatches"]) for s in scheduler["stages"]) == 1, "diagnostic callback only")
    check(isinstance(data["trials"], list) and len(data["trials"]) == 2, "one matched pair")
    snapshots = [data[k] for k in ("worker", "pipeline", "stopped", "reset")] + [t["idle"] for t in data["trials"]]
    all_idle = snapshots + ([data["writer_idle"]["idle"]] if "writer_idle" in data else [])
    if retry:
        if tracked:
            fill_idle(check, data["fill_idle"])
            all_idle.append(data["fill_idle"]["idle"])
        if entry:
            entry_backlog_idle(check, data["entry_backlog_idle"])
            all_idle.extend(t["idle"] for t in data["entry_backlog_idle"])
        version = "kn.analysis_idle.v4" if entry else "kn.analysis_idle.v3" if tracked else "kn.analysis_idle.v2"
        waits = "kn.analysis_waits.v4" if tracked else "kn.analysis_waits.v3"
        check("writer_idle" in data and all(row["schema"] == version and
              row["blocking_waits"]["schema"] == waits and "page_pressure" in row
              for row in all_idle + [data["backlog_idle"]["idle"]]), "complete retry and wait accounting")
        backlog_idle(check, data["backlog_idle"])
    elif "backlog_idle" in data or any(row["schema"] != "kn.analysis_idle.v1" for row in all_idle):
        raise ValueError("mixed idle test versions")
    if "writer_idle" in data or any("page_pressure" in row for row in snapshots):
        check(all("page_pressure" in row and "blocking_waits" in row for row in snapshots),
              "same executable records writer notices across snapshots")
        writer_idle(check, data["writer_idle"])
    if any("blocking_waits" in row for row in snapshots):
        check(all("blocking_waits" in row for row in all_idle) and
              len({row["blocking_waits"]["schema"] for row in all_idle}) == 1,
              "same wait schema across the executable")
        before, stopped, reset_waits, timer = (snapshots[i]["blocking_waits"] for i in (1, 2, 3, 4))
        check(u(before["notices"]) == 1 and u(before["for_end"]) == u(before["stops"]) == 0 and
              u(stopped["stops"]) == 1 and u(stopped["for_end"]) >= 1 and
              all(before[k] == stopped[k] for k in ("notices", "for_notice", "for_due")),
              "live diagnostic snapshot followed by interruption of the remaining wait")
        if "end_wait_us" in stopped:
            check(u(stopped["end_wait_us"]["samples"]) >= 1 and
                  u(data["writer_idle"]["idle"]["blocking_waits"]["end_wait_us"]["samples"]) >= 1,
                  "both live interruptions followed an attempted stop-only wait")
        for empty in (reset_waits, timer):
            check(all(u(empty[k]) == 0 for k in ("for_due", "for_end", "notices", "stops")),
                  "no pending work or stop observed by the timer controls")
    pair = [verify_pair(oracle, row, i == 1) for i, row in enumerate(data["trials"])]
    check(u(data["trials"][0]["queued_us"]) <= u(data["trials"][1]["ready_us"]),
          "non-overlapping owned observations")
    return oracle.checks, pair


def analyze(records):
    seen, receipts, pairs, checks = set(), [], [], 0
    for raw in records:
        data = json.loads(raw.decode("utf-8-sig"), object_pairs_hook=LOAD["unique_object"])
        n, pair = verify(data)
        key = tuple((t["first_read_us"], t["queued_us"]) for t in data["trials"])
        if key in seen:
            raise ValueError("duplicate idle observation")
        seen.add(key)
        receipts.append(hashlib.sha256(raw).hexdigest())
        checks += n
        pairs.append(pair)
    if not pairs:
        raise ValueError("empty idle sample")
    summary = dict(schema="kn.analysis_idle_report.v1", pairs=len(pairs), checks=checks,
                   receipt_sha256=receipts, earlier_first_reads=sum(b["from_wait_us"] < a["from_wait_us"] for a, b in pairs))
    for i, key in enumerate(("timer", "notified")):
        rows = [p[i] for p in pairs]
        summary[key] = dict(ordinary_turns=sum(t["ordinary"] for t in rows),
                            overruns=sum(t["overrun"] for t in rows),
                            **{k: dist(t[k] for t in rows) for k in rows[0] if k.endswith("_us")})
    return summary


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--input", type=Path, nargs="+")
    source.add_argument("--exe", type=Path)
    args = parser.parse_args()
    if args.exe:
        exe = args.exe.resolve(strict=True)
        digest = hashlib.sha256(exe.read_bytes()).hexdigest()
        raw = subprocess.check_output([str(exe), "--self-test", "analysis-idle"], timeout=90)
        result = analyze([raw])
        if hashlib.sha256(exe.read_bytes()).hexdigest() != digest:
            raise ValueError("changed binary")
        result["binary_sha256"] = digest
    else:
        result = analyze(p.read_bytes() for p in args.input)
    print(json.dumps(result, separators=(",", ":")))


if __name__ == "__main__":
    try:
        main()
    except (AssertionError, IndexError, KeyError, TypeError, ValueError, AttributeError, OSError,
            RecursionError, subprocess.SubprocessError) as error:
        reason = str(error) if isinstance(error, AssertionError) else type(error).__name__
        print(f"idle replay failed ({reason})", file=sys.stderr)
        sys.exit(1)
