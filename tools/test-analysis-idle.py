"""Control cases for analysis idle policy, timing and private replay."""
import argparse
from copy import deepcopy
import json
from pathlib import Path
import runpy
import subprocess
import sys

SCRIPT = Path(__file__).with_name("analyze-analysis-idle.py")
M = runpy.run_path(str(SCRIPT))
Oracle = M["SCHED"]["Oracle"]


def reject(oracle, action, name):
    try:
        action()
    except (AssertionError, IndexError, KeyError, TypeError, ValueError):
        oracle.check(True, name)
        return
    raise AssertionError("accepted " + name)


def controls(oracle):
    def histogram(n):
        return dict(samples=str(n), max_ms="0", p95_upper_ms="0")

    state = dict(schema="kn.analysis_idle.v1", clock_domain="GetTickCount64_ms", maximum_extra_turns_per_window="1",
                 hard_deadline_enforced=False, waiting=False, windows="1", completed="0", interrupted="1",
                 turns="1", suppressed="0", stale="0", metadata_signals="1", content_signals="1",
                 coalesced="0", claims="1", cancelled="0", late="0", faults="0", overruns="0",
                 wait=histogram(1), service=histogram(1), signal_to_claim=histogram(1))
    M["idle"](oracle.check, state)
    live = dict(state, interrupted="0", wait=histogram(0), service=histogram(0))
    M["idle"](oracle.check, live, active=True)
    reject(oracle, lambda: M["idle"](oracle.check, live), "in-progress window as final")
    for key, bad in (("windows", "0"), ("claims", "2"), ("turns", "2"), ("completed", "1"), ("waiting", True),
                     ("hard_deadline_enforced", True), ("overruns", "2"), ("stale", "1"), ("late", "1"),
                     ("coalesced", "1"), ("maximum_extra_turns_per_window", "2"), ("cancelled", "1"),
                     ("service", histogram(0)), ("wait", histogram(2)), ("clock_domain", "collector_steady_us")):
        reject(oracle, lambda: M["idle"](oracle.check, dict(state, **{key: bad})), key)
    newer = dict(state, schema="kn.analysis_idle.v2", backlog_windows="0", backlog_turns="0")
    M["idle"](oracle.check, newer)
    for bad in (dict(schema="kn.analysis_idle.v1"), dict(backlog_turns=True), dict(backlog_windows="1")):
        reject(oracle, lambda: M["idle"](oracle.check, dict(newer, **bad)), "backlog counters on normal fixture")
    reject(oracle, lambda: M["analyze"]([]), "empty group")
    def us(n, top=0):
        bound = str((1 << top.bit_length()) - 1)
        return dict(samples=str(n), max_us=str(top), p50_upper_us=bound, p95_upper_us=bound, p99_upper_us=bound)

    summary = dict(schema="kn.analysis_waits.v1", for_due="0", for_notice="1", for_end="1", timeouts="0",
                   notices="1", stops="1", expired_at_entry="0", blocked_us=us(2, 30), return_lag_us=us(2))
    interrupted = dict(summary, schema="kn.analysis_waits.v2", for_due="1", for_notice="0",
                       notices="0", writer_interrupts="1")
    M["wait_totals"](oracle.check, interrupted, 1, 2, 1)
    for fields in (dict(schema="kn.analysis_waits.v1"), dict(for_due="0", for_notice="1"),
                   dict(writer_interrupts=True), dict(writer_interrupts="0", notices="1")):
        reject(oracle, lambda: M["wait_totals"](oracle.check, dict(interrupted, **fields), 1, 2, 1),
               "writer interrupts require both a pending due wait and a writer")
    reject(oracle, lambda: M["wait_totals"](oracle.check, interrupted, 1, 2), "no page publisher")
    separate = dict(summary, schema="kn.analysis_waits.v3", writer_interrupts="0",
                    end_wait_us=us(1, 25), end_relock_us=us(1, 5))
    M["wait_totals"](oracle.check, separate, 1, 1)
    filled = dict(separate, schema="kn.analysis_waits.v4", fill_wakes="1", notices="0")
    M["wait_totals"](oracle.check, filled, 1, 0, fills=1)
    reject(oracle, lambda: M["wait_totals"](oracle.check, filled, 1, 0), "no fill available")
    for bad in (dict(schema="kn.analysis_waits.v3"), dict(fill_wakes=True), dict(for_notice="0", for_due="1")):
        reject(oracle, lambda: M["wait_totals"](oracle.check, dict(filled, **bad), 1, 0, fills=1),
               "bad fill wake ledger")
    for bad in (dict(end_wait_us=us(0)), dict(end_relock_us=us(2, 5)), dict(end_wait_us=us(1, 26)),
                dict(schema="kn.analysis_waits.v2"), dict(end_relock_us=us(1, 31)),
                dict(stops="0", notices="2", for_end="0", for_notice="2")):
        reject(oracle, lambda: M["wait_totals"](oracle.check, dict(separate, **bad), 1, 2),
               "invalid end wait parts")
    skipped = dict(separate, stops="0", expired_at_entry="1", blocked_us=us(1, 30),
                   end_wait_us=us(0), end_relock_us=us(0))
    M["wait_totals"](oracle.check, skipped, 0, 1)
    final = dict(state, blocking_waits=summary)
    M["idle"](oracle.check, final)
    for key, value in (("schema", "bad"), ("for_due", "1"), ("for_end", True), ("timeouts", "1"),
                       ("stops", "0"), ("blocked_us", us(1)), ("return_lag_us", us(0)),
                       ("blocked_us", dict(us(2, 30), p95_upper_us="15"))):
        reject(oracle, lambda: M["idle"](oracle.check, dict(state, blocking_waits=dict(summary, **{key: value}))),
               "invalid wait summary " + key)
    reject(oracle, lambda: M["idle"](oracle.check, dict(live, blocking_waits=summary), active=True),
           "stop return requires a matching interruption")
    writer = dict(final, metadata_signals="0", content_signals="0",
                  page_pressure=dict(signals="1", claims="1", replaced="0", page_only_turns="1"))
    cursor = dict(wait_depth="384", resume_depth="381", wait_pops="0", wait_crossings="0",
                  resume_pops="3", resume_crossings="1", relief_pop="1", relief_us="21", resumed_us="25")
    fixture = dict(idle=writer, consumer_wait=cursor, first_wait_us="20", push_us="27")
    M["writer_idle"](oracle.check, fixture)
    for k, bad in (("resume_depth", "384"), ("relief_pop", "3"), ("relief_us", "26"), ("wait_pops", "1")):
        reject(oracle, lambda: M["writer_idle"](oracle.check, dict(fixture, consumer_wait=dict(cursor, **{k: bad}))),
               "invalid pressure episode " + k)
    reject(oracle, lambda: M["idle"](oracle.check, writer), "unattributed writer claim")


def native(oracle, paths):
    raw = [p.read_bytes() for p in paths]
    result = M["analyze"](raw)
    cli = subprocess.run([sys.executable, "-I", "-B", str(SCRIPT), "--input", *map(str, paths)],
                         capture_output=True, timeout=90, check=True)
    oracle.check(result == json.loads(cli.stdout) and result["pairs"] == len(paths), "same reports through CLI")
    data = json.loads(raw[0].decode("utf-8-sig"))
    reject(oracle, lambda: M["analyze"]([raw[0], json.dumps(data, indent=2).encode()]), "duplicate observation")
    original = deepcopy(data)
    if "fill_idle" in data:
        trial = data["fill_idle"]
        row = trial["idle"]
        for record, key, bad in ((data, "schema", "kn.analysis_idle_test.v2"), (trial, "before", "256"),
                                 (trial, "refilled", "255"), (trial, "removed", "0"), (trial, "after", "256"),
                                 (row, "fill_turns", "0"), (row, "fill_windows", "2"), (row, "backlog_turns", "1"),
                                 (row, "schema", "kn.analysis_idle.v2"), (row["blocking_waits"], "fill_wakes", "0"),
                                 (row["blocking_waits"], "schema", "kn.analysis_waits.v3")):
            old, record[key] = record[key], bad
            reject(oracle, lambda: M["verify"](data), key)
            record[key] = old
        del data["fill_idle"]
        reject(oracle, lambda: M["verify"](data), "missing fill control")
        data["fill_idle"] = trial
    if "backlog_idle" in data:
        trial = data["backlog_idle"]
        row = trial["idle"]
        for record, key, bad in ((data, "schema", "kn.analysis_idle_test.v1"), (trial, "before", "255"),
                                 (trial, "removed", "0"), (trial, "after", "256"), (row, "claims", "1"),
                                 (row, "backlog_turns", "0"), (row, "backlog_windows", "2"),
                                 (row, "metadata_signals", "1"), (row["blocking_waits"], "stops", "0"),
                                 (data["reset"], "schema", "kn.analysis_idle.v1")):
            old, record[key] = record[key], bad
            reject(oracle, lambda: M["verify"](data), key)
            record[key] = old
        del data["backlog_idle"]
        reject(oracle, lambda: M["verify"](data), "missing backlog control")
        data["backlog_idle"] = trial
    if "entry_backlog_idle" in data:
        entries = data["entry_backlog_idle"]
        expected = [(str(initial), str(depth)) for initial in (0, 1) for depth in (255, 256, 257)]
        oracle.check([(e["ordinary_pops"], e["before"]) for e in entries] == expected, "both ordinary histories")
        for trial in entries:
            state = trial["idle"]
            active = int(trial["before"]) >= 256
            oracle.check(int(trial["after"]) + int(trial["removed"]) == int(trial["before"]) and
                         int(state["turns"]) == int(active) and bool(int(trial["removed"])) == active,
                         "entry determines service before the waiter registers")
        for record, key, bad in ((data, "schema", "kn.analysis_idle_test.v3"),
                                 (data, "entry_backlog_idle", entries[:-1]),
                                 (data, "entry_backlog_idle", entries[3:] + entries[:3]),
                                 (entries[0], "after", "254"), (entries[1], "before", "255"),
                                 (entries[2], "removed", "0"), (entries[3], "ordinary_pops", "0"),
                                 (entries[4]["idle"], "backlog_policy", "budget"),
                                 (entries[4]["idle"], "schema", "kn.analysis_idle.v3"),
                                 (entries[4]["idle"]["blocking_waits"], "for_notice", "1"),
                                 (entries[5]["idle"], "backlog_turns", "0")):
            old, record[key] = record[key], bad
            reject(oracle, lambda: M["verify"](data), key)
            record[key] = old
        del data["entry_backlog_idle"]
        reject(oracle, lambda: M["verify"](data), "missing entry controls")
        data["entry_backlog_idle"] = entries
    control, notified = data["trials"]
    for row, key, bad in ((data, "driver_loaded", True), (data, "owned_pages_only", False),
                          (data["worker"], "turns", "2"), (data["stopped"], "interrupted", "0"),
                          (data["pipeline"], "metadata_signals", "0"), (data["reset"], "content_signals", "1"),
                          (data["metadata"], "stale_completions", "0"), (control, "notify", True),
                          (control, "ordinary", False), (control, "return_ms", control["begin_ms"]),
                          (notified, "due_ms", "0"), (notified, "first_read_us", "0"),
                          (notified, "allowance_ms", "26"), (notified, "deadline_ms", str(2**64 - 1)),
                          (notified, "taken_us", "0"), (notified["scheduler"], "deadline_limited_turns", "2"),
                          (notified["scheduler"]["stages"][8], "last_dispatch_ms", "0")):
        old, row[key] = row[key], bad
        reject(oracle, lambda: M["verify"](data), key)
        row[key] = old
    oracle.check(data == original and M["verify"](data) == M["verify"](original), "positive replay after mutations")
    oracle.check(result["timer"]["ordinary_turns"] == len(paths) and
                 result["timer"]["from_wait_us"]["sum_us"] == sum(
                     int(t["first_read_us"]) - int(t["start_us"]) for t in
                     (json.loads(item.decode("utf-8-sig"))["trials"][0] for item in raw)),
                 "timer population and first-read endpoints")
    return result["checks"]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, nargs="+")
    args = parser.parse_args()
    oracle = Oracle()
    controls(oracle)
    count = native(oracle, args.input) if args.input else 0
    print(f"analysis idle controls={oracle.checks} replay_checks={count}")


if __name__ == "__main__":
    main()
