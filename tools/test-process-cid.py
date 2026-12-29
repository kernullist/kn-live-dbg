"""Independent checks of CID progress, collector results and publication."""
import argparse
import copy
import json
import subprocess
from pathlib import Path

SETUP = ("directory_layout", "table_layout", "process_layout", "type_layout", "entry_geometry", "type_metadata")
BEFORE = ("anchor_unavailable", "snapshot_unavailable", "snapshot_check_unavailable", "snapshot_changed", "no_slots")
DURING = ("slot_overflow", "pointer_decode", "object_type", "process_identity", "thread_identity",
          "entry_check_unavailable", "entry_changed")
AFTER = ("final_check_unavailable", "final_changed", "membership_incomplete", "complete")
CASES = [
    (None, (), "deadline"),
    *((name, (), "") for name in SETUP),
    ("ready", ("anchor_unavailable",), ""),
    ("ready", ("snapshot_unavailable", "snapshot_check_unavailable", "snapshot_changed"), ""),
    ("ready", ("no_slots", "slot_overflow", "pointer_decode"), ""),
    ("ready", ("object_type", "process_identity", "thread_identity"), ""),
    ("ready", ("entry_check_unavailable", "entry_changed", "membership_incomplete"), ""),
    ("ready", ("final_check_unavailable", "final_changed", "complete"), ""),
    ("ready", ("final_changed", "final_changed", "final_check_unavailable"), ""),
    ("ready", ("entry_changed", "anchor_unavailable"), ""),
    ("ready", ("thread_identity", "final_changed", "no_slots"), ""),
    ("ready", ("complete",), "source_changed"),
    ("ready", ("entry_check_unavailable",), "call_limit"),
    ("ready", ("complete",), ""),
]


def distinct(items):
    value = dict(items)
    if len(value) != len(items):
        raise ValueError("duplicate key")
    return value


def check(condition, label):
    if not condition:
        raise ValueError(label)


def same(actual, expected, label):
    check(json.dumps(actual, sort_keys=True, allow_nan=False) ==
          json.dumps(expected, sort_keys=True, allow_nan=False), label)


def number(value):
    check(type(value) is int and 0 <= value < 2**64, "unsigned count")
    return value


def reads(values):
    keys = ("requests", "requested_bytes", "failed")
    check(set(values) == set(keys), "reader fields")
    result = [number(values[k]) for k in keys]
    check(result[2] <= result[0] and (result[0] or not result[1]), "reader failures")
    return result


def verify(row):
    same([row["source"], row["scope"], row["phase"], row["call_count"], row["last_call"], row["close"]],
         ["cid", "collector_only", "discovery", 0, None, None], "collector boundary")
    check(int(row["start_ms"]) <= int(row["end_ms"]), "interval")
    stopped = row["stopped"]
    check(type(stopped) is str, "stop reason")
    completed = False
    observed = 0
    succeeded = None
    reason = ""
    if "cid_attempts" not in row:
        check(bool(stopped), "missing CID observation")
    else:
        obs = row["cid_attempts"]
        check(set(obs) == {"schema", "scope", "maximum_attempts", "setup", "setup_reads", "attempts", "total_reads"},
              "CID fields")
        same([obs["schema"], obs["scope"], obs["maximum_attempts"]],
             ["kn.process_cid_attempts.v1", "collector_reader", 3], "scope")
        attempts = obs["attempts"]
        check(type(attempts) is list and len(attempts) <= 3, "attempt bound")
        check(obs["setup"] in SETUP + ("ready",) and bool(attempts) == (obs["setup"] == "ready"), "setup")
        totals = reads(obs["setup_reads"])
        for index, attempt in enumerate(attempts, 1):
            check(set(attempt) == {"sequence", "outcome", "reads", "classification"}, "attempt fields")
            same(attempt["sequence"], index, "attempt order")
            totals = [a + b for a, b in zip(totals, reads(attempt["reads"]))]
            outcome = attempt["outcome"]
            check(outcome in BEFORE + DURING + AFTER, "outcome")
            if outcome in ("complete", "anchor_unavailable"):
                check(index == len(attempts), "terminal outcome")
            counts = attempt["classification"]
            observed = 0
            if outcome in BEFORE:
                check(counts is None, "classification not started")
                continue
            check(type(counts) is dict and set(counts) ==
                  {"nonempty_visited", "processes", "threads", "unclassified", "system_seen"}, "classification")
            process, thread, other = (number(counts[k]) for k in ("processes", "threads", "unclassified"))
            system = counts["system_seen"]
            check(type(system) is bool and process >= int(system), "system")
            check(process + thread + other == number(counts["nonempty_visited"]), "entry conservation")
            check(other == int(outcome in DURING), "first unclassified entry")
            observed = process - int(system)
            completed = outcome == "complete"
            if completed or outcome == "membership_incomplete":
                check(completed == bool(system and thread), "membership")
        same(reads(obs["total_reads"]), totals, "reader totals")
        succeeded = completed or bool(observed)
        reason = "" if completed else ("partial" if succeeded else "collector_failed")
    same([row[k] for k in ("collector_succeeded", "collector_complete", "complete", "observed", "published", "reason")],
         [succeeded, None if succeeded is None else completed, completed and not stopped,
          observed, 0 if stopped else observed, reason], "publication")


def fixture(row, case):
    setup, outcomes, stopped = case
    verify(row)
    same(row["stopped"], stopped, "stop")
    if setup is None:
        check("cid_attempts" not in row, "collector did not run")
        return
    obs = row["cid_attempts"]
    same(obs["setup"], setup, "setup result")
    calls = 2 if setup in ("type_metadata", "ready") else 0
    same(reads(obs["setup_reads"]), [calls, 6 * calls, int(setup == "type_metadata")], "setup cost")
    same([a["outcome"] for a in obs["attempts"]], list(outcomes), "retry history")
    for i, a in enumerate(obs["attempts"], 1):
        outcome = a["outcome"]
        same(reads(a["reads"]), [1, 4 * (calls + i), int(outcome.endswith("_unavailable") and
                                                        outcome != "anchor_unavailable")], "read forwarding")
        c = a["classification"]
        if c is not None:
            expected = [5, 2, 2, 1, True] if outcome in DURING else [6, 3, 3, 0, True]
            if outcome == "membership_incomplete":
                expected = [0, 0, 0, 0, False]
            same([c[k] for k in ("nonempty_visited", "processes", "threads", "unclassified", "system_seen")],
                 expected, "measured counts")


def mutations(row, case):
    def leaves(value, path=()):
        if isinstance(value, dict):
            for key, item in value.items():
                yield from leaves(item, path + (key,))
        elif isinstance(value, list):
            for i, item in enumerate(value):
                yield from leaves(item, path + (i,))
        else:
            yield path

    count = 0
    paths = list(leaves(row.get("cid_attempts", {}), ("cid_attempts",)))
    paths.extend((key,) for key in ("complete", "observed", "published", "stopped",
                                    "collector_succeeded", "collector_complete", "reason"))
    for path in paths:
        for remove in (True, False):
            changed = copy.deepcopy(row)
            obj = changed
            for key in path[:-1]:
                obj = obj[key]
            if remove:
                del obj[path[-1]]
            else:
                old = obj[path[-1]]
                if type(old) is bool:
                    obj[path[-1]] = int(old)
                elif type(old) is int:
                    obj[path[-1]] = old + 1
                else:
                    obj[path[-1]] = False if old is None else None
            try:
                fixture(changed, case)
            except (ValueError, KeyError, TypeError):
                count += 1
            else:
                raise AssertionError(path)
    return count


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--exe", type=Path, required=True)
    exe = parser.parse_args().exe.resolve()
    output = subprocess.run([exe, "--cid-json"], capture_output=True, check=True, timeout=60).stdout
    records = [json.loads(line, object_pairs_hook=distinct) for line in output.splitlines()]
    check(len(records) == 2 * (len(CASES) + 1), "case count")
    rejected = 0
    for i, (summary, detail) in enumerate(zip(records[::2], records[1::2])):
        check(summary["schema"] == "kn.process_inventory_reads.v1" and len(summary["collectors"]) == 1, "schema")
        row, = summary["collectors"]
        same(row["calls"], None, "summary")
        row["calls"] = []
        same(summary, detail, "detail")
        if i == len(CASES):
            # Deliberately invalid enum values must serialize safely and fail validation.
            obs = row["cid_attempts"]
            same([obs["setup"], obs["attempts"][0]["outcome"]], ["unknown", "unknown"], "unknown enums")
            try:
                verify(row)
            except ValueError:
                continue
            raise AssertionError("accepted unknown enums")
        fixture(row, CASES[i])
        rejected += mutations(row, CASES[i])
    print(f"CID collector controls passed: {len(CASES)} pairs, unknown enums, {rejected} rejected changes")


if __name__ == "__main__":
    main()
