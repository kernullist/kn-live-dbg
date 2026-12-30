"""Independent checks of CID progress, collector results and publication."""
import argparse
import copy
import json
import runpy
import subprocess
from pathlib import Path

API = runpy.run_path(str(Path(__file__).with_name("process_cid_coverage.py")))
SETUP, DURING = API["SETUP"], API["DURING"]
check, same, reads, verify = (API[name] for name in ("check", "same", "reads", "verify"))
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
    *(("ready", attempts, reason)
      for reason in ("call_limit", "byte_limit", "cancelled", "deadline", "source_changed", "receipt_limit")
      for attempts in (("entry_check_unavailable",), ("snapshot_changed", "process_identity"))),
]


def distinct(items):
    value = dict(items)
    if len(value) != len(items):
        raise ValueError("duplicate key")
    return value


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


def coverage(records):
    ledger = API["CidCoverage"]()
    ledger.add(None, None, dict(stopped="deadline", groups=[{}, {}, dict(calls=0)]), 0)

    def group(i, length, accepted):
        return dict(id=i, kind="cid", count=1, invoked=True, accepted=accepted, source_epoch="5",
                    transport_win32=0, transport_succeeded=True, backend_copy_attempted=True,
                    operation_deadline_exceeded=False, cancellation_observed=False, validation_reason="",
                    state="complete" if accepted else "read_failed", rejection="" if accepted else "not_exact",
                    transferred_bytes=length if accepted else 0, status=0 if accepted else 1)

    def supplement(items, charged):
        return dict(connection_epoch="5", outcomes=items, accepted=sum(x["accepted"] for x in items),
                    invoked=sum(x["invoked"] for x in items), recorded=len(items), refused=0,
                    charged_calls=sum(x["invoked"] for x in items), charged_bytes=charged,
                    call_limit=131071, byte_limit=16 << 20, lookups=0, undescribed=0, stopped="")

    for i, case in enumerate(CASES):
        row = dict(records[2 * i]["collectors"][0], id=4, calls=None)
        extra = None
        if "cid_attempts" in row:
            requests, charged, failures = reads(row["cid_attempts"]["total_reads"])
            if requests:
                # Match the aggregate counts, independently of actual transport.
                items = [group(j + 1, charged // requests, j >= failures) for j in range(requests)]
                extra = supplement(items, charged)
        ledger.add(dict(collectors=[{}, {}, {}, row]), extra,
                   dict(stopped=case[2], groups=[{}, {}, dict(calls=0)]), int(not case[2]))

    denied = dict(group(1, 1, False), invoked=False, state="skipped", rejection="cancelled",
                  source_epoch="0", cancellation_observed=True, transferred_bytes=None,
                  transport_win32=None, transport_succeeded=None, backend_copy_attempted=None,
                  side_effects_possible=False)
    extra = supplement([denied], 0)
    extra.update(stopped="cancelled")
    row = copy.deepcopy(records[12]["collectors"][0])
    row.update(id=4, calls=None, stopped="cancelled")
    for key in ("setup_reads", "total_reads"):
        row["cid_attempts"][key].update(requests=1, requested_bytes=1, failed=1)
    ledger.add(dict(collectors=[{}, {}, {}, row]), extra, dict(stopped="cancelled"), 0)
    batches = dict(batch_rows=16, incomplete_sources=dict(cid_table=14),
                   collectors=dict(cid=dict(observed=23, published=8, withheld=15)))
    result = ledger.finish(batches, dict(operations=33, matched=True))
    same([result[k] for k in ("no_inventory", "not_called", "complete", "partial", "failed", "stopped",
                              "uncharged_requests", "recovered", "matched", "passed")],
         [1, 1, 2, 3, 11, 15, 1, 1, True, False], "CID across all process attempts")
    same(result["known_transports"], result["requests"] - 1, "summary transports")
    same([result[k] for k in ("recorded_not_invoked", "refused_without_record", "uncharged_bytes")],
         [1, 0, 1], "single cancelled receipt")
    print("Simulated CID coverage passed across 33 operations and 16 batches")

    # Model one invoked failure, one local denial, then two refusals.
    # Groups are serialized in outcome order, independent of admission IDs.
    for limit, calls, width, slack in (("call_limit", 131071, 8, 0), ("byte_limit", 4096, 4096, 0),
                                       ("byte_limit", 4096, 4096, 4095)):
        terminal = dict(denied, id=3, cancellation_observed=False, state="budget_deferred", rejection=limit)
        ok = dict(group(1, width, True), count=calls - 1)
        failed = group(2, width, False)
        charged = calls * width - slack
        extra = supplement([terminal, ok, failed], charged)
        extra.update(recorded=calls + 1, refused=2, invoked=calls, charged_calls=calls,
                     accepted=calls - 1, stopped=limit)
        total = [calls + 3, charged + slack + 3, 4]

        def validate(evidence, costs, scan_stop=""):
            return API["verify_supplement"](evidence, {"stopped": limit}, costs, scan_stop)

        same(validate(extra, total), (True, calls), "terminal admission")
        case = copy.deepcopy(row)
        case["stopped"] = limit
        for k in ("setup_reads", "total_reads"):
            case["cid_attempts"][k].update(requests=total[0], requested_bytes=total[1], failed=4)
        single = API["CidCoverage"]()
        single.add(dict(collectors=[{}, {}, {}, case]), extra, dict(stopped=""), 0)
        r = single.finish(dict(batch_rows=0, incomplete_sources=dict(cid_table=0),
                               collectors=dict(cid=dict(observed=0, published=0, withheld=0))),
                          dict(operations=1, matched=True))
        same([r[k] for k in ("recorded_not_invoked", "refused_without_record", "uncharged_bytes",
                             "invoked_failures", "failed_requests", "matched", "passed")],
             [1, 2, slack + 3, 1, 4, True, False], "terminal and later refusals")
        fewer = copy.deepcopy(extra)
        for key in ("invoked", "recorded", "charged_calls", "accepted"):
            fewer[key] -= 1
        fewer["outcomes"][1]["count"] -= 1
        fewer["charged_bytes"] -= width
        reduced = [total[0] - 1, total[1] - width, 4]
        same(validate(fewer, reduced, limit), (True, calls - 1), "scan limit before local limit")
        older = copy.deepcopy(extra)
        older["outcomes"][0]["id"], older["outcomes"][1]["id"] = 1, 3
        repeated = copy.deepcopy(extra)
        repeated["outcomes"][0]["count"] = 2
        repeated.update(recorded=calls + 2, refused=1)
        skipped = copy.deepcopy(extra)
        skipped["outcomes"][0]["state"] = "skipped"
        cancelled = copy.deepcopy(extra)
        cancelled["outcomes"][0]["cancellation_observed"] = True
        expired = copy.deepcopy(extra)
        expired["outcomes"][0]["operation_deadline_exceeded"] = True
        for value, counts in ((fewer, reduced), (older, total), (repeated, total), (skipped, total),
                              (cancelled, total), (expired, total),
                              (extra, [total[0], charged + slack, 4]),
                              (extra, [total[0], charged + 3 * 2**32, 4])):
            try:
                validate(value, counts)
            except ValueError:
                continue
            raise AssertionError("accepted inconsistent admission")
    print("Simulated supplementary limits passed, 24 inconsistent outcomes rejected")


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
    coverage(records)
    print(f"CID collector controls passed: {len(CASES)} pairs, unknown enums, {rejected} rejected changes")


if __name__ == "__main__":
    main()
