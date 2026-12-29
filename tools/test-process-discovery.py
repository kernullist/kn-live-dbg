"""Check discovery counts independently of the scheduler and the device."""
import argparse
import json
import subprocess
from pathlib import Path

BITS = ("kernel", "spi", "toolhelp", "cid_table", "handle_owner", "resolved_hint")
TOTALS = ("kernel_list", "spi", "toolhelp", "cid_table", "handle_owners", "resolved_hint")
SCHEMA = "kn.process_discovery.v1"


def distinct(items):
    obj = dict(items)
    if len(obj) != len(items):
        raise ValueError("duplicate discovery key")
    return obj


def require(value, name):
    if not value:
        raise ValueError(name)


def exact(actual, expected, name):
    # JSON booleans and numbers compare equal in Python.
    require(json.dumps(actual, sort_keys=True, allow_nan=False) ==
            json.dumps(expected, sort_keys=True, allow_nan=False), name)


def nominated(mask):
    kernel = bool(mask & 1)
    api = bool(mask & 6)
    return (kernel != api) or (not kernel and bool(mask & 56))


def verify(report):
    skipped = report["not_started"]
    exact(skipped["discovery"], {"schema": SCHEMA, "measured": False}, "unmeasured")
    require(skipped["inventory_complete"] is False and skipped["coverage_complete"] is False, "skipped")
    runs = report["runs"]
    require(len(runs) == 5, "run count")
    for index, run in enumerate(runs):
        # The first run has one ordinary PID per non-empty membership set.
        eligible = (range(1, 64), [32], [8, 40], [], [32])[index]
        reserved = [6, 23] if index == 0 else []
        inputs = ((36, 2, 33, 1, 0), (3, 0, 2, 1, 0), (5, 1, 1, 0, 3),
                  (0, 0, 0, 0, 0), (2, 0, 1, 0, 1))[index]
        names = ("offered", "filtered", "accepted", "unresolved", "unvisited")
        counts = dict(zip(names, inputs))
        exact(run["calls"], counts["accepted"] + counts["unresolved"], "lookup calls")
        if index == 0:
            notifications = run["notifications"]
            exact([notifications["received"], notifications["resolved"]["count"],
                   notifications["unresolved"]["count"], notifications["pending"]["count"]],
                  [2, 1, 1, 0], "notification consumption")
        batch = run["batch"]
        require(batch["source_count_scope"] == "batch", "batch scope")
        complete = index in (0, 3)
        require(batch["inventory_complete"] is complete and
                batch["coverage_complete"] is (index == 3), "inventory status")
        masks = list(eligible) + reserved
        candidates = [mask for mask in eligible if nominated(mask)]
        totals = [sum(bool(mask & (1 << bit)) for mask in masks) for bit in range(6)]
        exact([batch[key] for key in TOTALS], totals, "source totals")
        expected = {
            "schema": SCHEMA, "measured": True, "unit": "unique_pid",
            "complete": {"kernel": True, "spi": True, "toolhelp": True,
                         "cid_table": index in (0, 3, 4), "handle_owners": True},
            "hint_inputs": counts, "observed": len(masks), "reserved": len(reserved),
            "candidates": len(candidates), "cid_table": totals[3], "resolved_hint": totals[5],
            "cid_and_hint": sum((mask & 40) == 40 for mask in masks),
            "bits": list(BITS), "eligible_by_mask": [eligible.count(n) for n in range(64)],
            "reserved_by_mask": [reserved.count(n) for n in range(64)],
        }
        exact(batch["discovery"], expected, "discovery")
        for key in ("candidates", "deferred"):
            exact(batch["scheduling"][key], len(candidates), key)
        exact(batch["unverified"], len(candidates), "unverified")
        require(len(candidates) == len(batch["records"]) == len(run["events"]), "one event per candidate")
        for mask, row, event in zip(candidates, batch["records"], run["events"]):
            pid = 100 + mask
            bits = [bool(mask & (1 << bit)) for bit in range(6)]
            exact(row["pid"], pid, "candidate order")
            exact([row[key] for key in BITS], bits, "record source")
            require(row["reason"] == "qualification_budget" and row["suspicious"] is False and
                    row["qualification"]["lookup_only"] is False, "discovery cannot qualify")
            obj = 0x20000 + pid if bits[0] else 0x10000 + pid if bits[5] else 0
            exact(row["discovery_eprocess"], hex(obj), "discovery object priority")
            require("discovery" not in event and event["source_count_scope"] == "record" and
                    event["scheduling"]["scope"] == "parent_batch", "event scope")
            exact([event[key] for key in TOTALS], list(map(int, bits)), "event totals")
            exact(event["records"], [row], "event row")


def corruptions(report):
    # Mutate in place and restore before the next control.
    rejected = 0

    def reject(obj, key, bad):
        old = obj[key]
        obj[key] = bad
        try:
            verify(report)
        except ValueError:
            return 1
        finally:
            obj[key] = old
        raise ValueError(f"accepted corruption: {key}")

    for run in report["runs"]:
        batch = run["batch"]
        discovery = batch["discovery"]
        for values in (discovery, discovery["complete"], discovery["hint_inputs"]):
            for key, value in values.items():
                if type(value) in (bool, int, str):
                    if type(value) is bool:
                        bad = int(value)
                    elif type(value) is int:
                        bad = bool(value) if value < 2 else value + 1
                    else:
                        bad = value + "_changed"
                    rejected += reject(values, key, bad)
        for key in ("eligible_by_mask", "reserved_by_mask"):
            for index, value in enumerate(discovery[key]):
                rejected += reject(discovery[key], index, value + 1)
        for key in TOTALS:
            rejected += reject(batch, key, batch[key] + 1)
        for row, event in zip(batch["records"], run["events"]):
            for key in ("cid_table", "resolved_hint"):
                rejected += reject(row, key, not row[key])
                rejected += reject(event, key, int(not event[key]))
    verify(report)
    return rejected


def check_owners(item, index):
    large, absent = index == 4, index == 14
    succeeded = index in (0, 1, 2, 3, 4, 13, 15, 16)
    complete = index in (0, 1, 4)
    interrupted = 9 <= index <= 14
    normal = [0, 4, 44, 99, 100, 2**32 - 1]
    owners = normal if index in (0, 2, 16) else list(range(100, 1125)) if large else []
    if index == 15:
        owners = normal[:-1]
    exact(item["pids"], owners, "projected IDs")
    exact([item[k] for k in ("complete", "warn", "cid_called", "cid_result", "ordinary_rows", "supplement_rows")],
          [complete, not complete, not interrupted, not interrupted, 0, 0], "collector outcomes")
    inventory, budget = item["inventory"], item["budget"]
    require(inventory["operation_id"] == budget["operation_id"] == item["detail"]["operation_id"], "scan")
    row, cid = inventory["collectors"]
    detail = item["detail"]["collectors"][0]
    require(cid["source"] == "cid" and cid["complete"] is (not interrupted), "CID marker")
    exact([row["id"], cid["id"]], [1, 2], "collector order")
    require(row["source"] == "handle_owners" and row["phase"] == "discovery", "handle scope")
    require(row["complete"] is complete and row["close"] is None, "coverage")
    stopped = {9: "cancelled", 10: "deadline", 11: "source_changed", 12: "parse_limit",
               13: "source_changed", 14: "cancelled"}.get(index, "")
    require(row["stopped"] == stopped, "stop")
    observed = {12: 513, 13: 6}.get(index, len(owners))
    exact([row["observed"], row["published"]], [observed, len(owners)], "published count")
    partial = index in (2, 3, 15, 16)
    exact([row["collector_succeeded"], row["collector_complete"]],
          [None, None] if absent else [succeeded, succeeded and not partial], "collector status")
    reason = "partial" if partial else "" if succeeded or absent else "collector_failed"
    require(row["reason"] == reason, "source reason")
    records = {1: 0, 2: 12, 3: 3, 4: 131089, 11: 513, 12: 513, 15: 8}.get(index, 9)
    extra = {15: 40, 16: 1}.get(index, 0)
    parsed = True if succeeded or index in (11, 12) else False if index == 8 else None
    if absent:
        require("owner_projection" not in row and "snapshot_parsed" not in row and
                row["scope"] == "collector_only" and row["calls"] is None, "unmeasured owner data")
    else:
        exact(row, detail, "preserve native calls in summary")
        require(row["scope"] == "handle_snapshot" and row["snapshot_parsed"] is parsed, "snapshot status")
        exact(row["snapshot_entries"], records if parsed else None, "snapshot size")
        require(row["snapshot_reason"] == {5: "module_unavailable", 6: "query_unavailable",
                7: "query_failed", 8: "invalid_snapshot"}.get(index, ""), "snapshot reason")
        finished = bool(parsed) and index != 11
        invalid = 3 if index in (2, 3) else 0
        expected = {"source": "snapshot_pid", "finished": finished, "out_of_range": invalid,
                    "trailing_bytes": extra if parsed else None,
                    "examined": 256 if index == 11 else records if finished else 0,
                    "duplicates": records - invalid - observed if finished else None}
        exact(row["owner_projection"], expected, "owner totals")

    calls = detail["calls"]
    expected_steps = [] if absent else ["module"]
    if not absent and index != 5:
        expected_steps.append("procedure")
        if index != 6:
            expected_steps += ["query"] * (2 if large else 1)
    exact([c["step"] for c in calls], expected_steps, "ordered source calls")
    exact(row["call_count"], len(calls), "calls")
    exact(row["last_call"], calls[-1] if calls else None, "last call")
    charged = 0
    needed = 16 + 40 * records + extra
    for i, call in enumerate(calls):
        if i < 2:
            code = 126 if (i, index) == (0, 5) else 127 if (i, index) == (1, 6) else None
            domain, capacity, reported = "win32", None, None
        else:
            code = 0xc0000022 if index == 7 else 0xc0000004 if large and i == 2 else 0
            domain, capacity, reported = "ntstatus", (1 << 20) if i == 2 else needed + 65536, 0 if index == 7 else needed
            charged += capacity
        exact([call[k] for k in ("succeeded", "status_domain", "status", "capacity_bytes", "reported_bytes")],
              [not code, domain, code, capacity, reported], "original status and cost")
    exact([budget["total_calls"], budget["charged_bytes"]], [len(calls), charged], "total cost")
    require(budget["stopped"] == (stopped if index in (9, 10, 12) else ""), "budget reason")
    for group in budget["groups"]:
        exact([group["calls"], group["bytes"]], [len(calls), charged] if group["kind"] == "handles"
              else [0, 0], "only snapshot work")


def owner_cases(exe):
    raw = subprocess.check_output([str(exe.resolve()), "--owners-json"], timeout=45)
    items = json.loads(raw, object_pairs_hook=distinct)
    require(len(items) == 17, "owner case count")
    rejected = 0
    for index, item in enumerate(items):
        check_owners(item, index)
        row = item["inventory"]["collectors"][0]
        for obj in (row, row.get("owner_projection", {}), *item["detail"]["collectors"][0]["calls"]):
            for key, value in obj.items():
                if type(value) not in (bool, int, str, type(None)):
                    continue
                if key in ("start_ms", "end_ms"):
                    continue
                obj[key] = "altered" if value is None else None
                try:
                    check_owners(item, index)
                except ValueError:
                    rejected += 1
                else:
                    raise ValueError(f"accepted owner mutation {index} {key}")
                finally:
                    obj[key] = value
        check_owners(item, index)
    print(f"handle owner snapshots passed: {len(items)} cases, {rejected} corruptions rejected")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--exe", type=Path, required=True)
    args = parser.parse_args()
    raw = subprocess.check_output([str(args.exe.resolve()), "--discovery-json"], timeout=45)
    report = json.loads(raw, object_pairs_hook=distinct)
    owner_cases(args.exe)
    verify(report)
    print(f"process discovery passed: five batches and one skipped, {corruptions(report)} corruptions rejected")


if __name__ == "__main__":
    main()
