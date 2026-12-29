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


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--exe", type=Path, required=True)
    args = parser.parse_args()
    raw = subprocess.check_output([str(args.exe.resolve()), "--discovery-json"], timeout=45)
    report = json.loads(raw, object_pairs_hook=distinct)
    verify(report)
    print(f"process discovery passed: five batches and one skipped, {corruptions(report)} corruptions rejected")


if __name__ == "__main__":
    main()
