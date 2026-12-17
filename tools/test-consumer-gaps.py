"""Reconstruct consumer gaps independently and test optional native recordings."""
import argparse
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import random
import runpy
import subprocess
import sys

SCRIPT = Path(__file__).with_name("analyze-consumer-gaps.py")
M = runpy.run_path(str(SCRIPT))
Oracle = M["CHECK"]["Oracle"]
POST, GAPS = M["POST"], M["GAPS"]
dist = M["distribution"]


def reject(oracle, func, label):
    try:
        func()
    except (AssertionError, IndexError, ValueError, TypeError, KeyError):
        oracle.check(True, label)
    else:
        raise AssertionError(f"accepted {label}")


def sample():
    # Four calls. Due, early, exactly due and final before the next deadline.
    batches = []
    for i, (entry, start, check, due) in enumerate(((0, 0, 100, 0), (12, 14, 5099, 5100),
                                                  (21, 21, 5100, 5100), (33, 33, 5101, 10100))):
        keys = POST[:1] if i == 1 else POST
        ends = {k: str(start + 5 + j) for j, k in enumerate(keys)}
        tail = dict(consumer_entry_us=str(entry), status_checked_ms=str(check),
                    status_due_ms=str(due), post_drain_ends_us=ends)
        batches.append(dict(drain_tail=tail, drain_start_us=str(start), drain_end_us=str(start + 5),
                            final=i == 3, shutdown=i == 3, removals=[]))

    def summary(rows):
        values = {}
        for key, column in zip(GAPS, zip(*rows)):
            actual = [v for v in column if v is not None]
            values[key] = dict(samples=str(len(actual)), elapsed_us=str(sum(actual)),
                               max_us=str(max(actual)) if actual else None)
        return dict(consumer_gaps=dict(schema="kn.consumer_gaps.v1", invalid_gaps="0", gap_stages=values))

    normal = summary([[0, 1, 1, 1, 1, 1, 1, 1, 2], [0, None, None, None, None, None, None, 2, 0]])
    shutdown = summary([[0, 1, 1, 1, 1, 1, 1, 1, 0]])
    events = [dict(event_sequence=str(i + 1), interval_end_ms=str(t)) for i, t in enumerate((100, 5100, 5101))]
    return dict(drain_batches=batches, drain_summary=dict(normal=normal, shutdown=shutdown),
                pipeline_status_events=events)


def controls(oracle):
    # A partial first record, a gap, a clipped second record and an
    # endpoint tie. Thread query time outside RecordEvent stays outside.
    def event(base):
        return dict(record_begin_us=str(base), record_end_us=str(base + 18),
                    record_cost=dict(prepare_ends_us=dict(identity=str(base + 2), observation=str(base + 6),
                                                          classification=str(base + 6), display_policy=str(base + 8),
                                                          watch_write=str(base + 11))))

    source = dict(drain_batches=[dict(removals=[event(10)]), dict(removals=[event(40)])])
    windows = [(12, 22), (25, 44), (58, 60)]
    expected = dict(identity=[0, 2, 0], observation=[4, 2, 0], classification=[0, 0, 0],
                    display_policy=[2, 0, 0], watch_write=[3, 0, 0], after_prepare=[1, 3, 0])
    overlap = M["wait_during_record"]
    actual = overlap(oracle, source, windows, {"recording": dist([10, 7, 0])})
    oracle.check(actual == {k: dist(v) for k, v in expected.items()}, "clip each wait at every record stage")
    reject(oracle, lambda: overlap(Oracle(), source, windows, {"recording": dist([10, 6, 1])}),
           "the same sum hides a different distribution of waits")
    oracle.check(all(not d["samples"] for d in overlap(oracle, source, [], {"recording": dist([])}).values()),
                 "no waits give empty distributions")

    cost = source["drain_batches"][0]["removals"][0]["record_cost"]
    cost["prepare_ends_us"].update(classification="18")
    cost["classification_ends_us"] = dict(category_lookup="16", event_category="17", maliciousness="18")
    cost = source["drain_batches"][1]["removals"][0]["record_cost"]
    cost["prepare_ends_us"].update(classification="48")
    cost["classification_ends_us"] = dict(category_lookup="47", event_category="47", maliciousness="47")
    split = M["wait_during_classification"]
    windows = [(12, 17), (17, 47), (47, 58), (58, 60)]
    expected = dict(category_lookup=[0, 1, 0, 0], event_category=[1, 0, 0, 0],
                    maliciousness=[0, 1, 0, 0], assessment_policy=[0, 0, 1, 0])
    actual = split(oracle, source, windows, dist([1, 2, 1, 0]))
    oracle.check(actual == {k: dist(v) for k, v in expected.items()}, "clipped waits and zero-length writes")
    reject(oracle, lambda: split(Oracle(), source, windows, dist([0, 2, 2, 0])), "misassigned writer overlap")

    trial = sample()
    calls, spans, groups = M["consumer"](oracle, trial, False)
    oracle.check(groups["normal"]["caller"] == dist([1, 2]) and
                 groups["shutdown"]["entry"] == dist([0]) and
                 groups["normal"]["status_record"] == dist([1]) and
                 len(spans["status_record"]) == 3 and calls[-1]["returned"] == 44,
                 "terminal tail present once outside the three completed gaps")
    reject_trial = lambda: M["consumer"](Oracle(), trial, False)
    tails = [b["drain_tail"] for b in trial["drain_batches"]]
    for tail in tails:
        for key, bad in (("status_due_ms", "77"), ("consumer_entry_us", "18446744073709551615"),
                         ("status_checked_ms", False)):
            old, tail[key] = tail[key], bad
            reject(oracle, reject_trial, f"bad {key}")
            tail[key] = old
        ends = tail["post_drain_ends_us"]
        for name in POST:
            saved = ends.pop(name, None)
            if saved is None:
                ends[name] = ends["drain_accounting"]
            reject(oracle, reject_trial, "missing or invented stage")
            if saved is None:
                del ends[name]
                continue
            for bad in ("0", "-1", "00", "18446744073709551616", 4, None, True):
                ends[name] = bad
                reject(oracle, reject_trial, "invalid end tick")
            ends[name] = saved
    for key in ("samples", "elapsed_us", "max_us"):
        for stage in GAPS:
            values = trial["drain_summary"]["normal"]["consumer_gaps"]["gap_stages"][stage]
            saved, values[key] = values[key], "900"
            reject(oracle, reject_trial, f"unreconciled {key} for {stage}")
            values[key] = saved
    oracle.check(trial == sample(), "negative cases restored the input")

    # At equal clock ticks the batch count, operation order and writer
    # barriers still constrain which calls could have happened.
    routes = {
        "pages": "RSPLPWPDPLPJKF", "mixed": "RSPIBWPDPIBPIBPIBPLPJKF",
        "capacity": "AWPDPLPKF", "stop_in_page": "AIIWPLPKF",
        "draining": "RSPJZWPDPUKF", "resume_waiting": "RSPLPJZWPLPPDPUKF",
        "stop_waiting": "RSPJZWPPLPUKF",
    }
    tasks = {v: k for k, v in M["ACTIONS"].items()}
    for name, route in routes.items():
        activities, batches, calls = [], [], []
        for s in route:
            if s in tasks:
                activities.append(dict(task=tasks[s], after_drains=str(len(calls)), begin_us="0", end_us="0"))
            else:
                budget = 0 if s == "Z" else 10 if s == "D" else M["UNLIMITED"]
                batches.append(dict(budget_ms=str(budget), final=s == "F"))
                calls.append(dict(entry=0, returned=0))
        example = dict(name=name, consumer_activities=activities, drain_batches=batches)
        measured = M["caller"](oracle, example, calls)
        oracle.check(sum(map(len, measured.values())) == len(activities), "all tied activity slots preserved")
        for op in activities:
            old, op["after_drains"] = op["after_drains"], str(len(calls))
            reject(oracle, lambda: M["caller"](Oracle(), example, calls), "action after terminal drain")
            op["after_drains"] = old
        head = activities.pop(0)
        reject(oracle, lambda: M["caller"](Oracle(), example, calls), "missing admission")
        activities.insert(0, head)
        activities[-1]["task"] = "sleep"
        reject(oracle, lambda: M["caller"](Oracle(), example, calls), "missing writer join")

    # Independently enumerate integer ticks, including ties, interrupted
    # caller spans, waits spanning multiple calls and uncovered time.
    rng = random.Random(183)
    for _ in range(256):
        tracks = dict(image=[], sleep=[], snapshot_copy=[], status_json=[], loop=[])
        slots = {}
        t = 0
        for _ in range(20):
            begin = t + rng.randrange(3)
            t = begin + rng.randrange(5)
            tag = rng.choice(list(tracks))
            tracks[tag].append((begin, t))
            slots.update(dict.fromkeys(range(begin, t), tag))
        windows = [tuple(sorted((rng.randrange(t + 2), rng.randrange(t + 2)))) for _ in range(6)]
        expected = [[slots.get(i, "other_caller") for i in range(a, b)] for a, b in windows]
        loops = tracks.pop("loop")
        prior = dict(wait_to_resume=dist(map(len, expected)),
                     outside_drain=dist(len(v) - v.count("loop") for v in expected))
        actual = M["outside"](oracle, windows, loops, tracks, prior)
        oracle.check(actual == {k: dist(v.count(k) for v in expected) for k in (*tracks, "other_caller")},
                     "exact clipped activity distributions from discrete clock")


def replay(oracle, path):
    raw = path.read_bytes()
    data = json.loads(raw.decode("utf-8-sig"), object_pairs_hook=M["LOAD"]["unique_object"])
    result = M["analyze"](data)
    run = subprocess.run([sys.executable, "-I", "-B", str(SCRIPT), "--input", str(path), "--require-complete"],
                         capture_output=True, timeout=240)
    oracle.check(run.returncode == (0 if result["all_receipts_present"] else 3) and
                 json.loads(run.stdout) == dict(result, binary_sha256=None, receipt_sha256=hashlib.sha256(raw).hexdigest()),
                 "CLI digest and partial outcome")
    fixed = data["schema"] == "kn.record_events_test.v1"
    for t, report in zip(data.get("trials", data.get("runs")), result["trials"]):
        calls, _, _ = M["consumer"](oracle, t, fixed)
        elapsed = sum(b["start"] - a["end"] for a, b in zip(calls, calls[1:]))
        oracle.check(sum(row["sum_us"] for group in report["gap_metrics"].values() for row in group.values()) == elapsed,
                     "all gap totals equal raw elapsed intervals")
        last = t["drain_batches"][-1]["drain_tail"]["post_drain_ends_us"]
        old = last.pop("drain_accounting")
        reject(oracle, lambda: M["consumer"](Oracle(), t, fixed), "missing terminal cost")
        last["drain_accounting"] = old
        if fixed:
            continue
        events = t["pipeline_status_events"]
        item = events.pop()
        reject(oracle, lambda: M["consumer"](Oracle(), t, False), "missing final status")
        events.append(item)
        for key in ("interval_end_ms", "event_sequence"):
            old, item[key] = item[key], "0"
            reject(oracle, lambda: M["consumer"](Oracle(), t, False), "wrong status timing or ring sequence")
            item[key] = old
        old, item["event_sequence"] = item["event_sequence"], str(M["UNLIMITED"])
        reject(oracle, lambda: M["ring_order"](Oracle(), t), "extra ring slots before the final status")
        item["event_sequence"] = old
        if t["name"] == "mixed":
            scan = next(op for op in t["consumer_activities"] if op["task"] == "image")
            old, scan["after_drains"] = scan["after_drains"], "1"
            reject(oracle, lambda: M["ring_order"](Oracle(), t), "direct scan records in the wrong gap")
            scan["after_drains"] = old
        activity = t["consumer_activities"]
        for key, bad in (("after_drains", "1"), ("task", "poll"), ("end_us", "0"),
                         ("begin_us", "18446744073709551615")):
            old, activity[0][key] = activity[0][key], bad
            reject(oracle, lambda: M["caller"](Oracle(), t, calls), "caller clock or order")
            activity[0][key] = old
        actions = M["caller"](oracle, t, calls)
        pages = t["io"] if "io" in t else [p for p in t["jobs"] if p["schema"] == "kn.page_io.v1"]
        for key in ("worker_start", "writer_start", "image", "bundle", "retained"):
            if not actions[key]:
                continue
            altered = deepcopy(actions)
            altered[key][0] = (0, 0) if key in ("image", "bundle", "retained") else (calls[-1]["returned"],) * 2
            reject(oracle, lambda: M["bindings"](Oracle(), t, altered, pages, calls), f"shifted {key} clocks")
        oracle.check(sum(v["sum_us"] for v in report["wait_outside_stages"].values()) ==
                     report["wait_decomposition"]["outside_drain"]["sum_us"], "exact writer wait partition")
    oracle.check(result == M["analyze"](data), "restored native data")
    return result["checks"]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, action="append", default=[], help="optional private native recording")
    args = parser.parse_args()
    oracle = Oracle()
    controls(oracle)
    extra = sum(replay(oracle, path) for path in args.input)
    print(f"consumer gaps controls={oracle.checks} replay_checks={extra} files={len(args.input)}")


if __name__ == "__main__":
    main()
