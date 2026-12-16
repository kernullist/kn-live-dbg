"""Exercise scheduler replay boundaries and check optional private analysis-load records."""
import argparse
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import runpy
import subprocess
import sys

SCRIPT = Path(__file__).with_name("analyze-analysis-load.py")
M = runpy.run_path(str(SCRIPT))
Oracle = M["SCHED"]["Oracle"]
STAGES = M["STAGES"]
LIVE, TI, EVENTS, IMAGES = M["ACTIVE"]


def reject(oracle, operation, reason):
    try:
        operation()
    except (AssertionError, KeyError, TypeError, ValueError, IndexError):
        oracle.check(True, reason)
    else:
        raise AssertionError("accepted " + reason)


def controls(oracle):
    def decision(k, allowance, **updates):
        row = dict(live="1", ti="1", events="5", images="1", status_due=False, peer_left="0",
                   selected=None if k is None else STAGES[k], allowance_ms=str(allowance))
        return dict(row, **updates)

    def first(points, times):
        trace = M["Rotation"](oracle)
        trace.begin(list(map(str, times)), len(points))
        for i, row in enumerate(points):
            trace.choose(i, row)
        return trace

    # Two calls consume the boundary. Five milliseconds remain at the second
    # selection. Deferred work retains its first observation across the gap.
    rows = [decision(LIVE, 25), decision(TI, 5), decision(None, 0)]
    clock = [0, 0, 245, 245, 250, 250, 250]
    trace = first(rows, clock)
    oracle.check(trace.exhausted == 1 and trace.deferred[EVENTS] == trace.deferred[IMAGES] == 1 and
                 trace.late[LIVE] == 1 and trace.late[TI] == 0, "exact-boundary exhaustion and true overruns")
    trace.begin(["300", "300", "601", "601", "601"], 2)
    trace.choose(0, decision(EVENTS, 25))
    trace.choose(1, decision(None, 0, images="0"))
    oracle.check(trace.ready.first[EVENTS] == [300] and trace.ready.missed[IMAGES] == 1,
                 "unserved work and a real cross-turn first dispatch")
    trace.begin(["700", "700", "701", "950", "950"], 2)
    trace.choose(0, decision(IMAGES, 25))
    trace.choose(1, decision(None, 0))
    oracle.check(trace.ready.first[IMAGES] == [0], "readiness resumes in a new episode")
    for i, key, value in ((0, "selected", STAGES[TI]), (0, "allowance_ms", "26"),
                          (1, "selected", STAGES[LIVE]), (1, "allowance_ms", "25"),
                          (1, "status_due", 1), (2, "selected", STAGES[IMAGES]),
                          (2, "peer_left", "1"), (2, "allowance_ms", "1")):
        bad = deepcopy(rows)
        bad[i][key] = value
        reject(oracle, lambda: first(bad, clock), "selection order, type or allowance")
    for ticks in (clock[:-1], clock + [400], [0, 0, 245, 244, 250, 250, 250]):
        reject(oracle, lambda: first(rows, ticks), "missing, extra or reversed scheduler clock")
    reject(oracle, lambda: trace.begin(["1", "1", "1"], 1), "reversed turn origin")

    progress = M["Progress"]()
    progress.observe(5, 0)
    progress.service(7, 0)
    progress.observe(11, 80)
    progress.service(12, 0)
    progress.observe(16, 90)
    progress.service(20, 3, 21, 24)
    progress.observe(25, 87)
    progress.service(25, 8, 26, 29)
    progress.observe(29, 0)
    progress.observe(31, 1)
    progress.service(31, 1, 31, 31)
    summary = progress.summary()
    oracle.check(summary["items"] == 12 and summary["calls"] == 5 and summary["no_progress"] == 2 and
                 summary["empty_at_selection"] == 1 and summary["observed_to_first"]["sum_us"] == 10 and
                 summary["observed_to_first"]["samples"] == 2 and summary["revisit"]["sum_us"] == 2 and
                 summary["dispatch_to_pop"]["sum_us"] == 2, "empty service cannot renew progress")


def native(oracle, path):
    raw = path.read_bytes()
    data = json.loads(raw.decode("utf-8-sig"), object_pairs_hook=M["GAP"]["LOAD"]["unique_object"])
    result = M["analyze"](data)
    cli = subprocess.run([sys.executable, "-I", "-B", str(SCRIPT), "--input", str(path)],
                         capture_output=True, timeout=240)
    oracle.check(cli.returncode == 0 and json.loads(cli.stdout) == dict(
        result, receipt_sha256=hashlib.sha256(raw).hexdigest()), "replay command and byte digest")
    t = data["runs"][1]
    stages = result["stage_opportunities"]
    expected = 1920 if data["mode"] == "peers" else 0
    oracle.check(stages["live_events"]["items"] == stages["ti_events"]["items"] == expected and
                 stages["image_sweeps"]["items"] == 3, "every fixed peer and post-start scan serviced")
    ordinary = t["drain_batches"][:-1]
    event = stages["pipeline_events"]
    oracle.check(event["calls"] == len(ordinary) and event["items"] + result["shutdown_pops"] == 2069 and
                 event["no_progress"] == sum(not b["removals"] for b in ordinary) and
                 event["dispatch_to_pop"]["sum_us"] == sum(
                     int(b["removals"][0]["removed_us"]) - int(b["drain_tail"]["consumer_entry_us"])
                     for b in ordinary if b["removals"]), "count only actual pops, separate final drain")
    pages = [j for j in t["jobs"] if j["schema"] == "kn.page_io.v1"]
    images = [j for j in t["jobs"] if j.get("family") == "image_reads"]
    for i, wave in enumerate(result["scheduled_images"], 1):
        origin = int(pages[128 * i - 1]["writer_return_us"])
        oracle.check(wave["page_to_read_us"] == int(images[i]["first_read_start_us"]) - origin and
                     wave["page_to_manifest_us"] == int(t["sweeps"][i]["manifest_end_us"]) - origin,
                     "post-start image tied to its own barrier and manifest")
    turns, report = t["analysis_turns"], t["analysis_report"]
    selections = [d for turn in turns for d in turn["decisions"]]
    queue = next(d for d in selections if d["selected"] == "pipeline_events")
    scan = next(d for d in selections if d["selected"] == "image_sweeps")
    ledger = report["stages"][EVENTS]["ready_service"]
    for item, key, bad in ((data, "mode", "peers" if expected == 0 else "rotation"),
                           (turns[0], "selection_ms", turns[0]["selection_ms"][:-1]),
                           (turns[0], "end_us", "0"), (queue, "events", "513"), (queue, "allowance_ms", "0"),
                           (scan, "images", "0"), (scan, "selected", "pipeline_events"),
                           (t, "peer_dropped", "1"), (ledger, "episodes", "999999"),
                           (ledger["first_dispatch"], "max_ms", "999999"), (report, "turns", "0"),
                           (turns[-1], "pages", "1025")):
        original, item[key] = item[key], bad
        reject(oracle, lambda: M["analyze"](data), key)
        item[key] = original
    if expected:
        peer = next(d for d in selections if d["selected"] == "live_events")
        old, peer["peer_left"] = peer["peer_left"], "2049"
        reject(oracle, lambda: M["analyze"](data), "invented peer arrivals")
        peer["peer_left"] = old
    oracle.check(M["analyze"](data) == result, "restored control still replays")
    return result["checks"]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", nargs="+", type=Path, default=[], help="optional native recordings")
    args = parser.parse_args()
    oracle = Oracle()
    controls(oracle)
    extra = sum(native(oracle, path) for path in args.input)
    print(f"analysis load controls={oracle.checks} replay_checks={extra} files={len(args.input)}")


if __name__ == "__main__":
    main()
