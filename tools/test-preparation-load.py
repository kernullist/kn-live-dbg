"""Check the two-stage preparation timeline and optional native recordings."""
import argparse
import hashlib
import json
from pathlib import Path
import runpy
import subprocess
import sys

SCRIPT = Path(__file__).with_name("analyze-analysis-load.py")
M = runpy.run_path(str(SCRIPT))
Oracle = M["SCHED"]["Oracle"]


def reject(oracle, operation, reason):
    try:
        operation()
    except (AssertionError, KeyError, TypeError, ValueError, IndexError):
        oracle.check(True, reason)
    else:
        raise AssertionError("accepted " + reason)


def controls(oracle):
    row = dict(ticket="1", episode="3", queued_us="100", started_us="106", finished_us="120",
               ready_us="121", taken_us="160")
    oracle.check(M["transfer"](oracle, row, 1) ==
                 dict(queue_us=6, worker_us=14, publish_us=1, ready_to_take_us=39), "known asymmetric costs")
    same = dict(row, **{k: "12" for k in M["TRACE_KEYS"]})
    oracle.check(not any(M["transfer"](oracle, same, 1).values()), "coincident ticks are valid zero samples")
    for k, value in (("ticket", "2"), ("episode", "0"), ("queued_us", "107"), ("started_us", "122"),
                     ("finished_us", "105"), ("ready_us", "119"), ("taken_us", "120"),
                     ("taken_us", str(2**64)), ("queued_us", True)):
        reject(oracle, lambda: M["transfer"](oracle, dict(row, **{k: value}), 1), k)


    # The second pending recording keeps its slot even after a queue pop.
    # Admit the third comparison only when the writer releases the first.
    checks = [dict(begin_us="14", end_us="15", available=False),
              dict(begin_us="22", end_us="24", available=True)]

    def capacity(trace, released="20", published="25"):
        return M["offer"](oracle, 2, trace, 24, (2, 4), 11, 30, [(8, 10), (13, 16), (22, 25)],
                          [dict(writer_return_us=released)], [dict(manifest_end_us=published)])

    oracle.check(capacity(checks) == (1, 10), "one refusal followed by observed capacity")
    reject(oracle, lambda: capacity(checks, released="27"), "release after offer")
    reject(oracle, lambda: capacity(checks, published="13"), "phantom full slot")
    reject(oracle, lambda: capacity(checks[1:]), "missed first check")
    reject(oracle, lambda: capacity([dict(checks[0], available=True), checks[1]]), "ignored available slot")


def native(oracle, path):
    raw = path.read_bytes()
    data = json.loads(raw.decode("utf-8-sig"), object_pairs_hook=M["GAP"]["LOAD"]["unique_object"])
    result = M["analyze"](data)
    cli = subprocess.run([sys.executable, "-I", "-B", str(SCRIPT), "--input", str(path)],
                         capture_output=True, timeout=120, check=True)
    oracle.check(json.loads(cli.stdout) == dict(result, receipt_sha256=hashlib.sha256(raw).hexdigest()) and
                 result["schema"] == "kn.preparation_load_analysis.v1", "replay CLI and recording digest")
    t = data["runs"][1]
    waves = t["preparation_waves"]
    images = [j for j in t["jobs"] if j.get("family") == "image_reads"]
    scans = [r for r in t["consumer_activities"] if r["task"] == "image"]
    ops = result["stage_opportunities"]
    oracle.check(ops["live_events"]["items"] == ops["ti_events"]["items"] == 1920 and
                 ops["image_sweeps"]["items"] == 3 and result["events_popped"] == 2069 and
                 result["diagnostic_drops"] == 0, "three batches conserved")
    for i, row in enumerate([result["bootstrap"], *result["preparation_waves"]]):
        w = waves[i]
        queue, ready = int(w["metadata"]["queued_us"]), int(w["content"]["ready_us"])
        a, b = int(scans[i]["begin_us"]), int(scans[i]["end_us"])
        elapsed = sum(row["metadata"].values()) + row["between_phases_us"] + sum(row["content"].values())
        oracle.check(row["wave"] == i and elapsed == int(w["content"]["taken_us"]) - queue and
                     row["compare_us"] + row["before_compare_us"] == int(w["compare_end_us"]) - a <= b - a and
                     row["image_us"] == b - a and row["ready_to_read_us"] + row["read_to_manifest_us"] ==
                     int(t["sweeps"][i]["manifest_end_us"]) - ready and
                     row["prepare_to_ready_us"] + row["ready_to_read_us"] == int(images[i]["first_read_start_us"]) - queue,
                     "transfer chain and subsequent observation on independent endpoints")
        if not i or data["mode"] == "blocking":
            oracle.check(row["pops_while_preparing"] == row["peer_calls_while_preparing"] == 0,
                         "no concurrent caller actions during blocking preparation")
    wave = waves[1]
    status = t["metadata_preparation"]
    ledger = status["preparation_delivery"]["prepared"]
    decisions = [d for turn in t["analysis_turns"] for d in turn["decisions"]]
    scan = next(d for d in decisions if d["selected"] == "image_sweeps")
    peer = next(d for d in decisions if d["selected"] == "ti_events")
    for obj, key, bad in ((data, "mode", "blocking" if data["mode"] == "overlap" else "overlap"),
                          (data, "schema", "kn.analysis_load_test.v1"), (t, "preparation_waves", waves[1:]),
                          (wave, "eligible_us", "1"), (wave, "slot_checks", []),
                          (wave["slot_checks"][-1], "available", False), (wave, "compare_start_us", "0"),
                          (wave, "compare_end_us", "0"),
                          (wave["content"], "ticket", "1"), (wave["metadata"], "episode", "0"),
                          (wave["metadata"], "taken_us", "0"),
                          (ledger, "samples", "3"), (ledger, "worker_us", str(1 + int(ledger["worker_us"]))),
                          (status, "expired_ready", "1"), (status, "stale_completions", "1"),
                          (scan, "images", "0"), (peer, "peer_left", "9999"), (t, "peer_dropped", "1")):
        original, obj[key] = obj[key], bad
        reject(oracle, lambda: M["analyze"](data), key)
        obj[key] = original
    if data["mode"] == "overlap":
        # The content may already be ready when the next poll starts. Its
        # readiness stamp alone must never make the admission turn eligible.
        first = next(turn for turn in t["analysis_turns"] if int(turn["pages"]) >= 128)
        decision = first["decisions"][0]
        oracle.check(decision["images"] == "0", "asynchronous submit cannot dispatch on admission")
        decision["images"] = "1"
        reject(oracle, lambda: M["analyze"](data), "early dispatch")
        decision["images"] = "0"
    oracle.check(M["analyze"](data) == result, "restored positive control")
    return result["checks"]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", nargs="+", type=Path, default=[], help="optional native recordings")
    args = parser.parse_args()
    oracle = Oracle()
    controls(oracle)
    extra = sum(native(oracle, p) for p in args.input)
    print(f"preparation load controls={oracle.checks} replay_checks={extra} files={len(args.input)}")


if __name__ == "__main__":
    main()
