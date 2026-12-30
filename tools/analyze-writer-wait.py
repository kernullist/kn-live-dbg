"""Reconcile a private KMON writer wait control or an ordinary v11 pressure recording."""
import argparse
import json
from pathlib import Path
import runpy
import sys


Q = runpy.run_path(str(Path(__file__).with_name("analyze-page-queue.py")))
P, C, check, u = (Q[key] for key in ("P", "C", "check", "u"))
A = P["A"]
LIMITS = P["LIMITS"]
SCHEMAS = {"pressure-wait": "kn.writer_wait_test.v1", "pressure": "kn.idle_load_test.v11"}


def verify_gate(gate, writer, poll, first):
    C["fields"](gate, "begin_us first_wait_us seen_us release_us", "consumer delay")
    begin, wait, seen, release = (C["FILES"]["decimal"](gate[key]) for key in
                                  ("begin_us", "first_wait_us", "seen_us", "release_us"))
    check(writer[0] == "writer_start" and poll[0] == "poll" and
          writer[1] <= writer[2] <= begin <= seen < release <= poll[1], "wrong first poll")
    # The worker can begin waiting before the launching thread returns.
    check(writer[1] <= wait <= seen and wait == first["first_wait_us"] and first["wait_pops"] == 0 and
          poll[1] <= first["first_removal_us"] and first["pressure_sleep_us"] > 0,
          "missing initial wait")
    return dict(launch_to_poll_us=poll[1] - writer[2], wait_to_observation_us=seen - wait,
                observation_to_release_us=release - seen, release_to_poll_us=poll[1] - release)


def check_limits(values, limits):
    check(values.keys() == limits.keys() == LIMITS.keys(), "incomplete metric set")
    maxima = {name: max(items, default=None) for name, items in values.items()}
    missing = [name for name, value in maxima.items() if value is None]
    exceeded = [name for name, value in maxima.items() if value is not None and value > limits[name]]
    verdict = "exceeded" if exceeded else "inconclusive" if missing else "within_limits"
    return dict(maxima=maxima, unmeasured=missing, exceeded=exceeded, verdict=verdict)


def inspect(raw, mode):
    data = json.loads(raw.decode("utf-8-sig"), object_pairs_hook=A["GAP"]["LOAD"]["unique_object"])
    check(data["mode"] == mode and data["schema"] == SCHEMAS[mode], "wrong workload")
    controlled = mode == "pressure-wait"
    gate = data.pop("wait_gate") if controlled else None
    # Use the ordinary per-job and per-turn checks on the common payload.
    # The original bytes and the control have distinct identities throughout.
    common = dict(data, schema=SCHEMAS["pressure"], mode="pressure")
    report = A["analyze"](common)
    mixed = data["runs"][1]
    values, _ = C["measurements"](A, mixed, report)
    events = mixed["diagnostic_admissions"]
    removals = [r for batch in mixed["drain_batches"] for r in batch["removals"]]
    queue = Q["Queue"](list(map(u, events["inserted_us"])), list(map(u, events["depth_before"])), removals)
    status = mixed["status"]
    check(queue.peak == u(status["diagnostic_queue_peak"]) and not u(status["diagnostic_queue_dropped"]),
          "queue accounting mismatch")
    pages = [job for job in mixed["jobs"] if job["schema"] == "kn.page_io.v1"]
    episodes = []
    for ordinal, page in enumerate(pages, 1):
        row = page["reporting"]
        waiting = row["consumer_wait"] is not None
        check(u(row["pressure_waits"]) == int(waiting), "missing wait")
        if waiting:
            episode = queue.wait(ordinal, row)
            episode["to_first_removal_us"] = episode["first_removal_us"] - episode["first_wait_us"]
            episode["removal_to_relief_us"] = episode["relief_us"] - episode["first_removal_us"]
            episodes.append(episode)
    check([w["wait_to_resume_us"] for w in episodes] == values["writer_wait_us"], "wait timing mismatch")
    # The interval reader counts downward crossings from removal depths.
    # Compare that reconstruction with the ordered insertion/removal trace.
    intervals = A["writer_intervals"](mixed, report["idle_timing"]["writer_wakeups"])["episodes"]
    for episode, parts in zip(episodes, intervals, strict=True):
        check(episode["writer_page"] == parts["writer_page"] and
              episode["wait_to_first_crossing_us"] == parts["to_first_relief_us"] and
              episode["refill_span_us"] == parts["between_reliefs_us"] and
              episode["relief_to_resume_us"] == parts["last_relief_to_resume_us"] and
              episode["downward_crossings"] == 1 + parts["additional_reliefs"], "wrong removal intervals")
    delay = None
    if controlled:
        check(episodes, "no worker observation")
        stream = iter(A["stream"](mixed))
        writer = next(op for op in stream if op[0] == "writer_start")
        delay = verify_gate(gate, writer, next(stream), episodes[0])
    values["read_to_close_us"] = [u(p["close_end_us"]) - u(p["read_start_us"]) for p in pages]
    values["run_wait_us"] = [sum(values["writer_wait_us"])]
    return dict(schema="kn.writer_wait_check.v1", mode=mode, controlled=controlled,
                receipt_sha256=C["sha"](raw), threshold=Q["THRESHOLD"], peak=queue.peak,
                insertions=len(events["inserted_us"]), removals=len(removals), crossings=len(queue.crossings),
                wait_gate=delay, waits=episodes, reference_limits=LIMITS, **check_limits(values, LIMITS))


def main():
    args = sys.argv[1:]
    if not C["FILES"]["safe_outputs"](args):
        return 1
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--input", required=True, type=Path)
    parser.add_argument("--sha256", required=True, type=str.lower)
    parser.add_argument("--mode", required=True, choices=SCHEMAS)
    flags = [v.partition("=")[0] for v in args if v.startswith("--")]
    if len(flags) != len(set(flags)):
        parser.error("specify each option once")
    opt = parser.parse_args(args)
    report = inspect(Q["read"](opt.input, opt.sha256), opt.mode)
    print(json.dumps(report, separators=(",", ":"), allow_nan=False))
    return 0 if report["verdict"] == "within_limits" else 2


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (AssertionError, ArithmeticError, AttributeError, LookupError, OSError, RecursionError,
            StopIteration, TypeError, ValueError) as error:
        print(f"writer wait replay failed ({type(error).__name__})", file=sys.stderr)
        sys.exit(1)
