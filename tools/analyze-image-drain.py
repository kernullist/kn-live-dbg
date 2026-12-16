"""Compare one pre-image drain and a depth wait in private publication-load recordings."""
import argparse
import hashlib
import json
from pathlib import Path
import runpy
import subprocess
import sys

GAPS = runpy.run_path(str(Path(__file__).with_name("analyze-consumer-gaps.py")))
DRAIN = GAPS["RECORD"]["DRAIN"]
LOAD = GAPS["LOAD"]
unsigned = GAPS["unsigned"]
distribution = GAPS["distribution"]
MODES = ("baseline", "drain", "notify", "both")
# Each mode occurs once in each position. Each ordered pair occurs
# once within a four-run block across these four sequences.
ORDER = tuple(MODES[i] for i in (0, 1, 3, 2, 1, 2, 0, 3, 2, 3, 1, 0, 3, 0, 2, 1))


def opportunities(oracle, trial, mode, pages):
    acts, batches = trial["consumer_activities"], trial["drain_batches"]
    waves, depths = trial["image_opportunities"], trial["wait_depths"]
    oracle.check(isinstance(waves, list) and len(waves) == 3 and isinstance(depths, list),
                 "one opportunity per post-start image")
    images = [job for job in trial["jobs"] if job.get("family") == LOAD["IMAGE"]]
    pops, counts, calls = [], [0], []
    for batch in batches:
        pops.extend((unsigned(r["removed_us"]), unsigned(r["depth_before_pop"])) for r in batch["removals"])
        counts.append(len(pops))
        tail = batch["drain_tail"]
        stages = tail["post_drain_ends_us"]
        calls.append((unsigned(tail["consumer_entry_us"]),
                      unsigned(stages.get("status_record", stages["drain_accounting"]))))
    ticks = [r[0] for r in pops]
    previous_pushes = 0

    def observe(ordinal, when, depth):
        nonlocal previous_pushes
        oracle.check(ordinal < len(calls) and (not ordinal or calls[ordinal - 1][1] <= when)
                     and when <= calls[ordinal][0], "queue observation belongs between the named drains")
        count = counts[ordinal]
        DRAIN["observed_depth"](oracle, pops, ticks, when, count, depth)
        oracle.check(count + depth >= previous_pushes, "producer insertions cannot run backward")
        previous_pushes = count + depth

    def mark(row, expected):
        index, tick, depth = (unsigned(row[k]) for k in ("after_drains", "at_us", "depth"))
        oracle.check(index == expected and index < len(calls) and unsigned(row["pops"]) == counts[index],
                     "observed drain and pop numbers match the caller and FIFO")
        observe(index, tick, depth)
        return tick, depth

    results, wait_count, served = [], 0, 0
    first_image = next(i for i, action in enumerate(acts) if action["task"] == "image")
    for i, action in enumerate(acts):
        n = unsigned(action["after_drains"])
        if action["task"] == "queue_wait":
            oracle.check(wait_count < len(depths), "missing depth on return from a queue wait")
            depth = unsigned(depths[wait_count])
            # No other consumer can pop between the locked return and this end tick.
            observe(n, unsigned(action["end_us"]), depth)
            if depth >= 32:
                oracle.check(acts[i + 1]["task"] == "poll" and
                             (i + 2 == len(acts) or acts[i + 2]["task"] != "queue_wait"),
                             "a ready queue leads to service or a workload barrier")
            wait_count += 1
        if action["task"] != "image" or i == first_image:
            continue
        wave = len(results) + 1
        poll = acts[i - 1]
        oracle.check(wave <= 3 and poll["task"] == "poll", "each later scan follows a ready poll")
        prior = unsigned(poll["after_drains"])
        before, depth = mark(waves[wave - 1]["before"], prior)
        service = mode in ("drain", "both") and depth > 0
        oracle.check(n == prior + int(service), "one bounded advance only for a nonempty queue in drain modes")
        after, left = mark(waves[wave - 1]["after"], n)
        barrier = unsigned(pages[128 * wave - 1]["writer_return_us"])
        oracle.check(barrier <= unsigned(poll["end_us"]) <= before <= after <= unsigned(action["begin_us"]),
                     "page completion, observation, optional drain and scan are ordered")
        if service:
            oracle.check(not batches[prior]["final"] and batches[prior]["budget_ms"] == "10",
                         "pre-image turn has the ordinary cooperative allowance")
            served += 1
        job, sweep = images[wave], trial["sweeps"][wave]
        first = unsigned(job["first_read_start_us"])
        accepted = unsigned(job["segment_accepted_us"])
        published = unsigned(sweep["manifest_end_us"])
        oracle.check(after <= first <= accepted <= published, "image read, read-set acceptance and manifest")
        results.append(dict(wave=wave, depth=depth, remaining=left, served=service, popped=counts[n] - counts[prior],
                            barrier_to_check_us=before - barrier, check_to_resume_us=after - before,
                            check_to_read_us=first - before, check_to_segment_us=accepted - before,
                            check_to_manifest_us=published - before, barrier_to_read_us=first - barrier,
                            barrier_to_manifest_us=published - barrier))
    oracle.check(len(results) == 3 and len(depths) == wait_count, "all image opportunities and waits accounted for")
    return results, served, sum(unsigned(d) >= 32 for d in depths)


def analyze(data):
    oracle = GAPS["CHECK"]["Oracle"]()
    mode = data["mode"]
    oracle.check(set(data) == {"schema", "mode", "driver_loaded", "clock_domain", "passed", "runs"} and
                 isinstance(data["runs"], list) and all("io" not in r for r in data["runs"]),
                 "one unambiguous job stream per trial")
    oracle.check(data["schema"] == "kn.image_drain_test.v1" and mode in MODES,
                 "recognized private image experiment")
    # The complete four-trial load is unchanged apart from two scheduling
    # decisions in mixed. Keep the ordinary replay entry point strict.
    replay = GAPS["analyze"](dict(data, schema="kn.publication_load_test.v1"), image_mode=mode)
    oracle.check(replay["all_receipts_present"] and all(
        ("image_opportunities" in run) == ("wait_depths" in run) == (run["name"] == "mixed")
        for run in data["runs"]), "only the mixed run carries the new policy observations")
    trial, metrics = data["runs"][1], replay["trials"][1]
    pages = [job for job in trial["jobs"] if job["schema"] == "kn.page_io.v1"]
    delays, served, ready = opportunities(oracle, trial, mode, pages)
    close = [unsigned(p["close_end_us"]) - unsigned(p["read_end_us"]) for p in pages]
    waits = metrics["wait_decomposition"]
    parts = metrics["wait_outside_stages"]
    idle = "queue_wait" if mode in ("notify", "both") else "sleep"
    report = dict(schema="kn.image_drain_analysis.v1", mode=mode, checks=oracle.checks + replay["checks"],
                  reopened_pages=len(pages), replayed_images=unsigned(trial["replayed"]),
                  events_popped=metrics["events_popped"], diagnostic_drops=metrics["diagnostic_drops"],
                  pre_image_calls=served, image_delays=delays, read_end_to_close=distribution(close),
                  writer_wait=waits["wait_to_resume"], outside_drain=waits["outside_drain"],
                  during_image=parts["image"], during_idle=parts[idle],
                  queue_wait_returns=dict(total=len(trial["wait_depths"]), at_threshold=ready))
    return report, close


def summarize(runs):
    # Recompute pooled percentiles from individual pages, never run percentiles.
    if not runs or len(runs) % len(ORDER) or tuple(r["mode"] for r, _ in runs) != ORDER * (len(runs) // len(ORDER)):
        raise ValueError("expected complete balanced sequences")
    if len({r["receipt_sha256"] for r, _ in runs}) != len(runs):
        raise ValueError("duplicate recording")
    result = {}
    for mode in MODES:
        samples = [(r, c) for r, c in runs if r["mode"] == mode]
        delays = [d for r, _ in samples for d in r["image_delays"]]
        totals = {k: sum(r[k]["sum_us"] for r, _ in samples)
                  for k in ("writer_wait", "outside_drain", "during_image", "during_idle")}
        result[mode] = dict(runs=len(samples), read_end_to_close=distribution(v for _, c in samples for v in c),
                            pre_image_calls=sum(r["pre_image_calls"] for r, _ in samples),
                            pre_image_pops=sum(d["popped"] for d in delays),
                            queue_wait_returns={k: sum(r["queue_wait_returns"][k] for r, _ in samples)
                                                for k in ("total", "at_threshold")},
                            writer_wait_totals_us=totals,
                            image_delays={k: distribution(d[k] for d in delays) for k in delays[0] if k.endswith("_us")})
    return dict(schema="kn.image_drain_series.v1", modes=result, image_drain_runs=[r for r, _ in runs])


def read(raw, seen=None):
    data = json.loads(raw.decode("utf-8-sig"), object_pairs_hook=LOAD["unique_object"])
    report, close = analyze(data)
    if seen is not None:
        # A new encoding, mode label or control run cannot make the
        # same 1,024 measured page intervals an independent observation.
        timeline = tuple((j["read_start_us"], j["close_end_us"]) for j in data["runs"][1]["jobs"]
                         if j["schema"] == "kn.page_io.v1")
        if timeline in seen:
            raise ValueError("reused mixed page clocks")
        seen.add(timeline)
    report["receipt_sha256"] = hashlib.sha256(raw).hexdigest()
    return report, close


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--input", nargs="+", type=Path, help="one recording or complete balanced sequences in run order")
    source.add_argument("--exe", type=Path, help="run an owned KnLiveDbg executable")
    parser.add_argument("--mode", choices=MODES, help="required with --exe")
    args = parser.parse_args()
    if bool(args.exe) != bool(args.mode):
        parser.error("specify --mode only and always with --exe")
    if args.exe:
        exe = args.exe.resolve(strict=True)
        binary = hashlib.sha256(exe.read_bytes()).hexdigest()
        raw = subprocess.check_output([str(exe), "--self-test", "image-drain", args.mode], timeout=300)
        report, _ = read(raw)
        if report["mode"] != args.mode or hashlib.sha256(exe.read_bytes()).hexdigest() != binary:
            raise ValueError("mode or executable changed")
        report["binary_sha256"] = binary
    else:
        seen = set()
        runs = [read(path.read_bytes(), seen) for path in args.input]
        report = runs[0][0] if len(runs) == 1 else summarize(runs)
    print(json.dumps(report, ensure_ascii=True, separators=(",", ":")))


if __name__ == "__main__":
    try:
        main()
    except (AssertionError, IndexError, KeyError, TypeError, ValueError, AttributeError, OSError,
            RecursionError, subprocess.SubprocessError) as error:
        reason = str(error) if isinstance(error, AssertionError) else type(error).__name__
        print(f"image drain analysis failed ({reason})", file=sys.stderr)
        sys.exit(1)
