"""Check image scheduling decisions on tied clocks and optional private native trials."""
import argparse
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import re
import runpy
import subprocess
import sys

SCRIPT = Path(__file__).with_name("analyze-image-drain.py")
M = runpy.run_path(str(SCRIPT))
Oracle = M["GAPS"]["CHECK"]["Oracle"]


def reject(oracle, operation, label):
    try:
        operation()
    except (AssertionError, ValueError, KeyError, TypeError, IndexError):
        oracle.check(True, label)
    else:
        raise AssertionError(f"accepted {label}")


def sample():
    # All depth observations and pops share a clock tick. One partial
    # drain, one complete drain, then an empty opportunity with no call.
    def action(task, n):
        return dict(task=task, after_drains=str(n), begin_us="10", end_us="10")

    def batch(depths, final=False):
        return dict(budget_ms="10", final=final,
                    removals=[dict(removed_us="10", depth_before_pop=str(d)) for d in depths],
                    drain_tail=dict(consumer_entry_us="10", post_drain_ends_us=dict(drain_accounting="10")))

    def point(n, depth):
        return dict(after_drains=str(n), at_us="10", depth=str(depth), pops=str(32 - depth))

    marks = [point(0, 32), point(1, 31), point(2, 0), point(2, 0)]
    trial = dict(consumer_activities=[action(t, n) for t, n in (
        ("image", 0), ("queue_wait", 0), ("poll", 0), ("image", 1),
        ("poll", 1), ("image", 2), ("poll", 2), ("image", 2))],
        drain_batches=[batch([32]), batch(range(31, 0, -1)), batch([], True)],
        image_opportunities=[dict(before=deepcopy(a), after=deepcopy(b)) for a, b in zip(marks, marks[1:])],
        wait_depths=["32"], jobs=[dict(family="image_reads", first_read_start_us="11",
                                       segment_accepted_us="15") for _ in range(4)],
        sweeps=[dict(manifest_end_us="19") for _ in range(4)])
    return trial, [dict(writer_return_us="7")] * 384


def controls(oracle):
    t, pages = sample()

    def check(mode="both"):
        return M["opportunities"](Oracle(), t, mode, pages)

    delays, calls, ready = check()
    oracle.check((calls, ready) == (2, 1) and [d["popped"] for d in delays] == [1, 31, 0] and
                 all((d["barrier_to_read_us"], d["check_to_segment_us"], d["barrier_to_manifest_us"]) == (4, 5, 12)
                     for d in delays), "tied observations, partial service, empty skip and independent image clocks")
    reject(oracle, lambda: check("notify"), "unexpected pre-image service")
    waves = t["image_opportunities"]
    for row, key, bad in ((waves[0]["before"], "depth", "33"), (waves[0]["before"], "at_us", "9"),
                          (waves[0]["after"], "after_drains", "0"), (waves[1]["before"], "pops", "2"),
                          (waves[2]["after"], "at_us", "11"), (t, "wait_depths", []),
                          (t, "wait_depths", ["33"]), (t, "wait_depths", ["0", "32"]),
                          (t, "image_opportunities", waves[:2]), (pages[127], "writer_return_us", "11"),
                          (t["jobs"][1], "first_read_start_us", "9"), (t["sweeps"][1], "manifest_end_us", "14")):
        old, row[key] = row[key], bad
        reject(oracle, check, key)
        row[key] = old
    t, pages = sample()
    t["drain_batches"][0]["removals"] = []
    t["drain_batches"][1]["removals"].insert(0, dict(removed_us="10", depth_before_pop="32"))
    for row in (t["image_opportunities"][0]["after"], t["image_opportunities"][1]["before"]):
        row.update(depth="32", pops="0")
    delays, calls, _ = check()
    oracle.check(calls == 2 and delays[0]["popped"] == 0, "an exhausted allowance need not make progress")

    for mode in (None, *M["MODES"]):
        pattern = M["GAPS"]["activity_pattern"]("mixed", mode)
        idle = "Q" if mode in ("notify", "both") else "L"
        pre = "D" if mode in ("drain", "both") else ""
        steps = "RSPLPIBW" + ("P" + idle + "PDP" + pre + "IB") * 3 + "PJKF"
        oracle.check(re.fullmatch(pattern, steps) and not re.fullmatch(pattern, steps.replace("PIBW", "PDIBW"))
                     and not re.fullmatch(pattern, steps.replace("IBP", "DDIBP", 1))
                     and not re.fullmatch(pattern, steps.replace("IBWP" + idle, "IBWP" + ("L" if idle == "Q" else "Q"))),
                     "initial image, polling strategy and single bounded advance")
    order = M["ORDER"]
    blocks = [order[i:i + 4] for i in range(0, len(order), 4)]
    oracle.check(all(set(col) == set(M["MODES"]) for col in [*blocks, *zip(*blocks)])
                 and len({pair for block in blocks for pair in zip(block, block[1:])}) == 12, "balanced order")
    runs = [(dict(mode=mode, receipt_sha256=str(i), image_delays=delays, pre_image_calls=2,
                  writer_wait=dict(sum_us=1), outside_drain=dict(sum_us=1), during_image=dict(sum_us=0),
                  during_idle=dict(sum_us=1), queue_wait_returns=dict(total=2, at_threshold=1)), [i, i + 10])
            for i, mode in enumerate(order)]
    pooled = M["summarize"](runs)["modes"]["baseline"]
    oracle.check(pooled["read_end_to_close"] == dict(samples=8, sum_us=100, max_us=23, p50_us=11,
                                                    p95_us=23, p99_us=23), "pool raw pages in balanced order")
    for bad in (runs[:-1], runs[::-1], runs * 2):
        reject(oracle, lambda: M["summarize"](bad), "partial, reordered or duplicated series")


def replay(oracle, path):
    raw = path.read_bytes()
    data = json.loads(raw.decode("utf-8-sig"), object_pairs_hook=M["LOAD"]["unique_object"])
    report, close = M["analyze"](data)
    seen = set()
    M["read"](raw, seen)
    reject(oracle, lambda: M["read"](json.dumps(data, sort_keys=True).encode(), seen),
           "reformatted copy of the same measured workload")
    cli = subprocess.run([sys.executable, "-I", "-B", str(SCRIPT), "--input", str(path)],
                         capture_output=True, timeout=240)
    oracle.check(cli.returncode == 0 and json.loads(cli.stdout) == dict(
        report, receipt_sha256=hashlib.sha256(raw).hexdigest()), "command output and recording digest")
    trial = data["runs"][1]
    pages = [j for j in trial["jobs"] if j["schema"] == "kn.page_io.v1"]
    oracle.check(len(close) == len(pages) == 1024 and report["events_popped"] == 2069 and
                 report["read_end_to_close"]["p99_us"] == sorted(
                     int(p["close_end_us"]) - int(p["read_end_us"]) for p in pages)[1013],
                 "complete fixed population and nearest-rank P99")
    scans = [i for i, a in enumerate(trial["consumer_activities"]) if a["task"] == "image"]
    for wave, index in enumerate(scans[1:], 1):
        earlier, later = trial["consumer_activities"][index - 1:index + 1]
        batches = trial["drain_batches"][int(earlier["after_drains"]):int(later["after_drains"])]
        result = report["image_delays"][wave - 1]
        manifest = int(trial["sweeps"][wave]["manifest_end_us"])
        oracle.check(result["served"] == bool(batches) and result["popped"] == sum(len(b["removals"]) for b in batches)
                     and result["barrier_to_manifest_us"] == manifest - int(pages[wave * 128 - 1]["writer_return_us"]),
                     "caller ordinals, actual pre-image pops and page-to-manifest interval")
    for row, key, bad in ((data, "mode", "other"), (trial["image_opportunities"][0]["before"], "pops", "999999"),
                          (trial, "wait_depths", trial["wait_depths"] + ["1"]), (trial, "replayed", "3"),
                          (trial["reopened"][0], "sha256", "0" * 64)):
        old, row[key] = row[key], bad
        reject(oracle, lambda: M["analyze"](data), key)
        row[key] = old
    oracle.check(M["analyze"](data)[0] == report, "restored recording")
    return report["checks"]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", nargs="+", type=Path, default=[], help="optional native recordings")
    args = parser.parse_args()
    oracle = Oracle()
    controls(oracle)
    extra = sum(replay(oracle, path) for path in args.input)
    print(f"image drain controls={oracle.checks} replay_checks={extra} files={len(args.input)}")


if __name__ == "__main__":
    main()
