"""Interval counterexamples and optional challenges to a publication-load capture."""
import argparse
import copy
import hashlib
import json
from pathlib import Path
import random
import runpy
import subprocess
import sys
import tempfile

SCRIPT = Path(__file__).with_name("analyze-publication-load.py")
MODEL = runpy.run_path(str(SCRIPT))
CHECK = MODEL["CHECK"]


def interval_controls(oracle):
    covered = MODEL["covered"]
    oracle.check(covered([(1, 4), (4, 6), (6, 6), (6, 9)], [(4, 6)]) == [0, 2, 0, 0],
                 "touching and zero duration are not overlap")
    oracle.check(covered([(0, 20), (7, 13)], [(9, 17), (4, 10), (5, 7), (20, 20)]) == [13, 6],
                 "overlapping waits share time, overlapping service counted once")
    for first, second in (([(8, 7)], []), ([], [(8, 7)])):
        try:
            covered(first, second)
        except ValueError:
            oracle.check(True, "reversed clock")
        else:
            raise AssertionError("accepted reversed interval")
    rng = random.Random(211)
    for _ in range(256):
        waits, busy = [[sorted((rng.randrange(51), rng.randrange(51))) for _ in range(rng.randrange(12))]
                       for _ in range(2)]
        ticks = {i for a, b in busy for i in range(a, b)}
        oracle.check(covered(waits, busy) == [len(ticks.intersection(range(a, b))) for a, b in waits],
                     "integer enumeration of independent intervals")
    dist = MODEL["distribution"]
    oracle.check(dist([])["p50_us"] is None and dist([0])["p99_us"] == 0 and dist(range(1, 101)) ==
                 {"samples": 100, "sum_us": 5050, "max_us": 100, "p50_us": 50, "p95_us": 95, "p99_us": 99},
                 "nearest rank, missing and true zero")
    for value in ("-1", "001", True, 2, str(1 << 64), "３"):
        try:
            MODEL["unsigned"](value)
        except ValueError:
            oracle.check(True, "invalid unsigned field")
        else:
            raise AssertionError("noncanonical integer accepted")


def challenge(oracle, path):
    raw = path.read_bytes()
    data = json.loads(raw.decode("utf-8-sig"), object_pairs_hook=MODEL["unique_object"])
    result = MODEL["analyze"](data)
    command = [sys.executable, "-B", "-I", str(SCRIPT), "--require-overlap", "--input"]
    control = subprocess.run([*command, str(path)], capture_output=True, timeout=60)
    oracle.check(control.returncode == (0 if result["both_loads_overlap"] else 3) and
                 json.loads(control.stdout) == dict(result, receipt_sha256=hashlib.sha256(raw).hexdigest(),
                                                    binary_sha256=None), "replay matches bytes and analysis")
    # Each mutation changes one fact, so a prior, unrelated rejection cannot
    # satisfy a later check. The positive control must have passed first.
    changes = [
        (0, "jobs", 0, "collection_id", "0"),
        (0, "jobs", 1, "id", "0:4096"),
        (0, "jobs", 2, "read_source", None),
        (0, "jobs", 383, "queued_us", "0"),
        (0, "jobs", 384, "flush_start_us", "0"),
        (0, "jobs", 512, "writer_return_us", "0"),
        (0, "reopened", 1023, "sha256", "0" * 64),
        (0, "status", "capture_backpressure_waits", "0"),
        (0, "status", "capture_backpressure_us", "0"),
        (0, "status", "diagnostic_queue_dropped", "1"),
        (1, "status", "source_continuity_lost", "1"),
        (1, "status", "persistence_queue_peak", "512"),
        (1, "status", "capture_requests_traversed", "0"),
        (1, "status", "page_publication_json", "normal", "queue_wait", "samples", "0"),
        (1, "sweeps", 0, "interleaved_id", "0"),
        (1, "sweeps", 1, "trigger_read_set_id", "0"),
        (1, "sweeps", 2, "manifest_end_us", "0"),
        (1, "sweeps", 3, "segment_sequence", "2"),
        (1, "replayed", "3"),
        (2, "status", "persistence_queue_dropped", "0"),
        (2, "status", "collection_timing_json", "publication_outcome", "complete"),
        (2, "jobs", 511, "read_start_us", "1"),
        (3, "stop_before_us", "0"),
        (3, "stop_after_us", str((1 << 64) - 1)),
        (3, "sweeps", 0, "writer_shutdown", False),
        (3, "sweeps", 1, "ready_shutdown", False),
        (3, "jobs", 1, "writer_shutdown", True),
        (3, "segments", "4"),
    ]
    for *keys, value in changes:
        target = data["runs"]
        for key in keys[:-1]:
            target = target[key]
        key = keys[-1]
        old = target[key]
        oracle.check(old != value, "mutation changes a fact")
        try:
            target[key] = value
            MODEL["analyze"](data)
        except (AssertionError, ValueError):
            oracle.check(True, "negative case rejected")
        else:
            raise AssertionError(f"unnoticed mutation {keys}")
        finally:
            target[key] = old

    # Keep otherwise valid pages and recompute just the changed summary
    # buckets. All reads now have zero duration despite an active writer.
    synthetic = copy.deepcopy(data)
    for run in synthetic["runs"][:2]:
        pages = [row for row in run["jobs"] if row["schema"] == "kn.page_io.v1"]
        for page in pages:
            page["read_start_us"] = page["read_end_us"]
        summary = run["status"]["page_publication_json"]["normal"]
        for field in ("read_start_to_close", "read_call"):
            a, b = CHECK["PAGE_STAGES"][field]
            summary[field] = CHECK["page_histogram"]([int(p[b]) - int(p[a]) for p in pages])
    with tempfile.TemporaryDirectory(prefix="kn-load-controls-") as tmp:
        altered = Path(tmp) / "test.json"
        altered.write_text(json.dumps(synthetic), encoding="utf-8")
        no_overlap = subprocess.run([*command, str(altered)], capture_output=True, timeout=60)
        oracle.check(no_overlap.returncode == 3 and not json.loads(no_overlap.stdout)["both_loads_overlap"],
                     "an active writer alone cannot prove overlapping calls")
        altered.write_bytes(b'{"schema":1,"schema":2}')
        duplicate = subprocess.run([*command, str(altered)], capture_output=True, timeout=60)
        oracle.check(duplicate.returncode == 1 and not duplicate.stdout, "duplicate fields rejected")
    oracle.check(MODEL["analyze"](data) == result, "normal result after all challenges")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, help="also challenge the given private workload capture")
    args = parser.parse_args()
    oracle = CHECK["Oracle"]()
    interval_controls(oracle)
    if args.input:
        challenge(oracle, args.input)
    print(f"publication-load controls passed: {oracle.checks} checks, recording={args.input is not None}")


if __name__ == "__main__":
    main()
