"""Controls for diagnostic recording stages and optional native, private workloads."""
import argparse
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile

SCRIPT = Path(__file__).with_name("analyze-record-events.py")
M = runpy.run_path(str(SCRIPT))
Oracle = M["CHECK"]["Oracle"]


def reject(oracle, fn, message):
    try:
        fn()
    except (AssertionError, IndexError, KeyError, TypeError, ValueError):
        oracle.check(True, message)
    else:
        raise AssertionError(f"accepted {message}")


def controls(oracle):
    keys = M["STAGES"]
    prefix = list(keys[:6])
    base = prefix + ["ring_lock", "ring_store"]
    write = base + ["encode", "log_lock", "log_open", "write"]
    samples = [
        ("filtered", prefix),
        ("inactive", base + ["log_probe", "log_return"]),
        ("failed", base + ["encode", "log_return"]),
        ("closed", base + ["log_probe", "encode", "log_lock", "log_return"]),
        ("failed", write[:-1] + ["log_return"]),
        ("failed", write + ["log_return"]),
        ("written", write + ["flush", "log_return", "output"]),
    ]
    for state, before in samples:
        ends = before + ["return"]
        ticks = {k: str(i) for i, k in enumerate(ends)}
        cost = dict(log_state=state, print_queued="output" in ends,
                    event_sequence="0" if state == "filtered" else "1",
                    flush_succeeded=False if "flush" in ends else None, record_stage_ends_us=ticks)
        row = dict(record_cost=cost, record_begin_us="0", record_end_us=ticks["return"])
        elapsed = M["stages"](oracle, row)
        oracle.check(list(elapsed) == ends and elapsed["prepare"] == 0 and
                     sum(elapsed.values()) == len(ends) - 1, "only observed costs are sampled")
        for key in ends:
            original = ticks[key]
            for bad in ("-1", "00", "18446744073709551616", 1, True, None, str(len(ends))):
                ticks[key] = bad
                reject(oracle, lambda: M["stages"](Oracle(), row), "bad or reversed stage endpoint")
            ticks[key] = original
        for key in keys:
            altered = deepcopy(row)
            t = altered["record_cost"]["record_stage_ends_us"]
            if key in t:
                if key == "log_probe" and state == "closed":
                    continue
                del t[key]
            else:
                if key == "log_probe" and state in ("written", "failed"):
                    continue
                t[key] = "0"
            # A failed open and failed write are both possible.
            if state == "failed" and key == "write" and key in ticks:
                continue
            reject(oracle, lambda: M["stages"](Oracle(), altered), f"invalid {key} on {state}")
        for key, bad in (("flush_succeeded", 1), ("print_queued", 0), ("log_state", "unknown"),
                         ("event_sequence", "1" if state == "filtered" else "0")):
            altered = deepcopy(row)
            altered["record_cost"][key] = bad
            reject(oracle, lambda: M["stages"](Oracle(), altered), f"invalid {key}")
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "private.json"
        for raw in (b'{"x":1,"x":2}', b'[]', b'"\xff"', b'{}'):
            path.write_bytes(raw)
            result = subprocess.run([sys.executable, "-B", "-I", str(SCRIPT), "--input", str(path)],
                                    capture_output=True, timeout=60)
            oracle.check(result.returncode == 1 and not result.stdout and
                         result.stderr.startswith(b"record event analysis failed ("), "malformed CLI input")


def replay(oracle, path):
    raw = path.read_bytes()
    data = json.loads(raw.decode("utf-8-sig"), object_pairs_hook=M["LOAD"]["unique_object"])
    report = M["analyze"](data)
    fixture = data["schema"] == "kn.record_events_test.v1"
    trials = data.get("trials", data.get("runs"))
    result = subprocess.run([sys.executable, "-B", "-I", str(SCRIPT), "--input", str(path), "--require-complete"],
                            capture_output=True, timeout=180)
    expected = dict(report, receipt_sha256=hashlib.sha256(raw).hexdigest(), binary_sha256=None)
    oracle.check(result.returncode == (0 if report["all_receipts_present"] else 3) and
                 json.loads(result.stdout) == expected, "CLI hash and partial reporting coverage")
    oracle.check(len(trials) == len(report["trials"]), "one report per trial")
    for trial, out in zip(trials, report["trials"]):
        rows = [r for b in trial["drain_batches"] for r in b["removals"]]
        times = [int(r["record_end_us"]) - int(r["record_begin_us"]) for r in rows]
        oracle.check(sum(times) == sum(out[p]["record_time"]["sum_us"] for p in ("normal", "shutdown")),
                     "raw record time reconciles across phases")
        first = rows[0]
        for obj, key, bad in ((first, "pop_number", "2"), (first, "record_cost", {}),
                              (first["record_cost"], "event_sequence", "1" if trial["name"] == "filtered" else "0"),
                              (first["record_cost"]["record_stage_ends_us"], "return", "0"),
                              (trial["drain_summary"]["normal"]["record_cost"], "invalid_timelines", "1"),
                              (trial["drain_summary"]["shutdown"]["record_cost"], "log_states", {})):
            old = obj[key]
            obj[key] = bad
            reject(oracle, lambda: M["recording"](Oracle(), trial, fixture) if key != "pop_number" else
                   M["DRAIN"]["drains"](Oracle(), trial, trial["drain_summary"]["collection_id"],
                                        data["schema"] == "kn.page_reporting_test.v1", record_fixture=fixture),
                   f"mutated {key}")
            obj[key] = old
        if not fixture:
            # These workers have no live output, even if all aggregate
            # counters agree with a spurious zero-length print attempt.
            changed = deepcopy(trial)
            sample = next(r for b in changed["drain_batches"] for r in b["removals"])
            stamps = sample["record_cost"]["record_stage_ends_us"]
            stamps["output"] = stamps["log_return"]
            phase = next("shutdown" if b["shutdown"] else "normal" for b in changed["drain_batches"] if b["removals"])
            summary = changed["drain_summary"][phase]["record_cost"]["record_stages"]
            summary["output"]["samples"] = "1"
            reject(oracle, lambda: M["recording"](Oracle(), changed, False), "invented print and matching summary")
            old = first["record_cost"]["event_sequence"]
            first["record_cost"]["event_sequence"] = rows[1]["record_cost"]["event_sequence"]
            reject(oracle, lambda: M["recording"](Oracle(), trial, False), "duplicate ring sequence")
            first["record_cost"]["event_sequence"] = old
    if fixture:
        by_name = {t["name"]: t for t in trials}
        # Recompute the export digest after replacing the synthetic source.
        forged = deepcopy(by_name["idle"])
        first_line = bytes.fromhex(forged["first_utf8_hex"]).replace(b'"fixture"', b'"changed"')
        digest = hashlib.sha256()
        for i in range(256):
            digest.update(first_line.replace(b'"seq":1,', f'"seq":{i+1},'.encode())
                          .replace(b'"row/0"', f'"row/{i}"'.encode()))
        forged.update(first_utf8_hex=first_line.hex(), saved_sha256=digest.hexdigest())
        reject(oracle, lambda: M["fixture_trial"](Oracle(), forged), "forged source with recomputed hash")
        for name, key, bad in (("logging", "event_log_sha256", None), ("rotate", "file_sizes", []),
                               ("idle", "first_utf8_hex", "00"), ("display", "print_count", "0"),
                               ("stop_closed", "logged", "32"), ("stop_open", "log_bytes", "0"),
                               ("quiet", "suppressed", "16"), ("throttled", "print_count", "16"),
                               ("filtered", "ring_size", "4"), ("evict", "evicted", "0"),
                               ("open_failed", "saved_sha256", "0" * 64), ("write_failed", "dropped", "1"),
                               ("idle", "current_format_us", []), ("logging", "reference_format_us", ["-1"] * 256)):
            trial = by_name[name]
            old = trial[key]
            trial[key] = bad
            reject(oracle, lambda: M["fixture_trial"](Oracle(), trial), f"{name} {key}")
            trial[key] = old
        # A legal log outcome on the wrong path is still a fixture failure.
        for name, wrong in (("stop_open", "logging"), ("write_failed", "open_failed"),
                            ("throttled", "quiet"), ("stop_closed", "stop_open")):
            row = next(r for b in by_name[name]["drain_batches"] for r in b["removals"])
            reject(oracle, lambda: M["check_fixture_record"](Oracle(), wrong, row, M["stages"](Oracle(), row)),
                   f"swapped {name} and {wrong}")
        for key in ("driver_loaded", "passed"):
            data[key] = not data[key]
            reject(oracle, lambda: M["analyze"](data), f"wrong {key}")
            data[key] = not data[key]
    oracle.check(M["analyze"](data) == report, "restored data replays without side effects")
    return report["checks"]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, action="append", default=[], help="optional native JSON to replay")
    args = parser.parse_args()
    oracle = Oracle()
    controls(oracle)
    extra = sum(replay(oracle, path) for path in args.input)
    print(f"record-events controls={oracle.checks} replay_checks={extra} files={len(args.input)}")


if __name__ == "__main__":
    main()
