"""Compare the controller's bounded timing summary with independent, full request histories."""

from bisect import bisect_left
from itertools import accumulate
from pathlib import Path
import json
import os
import random
import runpy
import subprocess
import tempfile


CONTROLLER = r"""
#include "TimelineDrainTiming.h"
#include <iostream>
#include <string>
#include "writer.inl"

int main()
{
    uint64_t start, duration, calls;
    while (std::cin >> start >> duration >> calls)
    {
        TimelineDrainTiming t;
        t.Begin(start);
        for (uint64_t index = 0; index < calls; ++index)
        {
            uint64_t queued, entered, returned, published, rows;
            bool ok, valid;
            if (!(std::cin >> queued >> entered >> returned >> published >> ok >> valid >> rows)) { return 2; }
            t.Observe(queued, entered, returned, published, ok, valid, rows);
        }
        t.Finish(start + duration);
        if (!t.Valid) { return 3; }
        std::wcout << DrainTimingJson(t) << L'\n';
    }
    return std::cin.eof() ? 0 : 1;
}
"""


def windows():
    # Each attempt is (queue time, service time, publication delay, idle
    # time, outcome). -2 is failure, -1 invalid, 0 empty, positive is rows.
    yield [], 0, 0
    yield [], 0, 10**9
    yield [(0, 0, 0, 0, 0)] * 300, 0, 0
    yield [(99, 10, 2, 0, -2), (0, 9, 1, 0, -1)], 30, 2
    yield [(1, 2, 2, 0, 1), (0, 5, 0, 0, 2)], 0, 5
    for k in range(13):
        for delta in (-1, 0, 1):
            n = 4 ** k + delta
            yield [(n, n, n, n, 1), (0, n, 0, 0, -2)], 0, n
    rng = random.Random(819)
    for _ in range(500):
        rows = [(rng.randrange(17), rng.randrange(513), rng.randrange(8), rng.randrange(401),
                 rng.choice([-2, -1, 0, 0, 1, 8, 1024])) for _ in range(rng.randrange(1, 71))]
        yield rows, rng.randrange(sum(rows[0][:4]) + 1), rng.randrange(3001)
    # Fixed and changing synthetic clocks, over 24 h of idle time.
    yield [(8, 150, 6, 1_000_000, 1)] * 100_000, 0, 3000
    yield [(k % 79, k % 1009, k % 13, k % 4001, [-2, -1, 0, 4, 19][k % 5])
           for k in range(40, 100_040)], 73, 5_000_001


def summarize(rows, overlap, tail, wire):
    start = 10**10
    at = start - overlap
    records = []
    by_stage = dict(wait=[], read=[], failed_read=[], publish=[])
    times, outcomes = [], []
    for wait, call, publish, idle, outcome in rows:
        queued, entered, returned, at = accumulate([at + idle, wait, call, publish])
        ok, good = int(outcome != -2), int(outcome >= 0)
        records.append((queued, entered, returned, at, ok, good, max(outcome, 0)))
        by_stage["wait"].append(wait)
        by_stage["read" if ok else "failed_read"].append(call)
        by_stage["publish"].append(publish)
        outcomes.append(outcome)
        if good:
            times.append(at - start)
    end = at + tail - start
    print(start, end, len(rows), file=wire)
    for row in records:
        print(*row, file=wire)
    cuts = [0, *times, end]
    replies = [-1] + [i for i, n in enumerate(outcomes) if n >= 0] + [len(rows)]
    gaps = by_stage["gaps"] = [b - a for a, b in zip(cuts, cuts[1:])]
    k = gaps.index(max(gaps))
    inside = outcomes[replies[k] + 1:replies[k + 1]]
    result = dict(clock="store_steady_us", duration=end, before_arm=sum(r[0] < start for r in records),
                  valid=len(times), empty=outcomes.count(0), first=times[0] if times else None,
                  last=times[-1] if times else None, longest_start=cuts[k],
                  longest_failures=inside.count(-2), longest_invalid=inside.count(-1))
    upper = [0, 1, 4, 16, 64, 256, 1024, 4096, 16384, 65536, 262144, 1048576, 4194304, 16777216]
    bounds = {}
    for name, values in by_stage.items():
        values.sort()
        maximum = max(values, default=None)
        bins = [0] * 15
        for n in values:
            bins[bisect_left(upper, n)] += 1
        result[name] = dict(count=len(values), sum=sum(values), max=maximum, bins=bins)
        bounds[name] = {}
        for p in (50, 95, 99):
            bound = None
            if values:
                exact = values[(len(values) * p - 1) // 100]
                bound = min((u for u in upper if u >= exact), default=maximum)
                bound = min(bound, maximum)
            bounds[name][f"p{p}"] = bound
    successful = [v for v in outcomes if v != -2]
    data = dict(samples=len(successful), failures=outcomes.count(-2), invalid=outcomes.count(-1),
                rows=sum(max(v, 0) for v in successful), baseline="first")
    if successful:
        data["begin"], data["end"] = (dict(valid=v >= 0, rows=max(0, v)) for v in (successful[0], successful[-1]))
    return data, result, bounds


def main():
    if not __debug__:
        raise RuntimeError("assertions required")
    root = Path(__file__).resolve().parents[1]
    reader = runpy.run_path(str(root / "tools/analyze-record-events.py"))
    oracle = reader["CHECK"]["Oracle"]()
    pipeline = (root / "user/KernelMonitorPipeline.cpp").read_text(encoding="utf-8-sig")
    writer = pipeline[pipeline.index("    std::wstring DrainDistributionJson("):
                      pipeline.index("    std::wstring LiveAdmissionJson(")]
    env = os.environ.copy()
    for key in ("CL", "_CL_", "LINK", "_LINK_"):
        env.pop(key, None)
    with tempfile.TemporaryDirectory(prefix="kn-drain-time-") as directory:
        folder = Path(directory)
        (folder / "test.cpp").write_text(CONTROLLER, encoding="utf-8")
        (folder / "writer.inl").write_text(writer, encoding="utf-8")
        subprocess.run(["cl.exe", "/nologo", "/W4", "/WX", "/O2", "/EHsc", "/std:c++17", "/utf-8",
                        f"/I{root / 'user'}", "test.cpp"], cwd=folder, env=env, check=True, timeout=120)
        with (folder / "requests.txt").open("w+", encoding="ascii") as wire:
            expected = [summarize(*window, wire) for window in windows()]
            wire.seek(0)
            run = subprocess.run([folder / "test.exe"], stdin=wire, stdout=subprocess.PIPE, cwd=folder,
                                 check=True, timeout=120)
        lines = run.stdout.splitlines()
        assert len(lines) == len(expected)
        for i, (line, (data, timing, bounds)) in enumerate(zip(lines, expected)):
            actual = json.loads(line, object_pairs_hook=reader["LOAD"]["unique_object"])
            assert timing == actual, i
            reader["drain_timing"](oracle, dict(data, timing=actual))
            assert reader["drain_percentiles"](actual) == bounds, i
        print("windows", len(lines), "attempts", sum(t["wait"]["count"] for _, t, _ in expected),
              "reader checks", oracle.checks)
        for _, t, _ in expected[-2:]:
            print("valid", t["valid"], "duration", t["duration"], "longest", t["gaps"]["max"],
                  "failures", t["longest_failures"], "invalid", t["longest_invalid"])


if __name__ == "__main__":
    main()
