"""Compare two CLR sample lifetimes with source events, earlier pages and controlled edits."""
import argparse
from collections import Counter
from copy import deepcopy
import json
from pathlib import Path
import runpy
import subprocess
import tempfile
import uuid

HISTORY = runpy.run_path(str(Path(__file__).with_name("test-etl-clr-history.py")))
API, CLR, SCHEDULE = (HISTORY[k] for k in ("API", "CLR", "SCHEDULE"))
digest, command, query = (API[k] for k in ("digest", "command", "query"))


def comparison(a, b, relation, *, method=None, start=None, thread=None, cpu=None, ticks=None, gap=None, adjacent=None):
    return dict(first_sample_ordinal=a, second_sample_ordinal=b, relation=relation, same_method_id=method,
                same_start=start, same_thread_bracket=thread, same_scheduled_cpu=cpu, ticks_between_samples=ticks,
                ticks_unload_to_load=gap, adjacent_at_start=adjacent)


def pair(exe, args, expected, path, samples=None, partial=False):
    rc = 1 if partial else 0
    raw = command(exe, args, rc)
    doc = json.loads(raw)
    assert doc["schema"] == "kn.etl_profile.v12" and doc["status"] == ("partial" if partial else "read")
    assert doc["after"] is doc["next_after"] is None and doc["clr_sample_pair"] == expected
    assert [s["sample_ordinal"] for s in doc["samples"]] == [expected[k+"_sample_ordinal"] for k in ("first", "second")]
    path.write_bytes(raw)
    cursor = ""
    for mode, offset, limit in (("named", 0, 1), ("observe", 1, 1), ("offline", 0, 128)):
        extra = ["/cursor", cursor] if offset else []
        out = query(exe, path, "/limit", limit, *extra, "/json", mode=mode, rc=rc)
        assert out["reported_clr_sample_pair"] == expected and out["samples_total"] == 2
        assert out["source_page"]["source_after"] is out["source_page"]["source_next_after"] is None
        for row, imported in zip(doc["samples"][offset:offset+limit], out["samples"], strict=True):
            assert row["clr_history"] == imported["reported_clr_history"]
            assert int(imported["sequence"]) == row["sample_ordinal"] and imported["code_version"] is None
        if samples is not None:
            API["assert_page"](out, raw, doc, samples, offset, limit)
        cursor = out["next_cursor"]
    proof = API["replay"](exe, args, digest(raw), digest(raw), doc["status"])
    assert proof["after"] is None and proof["limit"] == 2
    for key in ("first_sample_ordinal", "second_sample_ordinal"):
        assert proof[key] == expected[key]
    return doc


def real_pairs(exe, baseline, etl, pin, folder):
    processes, methods = CLR["ProcessOracle"](), CLR["ClrOracle"]()
    total, samples, threads, _, switches = CLR["BASE"]["oracle"](
        etl, folder, False, True, processes=processes, clr=methods, include_samples=True)
    assert (total, len(samples), len(switches)) == (877318, 18556, 168474)
    windows = SCHEDULE["expected_windows"](samples, switches)
    path = folder / "public pair.json"
    args = ["--etl-profile", etl, "--sha256", pin]
    counts, cache = Counter(), {}
    cases = [(3295, 3532, "same_lifetime"), (4749, 4905, "same_lifetime"), (3295, 3509, "different_ranges"),
             (3201, 3509, "lifetime_unqualified"), (3509, 3510, "lifetime_unqualified"), (1, 18556, "lifetime_unqualified")]
    for a, b, relation in cases:
        expected = comparison(a, b, relation)
        if relation != "lifetime_unqualified":
            x, y = samples[a-1], samples[b-1]
            assert x[4] == y[4] and x[2] != y[2]
            same = relation == "same_lifetime"
            expected = comparison(a, b, relation, method=same, start=same, thread=True, cpu=False, ticks=str(y[1]-x[1]))
        doc = pair(exe, [*args, "--clr-pair", a, b], expected, path, samples)
        methods.compare(doc, processes, cache, counts)
        for row in doc["samples"]:
            i = row["sample_ordinal"]-1
            one = json.loads(command(baseline, [*args, "--clr-history", "--after", i, "--limit", 1]))
            assert one["samples"] == [row]
            if row["clr_history"] is not None:
                assert SCHEDULE["check_row"](row, samples[i], windows[i], threads) == "running_on_cpu"
        if relation != "lifetime_unqualified":
            left, right = [s["clr_evidence"]["witnesses"][0] for s in doc["samples"]]
            assert (left == right) == same
            if not same:
                x, y = sorted((methods.points[w["before_record"]] for w in (left, right)),
                              key=lambda e: int(e["method_start"], 0))
                assert int(x["method_start"], 0)+x["method_size"] <= int(y["method_start"], 0)
    print("Windows ETL and v11 comparison", len(cases), "pairs", counts)


def controlled(real, shift=0, second_ip=0):
    # Keep a real thread and its switch window. Only the edited page has
    # these two lifetimes and a second sample inside the same running interval.
    doc = deepcopy(real)
    first, = doc["samples"]
    load, end = doc["clr_records"]
    record, tick = first["record_ordinal"], int(first["raw_timestamp"])
    ip, start = int(first["instruction_pointer"], 0), int(load["method_start"], 0)
    second = deepcopy(first)
    second.update(sample_ordinal=3639, record_ordinal=record+200, raw_timestamp=str(tick+200),
                  instruction_pointer=hex(ip+second_ip))
    schedule = second["sample_schedule"]
    schedule["ticks_since_switch_in"] = str(int(schedule["ticks_since_switch_in"])+200)
    schedule["ticks_to_switch_out"] = str(int(schedule["ticks_to_switch_out"])-200)
    retired = dict(end, record_ordinal=record+2, raw_timestamp=str(tick+2))
    new = dict(load, record_ordinal=record+150, raw_timestamp=str(tick+150), method_start=hex(start+shift))
    end["method_start"] = new["method_start"]
    first["clr_evidence"]["witnesses"][0]["after_record"] = record+2
    second["clr_evidence"].update(method_offset=hex(ip+second_ip-start-shift),
                                  witnesses=[dict(before_record=record+150, after_record=end["record_ordinal"])])
    first["clr_history"]["ticks_to_unload"] = "2"
    second["clr_history"].update(ticks_since_load="50", ticks_to_unload=str(int(end["raw_timestamp"])-tick-200))
    if not shift:
        first["clr_history"].update(next_load_record=record+150, next_unload_record=end["record_ordinal"],
                                    next_same_method_id=True, next_covers_ip=True)
        second["clr_history"].update(previous_load_record=load["record_ordinal"], previous_unload_record=record+2,
                                     previous_same_method_id=True, previous_covers_ip=True)
    for key in ("load_events", "unload_events"):
        doc["clr_source"][key] += 1
    doc["clr_source"]["retained_events"] += 2
    reuse = start+shift <= ip and ip+second_ip < start+load["method_size"]
    relation = "range_reused" if reuse else "range_overlap_only"
    doc.update(schema="kn.etl_profile.v12", samples=[first, second], after=None, next_after=None,
               clr_records=[load, retired, new, end],
               clr_sample_pair=comparison(3509, 3639, relation, method=True, start=not shift, thread=True, cpu=True,
                                          ticks="200", gap="148" if reuse else None, adjacent=None if shift else True))
    return doc


def controls(exe, etl, pin, folder):
    args = ["--etl-profile", etl, "--sha256", pin]
    path = folder / "controls.json"
    one = json.loads(command(exe, [*args, "--clr-history", "--after", 3508, "--limit", 1]))
    raw = command(exe, [*args, "--clr-pair", 3509, 3639])

    def check(doc, valid):
        path.write_text(json.dumps(doc), encoding="utf-8")
        out = query(exe, path, "/limit", 1, mode="named", rc=0 if valid else 1)
        if valid:
            assert out["reported_clr_sample_pair"] == doc["clr_sample_pair"]
            assert len(out["samples"]) == 1 and not out["query_complete"]
        else:
            assert out["status"] == "unavailable" and "reported_clr_sample_pair" not in out

    page = controlled(one)
    check(page, True)
    mismatch = API["replay"](exe, [*args, "--clr-pair", 3509, 3639], digest(path.read_bytes()), digest(raw), "read", False)
    assert mismatch["after"] is None and (mismatch["first_sample_ordinal"], mismatch["second_sample_ordinal"]) == (3509, 3639)
    # Both samples in the overlap, then the second IP exactly at the
    # exclusive end of the first range and the first IP below the second.
    size = one["clr_records"][0]["method_size"]
    offset = int(one["samples"][0]["clr_evidence"]["method_offset"], 0)
    check(controlled(one, 8, 1), True)
    check(controlled(one, 8, size-offset), True)
    check(controlled(one, offset+1, 1), True)
    other = deepcopy(page)
    for point in other["clr_records"][2:]:
        point["method_id"] = hex(int(point["method_id"], 0)+1)
    other["samples"][0]["clr_history"]["next_same_method_id"] = False
    other["samples"][1]["clr_history"]["previous_same_method_id"] = False
    other["clr_sample_pair"]["same_method_id"] = False
    check(other, True)

    # A third, unsampled lifetime at the same start makes the selected
    # lifetimes non-adjacent. History on each side must name the middle one.
    middle = deepcopy(page)
    n, tick = page["samples"][0]["record_ordinal"], int(page["samples"][0]["raw_timestamp"])
    middle["clr_records"][2:2] = [dict(point, record_ordinal=n+j, raw_timestamp=str(tick+j))
                                   for j, point in enumerate(page["clr_records"][:2], 10)]
    for key in ("load_events", "unload_events"):
        middle["clr_source"][key] += 1
    middle["clr_source"]["retained_events"] += 2
    middle["samples"][0]["clr_history"].update(next_load_record=n+10, next_unload_record=n+11)
    middle["samples"][1]["clr_history"].update(previous_load_record=n+10, previous_unload_record=n+11)
    middle["clr_sample_pair"]["adjacent_at_start"] = False
    check(middle, True)
    middle["clr_sample_pair"]["adjacent_at_start"] = True
    check(middle, False)

    # A referenced contradictory sample may be absent from this selection.
    # The same reference is impossible with no omitted sample in the gap.
    conflict = deepcopy(page)
    for row in conflict["samples"]:
        row["sample_migration"].update(relation="thread_sample_conflict", conflicting_sample_record=n+12,
                                       off_cpu_ticks=None, process_start_record=None, image_load_phase="unqualified",
                                       clr_load_phase="unqualified")
    check(conflict, True)
    conflict["samples"][1]["sample_ordinal"] = conflict["clr_sample_pair"]["second_sample_ordinal"] = 3510
    check(conflict, False)
    for key, value in page["clr_sample_pair"].items():
        changed = deepcopy(page)
        changed["clr_sample_pair"][key] = not value if type(value) is bool else None
        check(changed, False)
    for key, value in (("after", 3508), ("next_after", 3639), ("schema", "kn.etl_profile.v11"),
                       ("schema", "kn.etl_profile.v012"), ("samples", page["samples"][:1]),
                       ("samples", page["samples"][::-1]), ("samples", page["samples"]*2)):
        check(dict(page, **{key: value}), False)
    for ordinal in (0, 3508, 3509, 3708, 3710, 18557):
        changed = deepcopy(page)
        changed["samples"][1]["sample_ordinal"] = changed["clr_sample_pair"]["second_sample_ordinal"] = ordinal
        check(changed, False)
    broken = deepcopy(page)
    broken["samples"][1]["clr_history"]["previous_unload_record"] += 1
    check(broken, False)
    broken = deepcopy(page)
    broken["clr_records"][2]["raw_timestamp"] = broken["clr_records"][1]["raw_timestamp"]
    check(broken, False)
    missing = deepcopy(page)
    del missing["clr_sample_pair"]
    check(missing, False)
    check(dict(one, clr_sample_pair=page["clr_sample_pair"]), False)
    print("Controlled reuse, shared byte boundaries, non-adjacent loads, sparse conflicts and edits passed")


def cli(exe, etl, pin, folder):
    args = ["--etl-profile", etl, "--sha256", pin]
    flags = ["--clr-pair", 3295, 3532]
    for extra in ([], [1], [0, 1], [1, 0], [1, 1], [2, 1], [1, 2000001], ["-1", 2], [1, 2, 3],
                  [1, 2, *flags], [1, 2, "--limit", 2], [1, 2, "--after", 0]):
        assert not command(exe, [*args, "--clr-pair", *extra], rc=2)
    for option in ("--limit", "--after"):
        assert not command(exe, [*args, option, 1, *flags], rc=2)
    for flag in ("--etl-switches", "--etl-hard-faults", "--etl-disk-io"):
        assert not command(exe, [flag, *args[1:], *flags], rc=2)
    for extra in ([], ["--check-page", "5"*64]):
        missing = json.loads(command(exe, [*args, "--clr-pair", 1, 18557, *extra], rc=1))
        assert missing["status"] == "sample_not_observed" and "clr_sample_pair" not in missing
        assert (missing["first_sample_ordinal"], missing["second_sample_ordinal"]) == (1, 18557)
        assert missing["source_status"] == "read"
        if extra:
            assert missing["after"] is None and missing["page_bytes_match"] is None
        else:
            assert missing["decoded_samples"] == 18556
    path = folder / "input.json"
    expected = comparison(3295, 3532, "same_lifetime", method=True, start=True, thread=True, cpu=False, ticks="1492299")
    extra = ["--thread-evidence", "--sample-schedule", "--sample-migration", "--image-evidence", "--process-evidence",
             "--clr-history", "--build-evidence", "--capture-settings", "--clr-evidence", "--reference-image",
             exe, digest(exe.read_bytes())]
    pair(exe, [*args, *flags, *extra], expected, path)
    pair(exe, [*args, *extra, *flags], expected, path)
    short = folder / "short.etl"
    short.write_bytes(etl.read_bytes()[:-1])
    doc = pair(exe, ["--etl-profile", short, "--sha256", digest(short.read_bytes()), *flags],
               comparison(3295, 3532, "coverage_unqualified"), path, partial=True)
    assert doc["buffer_comparison"] == "fewer_than_declared" and all(s["clr_history"] is None for s in doc["samples"])
    miss = json.loads(command(exe, ["--etl-profile", short, "--sha256", doc["source_sha256"],
                                    "--clr-pair", 1, 18557], rc=1))
    assert miss["status"] == "sample_not_observed" and miss["source_status"] == "partial"
    print("CLI bounds, combined flags, missing sample, truncated source and replay passed")


def timed_trace(exe, workload, reader, folder):
    session = uuid.uuid4().hex
    path = folder / f"{session}.etl"
    result = subprocess.run([workload, path, session, "sample-reuse"], capture_output=True, check=True, timeout=90)
    lines = result.stdout.splitlines()
    assert len(lines) == 7 and lines[-1] == b"stopped 0 0 0"
    pin = digest(path.read_bytes())
    methods = HISTORY["WorkloadEvents"](f"KnArithmetic_{session}_")
    records, samples, *_ = CLR["BASE"]["oracle"](path, folder, False, clr=methods)
    assert records and not samples and set(methods.methods) == set("123456")
    output = command(reader, [path, len(methods.points), "--private-history"]).decode("ascii")
    assert "mismatches=0" in output and len(methods.by_pid) == 1
    rows = [tuple(map(int, line.split()[1:])) for line in output.splitlines() if line.startswith("lifetime ")]
    history = {r[:2]: r[2:] for r in rows}
    assert len(rows) == len(history)
    previous, last, identities, reused = 0, {}, set(), 0
    for i, line in enumerate(lines[:-1], 1):
        label, *fields = line.split()
        serial, pid, tid, begin, end, hz, calls, total = map(int, fields)
        assert label == b"window" and serial == i and tid > 0 and hz > 0 and calls > 0
        assert end-begin >= hz//4 and total == (7*i+9)*1_000_000
        identities.add((pid, tid, hz))
        a, b = methods.methods[str(i)]
        assert (a["action"], b["action"]) == ("load", "unload")
        assert a["header_process_id"] == b["header_process_id"] == pid
        assert previous < int(a["raw_timestamp"]) < begin < end < int(b["raw_timestamp"])
        previous = int(b["raw_timestamp"])
        key = a["record_ordinal"], b["record_ordinal"]
        assert key in history and key[0] < key[1]
        start = a["method_start"]
        if start in last:
            before = last[start]
            assert history[before][2:] == key and history[key][:2] == before
            reused += 1
        last[start] = key
    assert len(identities) == 1 and reused
    failure = json.loads(command(exe, ["--etl-profile", path, "--sha256", pin, "--clr-pair", 1, 2], rc=1))
    assert failure["status"] == "sample_not_observed" and "clr_sample_pair" not in failure
    assert digest(path.read_bytes()) == pin
    print("Timed CLR workload", len(methods.points), "declarations, 6 windows, reused starts", reused, "CPU samples", len(samples))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("exe", "baseline", "etl", "workload", "reader"):
        parser.add_argument("--"+key, type=Path, required=True)
    parser.add_argument("--sha256", required=True)
    args = parser.parse_args()
    exe, etl = args.exe.resolve(strict=True), args.etl.resolve(strict=True)
    pin = args.sha256.lower()
    assert digest(etl.read_bytes()) == pin
    with tempfile.TemporaryDirectory(prefix="kn-etl-pair-") as temp:
        folder = Path(temp)
        controls(exe, etl, pin, folder)
        cli(exe, etl, pin, folder)
        for _ in range(3):
            timed_trace(exe, args.workload.resolve(strict=True), args.reader.resolve(strict=True), folder)
        real_pairs(exe, args.baseline.resolve(strict=True), etl, pin, folder)
    assert digest(etl.read_bytes()) == pin


if __name__ == "__main__":
    main()
