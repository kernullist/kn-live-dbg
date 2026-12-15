"""Check CPU samples, CLR lifetimes and address reuse against Windows ETL records."""
import argparse
from collections import Counter, defaultdict
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import runpy
import subprocess
import tempfile
import uuid

TOOLS = Path(__file__).resolve().parent
CLR = runpy.run_path(str(TOOLS / "test-etl-clr-evidence.py"))
SCHEDULE = runpy.run_path(str(TOOLS / "test-etl-sample-schedule.py"))
API = CLR["IMPORT"]
EMPTY = {f"{side}_{key}": None for side in ("previous", "next")
         for key in ("load_record", "unload_record", "same_method_id", "covers_ip")}


def public_samples(exe, etl, pin, folder):
    processes = CLR["ProcessOracle"]()
    methods = CLR["ClrOracle"]()
    total, samples, threads, _, switches = CLR["BASE"]["oracle"](
        etl, folder, False, True, processes=processes, clr=methods, include_samples=True)
    assert (total, len(samples), len(switches)) == (877318, 18556, 168474)
    assert methods.actions == Counter(load=544, unload=463, rundown=11891)
    # This fixture never publishes two loads at the same start in a PID.
    starts = [(p["header_process_id"], p["method_start"]) for p in methods.points.values() if p["action"] == "load"]
    assert len(set(starts)) == len(starts)
    windows = SCHEDULE["expected_windows"](samples, switches)
    previous, departures = {}, {}
    for edge in switches:
        previous[edge[11]] = edge
        departures[edge[0]] = previous.pop(edge[10], None)
    path = folder / "sample page.json"
    args = ["--etl-profile", etl, "--sha256", pin, "--clr-history"]
    cache, count, phases, examples = {}, Counter(), Counter(), {}
    for offset in range(0, len(samples), 128):
        raw = API["command"](exe, [*args, "--after", offset, "--limit", 128])
        page = json.loads(raw)
        assert page["schema"] == "kn.etl_profile.v11" and page["records_seen"] == total
        path.write_bytes(raw)
        result = API["query"](exe, path, "/limit", 128)
        API["assert_page"](result, raw, page, samples, 0, 128)
        for i, row in enumerate(page["samples"], offset):
            sample = samples[i]
            CLR["BASE"]["compare_thread"](row["thread_evidence"], row, threads[sample[4]], True, True, True)
            assert row["process_evidence"] == processes.expected(row, True, True)
        methods.compare(page, processes, cache, count)
        CLR["check_reported_methods"](result, page)
        for i, (row, imported) in enumerate(zip(page["samples"], result["samples"], strict=True), offset):
            proof = row["clr_evidence"]
            expected = None
            if proof["relation"] == "load_unload":
                pair, = proof["witnesses"]
                load, unload = [methods.points[pair[k]] for k in ("before_record", "after_record")]
                left, right = int(load["raw_timestamp"]), int(unload["raw_timestamp"])
                tick = samples[i][1]
                expected = dict(EMPTY, ticks_since_load=str(tick-left), ticks_to_unload=str(right-tick))
                assert SCHEDULE["check_row"](row, samples[i], windows[i], threads) == "running_on_cpu"
                arrival = windows[i][0][2]
                departure = departures[arrival[0]]
                assert departure and departure[0] < arrival[0] and departure[1] < arrival[1]
                relation = "same_cpu" if departure[2] == samples[i][2] else "different_cpu"
                if left < departure[1]:
                    assert load["record_ordinal"] < departure[0]
                    phase = "before_departure"
                else:
                    assert arrival[1] < left and arrival[0] < load["record_ordinal"]
                    phase = "after_arrival"
                migration = row["sample_migration"]
                assert migration["relation"] == relation and migration["clr_load_phase"] == phase
                assert migration["previous_switch_out"]["record_ordinal"] == departure[0]
                assert migration["off_cpu_ticks"] == str(arrival[1]-departure[1])
                assert imported["reported_sample_migration"]["clr_load_phase"] == phase
                phases[relation, phase] += 1
                examples.setdefault((relation, phase), row)
            assert row["clr_history"] == imported["reported_clr_history"] == expected, i+1
        if offset % 4096 == 0:
            print("Windows comparison through", offset+len(page["samples"]), "samples")
    assert phases == {("different_cpu", "before_departure"): 957, ("different_cpu", "after_arrival"): 22,
                      ("same_cpu", "before_departure"): 135, ("same_cpu", "after_arrival"): 3}
    assert count["load_unload"] == sum(phases.values()) == 1117
    print("Source and import", len(samples), "samples", count, phases)
    for row in examples.values():
        one = [*args, "--after", row["sample_ordinal"]-1, "--limit", 1]
        raw = API["command"](exe, one)
        assert json.loads(raw)["samples"] == [row]
        digest = API["digest"](raw)
        API["replay"](exe, one, digest, digest, "read")
    return examples


class WorkloadEvents(CLR["ClrOracle"]):
    def __init__(self, prefix):
        super().__init__()
        self.prefix = prefix
        self.methods = defaultdict(list)

    def observe_xml(self, event, ns, record):
        super().observe_xml(event, ns, record)
        if record not in self.points:
            return
        fields = {f.tag.rsplit("}", 1)[-1]: f.text for t in event.find(ns + "UserData") for f in t}
        name = fields.get("MethodName") or ""
        if name.startswith(self.prefix):
            self.methods[name[len(self.prefix):]].append(self.points[record])


def private_trace(workload, reader, folder):
    session = uuid.uuid4().hex
    path = folder / f"{session}.etl"
    result = subprocess.run([workload, path, session, "reuse"], capture_output=True, check=True, timeout=90)
    assert result.stdout.splitlines() == [b"stopped 0 0 0"]
    pin = API["digest"](path.read_bytes())
    methods = WorkloadEvents(f"KnArithmetic_{session}_")
    records, samples, *_ = CLR["BASE"]["oracle"](path, folder, False, clr=methods)
    assert records and not samples and set(methods.methods) == set("123456")
    assert len(methods.by_pid) == 1 and methods.actions["rundown"] == 0
    output = API["command"](reader, [path, len(methods.points), "--private-history"]).decode("ascii")
    assert "mismatches=0" in output and API["digest"](path.read_bytes()) == pin
    rows = [tuple(map(int, line.split()[1:])) for line in output.splitlines() if line.startswith("lifetime ")]
    assert len(set(r[:2] for r in rows)) == len(rows)
    actual = {r[:2]: r[2:] for r in rows}
    ends = {}
    previous = None
    reused = 0
    for index in "123456":
        a, b = methods.methods[index]
        assert (a["action"], b["action"]) == ("load", "unload")
        assert a["record_ordinal"] < b["record_ordinal"] and int(a["raw_timestamp"]) < int(b["raw_timestamp"])
        for key in ("method_id", "module_id", "method_start", "method_size", "method_token", "method_flags",
                    "clr_instance_id", "rejit_id"):
            assert a[key] == b[key]
        if previous:
            assert previous["record_ordinal"] < a["record_ordinal"]
            assert int(previous["raw_timestamp"]) < int(a["raw_timestamp"])
        start = a["method_start"]
        group = [e for e in methods.points.values() if e["method_start"] == start]
        i = group.index(a)
        assert group[i+1] == b
        before, after = group[:i], group[i+2:]
        prior = before[-1] if before else None
        following = after[0] if after else None
        if prior:
            assert prior["action"] == "unload"
        if following:
            assert following["action"] == "load"
        expected = (before[-2]["record_ordinal"] if len(before) > 1 and before[-2]["action"] == "load" else 0,
                    prior["record_ordinal"] if prior else 0,
                    following["record_ordinal"] if following else 0,
                    after[1]["record_ordinal"] if len(after) > 1 and after[1]["action"] == "unload" else 0)
        assert actual[a["record_ordinal"], b["record_ordinal"]] == expected
        if start in ends and ends[start]["method_id"] == a["method_id"] and ends[start] == prior:
            reused += 1
        ends[start], previous = b, b
    print("Private CLR ETL", len(methods.points), "declarations, 6 lifetimes, same address and ID reused", reused)
    return reused


def overlapping_neighbor(real, cover):
    # The second row's previous lifetime can cover the first sampled IP,
    # even though the two current methods are sampled at distinct addresses.
    page = deepcopy(real)
    row, = page["samples"]
    load, unload = page["clr_records"]
    sample, tick = row["record_ordinal"], int(row["raw_timestamp"])
    assert row["sample_migration"]["clr_load_phase"] == "after_arrival"
    start = int(load["method_start"], 0)+8
    limit = int(row["instruction_pointer"], 0)-start
    assert 0 < limit < 200
    def point(src, step, size):
        return dict(src, record_ordinal=sample+step, raw_timestamp=str(tick+step), method_start=hex(start),
                    method_size=size, method_id=hex(int(src["method_id"], 0)+1))

    page["clr_records"] = [load, point(load, -2, limit+int(cover)), point(unload, 1, limit+int(cover)),
                           point(load, 2, 256), point(unload, 4, 256), unload]
    page["clr_source"]["retained_events"] += 4
    for key in ("load_events", "unload_events"):
        page["clr_source"][key] += 2
    second = deepcopy(row)
    second.update(sample_ordinal=row["sample_ordinal"]+1, record_ordinal=sample+3, raw_timestamp=str(tick+3),
                  instruction_pointer=hex(start+200))
    second["clr_evidence"].update(method_offset=hex(200), witnesses=[dict(before_record=sample+2, after_record=sample+4)])
    second["clr_history"].update(ticks_since_load="1", ticks_to_unload="1", previous_load_record=sample-2,
                                 previous_unload_record=sample+1, previous_same_method_id=True, previous_covers_ip=False)
    schedule = second["sample_schedule"]
    schedule["ticks_since_switch_in"] = str(int(schedule["ticks_since_switch_in"])+3)
    schedule["ticks_to_switch_out"] = str(int(schedule["ticks_to_switch_out"])-3)
    page["samples"].append(second)
    page["next_after"] = second["sample_ordinal"]
    return page


def address_controls(reader, path, page):
    # Only these controlled pages add records to the public recording.
    data = deepcopy(page)
    row, = data["samples"]
    load, unload = data["clr_records"]
    offset = int(row["clr_evidence"]["method_offset"], 0)
    assert row["sample_ordinal"] == 3509 and 0 < offset < load["method_size"]
    start, end = load["record_ordinal"], unload["record_ordinal"]
    left, right = int(load["raw_timestamp"]), int(unload["raw_timestamp"])
    old = dict(load, record_ordinal=start-2, raw_timestamp=str(left-2), method_size=offset)
    retired = dict(unload, record_ordinal=start-1, raw_timestamp=str(left-1), method_size=offset)
    other_id = hex(int(load["method_id"], 0)+1)
    new = dict(load, record_ordinal=end+1, raw_timestamp=str(right+1), method_id=other_id)
    final = dict(unload, record_ordinal=end+2, raw_timestamp=str(right+2), method_id=other_id)
    data["clr_records"] = [old, retired, load, unload, new, final]
    for key in ("load_events", "unload_events"):
        data["clr_source"][key] += 2
    data["clr_source"]["retained_events"] += 4
    history = row["clr_history"]
    history.update(previous_load_record=start-2, previous_unload_record=start-1, previous_same_method_id=True,
                   previous_covers_ip=False, next_load_record=end+1, next_unload_record=end+2,
                   next_same_method_id=False, next_covers_ip=True)

    def check(doc, valid):
        path.write_text(json.dumps(doc), encoding="utf8")
        result = API["query"](reader, path, "/limit", 1, mode="named", rc=0 if valid else 1)
        if not valid:
            assert result["status"] == "unavailable"
            return
        sample, = result["samples"]
        assert sample["reported_clr_history"] == doc["samples"][0]["clr_history"]
        assert sample["code_version"] is None and sample["verified_level"] == "unqualified"

    check(data, True)
    API["private_parts"]([history])
    # A matching numeric method ID and start do not make two lifetimes one.
    identical = deepcopy(data)
    for p in identical["clr_records"]:
        p.update(method_id=load["method_id"], method_size=load["method_size"])
    identical["samples"][0]["clr_history"].update(next_same_method_id=True, previous_covers_ip=True)
    check(identical, True)
    partial = deepcopy(data)
    partial["clr_records"] = partial["clr_records"][1:-1]
    partial["clr_source"]["retained_events"] -= 2
    for key in ("load_events", "unload_events"):
        partial["clr_source"][key] -= 1
    partial["samples"][0]["clr_history"].update(EMPTY, previous_unload_record=start-1, next_load_record=end+1)
    check(partial, True)

    rejected = 0
    for field, value in history.items():
        bad = deepcopy(data)
        bad["samples"][0]["clr_history"][field] = not value if isinstance(value, bool) else None
        check(bad, False)
        rejected += 1
    before = row["thread_evidence"]["before"]
    assert before["record_ordinal"] < start-2
    for index, key, value in (
            (0, "raw_timestamp", str(int(before["raw_timestamp"])-1)),
            (0, "raw_timestamp", retired["raw_timestamp"]),
            (0, "header_process_id", old["header_process_id"]+1), (0, "method_id", other_id),
            (0, "logger_id", old["logger_id"] ^ 1), (0, "method_start", hex(int(old["method_start"], 0)+1)),
            (1, "method_flags", hex(int(old["method_flags"], 0) ^ 1)),
            (1, "record_ordinal", start), (4, "raw_timestamp", str(right)),
            (4, "method_size", offset), (5, "module_id", hex(int(new["module_id"], 0)+1)),
            (5, "record_ordinal", row["process_evidence"]["after_record"])):
        bad = deepcopy(data)
        bad["clr_records"][index][key] = value
        check(bad, False)
        rejected += 1
    for key, value in (("clr_history", None), ("clr_history", {}), ("execution_observed", True)):
        bad = deepcopy(data)
        bad["samples"][0][key] = value
        check(bad, False)
        rejected += 1
    for version in ("v10", "v12", "v011"):
        bad = deepcopy(data)
        bad["schema"] = "kn.etl_profile."+version
        check(bad, False)
        rejected += 1
    # The second row must be consistent even if the caller only returns one.
    twin = deepcopy(data)
    second = deepcopy(row)
    second["sample_ordinal"] += 1
    second["record_ordinal"] += 1
    twin["samples"].append(second)
    twin["next_after"] = second["sample_ordinal"]
    check(twin, True)
    second["clr_history"].update(EMPTY)
    check(twin, False)
    rejected += 1
    check(overlapping_neighbor(page, False), True)
    check(overlapping_neighbor(page, True), False)
    rejected += 1
    check(page, True)
    print("CLR history controls rejected", rejected, "edits")
    return rejected


def controls(exe, etl, pin, folder):
    args = ["--etl-profile", etl, "--sha256", pin, "--clr-history", "--after", 3508, "--limit", 1]
    raw = API["command"](exe, args)
    page = json.loads(raw)
    path = folder / "edited.json"
    address_controls(exe, path, page)
    changed = deepcopy(page)
    for e in changed["clr_records"]:
        e["method_id"] = hex(int(e["method_id"], 0)+1)
    path.write_text(json.dumps(changed), encoding="utf8")
    assert API["query"](exe, path)["status"] == "ok"
    API["replay"](exe, args, API["digest"](path.read_bytes()), API["digest"](raw), "read", False)
    API["replay"](exe, args, API["digest"](raw), API["digest"](raw), "read")
    assert not API["command"](exe, [*args, "--clr-history"], rc=2)
    assert not API["command"](exe, ["--etl-switches", *args[1:]], rc=2)

    short = folder / "truncated.etl"
    short.write_bytes(etl.read_bytes()[:-1])
    args[1], args[3] = short, API["digest"](short.read_bytes())
    raw = API["command"](exe, args, rc=1)
    truncated = json.loads(raw)
    assert truncated["buffer_comparison"] == "fewer_than_declared"
    row, = truncated["samples"]
    assert row["sample_ordinal"] == 3509 and row["clr_history"] is None
    path.write_bytes(raw)
    result = API["query"](exe, path, rc=1)
    assert result["status"] == "partial" and result["samples"][0]["reported_clr_history"] is None
    API["replay"](exe, args, API["digest"](raw), API["digest"](raw), "partial")
    print("Changed digest, CLI restrictions and partial replay checked")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("exe", "etl", "workload", "reader"):
        parser.add_argument("--"+key, required=True, type=Path)
    parser.add_argument("--sha256", required=True)
    args = parser.parse_args()
    exe, etl, workload, reader = (p.resolve(strict=True) for p in (args.exe, args.etl, args.workload, args.reader))
    pin = args.sha256.lower()
    assert hashlib.sha256(etl.read_bytes()).hexdigest() == pin
    with tempfile.TemporaryDirectory(prefix="kn-etl-history-") as temp:
        folder = Path(temp)
        controls(exe, etl, pin, folder)
        reuse = [private_trace(workload, reader, folder) for _ in range(3)]
        assert all(reuse), "Same-address and same-ID reuse must be observed in each private trace"
        public_samples(exe, etl, pin, folder)
    assert hashlib.sha256(etl.read_bytes()).hexdigest() == pin


if __name__ == "__main__":
    main()
