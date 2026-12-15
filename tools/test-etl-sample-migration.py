"""Compare sampled thread migrations with the complete Windows tracerpt event stream."""
import argparse
from bisect import bisect_left
from collections import Counter, defaultdict
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import runpy
import tempfile

MAPPING = runpy.run_path(str(Path(__file__).with_name("test-etl-sample-mapping.py")))
SCHEDULE = runpy.run_path(str(Path(__file__).with_name("test-etl-sample-schedule.py")))
API = MAPPING["API"]
BASE = MAPPING["BASE"]


class ThreadHistory:
    def __init__(self, switches, samples):
        self.previous = {}
        self.samples = defaultdict(list)
        last_out = {}
        for number, edge in enumerate(switches, 1):
            last_out[edge[11]] = (edge[0], number, edge)
            self.previous[edge[0]] = last_out.pop(edge[10], None)
        for record, _, cpu, _, tid, *_ in samples:
            self.samples[tid].append((record, cpu))

    def expected(self, row, windows, reason, images):
        expected = dict(relation="sample_schedule_unqualified", previous_switch_out=None,
                        conflicting_sample_record=None, off_cpu_ticks=None, process_start_record=None,
                        image_load_phase="unqualified", clr_load_phase="unqualified")
        if reason != "running_on_cpu":
            return expected
        arrival, end, _ = windows
        prior = self.previous[arrival[0]]
        boundary = row["thread_evidence"]["before"]
        if (not prior or prior[0] == arrival[0] or prior[0] <= boundary["record_ordinal"] or
                prior[2][1] <= int(boundary["raw_timestamp"])):
            return dict(expected, relation="no_previous_switch_out")
        ordinal, number, edge = prior
        expected["previous_switch_out"] = dict(record_ordinal=ordinal, raw_timestamp=str(edge[1]), cpu=edge[2],
                                                logger_id=row["logger_id"], cpu_field=row["cpu_field"],
                                                switch_ordinal=number, version=edge[9], payload_tid=edge[11])
        assert edge[11] == row["sampled_thread_id"] and edge[1] < arrival[2][1]
        candidates = self.samples[edge[11]]
        lo = bisect_left(candidates, (ordinal,))
        hi = bisect_left(candidates, (end[0],))
        for sample, cpu in candidates[lo:hi]:
            if sample < arrival[0] or cpu != row["cpu"]:
                return dict(expected, relation="thread_sample_conflict", conflicting_sample_record=sample)
        process = row["process_evidence"]["recorded_generation"]
        phase = "no_lifetime"
        if row["image_process_evidence"]["reported_rva"] is not None:
            image = row["image_evidence"]
            start = images.by_ordinal[image["witnesses"][0]["before_record"]]
            record, tick = start["record_ordinal"], int(start["raw_timestamp"])
            if image["relation"] != "load_unload":
                phase = "rundown_bracket"
            elif record < ordinal and tick < edge[1]:
                phase = "before_departure"
            elif ordinal < record < arrival[0] and edge[1] < tick < arrival[2][1]:
                phase = "while_off_cpu"
            elif record > arrival[0] and tick > arrival[2][1]:
                phase = "after_arrival"
            else:
                phase = "clock_unqualified"
        return dict(expected, relation="same_cpu" if edge[2] == row["cpu"] else "different_cpu",
                    off_cpu_ticks=str(arrival[2][1]-edge[1]), process_start_record=process and process["start_record"],
                    image_load_phase=phase, clr_load_phase="no_lifetime")


def check_import(sample, expected):
    arrival = dict(expected)
    edge = arrival.pop("previous_switch_out")
    arrival.update(previous_switch_out_record=edge and edge["record_ordinal"], previous_cpu=edge and edge["cpu"])
    assert sample["reported_sample_migration"] == arrival
    assert sample["code_version"] is None and sample["verified_level"] == "unqualified"


def reversed_departure(exe, path, page):
    # Move an otherwise unique departure back in time across a visible
    # sample. All local deltas and the thread boundaries still agree.
    rows = page["samples"]
    uses = Counter(edge["record_ordinal"] for row in rows for edge in (
        row["sample_migration"]["previous_switch_out"], row["sample_schedule"]["switch_in"],
        row["sample_schedule"]["switch_out"]) if edge)
    for i, row in enumerate(rows):
        motion = row["sample_migration"]
        if motion["relation"] != "different_cpu" or motion["image_load_phase"] != "no_lifetime":
            continue
        record = motion["previous_switch_out"]["record_ordinal"]
        if uses[record] != 1:
            continue
        start = int(row["thread_evidence"]["before"]["raw_timestamp"])
        earlier = [r for r in rows[:i] if r["record_ordinal"] < record and int(r["raw_timestamp"]) > start+1]
        if not earlier:
            continue
        tick = int(earlier[-1]["raw_timestamp"])-1
        changed = deepcopy(page)
        edited = changed["samples"][i]["sample_migration"]
        edited["previous_switch_out"]["raw_timestamp"] = str(tick)
        edited["off_cpu_ticks"] = str(int(row["sample_schedule"]["switch_in"]["raw_timestamp"])-tick)
        refusal(exe, path, changed)
        return True
    return False


def verify(exe, etl, pin, folder):
    proc = MAPPING["ProcessOracle"]()
    total, samples, threads, images, switches = BASE["oracle"](
        etl, folder, True, True, processes=proc, include_samples=True)
    assert samples and switches
    windows = SCHEDULE["expected_windows"](samples, switches)
    by_thread = ThreadHistory(switches, samples)
    path = folder / "migration page.json"
    command = ["--etl-profile", etl, "--sha256", pin, "--sample-migration"]
    counts, coverage, cases = Counter(), Counter(), {}
    reversed_tested = False
    for offset in range(0, len(samples), 128):
        raw = API["command"](exe, [*command, "--after", offset, "--limit", 128])
        page = json.loads(raw)
        assert page["schema"] == "kn.etl_profile.v10" and page["sample_switch_source"]["decoded_switches"] == len(switches)
        assert not page["clr_source"]["retained_events"]  # CLR event checks below use a controlled page.
        rows = BASE["compare"](page, pin, etl.stat().st_size, total, samples, offset, 128, threads, images, proc)
        path.write_bytes(raw)
        result = API["query"](exe, path, "/limit", 128)
        API["assert_page"](result, raw, page, samples, 0, 128)
        if not reversed_tested:
            reversed_tested = reversed_departure(exe, path, page)
        for i, (sample, row) in enumerate(zip(result["samples"], rows, strict=True), offset):
            reason = SCHEDULE["check_row"](row, samples[i], windows[i], threads)
            expected = by_thread.expected(row, windows[i], reason, images)
            assert row["sample_migration"] == expected, (i, expected["relation"], row["sample_migration"]["relation"])
            MAPPING["check_sample"](sample, row, images.by_ordinal)
            check_import(sample, expected)
            kind = expected["relation"]
            counts[kind] += 1
            coverage[kind] += expected["process_start_record"] is not None
            cases.setdefault(kind, (i, row))
            if expected["image_load_phase"] == "before_departure":
                coverage["image"] += 1
                if kind == "different_cpu":
                    cases.setdefault("image", (i, row))
    print("Windows cross-check", len(samples), len(switches), dict(counts), "process and image", dict(coverage))
    assert sum(counts.values()) == len(samples)
    assert reversed_tested
    print("Rejected a reversed departure with a matching tick delta")
    assert all(counts[s] for s in ("different_cpu", "same_cpu", "no_previous_switch_out",
                                   "thread_sample_conflict", "sample_schedule_unqualified"))
    assert "image" in cases and coverage["different_cpu"] >= coverage["image"] > 0
    return command, path, cases


def refusal(exe, path, page):
    path.write_text(json.dumps(page), encoding="utf8")
    result = API["query"](exe, path, "/limit", 1, rc=1)
    assert result["status"] == "unavailable"


def controls(exe, path, page):
    row, = page["samples"]
    m = row["sample_migration"]
    prev = m["previous_switch_out"]
    switch = row["sample_schedule"]["switch_in"]
    assert m["relation"] == "different_cpu" and m["image_load_phase"] == "before_departure"
    assert switch["switch_ordinal"] > prev["switch_ordinal"]+1
    edits = (
        ("schema", "kn.etl_profile.v9"), ("sample_switch_source.scheduler_clock_reversed", True),
        ("sample_switch_source.processor_scope_ambiguous", True), ("sample_switch_source.unknown_switch_tid", True),
        ("sample_switch_source.cpus_with_clock_conflict", 1), ("sample_switch_source.unsupported_switch_records", 1),
        ("log_header.events_lost", 1), ("thread_source.unsupported_events", 1),
        ("move.relation", "same_cpu"), ("move.previous_switch_out", None),
        ("move.conflicting_sample_record", prev["record_ordinal"]+1), ("move.off_cpu_ticks", "0"),
        ("move.off_cpu_ticks", None), ("move.image_load_phase", "after_arrival"), ("move.clr_load_phase", "before_departure"),
        ("move.process_start_record", None), ("move.process_start_record", m["process_start_record"]+1),
        ("move.execution_observed", True),
        ("old.cpu", row["cpu"]), ("old.cpu", page["log_header"]["processors"]),
        ("old.cpu_field", "processor_number" if prev["cpu_field"] == "processor_index" else "processor_index"),
        ("old.logger_id", prev["logger_id"] ^ 1), ("old.payload_tid", 0), ("old.version", 6),
        ("old.record_ordinal", row["thread_evidence"]["before"]["record_ordinal"]),
        ("old.record_ordinal", switch["record_ordinal"]-1),
        ("old.record_ordinal", switch["record_ordinal"]), ("old.switch_ordinal", switch["switch_ordinal"]),
        ("old.switch_ordinal", 0), ("old.raw_timestamp", switch["raw_timestamp"]),
        ("old.raw_timestamp", str(int(prev["raw_timestamp"])-1)),
        ("row.process_evidence.before_record", None), ("row.image_process_evidence.process_start_record", None))
    for key, replacement in edits:
        data = deepcopy(page)
        sample = data["samples"][0]
        motion = sample["sample_migration"]
        fields = key.split(".")
        where = {"move": motion, "old": motion["previous_switch_out"], "row": sample}
        part = data
        for name in fields[:-1]:
            part = where[name] if name in where else part[name]
        assert part.get(fields[-1]) != replacement, key
        part[fields[-1]] = replacement
        refusal(exe, path, data)

    # The second sample is beyond the output limit but still part of the page.
    clone = deepcopy(page)
    second = deepcopy(row)
    second["record_ordinal"] += 1
    second["sample_ordinal"] += 1
    clone["next_after"] = second["sample_ordinal"]
    clone["samples"].append(second)
    assert second["record_ordinal"] < row["sample_schedule"]["switch_out"]["record_ordinal"]
    path.write_text(json.dumps(clone), encoding="utf8")
    assert not API["query"](exe, path, "/limit", 1)["query_complete"]
    for update in (dict(previous_switch_out=None, off_cpu_ticks=None, relation="no_previous_switch_out"),
                   dict(relation="thread_sample_conflict", off_cpu_ticks=None,
                        conflicting_sample_record=prev["record_ordinal"]+1)):
        bad = deepcopy(clone)
        bad["samples"][1]["sample_migration"].update(**update, process_start_record=None,
                                                       image_load_phase="unqualified", clr_load_phase="unqualified")
        refusal(exe, path, bad)
    return len(edits)+2


def code_phases(exe, path, real):
    # Synthetic methods exercise the ordering rules even on ETLs with no CLR provider.
    data = deepcopy(real)
    row, = data["samples"]
    pid = row["process_evidence"]["candidate_pid"]
    proc = row["process_evidence"]["before_record"]
    m = row["sample_migration"]
    departure = m["previous_switch_out"]
    arrival = row["sample_schedule"]["switch_in"]
    a, b = departure["record_ordinal"], arrival["record_ordinal"]
    left, right = int(departure["raw_timestamp"]), int(arrival["raw_timestamp"])
    record, tick = row["record_ordinal"], int(row["raw_timestamp"])
    assert a+1 < b < record-1 and left+1 < right < tick-1
    for ordinal, timestamp, phase in ((a-1, left-1, "before_departure"), (a+1, left+1, "while_off_cpu"),
                                      (b+1, right+1, "after_arrival"), (a-1, left, "clock_unqualified"),
                                      (b+1, right, "clock_unqualified")):
        changed = deepcopy(real)
        load = changed["image_records"][0]
        load.update(record_ordinal=ordinal, raw_timestamp=str(timestamp))
        current = changed["samples"][0]
        current["image_evidence"]["witnesses"][0]["before_record"] = ordinal
        current["sample_migration"]["image_load_phase"] = phase
        path.write_text(json.dumps(changed), encoding="utf8")
        s, = API["query"](exe, path)["samples"]
        assert s["reported_sample_migration"]["image_load_phase"] == phase and s["code_version"] is None
        current["sample_migration"]["image_load_phase"] = "no_lifetime"
        refusal(exe, path, changed)

    data["clr_source"].update(load_events=1, unload_events=1, retained_events=2)
    row["clr_evidence"] = dict(relation="load_unload", candidate_ranges=1, method_offset="0x80",
                               process_start_record=proc, witnesses=[dict(before_record=a+1, after_record=record+1)])
    clr = runpy.run_path(str(Path(__file__).with_name("test-etl-clr-evidence.py")))
    common = dict(header_process_id=pid, logger_id=row["logger_id"], provider_guid=clr["RUNTIME"], version=1,
                  method_start=hex(int(row["instruction_pointer"], 16)-128), method_size=256, method_id="0x1",
                  module_id="0x2", method_token="0x3", method_flags="0x0", clr_instance_id=1, rejit_id=None)
    data["clr_records"] = [
        dict(common, record_ordinal=a+1, raw_timestamp=str(left+1), action="load", opcode=33, event_id=141),
        dict(common, record_ordinal=record+1, raw_timestamp=str(tick+1), action="unload", opcode=34, event_id=142)]
    m["clr_load_phase"] = "while_off_cpu"
    path.write_text(json.dumps(data), encoding="utf8")
    s, = API["query"](exe, path)["samples"]
    assert s["reported_sample_migration"]["clr_load_phase"] == "while_off_cpu"
    assert s["reported_clr_method"]["load_record"] == a+1 and s["code_version"] is None
    m["clr_load_phase"] = "before_departure"
    refusal(exe, path, data)
    return 6


def cases_test(exe, command, path, cases):
    rejected = 0
    for reason, (offset, expected) in cases.items():
        args = [*command, "--after", offset, "--limit", 1]
        raw = API["command"](exe, args)
        page = json.loads(raw)
        assert page["samples"] == [expected]
        path.write_bytes(raw)
        sample, = API["query"](exe, path, mode="named")["samples"]
        check_import(sample, expected["sample_migration"])
        digest = API["digest"](raw)
        API["replay"](exe, args, digest, digest, "read")
        API["replay"](exe, args, "0"*64, digest, "read", False)
        if reason == "image":
            API["private_parts"]([expected["sample_migration"], sample["reported_sample_migration"]])
            rejected += controls(exe, path, page)
            rejected += code_phases(exe, path, page)
            API["replay"](exe, args, API["digest"](path.read_bytes()), digest, "read", False)
        elif reason == "thread_sample_conflict":
            assert sample["reported_sample_migration"]["conflicting_sample_record"]
            page["samples"][0]["sample_migration"]["conflicting_sample_record"] = None
            refusal(exe, path, page)
            rejected += 1
        path.write_bytes(raw)
        restored, = API["query"](exe, path)["samples"]
        assert restored == sample
    for flag in ("--etl-switches", "--etl-profile"):
        args = [flag, *command[1:]]
        if flag == "--etl-profile":
            args.append("--sample-migration")
        assert not API["command"](exe, args, rc=2)
    print("Replayed", len(cases), "single-row controls. Rejected edited pages", rejected)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--exe", type=Path, required=True)
    parser.add_argument("--etl", type=Path, required=True)
    parser.add_argument("--sha256", required=True)
    args = parser.parse_args()
    exe, etl = args.exe.resolve(strict=True), args.etl.resolve(strict=True)
    pin = args.sha256.lower()
    assert hashlib.sha256(etl.read_bytes()).hexdigest() == pin
    with tempfile.TemporaryDirectory(prefix="kn-migration-") as tmp:
        cases_test(exe, *verify(exe, etl, pin, Path(tmp)))
    assert hashlib.sha256(etl.read_bytes()).hexdigest() == pin


if __name__ == "__main__":
    main()
