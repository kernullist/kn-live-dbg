"""Check saved sampled-profile residency against Windows tracerpt for a clean QPC ETL."""
import argparse
from bisect import bisect_left
from collections import Counter, defaultdict
import copy
import hashlib
import json
from pathlib import Path
import runpy
import tempfile

API = runpy.run_path(str(Path(__file__).with_name("test-etl-trace-import.py")))
BASE = API["BASE"]


def expected_windows(samples, switches):
    # Join by CPU and callback position, then inspect every sample in the open interval.
    by_cpu = defaultdict(list)
    for number, switch in enumerate(switches, 1):
        by_cpu[switch[2]].append((switch[0], number, switch))
    conflicts = {}
    selected = []
    for record, tick, cpu, _, tid, *_ in samples:
        sequence = by_cpu[cpu]
        pos = bisect_left(sequence, (record,))
        a = sequence[pos - 1] if pos else None
        b = sequence[pos] if pos < len(sequence) else None
        selected.append((a, b))
        if a and b and a[2][1] < tick < b[2][1] and a[2][10] != tid:
            conflicts.setdefault(a[0], record)
    return [(a, b, conflicts.get(a[0]) if a else None) for a, b in selected]


def check_row(row, sample, window, threads):
    record, tick, cpu, ip, tid = sample[:5]
    assert (row["record_ordinal"], int(row["raw_timestamp"]), row["cpu"], int(row["instruction_pointer"], 0),
            row["sampled_thread_id"]) == (record, tick, cpu, ip, tid)
    pair = row["thread_evidence"]
    pid = BASE["compare_thread"](pair, row, threads[tid], True, True, include_logger=True)
    left, right, conflict = window
    result = row["sample_schedule"]
    for point, name, index in ((left, "switch_in", 10), (right, "switch_out", 11)):
        if point is None:
            assert result[name] is None
        else:
            ordinal, number, edge = point
            assert result[name] == dict(record_ordinal=ordinal, raw_timestamp=str(edge[1]), cpu=cpu,
                                        logger_id=row["logger_id"], cpu_field=row["cpu_field"],
                                        switch_ordinal=number, version=edge[9], payload_tid=edge[index])
    assert result["conflicting_sample_record"] == conflict
    first, last = pair["before"], pair["after"]
    if tid in (0, 0xffffffff):
        reason = "unusable_tid"
    elif not left or not right:
        reason = "no_switch_in" if not left else "no_switch_out"
    elif left[2][10] != tid or right[2][11] != tid:
        reason = "sample_tid_conflict"
    elif not left[2][1] < tick < right[2][1]:
        reason = "clock_unqualified"
    elif conflict:
        reason = "sample_history_conflict"
    elif pid is None:
        reason = "thread_bracket_unqualified"
    elif not (first["record_ordinal"] < left[0] and right[0] < last["record_ordinal"]
              and int(first["raw_timestamp"]) < left[2][1] and right[2][1] < int(last["raw_timestamp"])):
        reason = "switch_outside_bracket"
    else:
        reason = "running_on_cpu"
    assert result["relation"] == reason, (record, reason, result["relation"])
    ok = reason == "running_on_cpu"
    assert result["ticks_since_switch_in"] == (str(tick - left[2][1]) if ok else None)
    assert result["ticks_to_switch_out"] == (str(right[2][1] - tick) if ok else None)
    return reason


def check_import(exe, path, raw, page, samples):
    path.write_bytes(raw)
    output = API["query"](exe, path, "/limit", 128)
    API["assert_page"](output, raw, page, samples, 0, 128)
    assert len(output["samples"]) == len(page["samples"])
    for imported, source in zip(output["samples"], page["samples"], strict=True):
        claim = imported["reported_sample_schedule"]
        window = source["sample_schedule"]
        for key in ("relation", "ticks_since_switch_in", "ticks_to_switch_out", "conflicting_sample_record"):
            assert claim[key] == window[key]
        for side in ("switch_in", "switch_out"):
            assert claim[side + "_record"] == (window[side] or {}).get("record_ordinal")
        if claim["relation"] == "running_on_cpu":
            pair = source["thread_evidence"]
            assert claim["paired_record_pid"] == pair["paired_record_pid"] and claim["thread_relation"] == pair["relation"]
            assert claim["thread_before_record"] == pair["before"]["record_ordinal"]
            assert claim["thread_after_record"] == pair["after"]["record_ordinal"]
        else:
            assert "paired_record_pid" not in claim


def controls(exe, path, page, selected):
    # Each edit leaves the surrounding report intact.
    changes = [
        ("schema", "kn.etl_profile.v2"), ("sample_switch_source.opcode", 35),
        ("sample_switch_source.decoded_switches", 0), ("sample_switch_source.scheduler_clock_reversed", True),
        ("sample_switch_source.cpus_with_tid_conflict", 1), ("sample_switch_source.unknown_switch_tid", True),
        ("sample_switch_source.unsupported_switch_records", 1), ("sample_switch_source.processor_scope_ambiguous", True),
        ("log_header.events_lost", 1), ("thread_source.unsupported_events", 1),
        ("row.thread_evidence.before.payload_pid", 0), ("row.thread_evidence.after.record_ordinal", 1),
        ("row.thread_evidence.after.logger_id", 65536), ("row.sample_schedule.switch_in.payload_tid", 0),
        ("row.sample_schedule.switch_in.version", 6), ("row.sample_schedule.switch_out.cpu", 65536),
        ("row.sample_schedule.switch_out.raw_timestamp", "0"), ("row.sample_schedule.switch_out.switch_ordinal", 0),
        ("row.sample_schedule.ticks_since_switch_in", "0"), ("row.sample_schedule.ticks_to_switch_out", None),
        ("row.sample_schedule.relation", "unusable_tid"), ("row.sample_schedule.conflicting_sample_record", 1),
        ("row.sample_schedule.switch_in", None), ("row.sample_schedule.execution_observed", True)]
    for key, replacement in changes:
        data = copy.deepcopy(page)
        keys = key.split(".")
        part = data
        if keys[0] == "row":
            part = data["samples"][selected]
            keys.pop(0)
        for name in keys[:-1]:
            part = part[name]
        assert part.get(keys[-1]) != replacement
        part[keys[-1]] = replacement
        path.write_text(json.dumps(data), encoding="utf-8")
        assert API["query"](exe, path, rc=1)["status"] == "unavailable", key
    return len(changes)


def contrary_sample(exe, path, page, index):
    edited = copy.deepcopy(page)
    row = edited["samples"][index]
    claim = row["sample_schedule"]
    if not any(s["record_ordinal"] == claim["conflicting_sample_record"] for s in page["samples"]):
        return 0
    # Suppressing the conflict marker and recomputing both deltas cannot
    # hide a contradictory sample that is still present on this page.
    tick = int(row["raw_timestamp"])
    claim.update(relation="running_on_cpu", conflicting_sample_record=None,
                 ticks_since_switch_in=str(tick - int(claim["switch_in"]["raw_timestamp"])),
                 ticks_to_switch_out=str(int(claim["switch_out"]["raw_timestamp"]) - tick))
    path.write_text(json.dumps(edited), encoding="utf-8")
    assert API["query"](exe, path, rc=1)["status"] == "unavailable"
    return 1


def verify(exe, etl, digest, folder, records, samples, threads, switches):
    assert samples and switches and threads
    path = folder / "checked-page.json"
    windows = expected_windows(samples, switches)
    counts = Counter()
    invalid = 0
    checked = set()
    for offset in range(0, len(samples), 128):
        args = ["--etl-profile", etl, "--sha256", digest, "--sample-schedule", "--after", offset, "--limit", 128]
        raw = API["command"](exe, args)
        page = json.loads(raw)
        assert page["schema"] == "kn.etl_profile.v9" and page["status"] == "read"
        assert page["source_sha256"] == digest and page["records_seen"] == records
        assert page["decoded_samples"] == len(samples) and page["after"] == offset
        assert page["thread_source"]["decoded_events"] == sum(map(len, threads.values()))
        assert page["clock"]["raw_type"] == 1 and page["sample_switch_source"]["decoded_switches"] == len(switches)
        assert len(page["samples"]) == min(128, len(samples) - offset)
        assert page["next_after"] == (offset + 128 if offset + 128 < len(samples) else None)
        check_import(exe, path, raw, page, samples)
        for index, row in enumerate(page["samples"]):
            pos = offset + index
            assert row["sample_ordinal"] == pos + 1
            relation = check_row(row, samples[pos], windows[pos], threads)
            counts[relation] += 1
            if relation in checked:
                continue
            checked.add(relation)
            # The witness must survive removing every other sample from the output.
            narrow = args[:5] + ["--after", pos, "--limit", 1]
            single = API["command"](exe, narrow)
            one = json.loads(single)
            assert one["samples"] == [row]
            pin = hashlib.sha256(single).hexdigest()
            API["replay"](exe, narrow, pin, pin, "read", True)
            API["replay"](exe, narrow, "0" * 64, pin, "read", False)
            if relation == "sample_history_conflict":
                invalid += contrary_sample(exe, path, page, index)
            if relation == "running_on_cpu":
                invalid += controls(exe, path, one, 0)
                check_import(exe, path, single, one, samples)
                imported = API["query"](exe, path, mode="named")["samples"][0]
                API["private_parts"]([one["sample_switch_source"], row["sample_schedule"],
                                      imported["reported_sample_schedule"]])
    assert counts["running_on_cpu"] and invalid and sum(counts.values()) == len(samples)
    for flag in ("--etl-profile", "--etl-switches"):
        bad = [flag, etl, "--sha256", digest, "--sample-schedule"]
        if flag == "--etl-profile":
            bad.append("--sample-schedule")
        assert not API["command"](exe, bad, rc=2)
    print("Verified sampled CPU windows", dict(counts), "rejected edited pages", invalid)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--exe", type=Path, required=True)
    parser.add_argument("--etl", type=Path, required=True)
    parser.add_argument("--sha256", required=True)
    options = parser.parse_args()
    exe, etl = options.exe.resolve(strict=True), options.etl.resolve(strict=True)
    pin = options.sha256.lower()
    assert hashlib.sha256(etl.read_bytes()).hexdigest() == pin
    with tempfile.TemporaryDirectory(prefix="kn-sample-schedule-") as d:
        folder = Path(d)
        records, samples, threads, _, switches = BASE["oracle"](etl, folder, False, True, include_samples=True)
        verify(exe, etl, pin, folder, records, samples, threads, switches)
    assert hashlib.sha256(etl.read_bytes()).hexdigest() == pin


if __name__ == "__main__":
    main()
