"""Check saved CPU sample process and image links against a single-logger tracerpt export."""
import argparse
from collections import Counter
import copy
import hashlib
import json
from pathlib import Path
import runpy
import tempfile

API = runpy.run_path(str(Path(__file__).with_name("test-etl-trace-import.py")))
BASE = API["BASE"]
ProcessOracle = runpy.run_path(str(Path(__file__).with_name("etl_process_oracle.py")))["ProcessOracle"]


def check_sample(sample, row, images):
    proc = row["process_evidence"]
    thread = row["thread_evidence"]
    generation = proc["recorded_generation"]
    assert sample["reported_process_relation"] == proc["relation"]
    expected = None
    if generation is not None:
        expected = dict(pid=generation["payload_pid"], process_start_record=proc["before_record"],
                        opaque_key_comparison=proc["opaque_key_comparison"],
                        process_end_record=proc["after_record"], thread_relation=thread["relation"],
                        thread_before_record=thread["before"]["record_ordinal"],
                        thread_after_record=thread["after"]["record_ordinal"])
    assert sample["reported_process_generation"] == expected
    if "image_process_evidence" not in row:
        assert "reported_image_mapping" not in sample and "reported_mapping_relation" not in sample
        return
    binding = row["image_process_evidence"]
    assert sample["reported_mapping_relation"] == binding["relation"]
    if binding["reported_rva"] is None:
        assert sample["reported_image_mapping"] is None
        return
    witness, = row["image_evidence"]["witnesses"]
    image = images[witness["before_record"]]
    base = int(image["image_base"], 16)
    assert sample["reported_image_mapping"] == dict(
        process_start_record=generation["start_record"], image_relation=witness["relation"],
        image_before_record=witness["before_record"], image_after_record=witness["after_record"],
        image_base=str(base), image_size=str(int(image["image_size"], 16)),
        rva=str(int(sample["ip"]) - base), runtime_bytes_observed=False)
    assert "recorded_file_name" not in json.dumps(sample)


def controls(exe, path, page):
    row, = page["samples"]
    image, other = page["image_records"]
    start, end = page["process_records"]
    assert row["image_process_evidence"]["relation"] == "inside_process_generation"
    wrong = hex(int(row["image_process_evidence"]["reported_rva"], 16) + 1)
    changes = [
        ("thread_source.retained_events", 1), ("thread_source.unsupported_events", 1),
        ("process_source.source_clock_reversed", True), ("process_source.image_binding_clock_reversed", True),
        ("process_source.creation_filetime", "1"), ("process_source.unsupported_events", 1),
        ("process_source.generation_scope", "pid"), ("process_source.lifecycle_versions", [4]),
        ("image_source.versions", [3]), ("image_source.unsupported_events", 1),
        ("image_source.retention", "name_limit"), ("image_source.retained_events", 1),
        ("log_header.events_lost", 1), ("row.thread_evidence.before.payload_tid", 0),
        ("row.thread_evidence.after.payload_pid", 0), ("row.thread_evidence.after.record_ordinal", end["record_ordinal"]),
        ("row.process_evidence.opaque_key_comparison", "different"), ("row.process_evidence.recorded_generation.start_record", 0),
        ("row.process_evidence.recorded_generation.payload_pid", 0), ("row.process_evidence.after_record", None),
        ("row.process_evidence.relation", "rundown_bracket"), ("process_records.1.parent_pid", start["parent_pid"] ^ 1),
        ("process_records.0.raw_timestamp", image["raw_timestamp"]), ("process_records.1.logger_id", end["logger_id"] ^ 1),
        ("process_records.1.record_ordinal", start["record_ordinal"]), ("row.image_evidence.candidate_ranges", 2),
        ("row.image_evidence.witnesses.0.after_record", image["record_ordinal"]),
        ("row.image_evidence.witnesses.0.relation", "one_boundary"), ("row.image_evidence.reported_rva", wrong),
        ("row.image_process_evidence.process_start_record", end["record_ordinal"]),
        ("row.image_process_evidence.reported_rva", wrong), ("row.image_process_evidence.relation", "image_pair_unavailable"),
        ("image_records.1.pe_timestamp", other["pe_timestamp"] ^ 1), ("image_records.1.image_checksum", other["image_checksum"] ^ 1),
        ("image_records.0.recorded_file_name", ""), ("image_records.0.image_size", "0x0"),
        ("image_records.0.image_base", "0xffffffffffffffff"), ("image_records.1.logger_id", other["logger_id"] ^ 1),
        ("image_records.0.payload_pid", 0), ("image_records.0.raw_timestamp", row["raw_timestamp"]),
        ("image_records.1.opcode", 10), ("image_records.0.pointer_bytes", 1),
        ("image_records.0.record_ordinal", start["record_ordinal"]), ("image_records.0.signature_level", 256),
        ("row.instruction_pointer", hex(int(image["image_base"], 16) + int(image["image_size"], 16)))]
    for key, replacement in changes:
        data = copy.deepcopy(page)
        keys = key.split(".")
        part = data
        for name in keys[:-1]:
            part = data["samples"][0] if name == "row" else part[int(name) if name.isdigit() else name]
        assert part[keys[-1]] != replacement, key
        part[keys[-1]] = replacement
        path.write_text(json.dumps(data), encoding="utf-8")
        assert API["query"](exe, path, rc=1)["status"] == "unavailable", key
    return len(changes)


def neighbors(exe, path, page):
    # Put a second sample in the same bracket, just outside the requested output.
    source = copy.deepcopy(page)
    first, = source["samples"]
    second = copy.deepcopy(first)
    second["sample_ordinal"] += 1
    second["record_ordinal"] += 1
    source["samples"].append(second)
    source["next_after"] = second["sample_ordinal"]
    assert second["sample_ordinal"] < source["decoded_samples"]

    def check(data, success=False):
        path.write_text(json.dumps(data), encoding="utf-8")
        out = API["query"](exe, path, "/limit", 1, rc=0 if success else 1)
        if success:
            assert out["status"] == "ok" and out["samples"][0]["reported_image_mapping"]
            assert not out["query_complete"]
        else:
            assert out["status"] == "unavailable"

    check(source, True)
    conflict = copy.deepcopy(source)
    process = conflict["samples"][1]["process_evidence"]
    process["opaque_key_comparison"] = "unreported" if process["opaque_key_comparison"] == "equal" else "equal"
    check(conflict)
    names = copy.deepcopy(source)
    for e in names["image_records"]:
        e["recorded_file_name"] = "literal\tmetadata"
    check(names, True)
    for e in names["image_records"]:
        e["recorded_file_name"] = "embedded\0terminator"
    check(names)
    conflict = copy.deepcopy(source)
    event = conflict["samples"][1]["thread_evidence"]["before"]
    event["raw_timestamp"] = str(int(event["raw_timestamp"]) + 1)
    check(conflict)
    conflict = copy.deepcopy(source)
    # The second row cites a different thread start inside the first bracket.
    event = conflict["samples"][1]["thread_evidence"]["before"]
    event["record_ordinal"] += 1
    check(conflict)
    conflict = copy.deepcopy(source)
    second = conflict["samples"][1]
    a, b = copy.deepcopy(conflict["image_records"])
    a["record_ordinal"] += 1
    b["record_ordinal"] -= 1
    assert a["record_ordinal"] < first["record_ordinal"] < second["record_ordinal"] < b["record_ordinal"]
    for e in (a, b):
        e["image_base"] = hex(int(e["image_base"], 16) - 1)
        e["image_size"] = hex(int(e["image_size"], 16) + 1)
    conflict["image_records"][1:1] = [a, b]
    for key in ("image_evidence", "image_process_evidence"):
        second[key]["reported_rva"] = hex(int(second[key]["reported_rva"], 16) + 1)
    second["image_evidence"]["witnesses"][0].update(before_record=a["record_ordinal"], after_record=b["record_ordinal"])
    check(conflict)
    return 5


def clr_control(exe, path, native):
    # Exercise the shared process check with synthetic CLR records around one sample.
    clr = runpy.run_path(str(Path(__file__).with_name("test-etl-clr-evidence.py")))
    page = copy.deepcopy(native)
    row, = page["samples"]
    pid = row["process_evidence"]["candidate_pid"]
    start = row["process_evidence"]["before_record"]
    ordinal, tick = row["record_ordinal"], int(row["raw_timestamp"])
    page["clr_source"].update(load_events=2, unload_events=2, rundown_events=0, unsupported_events=0,
                              unknown_pid_events=0, retained_events=4, clock_reversed=False)
    row["instruction_pointer"] = "0x10080"
    row["clr_evidence"] = dict(relation="load_unload", candidate_ranges=1, method_offset="0x80",
                               process_start_record=start, witnesses=[dict(before_record=ordinal - 4, after_record=ordinal + 4)])
    common = dict(header_process_id=pid, logger_id=row["logger_id"], provider_guid=clr["RUNTIME"], version=1,
                  method_start="0x10000", method_size=256, method_id="0x1", module_id="0x2", method_token="0x3",
                  method_flags="0x0", clr_instance_id=1, rejit_id=None)
    page["clr_records"] = [
        dict(common, record_ordinal=ordinal - 4, raw_timestamp=str(tick - 4), action="load", opcode=33, event_id=141),
        dict(common, record_ordinal=ordinal + 4, raw_timestamp=str(tick + 4), action="unload", opcode=34, event_id=142)]
    path.write_text(json.dumps(page), encoding="utf-8")
    result = API["query"](exe, path)
    clr["check_reported_methods"](result, page)
    check_sample(result["samples"][0], row, {})
    clr["check_two_rows"](API, exe, page, path)
    row["clr_evidence"]["process_start_record"] += 1
    path.write_text(json.dumps(page), encoding="utf-8")
    assert API["query"](exe, path, rc=1)["status"] == "unavailable"


def verify(exe, etl, pin, folder, schedule):
    path = folder / "saved page.json"
    processes = ProcessOracle()
    total, samples, threads, images, _ = BASE["oracle"](etl, folder, True, processes=processes)
    assert samples
    command = ["--etl-profile", etl, "--sha256", pin, "--process-evidence", "--image-evidence"]
    if schedule:
        command.append("--sample-schedule")
    counts = Counter()
    mapped_at = None
    for offset in range(0, len(samples), 128):
        raw = API["command"](exe, [*command, "--after", offset, "--limit", 128])
        page = json.loads(raw)
        rows = BASE["compare"](page, pin, etl.stat().st_size, total, samples, offset, 128, threads, images, processes)
        path.write_bytes(raw)
        result = API["query"](exe, path, "/limit", 128)
        API["assert_page"](result, raw, page, samples, 0, 128)
        for s, r in zip(result["samples"], rows, strict=True):
            check_sample(s, r, images.by_ordinal)
            counts["samples"] += 1
            counts["generations"] += s["reported_process_generation"] is not None
            counts["ranges"] += r["image_evidence"]["reported_rva"] is not None
            if s["reported_image_mapping"] is not None:
                counts["mappings"] += 1
                if schedule and s["reported_sample_schedule"]["relation"] == "running_on_cpu":
                    counts["scheduled_mappings"] += 1
                if mapped_at is None and r["image_evidence"]["relation"] == "load_unload":
                    mapped_at = r["sample_ordinal"] - 1
    assert counts["samples"] == len(samples)
    print("Compared CPU samples to Windows tracerpt", dict(counts), flush=True)
    if mapped_at is None:
        assert counts["ranges"] and not counts["mappings"]
        return 0
    # Use a minimal v4 page so the scheduling validator cannot mask a mapping failure.
    for flags in ([], ["--clr-evidence"], ["--image-evidence"], ["--build-evidence"], ["--image-evidence", "--capture-settings"],
                  ["--image-evidence", "--clr-evidence"]):
        args = [*command[:5], *flags, "--after", mapped_at, "--limit", 1]
        raw = API["command"](exe, args)
        page = json.loads(raw)
        path.write_bytes(raw)
        for mode in ("offline", "named", "observe"):
            result = API["query"](exe, path, "/limit", 1, mode=mode)
            API["assert_page"](result, raw, page, samples, 0, 1)
            sample, = result["samples"]
            check_sample(sample, page["samples"][0], images.by_ordinal)
        if flags == ["--clr-evidence"]:
            clr_control(exe, path, page)
        if flags == ["--image-evidence"]:
            assert sample["reported_image_mapping"] is not None
            API["private_parts"]([sample["reported_process_generation"], sample["reported_image_mapping"]])
            digest = API["digest"](raw)
            API["replay"](exe, args, digest, digest, "read")
            edits = controls(exe, path, page) + neighbors(exe, path, page)
            API["replay"](exe, args, API["digest"](path.read_bytes()), digest, "read", False)
            print("Rejected edited pages", edits, flush=True)
    return counts["mappings"]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--exe", required=True, type=Path)
    parser.add_argument("--etl", required=True, type=Path)
    parser.add_argument("--sha256", required=True)
    parser.add_argument("--sample-schedule", action="store_true")
    parser.add_argument("--expect-mapped", type=int, required=True)
    args = parser.parse_args()
    exe, etl = args.exe.resolve(strict=True), args.etl.resolve(strict=True)
    pin = args.sha256.lower()
    with etl.open("rb") as stream:
        assert hashlib.file_digest(stream, "sha256").hexdigest() == pin
    with tempfile.TemporaryDirectory(prefix="kn-sample-mapping-") as folder:
        mapped = verify(exe, etl, pin, Path(folder), args.sample_schedule)
        assert mapped == args.expect_mapped, (mapped, args.expect_mapped)
    with etl.open("rb") as stream:
        assert hashlib.file_digest(stream, "sha256").hexdigest() == pin


if __name__ == "__main__":
    main()
