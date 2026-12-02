"""Check function names only for the two Windows images in the controlled wait."""
from collections import Counter
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import sys
import urllib.request
import uuid

from etl_reader_process import WindowsFiles
from io_rename_stack_builds import select_frames
from io_rename_stack_images import SYSTEM_IMAGES, WaitImage
from owned_module_benchmark import publish_new


def pin(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def check_pairing(raw, require):
    def compare(first, second):
        return select_frames(first, second, {}, {})
    base = compare(raw, raw)
    require(base["original_ready"] == base["merged_ready"] and base["frames"], "original wait did not match itself")
    if "event_ready_stack" in raw:
        records = raw["driver_notifications"]["driver_page"]["driver_records"]
        ordinal = raw["dispatch_result_pairs"][1]["completion_return"]
        pos = next(i for i, row in enumerate(records) if row["event"]["record_ordinal"] == ordinal)
        completion = ("driver_notifications", "driver_page", "driver_records", pos, "event")
    else:
        completion = ("kernel_manifest_request", "requests", 1, "completion")
    for path, key, value, reason in (
            (("run_evidence", "open_record"), "payload_sha256", None, "merged_wait_unqualified"),
            (completion, "payload_sha256", "0"*64, "original_records_differ"),
            (("wait_stack", "ready"), "cpu", -1, "original_records_differ"),
            (("wait_stack", "stack", "stack_records", 0), "stack_payload_sha256", "0"*64, "original_records_differ"),
            (("wait_stack", "stack", "stack_records", 0), "frame_count", 0, "merged_wait_unqualified"),
            (("wait_stack", "stack", "stack_records", 0, "frames", 0), "payload_offset", -1, "image_mapping_conflict")):
        changed = deepcopy(raw)
        node = changed
        for field in path:
            node = node[field]
        node[key] = value
        result = compare(raw, changed)
        require(result["status"] == reason and not result["frames"], "changed source supplied a build")
    changed = deepcopy(raw)
    mapped = next(f["image"] for f in changed["wait_stack"]["stack"]["stack_records"][0]["frames"] if f["image"])
    mapped["build_relation"] = "endpoint_build_conflict"
    require(compare(changed, raw)["status"] == "original_build_conflict", "conflicting original image IDs accepted")


def references(cache, download, require):
    directory = WindowsFiles().tracerpt.parent
    arguments = []
    for file in (directory/"ntoskrnl.exe", directory/"drivers"/"ntfs.sys"):
        image_pin = pin(file)
        image = WaitImage(file.read_bytes(), file.name, image_pin)
        if image.leaf == "ntoskrnl.exe":
            begin = next(k for k in image.starts if len(image.exports.get(k, ())) == 1)
            name, = image.exports[begin]
            require(image.frame({"frame_index": 0}, begin)["export_names"] == [name] and
                    "runtime_begin_rva" not in image.frame({"frame_index": 1}, begin),
                    "return address at a function boundary accepted")
            image.exports[begin].add("alternate_test_name")
            ambiguous = image.frame({"frame_index": 0}, begin)
            require(ambiguous["export_name_count"] == 2 and not ambiguous["export_names"], "ambiguous exports were named")
        leaf = SYSTEM_IMAGES[image.leaf]
        key = uuid.UUID(image.guid).hex.upper()+format(image.age, "x")
        local = cache/leaf/key/leaf
        if not local.exists() and download:
            url = "https://msdl.microsoft.com/download/symbols/"+leaf+"/"+key+"/"+leaf
            with urllib.request.urlopen(url, timeout=60) as source:
                data = source.read((128 << 20)+1)
            require(data.startswith(b"Microsoft C/C++ MSF") and len(data) <= 128 << 20, "unexpected public PDB response")
            local.parent.mkdir(parents=True, exist_ok=True)
            publish_new(local, lambda stream: stream.write(data))
        require(local.is_file(), "matching public PDB missing")
        arguments.extend(["--stack-image", file, image_pin, "--stack-pdb", local, pin(local)])
    return arguments


def validate(base, trials, exe, typed, existing_cache, run, require, *, latency_adapter=None):
    cache = existing_cache or base/"symbols"
    refs = references(cache, existing_cache is None, require)
    selected = []
    public_names = {"KeSetEvent", "KeSetEventBoostPriority", "IofCompleteRequest", "IopfCompleteRequest", "IopCompleteRequest",
                    "FsRtlNotifyFullReportChange", "FsRtlNotifyFilterReportChange", "NtSetInformationFile",
                    "NtfsFsdSetInformation", "NtfsCommonSetInformation", "KiReadyThread", "KiDeferredReadySingleThread"}
    for slot, (folder, raw) in enumerate(trials, 1):
        check_pairing(raw, require)
        note = json.loads((folder/"session.json").read_bytes())
        original = folder/("scheduler-"+note["session_id"]+".etl")
        merged = folder/"image-ids.etl"
        run([typed, original, "--merge-image-ids", merged])
        require(pin(original) == raw["etl_sha256"], "image-ID merge changed its source")
        cli = [sys.executable, "-I", "-B", Path(__file__).with_name("measure-directory-rename-trace.py"), "replay",
               "--directory", folder, "--exe", exe, "--exe-sha256", pin(exe), "--session-sha256", raw["session_sha256"]]
        selected.append((cli, merged, pin(merged)))
        query = [*cli, "--stack-build-etl", merged, selected[-1][2], *refs]
        if latency_adapter:
            query.extend(["--wait-latency", *latency_adapter])
        output = folder/"wait-functions.json"
        receipt = json.loads(run([*query, "--output", output], (0, 1)))
        page = json.loads(output.read_bytes())
        if latency_adapter:
            plain = json.loads((folder/"wait-latency.json").read_bytes())
            require(receipt["wait_latency_status"] == "measured" and page["wait_latency"] == plain["wait_latency"] and
                    page["latency_adapter"] == plain["latency_adapter"] and page["merged_etl_sha256"] != page["etl_sha256"],
                    "adding the image-ID merge changed the original wait timings or readers")
        proof = page["stack_functions"] or {}
        print("slot", slot, "image-ID comparison", proof.get("status"), "anchor", proof.get("merged_run_relation"),
              "wait", proof.get("merged_wait_status"), "stack", proof.get("merged_stack_status"), "packet", proof.get("merged_packet_status"),
              "build coverage", proof.get("build_coverage"), flush=True)
        print("frame evidence", dict(Counter(r["status"] for r in proof.get("frames", []))), flush=True)
        require(proof.get("status") == receipt["stack_function_status"] == "bounded_function_names" and page["wait_stack"] == raw["wait_stack"] and
                receipt["report_sha256"] == pin(output), "no bounded functions for the original wait")
        replay = json.loads(run([*query, "--check-report", pin(output)], (0,) if "event_ready_stack" in raw else (0, 1)))
        if replay["status"] != "matched":
            second = folder/"function-replay-check.json"
            run([*query, "--output", second], (0, 1))
            observed = json.loads(second.read_bytes())
            changed = [k for k in ("run_evidence", "index_reader", "kernel_wait", "wait_stack", "directory_readers",
                                    "scheduler_readers", "wait_stack_reader", "stack_functions") if page.get(k) != observed.get(k)]
            print("function replay changed sections", changed, flush=True)
        require(replay["status"] == "matched" and replay["stack_function_status"] == "bounded_function_names", "function replay differs")
        print("slot", slot, "pinned function report reproduced", flush=True)
        ready = raw["wait_stack"]["ready"]
        oracle = json.loads(run([typed, merged, "--directory-ready-names", ready["raw_timestamp"], str(ready["payload_tid"]), cache]))
        stack, = raw["wait_stack"]["stack"]["stack_records"]
        require(oracle["schema"] == "kn.traceevent_directory_stack.v1" and oracle["qpc"] == ready["raw_timestamp"] and
                oracle["issuer"] == ready["payload_tid"] and oracle["stack_payload_sha256"] == proof["stack_payload_sha256"] and
                (oracle["width"], oracle["cpu"], oracle["pid"], oracle["tid"], len(oracle["frames"])) ==
                (stack["pointer_bytes"], stack["cpu"], stack["stack_pid"], stack["stack_tid"], stack["frame_count"]), "independent stack differs")
        named = [r for r in proof["frames"] if r["function_name"]]
        for r in named:
            f = oracle["frames"][r["frame_index"]]
            require(f and (r["leaf"], r["rva"], r["pdb_guid"], r["pdb_age"]) == (f["leaf"], f["rva"], f["guid"].lower(), f["age"]),
                    "independent image identity or RVA differs at frame "+str(r["frame_index"]))
            require(r["function_name"] == f["function"] and r["runtime_begin_rva"] <= r["rva"] < r["runtime_end_rva"],
                    "independent function or range differs at frame "+str(r["frame_index"]))
        print("bounded names verified by DIA", len(named), "kernel", sum(r["leaf"] == "ntoskrnl.exe" for r in named),
              "NTFS", sum(r["leaf"] == "ntfs.sys" for r in named), "known wait frames",
              [r["function_name"] for r in named if r["function_name"] in public_names], flush=True)
        if "event_ready_stack" in raw:
            from io_rename_event_stack import event_functions
            attribution = page["event_ready_functions"]
            require(page["event_ready_stack"] == raw["event_ready_stack"] and attribution == event_functions(page) and attribution and
                    attribution["generation"] == slot and attribution["signal_event_argument"] is None and page["kernel_signaling_thread"] is None and
                    attribution["named_frames"] == [dict(frame_index=r["frame_index"], image=r["leaf"], name=r["function_name"]) for r in named],
                    "named frames disagree with the selected event or source stack")
            for field in ("original_ready", "original_stack_record", "stack_payload_sha256"):
                require(event_functions(dict(page, stack_functions=dict(proof, **{field: None}))) is None, "crossed stack supplied function names")
            print("retained event function frames", len(named), "KeSetEvent frames", len(attribution["ke_set_event_frames"]), flush=True)
    cli, _, _ = selected[0]
    folder, raw = trials[0]
    note = json.loads((folder/"session.json").read_bytes())
    same = folder/("scheduler-"+note["session_id"]+".etl")
    reused = base/"original-as-merge.json"
    run([*cli, "--stack-build-etl", same, pin(same), "--output", reused], (2,))
    require(not reused.exists(), "original ETL accepted as its own supplementary merge")
    _, foreign, foreign_pin = selected[1]
    dest = base/"other-build-trace.json"
    run([*cli, "--stack-build-etl", foreign, foreign_pin, "--output", dest], (1,))
    foreign_page = json.loads(dest.read_bytes())
    foreign_result = foreign_page["stack_functions"]
    require(foreign_result and not foreign_result["frames"] and foreign_result["status"] != "paired_image_builds",
            "foreign merged trace supplied build evidence")
    require(foreign_page.get("event_ready_functions") is None, "foreign merge supplied functions for an event")
    wrong = base/"wrong-build-hash.json"
    run([*cli, "--stack-build-etl", foreign, "0"*64, "--output", wrong], (2,))
    require(not wrong.exists(), "report published for a wrong merge digest")
    from shutil import copyfile
    bad = base/"wrong-pdb"
    bad.mkdir()
    other_pdb = next(cache.glob("ntfs.pdb/*/ntfs.pdb"))
    impostor = bad/"ntkrnlmp.pdb"
    copyfile(other_pdb, impostor)
    whole, merged, merge_pin = selected[0]
    repeat = base/"wrong-pdb.json"
    run([*whole, "--stack-build-etl", merged, merge_pin, *refs[:3], "--stack-pdb", impostor, pin(impostor), "--output", repeat], (1,))
    refused = json.loads(repeat.read_bytes())["stack_functions"]
    tested = [r for r in refused["frames"] if r["leaf"] == "ntoskrnl.exe"]
    require(tested and any(r["status"] == "pdb_build_conflict" for r in tested) and not any(r["function_name"] for r in tested),
            "foreign PDB supplied a function name")
