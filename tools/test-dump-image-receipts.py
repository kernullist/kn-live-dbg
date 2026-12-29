"""Join an actual dump-image capture to known PE and dump fixtures and its retained virtual operation."""

import argparse
from contextlib import nullcontext
import hashlib
import json
import os
from pathlib import Path
from runpy import run_path
import shutil
import struct
import subprocess
import tempfile

from image_claim_oracle import check_original_claim, check_report, unpack_recipe


links = run_path(str(Path(__file__).with_name("test-dump-physical-links.py")))
exact, distinct = links["exact"], links["distinct"]
PAGE = 4096
HEADER = 8192


def sha(data):
    return hashlib.sha256(data).hexdigest()


def parse(data):
    return json.loads(data, object_pairs_hook=distinct)


def run(exe, *args, code=0, retain=None, **streams):
    command = [exe, "--offline", "!kmon", *map(str, args)]
    result = subprocess.run(command, timeout=60, **{"stdout": subprocess.PIPE, "stderr": subprocess.PIPE, **streams})
    if result.returncode != code or (code != 2 and result.stderr):
        summary = {}
        if result.stdout:
            doc = parse(result.stdout)
            summary["status"] = doc.get("status")
            summary["decision"] = (doc.get("initialization") or {}).get("decision")
            for name in ("virtual_read_set", "physical_read_set"):
                group = doc.get(name) or {}
                summary[name] = {key: group.get(key) for key in ("attempts", "deadline_exceeded", "cancelled")}
        raise ValueError(f"unexpected {args[0]} outcome {result.returncode}, expected {code}: {summary!r} "
                         f"{(result.stderr or b'')[:120]!r}")
    if result.stdout:
        if retain is not None:
            retain.write_bytes(result.stdout)
        return parse(result.stdout)
    return None


def check_set(rows, owner, domain, expected_budget, depth):
    budget = rows["budget"]
    expected = dict(zip(("maximum_bytes", "maximum_source_calls", "maximum_receipts",
                         "maximum_stored_spans", "maximum_elapsed_ms"), map(str, expected_budget)))
    exact(budget, expected, "operation limits")
    exact([rows["target_id"], rows["address_space_id"], rows["attempts"], rows["receipts_saved"],
           rows["deadline_exceeded"], rows["cancelled"], rows["recording_complete"], rows["unrecorded_attempts"],
           rows["pending_receipts"], rows["abandoned_receipts"], rows["reserved_span_slots"]],
          [owner, owner + ":virtual", str(len(rows["reads"])), str(len(rows["reads"])),
           False, False, True, "0", "0", "0", "0"], "complete record")
    tick = int(rows["started_tick"])
    charged = stored = spans = 0
    source = owner + ":physical" if domain == "physical" else owner
    physical = domain == "physical"
    va = None if physical else 48 if depth == 4 else 57
    pa = 52 if physical else None
    shape = dict(virtual_bits=None if physical else str(va), pointer_bytes="8", legacy_assumed=physical,
                 physical_bits="52" if physical else None, user_maximum="0", kernel_minimum="0")
    for index, row in enumerate(rows["reads"], 1):
        read = row["read"]
        exact([row["address_shape"], read["virtual_address_bits"], read["physical_address_bits"],
               row["residency_consent"], row["abandoned"], row["deadline_exceeded"], read["collector_authenticated"]],
              [shape, va, pa, False, False, False, False], "address width and acquisition boundary")
        exact([row["sequence"], row["requested_source_id"], row["source_id_at_admission"],
               row["address_domain"], row["source_invoked"], row["completed"], row["fallback"],
               read["source_id"], read["address_domain"], read["consistency"], read["operation_id"],
               read["read_receipt_id"], read["address"], str(read["requested_bytes"]),
               read["cancellation_observed"], read["operation_deadline_exceeded"], read["side_effects_possible"]],
              [str(index), source, source, domain, True, True, None, source, domain, "offline_dump",
               rows["operation_id"], str(index), row["address"], row["requested_bytes"], False, False, False],
              "request binding")
        if not tick <= int(read["started_tick"]) <= int(read["ended_tick"]) <= int(rows["snapshot_tick"]):
            raise ValueError("invalid request interval")
        tick = int(read["ended_tick"])
        charged += read["requested_bytes"]
        stored += sum(len(bytes.fromhex(span["bytes_hex"])) for span in read["spans"])
        spans += len(read["spans"])
    exact([rows["charged_source_calls"], rows["charged_requested_bytes"], rows["stored_valid_bytes_with_repeats"],
           rows["stored_spans"]], list(map(str, (len(rows["reads"]), charged, stored, spans))), "cost and stored bytes")


def check_ranges(doc, raw, depth, base, lock):
    physical = doc["physical_read_set"]["reads"]
    virtual = doc["virtual_read_set"]["reads"]
    exact(len(doc["ranges"]), len(virtual), "range coverage")
    next_read = 0
    data_start = HEADER + depth * PAGE
    for index, (row, group) in enumerate(zip(virtual, doc["ranges"]), 1):
        exact(group["virtual_receipt"], str(index), "range link")
        checks = group["physical_links"]["file_checks"]
        first = next_read
        request = row["read"]
        va = int(request["address"])
        end = va + request["requested_bytes"]
        spans, payloads = [], []

        def consume(address, size, offset):
            nonlocal next_read
            item = physical[next_read]
            number = next_read + 1
            locked = offset is not None and lock is not None and offset < lock + 8 and offset + size > lock
            status = None if offset is None else 33 if locked else 0
            links["check_file_link"](checks[next_read - first], item, number, offset, status)
            next_read += 1
            result = item["read"]
            if not int(request["started_tick"]) <= int(result["started_tick"]) <= int(result["ended_tick"]) <= int(request["ended_tick"]):
                raise ValueError("physical read outside virtual request")
            state = "not_captured" if offset is None else "read_failed" if locked else "complete"
            content = raw[offset:offset + size] if state == "complete" else b""
            exact([result["address"], result["requested_bytes"], result["status"], result["transferred_bytes"],
                   result["spans"]], [str(address), size, state, None if offset is None else len(content),
                   [dict(address=str(address), requested_bytes=size, state=state, bytes_hex=content.hex())]],
                  "physical request and source file")
            return result, state, content


        for translation in group["translations"]:
            chunk = min(end - va, PAGE - va % PAGE)
            if chunk <= 0 or not base <= va < end <= base + 4 * PAGE:
                raise ValueError("request outside fixture")
            root = translation["root"]
            exact([translation["virtual_address"], translation["requested_bytes"], root["value"],
                   root["virtual_address_bits"], root["binding"], root["target_id"], root["source_id"],
                   root["address_space_id"], translation["paging_execute_allowed"], translation["cpu_access_verified"]],
                  [str(va), str(chunk), "4096", 57 if depth == 5 else 48, "dump_header_and_open_handle",
                   doc["source_id"], doc["source_id"] + ":physical", doc["source_id"] + ":virtual",
                   None, False], "translation scope")
            table = PAGE
            walked = []
            state = "complete"
            content = b""
            for level in range(depth, 0, -1):
                position = table + ((va >> (12 + 9 * (level - 1))) & 511) * 8
                offset = PAGE + position
                read, state, value = consume(position, 8, offset)
                entry = int.from_bytes(value, "little") if value else None
                walked.append((level, position, entry, read))
                if not value:
                    break
                if not entry & 1:
                    state = "not_present"
                    break
                table = entry & ~4095
            expected = [(level, pos, value, read, "walk") for level, pos, value, read in walked]
            if state == "complete":
                for level, position, value, _ in walked:
                    read, _, _ = consume(position, 8, PAGE + position)
                    expected.append((level, position, value, read, "recheck"))
            exact(len(translation["entries"]), len(expected), "entry count")
            for entry, (level, position, value, read, phase) in zip(translation["entries"], expected):
                exact(entry, dict(level=level, entry_address=str(position), phase=phase,
                                  entry_value=None if value is None else str(value), read=read), "ordered table evidence")
            pa = table + va % PAGE
            mapped = state == "complete"
            exact([translation["status"], translation["physical_address"], translation["entries_revalidated"],
                   translation["root_revalidated"], translation["page_bytes"], translation["translated_bytes"]],
                  [state, str(pa) if mapped else None, mapped, mapped, "4096" if mapped else None,
                   str(chunk) if mapped else None], "translation outcome")
            payloads.append(str(next_read + 1) if mapped else None)
            if mapped:
                offset = data_start + pa - 0x10000 if 0x10000 <= pa < 0x14000 else None
                _, state, content = consume(pa, chunk, offset)
            spans.append(dict(address=str(va), requested_bytes=chunk, state=state, bytes_hex=content.hex()))
            va += chunk
        exact(va, end, "complete range accounting")
        exact(group["physical_links"]["payload_receipts"], payloads, "payload sequence")
        exact(len(checks), next_read - first, "file coverage")
        exact(request["spans"], spans, "virtual projection")
        states = {s["state"] for s in spans}
        exact(request["status"], states.pop() if len(states) == 1 else "partial", "sparse status")
    exact(next_read, len(physical), "physical denominator")


def check_capture(doc, recipe, reference, raw, depth, base, lock=None, rva=0x2000, size=PAGE):
    exact([doc["image_base"], doc["rva"], doc["length"]], list(map(str, (base, rva, size))), "requested image")
    exact([doc["schema"], doc["status"], doc["collector_authenticated"], doc["execution_observed"],
           doc["mapping_lifetime_bound"], doc["original_claim_recorded"], doc["read_set_confirmed"],
           doc["final_identity_matched"], doc["final_identity_win32_status"], doc["error"]],
          ["kn.dump_image_capture.v1", "recorded", False, False, False, True, True, True, 0, None], "capture scope")
    init = doc["initialization"]
    logical, physical = doc["virtual_read_set"], doc["physical_read_set"]
    source = doc["source_id"]
    if not source or len({init["operation_id"], logical["operation_id"], physical["operation_id"]}) != 3:
        raise ValueError("missing identity or overlapping operation IDs")
    exact([init["source_id"], init["decision"], init["selected_levels"], init["recording_complete"],
           init["attempts"], init["reads"][0]["sha256"]], [source, "context_depth", depth, True, 1, sha(raw[:HEADER])],
          "opening evidence")
    payload = recipe["payload"]
    exact([recipe["schema"], recipe["recipe_sha256"], payload["reference_sha256"], doc["reference_sha256"],
           payload["source_id"], payload["source_consistency"], payload["read_set"], payload["image_base"],
           payload["rva"], payload["length"], payload["recorded_result"]],
          ["kn.image_recipe.v2", doc["recipe_sha256"], sha(reference), sha(reference), source, "offline_dump",
           logical, str(base), doc["rva"], doc["length"], doc["result"]], "case binding")
    check_set(logical, source, "virtual", (131072, 64, 64, 65536, 5000), depth)
    check_set(physical, source, "physical", (141312, 1408, 1408, 65536, 5000), depth)
    check_ranges(doc, raw, depth, base, lock)



def negative_controls(doc, recipe, reference, raw, levels, base):
    v = doc["virtual_read_set"]
    p = doc["physical_read_set"]
    group = doc["ranges"][-1]
    walk = group["translations"][-1]
    payload = group["physical_links"]
    first = p["reads"][0]
    changes = [(doc, "image_base", "0"), (doc, "rva", "0"), (doc, "length", "2"),
               (first["address_shape"], "physical_bits", "48"), (first["read"], "physical_address_bits", None),
               (v["reads"][0]["address_shape"], "legacy_assumed", True),
               (group, "virtual_receipt", "1"), (payload, "payload_receipts", ["1"]),
               (payload["file_checks"][-1], "file_offset", "0"), (walk, "entries", walk["entries"][:-1]),
               (walk, "physical_address", None), (walk, "entries_revalidated", False),
               (walk["entries"][0]["read"], "native_status", 33), (walk["root"], "target_id", "other"),
               (first, "source_invoked", False), (first["read"], "read_receipt_id", "2"),
               (first["read"]["spans"][0], "bytes_hex", ""), (p["reads"][-1]["read"], "status", "not_present"),
               (p, "attempts", "0"), (p, "charged_source_calls", "0"), (p["budget"], "maximum_bytes", "1"),
               (v, "operation_id", p["operation_id"]), (doc["initialization"], "source_id", None),
               (doc, "ranges", doc["ranges"][:-1]), (doc, "recipe_sha256", "0" * 64),
               (doc, "read_set_confirmed", False), (doc, "final_identity_matched", None)]
    for obj, key, altered in changes:
        old, obj[key] = obj[key], altered
        try:
            check_capture(doc, recipe, reference, raw, levels, base)
        except ValueError:
            pass
        else:
            raise ValueError(f"accepted incorrect {key}")
        finally:
            obj[key] = old
    check_capture(doc, recipe, reference, raw, levels, base)
    return len(changes)


def check_source(exe, case, path, doc, replay):
    raw = path.read_bytes()
    digest = sha(raw)
    restored = run(exe, "replay-image-source", path, digest.upper(), case, "/dump", "/json")
    walks = sum(len(r["translations"] or []) for r in doc["ranges"])
    files = sum(len((r["physical_links"] or {}).get("file_checks", [])) for r in doc["ranges"])
    digests = [r for r in doc["initialization"]["reads"] if r["physical_address"] is not None and r["sha256"]]
    checked = 0
    for opening in digests:
        matched = False
        length = opening["hash_input_bytes"]
        for receipt in doc["physical_read_set"]["reads"]:
            for span in receipt["read"]["spans"]:
                delta = int(opening["physical_address"]) - int(span["address"])
                if delta >= 0 and span["state"] == "complete" and delta + length <= span["requested_bytes"]:
                    exact(sha(bytes.fromhex(span["bytes_hex"])[delta:delta + length]), opening["sha256"],
                          "overlapping opening and physical read")
                    matched = True
        checked += int(matched)
    if doc["status"] == "interrupted":
        replay = dict(replay, capture_interrupted=True)
    exact(restored, dict(schema="kn.dump_image_replay.v1", status="replayed", report_sha256=digest,
                         collector_authenticated=False, execution_observed=False, mapping_lifetime_bound=False,
                         original_dump_opened=False, header_reparsed=False, file_offsets_recomputed_from_header=False,
                         capture_status=doc["status"], reference_sha256=doc["reference_sha256"],
                         initialization_decision=doc["initialization"]["decision"],
                         selected_levels=doc["initialization"]["selected_levels"],
                         virtual_attempts=doc["virtual_read_set"]["attempts"],
                         opening_physical_digests=str(len(digests)), opening_digests_checked_against_reads=str(checked),
                         physical_attempts=doc["physical_read_set"]["attempts"], recomputed_translations=str(walks),
                         file_checks=str(files), image_replay=replay), "full pinned report replay")
    if path.read_bytes() != raw:
        raise ValueError("report changed during replay")


def captures(exe, fixtures, root):
    cases = logical = physical = rejected = locked = repeated = partial = 0
    for prefix, pe in (("owned", "owned-image.exe"), ("highlow", "highlow.exe")):
        reference = (fixtures / pe).read_bytes()
        for suffix, levels, base in ((".dmp", 4, 0x180000000), ("-5-user.dmp", 5, 0x0010000180000000),
                                     ("-5-kernel.dmp", 5, 0xff10000180000000)):
            original = (fixtures / (prefix + suffix)).read_bytes()
            data = HEADER + levels * PAGE
            leaf = HEADER + (levels - 1) * PAGE + 16
            for mode in ("clean", "changed", "nonpresent", "uncaptured", "table", "bytes",
                         "cross", "partial", "first", "identity"):
                raw = bytearray(original)
                if mode == "changed":
                    raw[data + 0x2001] ^= 1
                if mode in ("nonpresent", "uncaptured"):
                    struct.pack_into("<Q", raw, leaf, 0 if mode == "nonpresent" else 0x20003)
                offset = {"table": leaf, "bytes": data + 0x2000, "partial": data + 0x2000,
                          "first": HEADER + ((base >> (12 + 9 * (levels - 1))) & 511) * 8,
                          "identity": data + 0x3040}.get(mode)
                cross = mode in ("cross", "partial")
                rva, size = (0x1ffc, 8) if cross else (0x2000, PAGE)
                face = root / f"selected reference {cases}.exe"
                path = root / f"selected dump {cases}.dmp"
                case = root / f"new case {cases}"
                report = root / f"report {cases}.json"
                face.write_bytes(reference)
                path.write_bytes(raw)
                flags = (["/receipts"], ["/json", "/RECEIPTS"], ["/receipts", "/json"])[cases % 3]
                with links["lock_range"](path, offset) if offset is not None else nullcontext():
                    doc = run(exe, "verify-image", face, path, f"{base:x}", f"{rva:x}", size, case, *flags, retain=report)
                if path.read_bytes() != raw or face.read_bytes() != reference:
                    raise ValueError("capture changed input bytes")
                face.unlink()
                path.unlink()
                publication = parse((case / "recipe.knverify").read_bytes())
                recipe = unpack_recipe(publication)
                check_capture(doc, recipe, reference, raw, levels, base, offset, rva, size)
                if mode == "clean":
                    rejected += negative_controls(doc, recipe, reference, raw, levels, base)
                replay = run(exe, "replay-image", case, "/json")
                check_source(exe, case, report, doc, replay)
                check_original_claim(publication, replay)
                check_report(recipe, reference, replay)
                exact([replay["status"], replay["result"]], ["replayed", doc["result"]], "retained original claim")
                result = doc["result"]
                compared = mode in ("clean", "cross", "changed")
                truth = "owned_modified" if mode == "changed" else "owned_verified" if compared else "owned_unverified"
                exact([result["ownership"], result["compared_bytes"], result["failed_bytes"], result["changes"]],
                      [truth, str(size if compared else 0), str(0 if compared else size),
                       [["8193", "1"]] if mode == "changed" else []], "comparison outcome")
                reads = doc["virtual_read_set"]["reads"]
                if mode in ("clean", "changed", "partial"):
                    exact(len(reads), 8 if mode == "changed" else 7, "confirmation count")
                if mode == "partial":
                    exact([s["state"] for s in reads[3]["read"]["spans"]], ["complete", "read_failed"], "partial input")
                    partial += 1
                cases += 1
                repeated += int(mode == "changed")
                locked += int(offset is not None)
                logical += len(reads)
                physical += len(doc["physical_read_set"]["reads"])
    print(f"Dump image receipts: {cases} case and pinned source replays, {logical} virtual, {physical} physical, "
          f"{locked} locks, {repeated} confirmations, {partial} partial, {rejected} corruptions rejected")


def boundaries(exe, fixtures, root):
    ref, dump = root / "reference copy.exe", root / "input copy.dmp"
    shutil.copyfile(fixtures / "owned-image.exe", ref)
    shutil.copyfile(fixtures / "owned.dmp", dump)
    reference, raw = ref.read_bytes(), dump.read_bytes()
    short = root / "short.dmp"
    short.write_bytes(b"PAGE")
    occupied = root / "occupied"
    occupied.mkdir()
    member = occupied / "nested.bin"
    member.write_bytes(b"protected")
    args = ["verify-image", ref, dump, "180000000", "2000", "4096"]

    for i, (source, image, base, case, locked, reason) in enumerate((
            (root / "absent", ref, args[3], root / "missing", None, "file_open_failed"),
            (short, ref, args[3], root / "short", None, "header_read_incomplete"),
            (dump, ref, args[3], root / "locked", 0, "header_read_incomplete"),
            (dump, root / "no-reference", args[3], root / "bad-ref", None, "context_depth"),
            (dump, ref, "800000000000", root / "bad-base", None, "context_depth"),
            (dump, ref, args[3], occupied, None, "context_depth"),
            (dump, ref, args[3], root / "no-parent" / "bad-case", None, "context_depth"))):
        with links["lock_range"](source, locked) if locked is not None else nullcontext():
            doc = run(exe, "verify-image", image, source, base, "2000", "4096", case, "/receipts", code=1)
        exact([doc["status"], doc["initialization"]["decision"], doc["virtual_read_set"], doc["ranges"],
               doc["result"], doc["original_claim_recorded"], doc["recipe_sha256"], doc["reference_sha256"],
               doc["read_set_confirmed"], doc["final_identity_matched"], (case / "recipe.knverify").exists()],
              ["failed", reason, None, None, None, False, None, None, None, None, False], "failed acquisition")
        if reason == "context_depth":
            exact(doc["physical_read_set"]["attempts"], "0", "no image reads after opening")
        else:
            exact(doc["physical_read_set"], None, "source was not opened")
        if i == 2:
            exact(doc["initialization"]["reads"][0]["read_win32_status"], 33, "locked header")

    diagnostic_case = root / "grammar"
    for suffix in (["/receipts", "/receipts"], ["/json", "/json"], ["/receipts", "/extra"],
                   ["/json", "/receipts", "/json"]):
        result = subprocess.run([exe, "--offline", "!kmon", *args, diagnostic_case, *suffix],
                                capture_output=True, timeout=30)
        exact([result.returncode, bool(result.stdout), b"usage:" in result.stderr, diagnostic_case.exists()],
              [2, False, True, False], "invalid flags")
    # Both the legacy and receipt form must keep inherited aliases intact.
    aliases = 0
    for source in (ref, dump, member):
        alias = root / "report alias"
        os.link(source, alias)
        try:
            before = source.read_bytes(), source.stat().st_mtime_ns
            for flags in ([], ["/receipts"]):
                case = occupied if source == member else root / "not-created"
                with alias.open("ab", buffering=0) as stream:
                    run(exe, *args, case, *flags, stdout=stream, code=2)
                    run(exe, *args, case, *flags, "/extra", stderr=stream, code=2)
                if (source.read_bytes(), source.stat().st_mtime_ns) != before or (root / "not-created").exists():
                    raise ValueError("write through a redirected input alias")
                aliases += 2
        finally:
            alias.unlink()

    report = root / "distinct report.log"
    case = root / "reported"
    with report.open("xb") as stream:
        run(exe, *args, case, "/receipts", stdout=stream)
    doc = parse(report.read_bytes())
    recipe = unpack_recipe(parse((case / "recipe.knverify").read_bytes()))
    check_capture(doc, recipe, reference, raw, 4, 0x180000000)
    contents = report.read_bytes()
    retained = root / "undelivered"
    with report.open("rb") as stream:
        run(exe, *args, retained, "/receipts", stdout=stream, code=3)
    if (report.read_bytes() != contents or ref.read_bytes() != reference or dump.read_bytes() != raw or
            run(exe, "replay-image", retained, "/json")["status"] != "replayed"):
        raise ValueError("delivery failure changed files or discarded the published case")
    scan = run_path(str(Path(__file__).with_name("validate-public-content.py")))["inspect"]
    for obj in (dict(schema=doc["schema"]), doc["ranges"][0], dict(virtual_read_set=None, physical_read_set=None)):
        if not scan("export.txt", ("log\n" + json.dumps(obj)).encode("utf-8")):
            raise ValueError("private receipt fragments were not recognized")
    print(f"Dump capture boundaries passed: 7 failures, 4 invalid flags, {aliases} aliases and two file sinks")


def interrupt(exe, fixtures, root):
    signal = run_path(str(Path(__file__).with_name("test-live-image-recipe.py")))["run_console_capture"]
    reference = root / "interrupt-reference.exe"
    shutil.copyfile(fixtures / "owned-image.exe", reference)
    with reference.open("ab") as overlay:
        overlay.truncate(32 * 1024 * 1024)
    for event in (0, 1):
        case = root / f"interrupt-{event}"
        command = ["--offline", "!kmon", "verify-image", reference, fixtures / "owned.dmp",
                   "180000000", "2000", "4096", case, "/receipts"]
        outcome = signal(exe, command, event)
        exact([outcome["code"], outcome["stderr"]], [1, ""], "console event delivery")
        doc = parse(outcome["stdout"])
        reads = doc["virtual_read_set"]
        physical = doc["physical_read_set"]
        exact([doc["status"], doc["original_claim_recorded"], doc["read_set_confirmed"],
               doc["result"]["ownership"], reads["recording_complete"], reads["cancelled"]],
              ["interrupted", True, True, "owned_unverified", True, True], "interruption")
        exact(len(reads["reads"]), len(doc["ranges"]), "unvisited virtual requests")
        for row, group in zip(reads["reads"], doc["ranges"]):
            if not row["source_invoked"]:
                exact(group, dict(virtual_receipt=row["sequence"], physical_links=None, translations=None),
                      "cancelled before admission")
        if not reads["reads"] or not any(q["read"]["cancellation_observed"] for q in reads["reads"]):
            raise ValueError("missing interruption evidence")
        recipe = unpack_recipe(parse((case / "recipe.knverify").read_bytes()))
        exact(reads, recipe["payload"]["read_set"], "interruption kept the original virtual attempts")
        replay = run(exe, "replay-image", case, "/json")
        exact([replay["status"], replay["result"]], ["replayed", doc["result"]], "interrupted claim replay")
        report = root / f"stopped-report-{event}.json"
        report.write_bytes(outcome["stdout"].encode("utf-8"))
        check_source(exe, case, report, doc, replay)
        print(f"Console event {event} passed: {reads['attempts']} virtual attempts, "
              f"{reads['charged_source_calls']} invoked, {physical['attempts']} physical attempts")


def main():
    if not __debug__:
        raise SystemExit("This check requires Python assertions.")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--exe", type=Path, required=True)
    parser.add_argument("--fixtures", type=Path, required=True)
    args = parser.parse_args()
    exe, fixtures = args.exe.resolve(strict=True), args.fixtures.resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix="dump-receipts-", dir=fixtures) as temporary:
        root = Path(temporary)
        captures(exe, fixtures, root)
        boundaries(exe, fixtures, root)
        interrupt(exe, fixtures, root)


if __name__ == "__main__":
    main()
