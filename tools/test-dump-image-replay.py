"""Check offline replay with bounded opening probes and independently repinned mutations."""

import argparse
from contextlib import nullcontext
import json
import os
from pathlib import Path
from runpy import run_path
import struct
import tempfile


controls = run_path(str(Path(__file__).with_name("test-dump-image-receipts.py")))
run, sha, exact = (controls[k] for k in ("run", "sha", "exact"))
PAGE, HEADER = 4096, 8192


def pack(obj):
    return (json.dumps(obj, separators=(",", ":"), ensure_ascii=False) + "\n").encode("utf-8")


def source(exe, path, case, code=0, pin=None, **streams):
    return run(exe, "replay-image-source", path, pin or sha(path.read_bytes()), case, "/DUMP", code=code, **streams)


def reject(exe, path, case, pin=None, reason=None):
    result = source(exe, path, case, 1, pin)
    if result.get("schema") != "kn.dump_image_replay.v1" or result.get("status") in (None, "replayed", "replay_failed"):
        raise ValueError("an invalid source did not produce a classified rejection")
    if reason:
        exact(result["status"], reason, "failure boundary")
    for key in ("image_replay", "recomputed_translations", "capture_status", "physical_attempts", "virtual_attempts"):
        if key in result:
            raise ValueError("rejected source retained success metadata")


def prepare(data, levels, mode):
    raw = bytearray(data)
    base = 0x180000000 if levels == 4 else 0xff10000180000000
    alias = 0xffff800180000000 if levels == 4 else base
    if levels == 4:
        struct.pack_into("<Q", raw, HEADER + 256 * 8, 0x2003)
    start = HEADER + PAGE * levels
    where = 0x1ff8 if mode == "split" else 0x3200
    head = alias + where
    front, back = alias + 0x3240, alias + 0x3280
    struct.pack_into("<Q", raw, 32, head)
    struct.pack_into("<QQ", raw, start + where, front, back)
    struct.pack_into("<Q", raw, start + 0x3248, head)
    struct.pack_into("<Q", raw, start + 0x3280, head)
    if mode in ("unique", "split", "opposite"):
        control = struct.pack("<QQ", PAGE, 32 | (4096 if levels == 5 else 0))
        if raw[:HEADER].count(control) != 1:
            raise ValueError("ambiguous saved context")
        cr4 = 0 if mode != "opposite" else 32 | (4096 if levels == 4 else 0)
        struct.pack_into("<Q", raw, raw.index(control) + 8, cr4)
    if mode == "invalid":
        struct.pack_into("<Q", raw, start + where, 1)
    if mode in ("mismatch-first", "mismatch-last"):
        struct.pack_into("<Q", raw, start + (0x3248 if mode == "mismatch-first" else 0x3280), head + 8)
    if mode in ("not-present", "uncaptured"):
        struct.pack_into("<Q", raw, HEADER + (levels - 1) * PAGE + 24, 0 if mode == "not-present" else 0x20003)
    lock = {"lock-head": 0x3200, "lock-first": 0x3248, "lock-last": 0x3280}.get(mode)
    return raw, base, start + lock if lock else None


def opening(exe, fixtures, root):
    modes = {"context": "matched", "split": "matched", "unique": "matched", "invalid": "link_range_rejected",
             "not-present": "list_read_incomplete", "uncaptured": "list_read_incomplete",
             "lock-head": "list_read_incomplete", "lock-first": "first_backlink_incomplete",
             "lock-last": "last_forward_link_incomplete", "mismatch-first": "first_backlink_mismatch",
             "mismatch-last": "last_forward_link_mismatch", "opposite": "context_depth_conflict"}
    total = conflicts = attempts = 0
    selected = []
    for levels, filename in ((4, "owned.dmp"), (5, "owned-5-kernel.dmp")):
        data = (fixtures / filename).read_bytes()
        for mode, expected in modes.items():
            label = f"probe {levels} {mode}"
            raw, base, lock = prepare(data, levels, mode)
            ref, dump = root / "input image.exe", root / "input dump.dmp"
            report, case = root / (label + ".json"), root / (label + ".case")
            ref.write_bytes((fixtures / "owned-image.exe").read_bytes())
            dump.write_bytes(raw)
            conflict = mode == "opposite"
            with controls["links"]["lock_range"](dump, lock) if lock is not None else nullcontext():
                doc = run(exe, "verify-image", ref, dump, f"{base:x}", "2100", 64, case, "/receipts",
                          retain=report, code=int(conflict))
            dump.unlink()
            ref.unlink()
            init = doc["initialization"]
            if conflict:
                exact([doc["status"], init["decision"], doc["result"], (case / "recipe.knverify").exists()],
                      ["failed", expected, None, False], "depth conflict")
                reject(exe, report, case, reason="capture_not_published")
                conflicts += 1
                continue
            probe = init["four_level_probe" if levels == 4 else "five_level_probe"]
            decision = "unique_probe" if mode in ("unique", "split") else "context_depth"
            exact([probe, init["selected_levels"], init["decision"]], [expected, levels, decision], label)
            if not init["probe_reads"] or init["attempts"] <= 1:
                raise ValueError("no opening reads")
            if mode == "split":
                spans = init["probe_reads"][0]["spans"]
                exact([s["requested_bytes"] for s in spans], [8, 8], "split list head")
            if lock and not any(r["read_win32_status"] == 33 for r in init["reads"]):
                raise ValueError("opening lock did not affect an actual file call")
            replay = run(exe, "replay-image", case, "/json")
            controls["check_source"](exe, case, report, doc, replay)
            total += 1
            attempts += init["attempts"]
            if mode == "context":
                selected.append((case, report))
    print(f"Opening replay: {total} cases, {attempts} initialization attempts, {conflicts} depth conflicts")
    return selected


def large_pages(exe, fixtures, root):
    total = 0
    for levels, name, base in ((4, "owned.dmp", 0x180010000), (5, "owned-5-kernel.dmp", 0xff10000180010000)):
        for leaf in (2, 3):
            raw = bytearray((fixtures / name).read_bytes())
            slot = (base >> (12 + (leaf - 1) * 9)) & 511
            struct.pack_into("<Q", raw, HEADER + (levels - leaf) * PAGE + slot * 8, 0x83)
            dump, case, report = root / "large.dmp", root / f"large {total}", root / "large.json"
            dump.write_bytes(raw)
            doc = run(exe, "verify-image", fixtures / "owned-image.exe", dump, f"{base:x}", "2100",
                      64, case, "/receipts", retain=report)
            dump.unlink()
            walks = [walk for group in doc["ranges"] for walk in group["translations"]]
            if not walks or any(w["page_bytes"] != str(1 << (12 + (leaf - 1) * 9)) for w in walks):
                raise ValueError("missing large-page walk")
            controls["check_source"](exe, case, report, doc, run(exe, "replay-image", case, "/json"))
            total += 1
    print(f"Constructed large pages: {total} cases")


def mutations(exe, root, case, path):
    report = path.read_bytes()
    doc = controls["parse"](report)
    if pack(doc) != report:
        raise ValueError("test encoder differs from captured bytes")
    opening = doc["initialization"]
    reads = opening["reads"]
    probe = opening["probe_reads"][0]
    ranges = doc["ranges"]
    group = ranges[0]
    links = group["physical_links"]
    checks = links["file_checks"]
    walk = group["translations"][0]
    entry = walk["entries"][0]
    virtual = doc["virtual_read_set"]
    physical = doc["physical_read_set"]
    first = physical["reads"][0]
    payload = physical["reads"][int(links["payload_receipts"][0]) - 1]
    body = payload["read"]
    changed_bytes = bytearray.fromhex(body["spans"][0]["bytes_hex"])
    changed_bytes[-1] ^= 1
    shared = next(r for r in reads if r["physical_address"] is not None and
                  any(r["physical_address"] == item["address"] and r["requested_bytes"] == int(item["requested_bytes"])
                      for item in physical["reads"]))
    alterations = [
        (doc, "schema", "kn.image_capture.v1"), (doc, "status", "interrupted"),
        (doc, "collector_authenticated", True), (doc, "execution_observed", True), (doc, "mapping_lifetime_bound", True),
        (doc, "read_set_confirmed", False), (doc, "original_claim_recorded", False), (doc, "final_identity_matched", False),
        (doc, "final_identity_win32_status", None), (doc, "reference_sha256", "a" * 64),
        (doc, "recipe_sha256", "b" * 64), (doc, "result", None), (doc, "image_base", "1"),
        (doc, "rva", "0"), (doc, "length", "1"), (doc, "source_id", "other"), (doc, "error", "other"),
        (doc, "ranges", ranges[1:]), (doc, "ranges", ranges[::-1]), (doc, "ranges", ranges + ranges[-1:]),
        (opening, "attempts", 0), (opening, "open_win32_status", 5), (opening, "selected_levels", 2),
        (opening, "context_levels", 3), (opening, "source_bytes", "8192"), (opening, "recording_complete", False),
        (opening, "decision", "unique_probe"), (opening, "final_identity_matched", False), (opening, "probe_reads", []),
        (opening, "four_level_probe", "unknown"), (opening, "five_level_probe", "invalid"),
        (reads[0], "sha256", None), (reads[0], "seek_win32_status", 1), (reads[0], "hash_input_bytes", 8191),
        (reads[0], "finished_ms", 0), (reads[1], "physical_address", "1"), (reads[1], "file_offset", "0"),
        (reads[-1], "purpose", "other"), (probe, "parser_accepted", False), (probe, "file_read_count", 4500),
        (probe, "first_file_sequence", 3), (probe, "virtual_address", "1"), (probe, "spans", []),
        (virtual, "cancelled", True), (virtual, "operation_id", physical["operation_id"]),
        (virtual["reads"][0], "address_domain", "physical"), (physical, "operation_id", virtual["operation_id"]),
        (physical, "charged_source_calls", "0"), (physical, "attempts", "0"), (physical, "stored_spans", "0"),
        (physical, "started_tick", str(int(virtual["started_tick"]) + 1)), (physical, "snapshot_tick", "0"),
        (physical, "target_id", "other"), (physical, "cancelled", True), (physical["budget"], "maximum_bytes", "0"),
        (physical, "reads", physical["reads"][1:]), (first, "address_domain", "virtual"), (first, "sequence", "0"),
        (first, "source_invoked", False), (first, "deadline_exceeded", True), (first, "residency_consent", True),
        (first["address_shape"], "virtual_bits", "48"), (first["address_shape"], "physical_bits", "51"),
        (first["source_contract"], "may_change_residency", True), (first, "per_read_byte_budget", "7"),
        (first["read"], "operation_id", "other"), (first["read"], "started_tick", "0"),
        (first["read"], "physical_address_bits", None), (first["read"], "read_receipt_id", "5"),
        (body, "status", "read_failed"), (body, "identity_revalidated", False), (body, "native_status", 33),
        (body, "backend_copy_attempted", False), (body, "cancellation_observed", True),
        (body, "transferred_bytes", 2), (body["spans"][0], "bytes_hex", changed_bytes.hex()),
        (group, "virtual_receipt", "2"), (group, "physical_links", None), (group, "translations", []),
        (links, "payload_receipts", [None]), (links, "file_checks", checks[:-1]),
        (checks[0], "physical_receipt", "2"), (checks[0], "file_offset", str(int(checks[0]["file_offset"]) + PAGE)),
        (checks[0], "read_win32_status", 33), (checks[0], "after_identity_matched", False),
        (checks[-1], "before_identity_win32_status", 33), (checks[-1], "file_offset", "18446744073709551615"),
        (walk, "paging_execute_allowed", True), (walk, "cpu_access_verified", True),
        (walk, "physical_address", "0"), (walk, "pfn", "1"), (walk, "reason", "translation_cancelled"),
        (walk["root"], "epoch", "2"), (walk["root"], "value", "8192"), (walk["root"], "target_id", "other"),
        (walk, "entries", walk["entries"][:-1]), (entry, "entry_value", "0"), (entry, "phase", "recheck"),
        (entry["read"], "transferred_bytes", 0), (entry["read"]["spans"][0], "bytes_hex", "00" * 8),
        (shared, "sha256", "0" * 64),
    ]
    for item in opening["probe_reads"]:
        if item["parser_accepted"]:
            data = reads[item["first_file_sequence"] + item["file_read_count"] - 2]
            alterations.append((data, "sha256", "f" * 64))
    altered = root / "repinned.json"
    for i, (obj, key, value) in enumerate(alterations):
        old = obj[key]
        obj[key] = value
        try:
            encoded = pack(doc)
            if encoded == report:
                raise ValueError("mutation was ineffective")
            altered.write_bytes(encoded)
            reject(exe, altered, case)
        except ValueError as issue:
            raise ValueError(f"mutation {i + 1} {key}: {issue}") from issue
        finally:
            obj[key] = old
    exact(sha(pack(doc)), sha(report), "restored source")
    # Replacing every digest for an overlapping table entry leaves the
    # opening internally consistent. The later original bytes disagree.
    duplicate = controls["parse"](report)
    for saved in duplicate["initialization"]["reads"]:
        if saved["physical_address"] == shared["physical_address"] and saved["requested_bytes"] == shared["requested_bytes"]:
            saved["sha256"] = "f" * 64
    altered.write_bytes(pack(duplicate))
    reject(exe, altered, case, reason="opening_content_conflict")
    return len(alterations) + 1


def boundaries(exe, root, selected):
    (case, path), (other, _) = selected
    original = path.read_bytes()
    pin = sha(original)
    doc = controls["parse"](original)
    altered = root / "different.json"
    reject(exe, path, case, pin="0" * 64, reason="report_digest_mismatch")
    reject(exe, path, other)
    reject(exe, path, root / "missing-case", reason="image_case_unavailable")
    reject(exe, root / "missing-report", case, pin=pin, reason="report_unavailable")
    altered.write_bytes(original + b"\n")
    reject(exe, altered, case, pin=pin, reason="report_digest_mismatch")
    for invalid in (original + b"\n", original[:-100], b"\xef\xbb\xbf" + original,
                    original.replace(b'"ranges":', b'"ranges":[],"ranges":', 1), b"\xff", b"null", b"{}",
                    original + b"\x00", original + original, original.replace(b'"physical_read_set":', b'"other":', 1)):
        altered.write_bytes(invalid)
        reject(exe, altered, case)
    for tail in (b"", b"\r\n"):
        altered.write_bytes(original.rstrip(b"\n") + tail)
        exact(source(exe, altered, case)["status"], "replayed", "terminal newline")
    altered.write_bytes(b"{}")
    with altered.open("r+b") as stream:
        stream.truncate(16 * 1024 * 1024 + 3)
    reject(exe, altered, case, reason="report_unavailable")
    for args in ((path, pin, "/dump"), (path, pin, case, "/dump", "/dump"), (path, pin, case, "/dump", "/iat:name"),
                 (path, pin, case, "/iat:name", "/dump"), (path, "0" * 63, case, "/dump"),
                 (path, pin, case, "/json", "/dump")):
        run(exe, "replay-image-source", *args, code=2)
    result = run(exe, "replay-image-source", path, pin, case, code=1)
    if result["schema"] != "kn.image_source_replay.v1":
        raise ValueError("implicit domain switch")
    alias = root / "output alias"
    inputs = (path, case / "recipe.knverify", case / (doc["reference_sha256"] + ".knblob"))
    for item in inputs:
        before = (sha(item.read_bytes()), item.stat().st_mtime_ns)
        try:
            os.link(item, alias)
            with alias.open("ab", buffering=0) as stream:
                source(exe, path, case, 2, stdout=stream)
                run(exe, "replay-image-source", path, pin, case, "/dump", "/bad", code=2, stderr=stream)
        finally:
            alias.unlink(missing_ok=True)
        if before != (sha(item.read_bytes()), item.stat().st_mtime_ns):
            raise ValueError("output alias changed replay evidence")
    with altered.open("wb") as stream:
        source(exe, path, case, stdout=stream)
    exact(controls["parse"](altered.read_bytes()), source(exe, path, case), "separate replay output")
    with altered.open("rb") as stream:
        source(exe, path, case, 3, stdout=stream)
    for member in inputs[1:]:
        content = member.read_bytes()
        member.unlink()
        try:
            reject(exe, path, case, reason="image_case_unavailable")
            member.write_bytes(content[:-1] + bytes([content[-1] ^ 1]))
            reject(exe, path, case, reason="image_case_unavailable")
        finally:
            member.write_bytes(content)
    if (path.read_bytes() != original or source(exe, path, case)["status"] != "replayed" or
            run(exe, "replay-image", case)["status"] != "replayed"):
        raise ValueError("restored original materials did not replay")
    scan = run_path(str(Path(__file__).with_name("validate-public-content.py")))["inspect"]
    if not scan("replay.txt", altered.read_bytes()):
        raise ValueError("private report was missed")
    print("Report, case and delivery controls passed: syntax, pin, encoding, truncation, 6 aliases, 2 sinks and 4 case failures")


def main():
    if not __debug__:
        raise SystemExit("This check requires Python assertions.")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--exe", type=Path, required=True)
    parser.add_argument("--fixtures", type=Path, required=True)
    args = parser.parse_args()
    exe, fixtures = args.exe.resolve(strict=True), args.fixtures.resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix="replay-dump-", dir=fixtures) as raw:
        root = Path(raw)
        selected = opening(exe, fixtures, root)
        large_pages(exe, fixtures, root)
        boundaries(exe, root, selected)
        print("Repinned changes rejected:", sum(mutations(exe, root, *case) for case in selected))


if __name__ == "__main__":
    main()
