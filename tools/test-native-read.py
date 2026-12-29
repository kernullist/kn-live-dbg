"""Independent checks for native read status and KMON image permission reports."""
import argparse
import copy
import ctypes
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys


def unique_object(pairs):
    obj = dict(pairs)
    assert len(obj) == len(pairs), "duplicate JSON member"
    return obj


def load_rows(text):
    return [json.loads(line, object_pairs_hook=unique_object) for line in text.splitlines()]


def run_controls(exe, *options):
    run = subprocess.run([exe, *options], capture_output=True, text=True, encoding="utf-8", timeout=60)
    print(run.stderr, end="")
    mode = options[0] if options else "native read"
    assert run.returncode == 0, f"{mode} controls failed ({run.returncode})"
    return load_rows(run.stdout)


def validate_reads(rows):
    assert len(rows) == 14
    reads = {}
    for row in rows:
        assert row["schema"] == "kn.read_set.v1" and row["recording_complete"] is True
        assert row["attempts"] == row["receipts_saved"] == "1"
        read = row["reads"][0]["read"]
        assert read["source_epoch"] == "42" and read["requested_bytes"] == 32
        assert read["collector_authenticated"] is False
        assert row["operation_id"] not in reads
        reads[row["operation_id"]] = read
        assert read["transport_status_domain"] == "win32"
    for name in ("kernel", "process", "physical"):
        read = reads[name]
        assert read["status"] == "complete" and read["native_status_domain"] == "ntstatus"
        assert read["native_status"] == read["transport_status"] == 0
        assert read["transport_succeeded"] is read["backend_copy_attempted"] is True
        assert read["native_read_kind"] == {"kernel": 1, "process": 2, "physical": 3}[name]
        assert read["transferred_bytes"] == 32 and read["driver_abi"] == 17
        assert read["spans"][0]["bytes_hex"] == "5a" * 32
        assert read["identity_revalidated"] is (name == "process")
    partial = reads["partial"]
    assert partial["status"] == "partial" and partial["native_status"] == 0x8000000D
    assert partial["transport_status"] == 0 and partial["transferred_bytes"] == 7
    assert [(s["requested_bytes"], s["state"], s["bytes_hex"]) for s in partial["spans"]] == [
        (7, "complete", "5a" * 7), (25, "read_failed", "")]
    failed = reads["failed"]
    assert failed["status"] == "read_failed" and failed["native_status"] == 0xC0000005
    assert failed["transferred_bytes"] == 0 and failed["transport_status"] == 0
    for name, state, status in (("identity-mismatch", "identity_changed", 0xC0000225), ("policy-denied", "policy_denied", 0xC0000022)):
        read = reads[name]
        assert read["status"] == state and read["native_status"] == status
        assert read["transport_succeeded"] is True and read["backend_copy_attempted"] is False
        assert read["transferred_bytes"] == 0 and read["identity_revalidated"] is False
    for name, count, status in (("short-success", 4, 0), ("full-error", 32, 0xC0000005)):
        read = reads[name]
        assert read["status"] == "read_failed" and read["transferred_bytes"] == count
        assert read["native_status"] == status and read["validation_reason"] == "native_status_length_mismatch"
        assert all(not span["bytes_hex"] for span in read["spans"])
    transport = reads["transport-failed"]
    assert transport["native_status_domain"] == "win32" and transport["native_status"] == 1
    assert transport["transport_status"] == 1 and transport["transferred_bytes"] is None
    assert transport["transport_succeeded"] is False and transport["backend_copy_attempted"] is None
    for name in ("legacy-kernel", "legacy-process", "legacy-physical"):
        read = reads[name]
        assert read["backend_contract"] == "abi17_legacy_raw_ntstatus_unavailable"
        assert read["native_status_domain"] == "unavailable" and read["native_status"] is None
        assert read["transport_status"] == 0
        assert read["transferred_bytes"] == (32 if name == "legacy-process" else 5)
    assert reads["legacy-failed"]["transferred_bytes"] is None
    assert reads["legacy-failed"]["native_status_domain"] == "win32"
    assert reads["legacy-failed"]["native_status"] == 299
    print(f"Native read JSON oracle passed: {len(rows)} status/source observations")


def control(returned, size, *, win32=0, reason=""):
    return dict(source_epoch="9", driver_abi=17, attempted=True,
                transport_succeeded=not win32, transport_win32=win32,
                returned_bytes=returned, reply_size=size, validation_reason=reason)


def creation(partial=False):
    return dict(state="partial" if partial else "complete", source_epoch="9",
                contract="abi17_read_observation_v1", status_domain="ntstatus",
                status=0x8000000D if partial else 0, transport_win32=0, transport_succeeded=True,
                requested_bytes=8, transferred_bytes=4 if partial else 8,
                side_effects_possible=True, validation_reason="")


def page(rva, candidate, *, reply=None, user=True, writable=True, nx=False):
    # A valid reply can arrive too late to contribute a candidate decision.
    valid = reply is None
    return dict(control(152, 152) if valid else reply, rva=rva, requested_bytes=1,
                reply_valid=valid, used=candidate is not None, candidate=candidate,
                levels=4 if valid else None, entries=4 if valid else None,
                page_size=4096 if valid else None, translated_bytes=1 if valid else None,
                all_user=user if valid else None, all_writable=writable if valid else None,
                any_nx=nx if valid else None)


def recheck(result="matched", *, lookup=None, read=True):
    return dict(result=result, lookup=control(40, 40) if lookup is None else lookup,
                creation_read=creation() if read is True else read)


def case(visited, cursor, *pages, start=0, finished=False, stopped="", lookup=None, read=None, epoch="9"):
    if lookup:
        for item in pages:
            if "process_recheck" not in item:
                item["process_recheck"] = recheck() if item["reply_valid"] else None
    return dict(schema="kn.image_permission_queries.v2" if lookup else "kn.image_permission_queries.v1",
                connection_epoch=epoch,
                clock="windows_tick_count_ms", root_source="process" if lookup else "current_per_call",
                root_revalidated=bool(lookup and pages and not stopped and all(p["used"] for p in pages)),
                entry_read_status_available=False, cpu_access_verified=False,
                initial_cursor_rva=start, cursor_rva=cursor, cycle_finished=finished,
                visited=visited, stopped=stopped, lookup=lookup, creation_read=read,
                pages_checked=len(pages), translations_unavailable=sum(not p["used"] for p in pages),
                candidates=sum(p["candidate"] is True for p in pages),
                pages=[dict(p, id=i, source_epoch=epoch) for i, p in enumerate(pages, 1)])


def permission_cases():
    # Model the ordered fixture inputs and expected decisions independently of
    # the emitted summaries. RVAs are byte offsets, including the skipped page.
    return {
        "mixed": case(5, 20480, page(4096, None, reply=control(12, None, win32=5)),
                      page(8192, None, reply=control(152, 152, reason="translation_physical_mismatch")),
                      page(12288, False, nx=True), page(16384, True)),
        "user": case(4, 16384, page(0, False, user=False), page(4096, True, writable=False),
                     page(8192, None, reply=control(151, 152, reason="translation_short")),
                     page(12288, False, nx=True), lookup=control(40, 40), read=creation()),
        "denied": case(0, 0, stopped="lookup_failed", lookup=control(0, None, win32=5)),
        "mismatch": case(0, 0, stopped="creation_mismatch", lookup=control(40, 40), read=creation()),
        "partial": case(0, 0, stopped="creation_unavailable", lookup=control(40, 40), read=creation(True)),
        "replaced": case(2, 4096, page(0, True), page(4096, None), stopped="source_changed"),
        "cancelled": case(1, 0, page(0, None), stopped="cancelled"),
        "overflow": case(1, 4096, stopped="range_overflow"),
        "next": case(1, 0, page(4096, True), start=4096, finished=True),
        "limit": case(4096, 16777216),
        "empty": case(0, 0, finished=True),
    }


def compare(actual, expected, path):
    # Python equality alone treats true, 1 and 1.0 as equal. Reject extra
    # fields at every depth, without printing any unexpected private values.
    assert type(actual) is type(expected), f"{path}: type"
    if isinstance(expected, dict):
        assert actual.keys() == expected.keys(), f"{path}: fields"
        for key, value in expected.items():
            compare(actual[key], value, f"{path}.{key}")
    elif isinstance(expected, list):
        assert len(actual) == len(expected), f"{path}: length"
        for i, value in enumerate(expected):
            compare(actual[i], value, f"{path}.{i}")
    else:
        assert actual == expected, path


def tick(value, earliest, latest):
    assert isinstance(value, str) and re.fullmatch(r"0|[1-9][0-9]{0,19}", value), "tick format"
    current = int(value)
    assert earliest <= current <= latest, "tick order or range"
    return current


def validate_slices(rows, cases, earliest, latest):
    assert type(rows) is list and len(rows) == len(cases), "permission report count"
    for ordinal, (name, expected) in enumerate(cases.items(), 1):
        row = rows[ordinal - 1]
        assert isinstance(row, dict) and isinstance(row.get("pages"), list), name
        expected["operation_id"] = f"image_permissions:{expected['connection_epoch']}:{ordinal}"
        expected["started_ms"] = row.get("started_ms")
        earliest = tick(expected["started_ms"], earliest, latest)
        for actual, want in zip(row["pages"], expected["pages"]):
            assert isinstance(actual, dict), name
            intervals = [(actual, want)]
            if want.get("entry_recheck") is not None:
                assert type(actual.get("entry_recheck")) is dict, name
                intervals.append((actual["entry_recheck"], want["entry_recheck"]))
            if want.get("process_recheck") is not None:
                assert type(actual.get("process_recheck")) is dict, name
                intervals.append((actual["process_recheck"], want["process_recheck"]))
            for received, required in intervals:
                for key in ("start_ms", "end_ms"):
                    required[key] = received.get(key)
                    earliest = tick(required[key], earliest, latest)
        compare(row, expected, name)


def validate_permissions(rows, earliest, latest):
    cases = permission_cases()
    assert len(cases) == 11
    validate_slices(rows, cases, earliest, latest)


def replace_field(rows, index, path, value):
    altered = copy.deepcopy(rows)
    target = altered[index]
    *parents, field = path.split(".")
    for key in parents:
        target = target[int(key) if key.isdigit() else key]
    target[field] = value
    return altered


def exercise_rejections(rows, earliest, latest):
    # Each mutation starts from the independently verified positive control.
    def reject(altered, label):
        try:
            validate_permissions(altered, earliest, latest)
        except AssertionError:
            return
        raise AssertionError(f"accepted altered {label}")

    changes = [
        ("mixed", "operation_id", rows[1]["operation_id"]),
        ("mixed", "pages.1.id", 1),
        ("mixed", "pages.0.transport_succeeded", True),
        ("mixed", "pages.0.transport_win32", 0),
        ("mixed", "pages.0.reply_size", 152),
        ("mixed", "pages.1.validation_reason", ""),
        ("mixed", "pages.1.levels", 4),
        ("mixed", "pages.2.any_nx", False),
        ("mixed", "pages.3.candidate", 1),
        ("mixed", "pages.3.rva", 12288),
        ("mixed", "pages.3.source_epoch", "8"),
        ("mixed", "pages_checked", 3),
        ("mixed", "translations_unavailable", 1),
        ("mixed", "candidates", 2),
        ("mixed", "visited", 4),
        ("mixed", "cpu_access_verified", True),
        ("mixed", "entry_read_status_available", True),
        ("mixed", "root_revalidated", True),
        ("user", "lookup.source_epoch", "10"),
        ("user", "pages.0.all_user", True),
        ("user", "pages.1.all_writable", True),
        ("user", "pages.2.returned_bytes", 152),
        ("user", "pages.2.reply_size", 151),
        ("user", "pages.2.driver_abi", 17.0),
        ("denied", "lookup.transport_win32", 0),
        ("denied", "creation_read", creation()),
        ("mismatch", "stopped", ""),
        ("partial", "creation_read.status", 0),
        ("partial", "creation_read.transferred_bytes", 8),
        ("partial", "creation_read.state", "complete"),
        ("replaced", "pages.0.candidate", False),
        ("replaced", "pages.1.candidate", True),
        ("replaced", "cursor_rva", 8192),
        ("cancelled", "pages.0.reply_valid", False),
        ("cancelled", "pages.0.used", True),
        ("cancelled", "cursor_rva", 4096),
        ("cancelled", "stopped", "source_changed"),
        ("overflow", "cycle_finished", True),
        ("next", "initial_cursor_rva", 0),
        ("limit", "visited", 4097),
        ("empty", "cycle_finished", False),
        ("mixed", "started_ms", "00"),
        ("user", "pages.0.end_ms", str(1 << 64)),
        ("mixed", "root", "0x1000"),
        ("user", "lookup.eprocess", str(0xffff800000010000)),
        ("user", "creation_read.bytes_hex", "01020304"),
        ("next", "pages.0.physical_address", 0x87654000),
    ]
    names = list(permission_cases())
    for name, path, value in changes:
        altered = replace_field(rows, names.index(name), path, value)
        reject(altered, f"{name}.{path}")

    reject(rows[:-1], "truncated stream")
    reject(rows + [rows[-1]], "extra report")
    altered = copy.deepcopy(rows)
    replaced = altered[names.index("replaced")]
    replaced["pages"][1].update(used=True, candidate=True)
    replaced.update(candidates=2, translations_unavailable=0, cursor_rva=8192)
    reject(altered, "stale candidate with matching totals")

    # A last-key-wins decoder would leave a valid document here.
    line = json.dumps(rows[0])
    duplicate = line.replace('"id": 1', '"id": 2, "id": 1', 1)
    assert json.loads(duplicate) == rows[0] and duplicate != line
    try:
        load_rows(duplicate)
    except AssertionError:
        return len(changes) + 4
    raise AssertionError("accepted duplicate JSON member")


def root_cases():
    def user(*pages, cursor=0, stopped=""):
        return case(len(pages), cursor, *pages, stopped=stopped, lookup=control(40, 40), read=creation())

    def withheld(reason, *, lookup=None, read=None, result=None):
        probe = recheck(result or reason, lookup=lookup, read=read)
        return user(dict(page(0, None), process_recheck=probe), stopped=reason)

    revoked = dict(control(None, None, reason="source_changed"), source_epoch="10",
                   attempted=False, transport_win32=None, transport_succeeded=None)
    return {
        "stable": user(*(page(i * 4096, True) for i in range(4)), cursor=16384),
        "root": withheld("root_changed"),
        "object": withheld("object_changed"),
        "denied": withheld("lookup_failed", lookup=control(0, None, win32=5)),
        "short": withheld("lookup_failed", lookup=control(39, 40, reason="lookup_reply_short")),
        "lookup_cancel": withheld("cancelled"),
        "epoch": withheld("source_changed", lookup=revoked),
        "partial": withheld("creation_unavailable", read=creation(True)),
        "creation": withheld("creation_mismatch", read=creation()),
        "read_epoch": withheld("creation_unavailable", read=dict(creation(), source_epoch="10")),
        "read_cancel": withheld("cancelled", read=creation()),
        "late": withheld("source_changed", read=creation(), result="matched"),
        "second": user(page(0, True), dict(page(4096, None), process_recheck=recheck("root_changed", read=None)),
                       cursor=4096, stopped="root_changed"),
        "status": withheld("creation_unavailable", read=dict(creation(), status=0xC0000005)),
    }


def check_roots(rows, earliest, latest):
    cases = root_cases()
    assert len(cases) == 14
    validate_slices(rows, cases, earliest, latest)
    names = list(cases)

    def reject(altered, name):
        try:
            validate_slices(altered, root_cases(), earliest, latest)
        except AssertionError:
            return
        raise AssertionError(f"accepted altered process recheck {name}")

    changes = [
        ("stable", "root_revalidated", False), ("stable", "pages.3.process_recheck", None),
        ("stable", "pages.1.process_recheck.creation_read.status", 1),
        ("stable", "pages.2.process_recheck.lookup.source_epoch", "8"),
        ("stable", "pages.2.process_recheck.root", "1000"),
        ("root", "root_revalidated", True), ("object", "pages.0.process_recheck.result", "matched"),
        ("denied", "pages.0.process_recheck.lookup.transport_win32", 0),
        ("short", "pages.0.process_recheck.lookup.validation_reason", ""),
        ("lookup_cancel", "pages.0.process_recheck.creation_read", creation()),
        ("epoch", "pages.0.process_recheck.lookup.attempted", True),
        ("partial", "pages.0.process_recheck.creation_read.transferred_bytes", 8),
        ("creation", "pages.0.reply_valid", False), ("read_epoch", "pages.0.used", True),
        ("read_cancel", "pages.0.process_recheck.end_ms", "01"),
        ("late", "pages.0.candidate", True), ("second", "cursor_rva", 8192),
        ("second", "pages.0.used", False), ("status", "pages.0.process_recheck.creation_read.status", 0),
    ]
    for name, path, value in changes:
        altered = replace_field(rows, names.index(name), path, value)
        reject(altered, f"{name}.{path}")
    altered = copy.deepcopy(rows)
    second = altered[names.index("second")]
    second["pages"][1].update(used=True, candidate=True)
    second.update(stopped="", root_revalidated=True, translations_unavailable=0, candidates=2, cursor_rva=8192)
    reject(altered, "changed root with consistent totals")
    print(f"Process root JSON oracle passed: {len(rows)} reports, {len(changes) + 1} alterations rejected")


def walk_status(levels=4, status=0, count=None, *, last=0, transferred=8):
    reads = [dict(level=levels - i, copy_attempted=True, ntstatus=0, requested_bytes=8, transferred_bytes=8)
             for i in range(levels if count is None else count)]
    if reads:
        reads[-1].update(ntstatus=last, transferred_bytes=transferred)
    return dict(status_domain="ntstatus", walk_status=status, paging_levels=levels, entry_reads=reads)


def with_walk(item, receipt):
    if item["reply_valid"]:
        item.update(returned_bytes=312, reply_size=312)
    item.update(walk_receipt_requested=True, walk_receipt=receipt)
    return item


def with_walks(report, complete):
    report.update(schema="kn.image_permission_queries.v3", entry_read_status_available=complete)
    return report


def failed_walk(rva, receipt, reason="translation_failed", *, returned=312, size=312, win32=0):
    return with_walk(page(rva, None, reply=control(returned, size, win32=win32, reason=reason)), receipt)


def walk_cases():
    partial = 0x8000000d
    status = case(4, 16384,
                  with_walk(page(0, True), walk_status()),
                  failed_walk(4096, walk_status(4, 0xc0000005)),
                  failed_walk(8192, walk_status(4, partial, 2, last=partial, transferred=3)),
                  failed_walk(12288, walk_status(4, partial, 1, transferred=4)))
    rejected = case(4, 16384,
                    failed_walk(0, None, "translation_observation_header"),
                    failed_walk(4096, None, "translation_short", returned=311),
                    failed_walk(8192, None, "", returned=0, size=None, win32=5),
                    failed_walk(12288, walk_status(), "translation_physical_mismatch"))
    no_read = case(1, 0, failed_walk(0, walk_status(4, 0xc0000005, 0)), finished=True)

    def large(leaf):
        p = dict(page(0, True), levels=5, entries=6 - leaf, page_size=1 << (12 + 9 * (leaf - 1)))
        return with_walks(case(1, 0, with_walk(p, walk_status(5, count=6 - leaf)), finished=True), True)

    def process(name):
        report = root_cases()[name]
        for item in report["pages"]:
            with_walk(item, walk_status())
        return with_walks(report, True)

    return dict(status=with_walks(status, True), rejected=with_walks(rejected, False),
                no_read=with_walks(no_read, False), large=large(2), huge=large(3),
                stable=process("stable"), root=process("root"))


def check_walks(rows, earliest, latest):
    validate_slices(rows, walk_cases(), earliest, latest)
    cases = list(walk_cases())
    changes = [
        ("status", "schema", "kn.image_permission_queries.v1"),
        ("status", "entry_read_status_available", False),
        ("status", "pages.0.walk_receipt_requested", 1),
        ("status", "pages.0.walk_receipt.status_domain", "win32"),
        ("status", "pages.0.walk_receipt.entry_reads.2.level", 3),
        ("status", "pages.0.walk_receipt.entry_reads.0.physical_address", 0),
        ("status", "pages.1.walk_receipt.walk_status", 0),
        ("status", "pages.1.walk_receipt.entry_reads.3.ntstatus", 0xc0000005),
        ("status", "pages.1.reply_valid", True),
        ("status", "pages.2.walk_receipt.entry_reads.1.ntstatus", 0),
        ("status", "pages.2.walk_receipt.entry_reads.1.transferred_bytes", 8),
        ("status", "pages.2.walk_receipt.entry_reads.1.copy_attempted", False),
        ("status", "pages.3.walk_receipt.entry_reads.0.ntstatus", 0x8000000d),
        ("status", "pages.3.walk_receipt.entry_reads.0.transferred_bytes", False),
        ("rejected", "entry_read_status_available", True),
        ("rejected", "pages.0.walk_receipt", walk_status()),
        ("rejected", "pages.1.returned_bytes", 312),
        ("rejected", "pages.2.transport_succeeded", True),
        ("rejected", "pages.2.walk_receipt", walk_status()),
        ("rejected", "pages.3.walk_receipt", None),
        ("no_read", "pages.0.walk_receipt.entry_reads", walk_status()["entry_reads"]),
        ("large", "pages.0.walk_receipt.paging_levels", 4),
        ("huge", "pages.0.walk_receipt.entry_reads", walk_status(5)["entry_reads"]),
        ("stable", "pages.1.process_recheck", None),
        ("root", "pages.0.used", True),
    ]
    for name, path, value in changes:
        altered = replace_field(rows, cases.index(name), path, value)
        try:
            validate_slices(altered, walk_cases(), earliest, latest)
        except AssertionError:
            continue
        raise AssertionError(f"accepted altered walk {name}.{path}")
    print(f"Translation observation oracle passed: {len(rows)} reports, {len(changes)} alterations rejected")


def pair_page(first, result="matched", second=None):
    if result is None:
        first["entry_recheck"] = None
    else:
        check = dict(first if second is None else second, result=result)
        for key in ("rva", "candidate", "used"):
            del check[key]
        first["entry_recheck"] = check
    return first


def paired(report, calls, matches, complete=True):
    report.update(schema="kn.image_permission_queries.v4", translation_limit=4, translation_calls=calls,
                  entry_pairs_matched=matches, entry_read_status_available=complete)
    return report


def bounded(report, size, *, declared=0, retry=False):
    # Derive remaining work from visits, independently of the emitted cursor.
    start = report["initial_cursor_rva"]
    advanced = report["visited"] - int(retry)
    remaining = (max(0, size - start) + 4095) // 4096 - advanced
    assert remaining >= 0 and (not retry or report["stopped"])
    assert advanced <= declared + report["pages_checked"] <= report["visited"]
    if report["cycle_finished"]:
        assert remaining == report["cursor_rva"] == 0 and not report["stopped"]
    else:
        assert report["cursor_rva"] == start + advanced * 4096
    report.update(schema="kn.image_permission_queries.v5", image_bytes=size,
                  declared_executable=declared, retry_page=retry, positions_remaining=remaining)
    return report


def entry_cases():
    def good(offset=0, decision=True, **attributes):
        return with_walk(page(offset, decision, **attributes), walk_status())

    def accepted():
        return pair_page(good()), pair_page(good(4096))

    def one(item, *, stop="", calls=2, matches=0, detailed=True):
        return paired(case(1, 0, item, finished=not stop, stopped=stop), calls, matches, detailed)

    large = with_walk(dict(page(0, True), levels=5, entries=4, page_size=1 << 21), walk_status(5, count=4))
    huge = with_walk(dict(page(0, None), levels=5, entries=3, page_size=1 << 30), walk_status(5, count=3))
    partial = failed_walk(0, walk_status(4, 0x8000000d, 2, last=0x8000000d, transferred=3))
    legacy = dict(page(0, True), walk_receipt_requested=False, walk_receipt=None)
    process = dict(lookup=control(40, 40), read=creation())
    changed = pair_page(good(4096, None))
    changed["process_recheck"] = recheck("root_changed", read=None)
    reports = {
        "stable": paired(case(2, 8192, *accepted()), 4, 2),
        "upper": paired(case(2, 8192, pair_page(good(0, None), "entry_changed"),
                             pair_page(good(4096, None), "entry_changed", good(4096, None, nx=True))), 4, 0),
        "root": one(pair_page(good(0, None), "root_changed")),
        "partial": one(pair_page(good(0, None), "unavailable", partial)),
        "first": paired(case(2, 8192, pair_page(failed_walk(0, walk_status(4, 0xc0000005)), None),
                             pair_page(good(4096))), 3, 1),
        "cancel": one(pair_page(good(0, None), "cancelled"), stop="cancelled"),
        "epoch": one(pair_page(good(0, None), "source_changed", dict(good(), source_epoch="10")),
                     stop="source_changed"),
        "interrupted": one(pair_page(good(0, None), None), stop="cancelled", calls=1),
        "large": one(pair_page(large), matches=1),
        "huge": one(pair_page(huge, "entry_changed", dict(huge, all_writable=False))),
        "legacy": one(pair_page(legacy), matches=1, detailed=False),
        "process": paired(case(2, 8192, *accepted(), **process), 4, 2),
        "process-root": paired(case(2, 4096, pair_page(good()), changed, stopped="root_changed", **process), 4, 2),
        "absent-outputs": one(pair_page(good(0, None), "inconsistent_reply")),
        "flags": one(pair_page(good(0, None), "inconsistent_reply", good(0, None, user=False))),
    }
    for name, report in reports.items():
        size = 12288 if name in {"stable", "upper", "first", "process", "process-root"} else 4096
        bounded(report, size, retry=bool(report["stopped"]))
    reports["tail"] = bounded(paired(case(2, 0, *accepted(), finished=True), 4, 2), 4097)
    conflict = pair_page(good(4096, None), "entry_changed")
    reports["end-conflict"] = bounded(paired(case(2, 0, pair_page(good()), conflict, finished=True), 4, 1), 8192)
    cancelled = pair_page(good(4096, None), "cancelled")
    reports["end-stop"] = bounded(paired(case(2, 4096, pair_page(good()), cancelled, stopped="cancelled"),
                                         4, 1), 8192, retry=True)
    failed = pair_page(failed_walk(0, walk_status(4, 0xc0000005)), None)
    reports["end-miss"] = bounded(paired(case(2, 0, failed, pair_page(good(4096)), finished=True), 3, 1), 8192)
    mixed = case(3, 0, pair_page(good(4096)), pair_page(good(8192)), finished=True)
    reports["mixed"] = bounded(paired(mixed, 4, 2), 12288, declared=1)

    def empty(size, visited, cursor, *, start=0, done=False, stop="", retry=False):
        report = case(visited, cursor, start=start, finished=done, stopped=stop)
        return bounded(paired(report, 0, 0, False), size, declared=visited - int(retry), retry=retry)

    extent = 4096 * 4096
    maximum = (1 << 64) - 1
    reports["visit-limit"] = empty(extent, 4096, 0, done=True)
    reports["visit-tail"] = empty(extent + 1, 4096, extent)
    reports["before-query"] = empty(4096, 1, 0, stop="cancelled", retry=True)
    reports["after-declared"] = empty(extent, 4096, extent, stop="cancelled")
    reports["overflow"] = empty(maximum, 0, maximum - 4095, start=maximum - 4095, stop="range_overflow")
    reports["huge-stop"] = empty(maximum, 0, 0, stop="cancelled")
    reports["empty"] = empty(0, 0, 0, done=True)
    return reports


def check_entries(rows, earliest, latest):
    def verify(data):
        validate_slices(data, entry_cases(), earliest, latest)

    verify(rows)
    names = list(entry_cases())
    changes = [
        ("stable", "schema", "kn.image_permission_queries.v3"), ("stable", "translation_calls", 2),
        ("stable", "translation_limit", 8), ("stable", "entry_pairs_matched", True),
        ("stable", "pages.0.entry_recheck", None), ("stable", "pages.1.entry_recheck.start_ms", "00"),
        ("stable", "pages.0.entry_recheck.entry_value", 0), ("upper", "pages.0.entry_recheck.result", "matched"),
        ("upper", "pages.1.entry_recheck.any_nx", False), ("root", "pages.0.entry_recheck.result", "entry_changed"),
        ("partial", "pages.0.entry_recheck.reply_valid", True),
        ("partial", "pages.0.entry_recheck.walk_receipt.entry_reads.1.transferred_bytes", 8),
        ("first", "pages.0.entry_recheck", {}), ("first", "cursor_rva", 12288),
        ("cancel", "pages.0.entry_recheck.result", "matched"), ("epoch", "pages.0.entry_recheck.source_epoch", "9"),
        ("interrupted", "translation_calls", 2), ("large", "pages.0.entry_recheck.entries", 5),
        ("huge", "pages.0.entry_recheck.all_writable", True), ("legacy", "entry_read_status_available", True),
        ("process", "pages.0.process_recheck", None), ("process-root", "entry_pairs_matched", 1),
        ("absent-outputs", "pages.0.entry_recheck.result", "matched"), ("flags", "pages.0.used", True),
        ("tail", "image_bytes", 8192), ("tail", "cursor_rva", 8192), ("tail", "cycle_finished", False),
        ("end-conflict", "translations_unavailable", 0), ("end-stop", "retry_page", False),
        ("end-miss", "positions_remaining", 1), ("mixed", "declared_executable", True),
        ("visit-limit", "cycle_finished", False), ("visit-tail", "positions_remaining", 0),
        ("before-query", "retry_page", False), ("after-declared", "cycle_finished", True),
        ("overflow", "positions_remaining", 0), ("huge-stop", "positions_remaining", 0),
        ("empty", "image_bytes", -1),
    ]

    def reject(altered):
        try:
            verify(altered)
        except AssertionError:
            return
        raise AssertionError("accepted altered paired translation")

    for name, field, value in changes:
        reject(replace_field(rows, names.index(name), field, value))
    # Both observed replies are valid and have the same derived permissions.
    # Replacing the comparison and all its counters must still fail.
    edited = copy.deepcopy(rows)
    conflict = edited[names.index("upper")]
    conflict["pages"][0].update(candidate=True, used=True)
    conflict["pages"][0]["entry_recheck"]["result"] = "matched"
    conflict.update(entry_pairs_matched=1, translations_unavailable=1, candidates=1)
    reject(edited)
    edited = copy.deepcopy(rows)
    edited[names.index("end-stop")].update(cursor_rva=8192, retry_page=False, positions_remaining=0)
    reject(edited)
    control = copy.deepcopy(rows)

    def omissions(item):
        removed = 0
        if type(item) is list:
            return sum(omissions(child) for child in item)
        if type(item) is dict:
            for key in list(item):
                child = item.pop(key)
                try:
                    reject(control)
                finally:
                    item[key] = child
                removed += 1 + omissions(child)
        return removed

    missing = omissions(control)
    verify(control)
    print(f"Paired translation oracle passed: {len(rows)} reports, {len(changes) + 2} alterations and "
          f"{missing} omissions rejected")


def check_live_entries(rows, earliest, latest, label, *, allow_legacy=False):
    assert len(rows) == 6
    legacy = allow_legacy and rows[0]["schema"] == "kn.image_permission_queries.v4"
    first = rows[0]["pages"][0]
    levels = first["levels"]
    detailed = first["walk_receipt_requested"]
    assert type(levels) is int and levels in (4, 5) and type(detailed) is bool

    def observed(item, status=0):
        if detailed:
            return with_walk(item, walk_status(levels, status))
        return dict(item, walk_receipt_requested=False, walk_receipt=None)

    def data(offset=0, decision=False, writable=True, epoch="1"):
        return observed(dict(page(offset, decision, writable=writable, nx=True), levels=levels, entries=levels,
                             source_epoch=epoch))

    def cases():
        if detailed:
            missing = observed(page(8192, None, reply=control(312, 312, reason="translation_failed")), 0xc0000005)
        else:
            missing = observed(page(8192, None, reply=control(0, None, win32=998)))
        protected = pair_page(data(4096, None), "entry_changed", data(4096, writable=False))
        reports = {
            "stable": paired(case(2, 8192 if legacy else 0, pair_page(data()), pair_page(data(4096)),
                                  finished=not legacy, epoch="1"), 4, 2, detailed),
            "reserved": paired(case(1, 0, pair_page(missing, None), start=8192, finished=True, epoch="1"),
                               1, 0, detailed),
            "protected": paired(case(1, 0, protected, start=4096, finished=True, epoch="1"), 2, 0, detailed),
            "cancelled": paired(case(1, 0, pair_page(data(decision=None), "cancelled"),
                                    stopped="cancelled", epoch="1"), 2, 0, detailed),
            "replace": paired(case(1, 0, pair_page(data(decision=None), "source_changed"),
                                   stopped="source_changed", epoch="1"), 2, 0, detailed),
            "resumed": paired(case(1, 0, pair_page(data(epoch="2")), finished=True, epoch="2"), 2, 1, detailed),
        }
        if not legacy:
            for name, report in reports.items():
                size = {"stable": 8192, "reserved": 12288, "protected": 8192}.get(name, 4096)
                bounded(report, size, retry=name in {"cancelled", "replace"})
        return reports

    validate_slices(rows, cases(), earliest, latest)
    changes = [
        (0, "pages.1.entry_recheck", None), (0, "translation_calls", 3), (1, "pages.0.entry_recheck", {}),
        (1, "pages.0.used", True), (2, "pages.0.entry_recheck.all_writable", True),
        (2, "pages.0.entry_recheck.result", "matched"), (2, "pages.0.candidate", False),
        (3, "stopped", ""), (3, "pages.0.entry_recheck.used", False), (4, "cursor_rva", 4096),
        (4, "pages.0.entry_recheck.source_epoch", "2"), (5, "pages.0.entry_recheck.source_epoch", "1"),
        (5, "entry_pairs_matched", True), (5, "pages.0.entry_recheck.root", 1234),
    ]
    for i, key, value in changes:
        try:
            validate_slices(replace_field(rows, i, key, value), cases(), earliest, latest)
        except AssertionError:
            continue
        raise AssertionError(f"accepted altered private page report {key}")
    print(f"{label} paired translations passed: {levels} levels, entry status={detailed}, "
          f"{len(rows)} reports, {len(changes)} alterations rejected")


def image_series_cases(legacy=False):
    # The fixed range consists of four read-only, non-executable image pages.
    # Only the single pass and v4 pairs need a separate wrap at the bound.
    cases = {}

    def add(two, start, *, stopped="", epoch="1"):
        wrap = start == 16384
        count = 0 if wrap else 1 if stopped else 2 if two else 4
        lookup = dict(control(40, 40), source_epoch=epoch)
        read = dict(creation(), source_epoch=epoch)
        pages = []
        for index in range(count):
            entry = page(start + 4096 * index, None if stopped else False, writable=False, nx=True)
            entry["source_epoch"] = epoch
            with_walk(entry, walk_status())
            if two:
                pair_page(entry)
            entry["process_recheck"] = recheck(stopped or "matched", lookup=lookup, read=None if stopped else read)
            pages.append(entry)
        finished = wrap or (two and not legacy and not stopped and start == 8192)
        cursor = start if stopped else 0 if finished else start + 4096 * count
        report = case(count, cursor, *pages, start=start, finished=finished, stopped=stopped,
                      lookup=lookup, read=read, epoch=epoch)
        if two:
            paired(report, count * 2, count, not wrap)
            if not legacy:
                bounded(report, 16384, retry=bool(stopped))
        elif not wrap:
            with_walks(report, True)
        cases[f"slice-{len(cases) + 1}"] = report

    for _ in range(32):
        for two in (False, True, True, False):
            for start in range(0, 16384 if two and not legacy else 16385, 8192 if two else 16384):
                add(two, start)
    add(True, 0, stopped="cancelled")
    add(True, 0)
    add(True, 8192, stopped="source_changed")
    add(True, 8192, epoch="2")
    if legacy:
        add(True, 16384, epoch="2")
    return cases


def cycle_calls(name, legacy):
    return {"single": 16, "paired": 22 if legacy else 20}[name]


def image_series(rows, earliest, latest, *, timed):
    legacy = timed and len(rows) == 325
    assert legacy or len(rows) == 260
    normal = len(rows) - (5 if legacy else 4)
    for row in rows:
        assert type(row) is dict and set(row) == {"ns", "lookups", "translations", "slice"}
        if timed:
            assert type(row["ns"]) is int and 0 < row["ns"] < 1 << 64
        else:
            assert row["ns"] is None
    validate_slices([row["slice"] for row in rows], image_series_cases(legacy), earliest, latest)
    cycles = {"single": [], "paired": []}
    cursor = elapsed = cost = 0
    for index, row in enumerate(rows):
        s = row["slice"]
        pages = s["pages"]
        assert s["initial_cursor_rva"] == cursor
        cursor = s["cursor_rva"]
        queries = len(pages) + sum(p.get("entry_recheck") is not None for p in pages)
        bindings = [s] + [p["process_recheck"] for p in pages]
        compare(row["lookups"], len(bindings), "lookup count")
        compare(row["translations"], queries, "translation count")
        reads = sum(b["creation_read"] is not None for b in bindings)
        assert queries <= 4
        if index >= normal:
            continue
        cost += queries + len(bindings) + reads
        elapsed += row["ns"] or 0
        assert elapsed < 1 << 64
        if s["cycle_finished"]:
            double = s["schema"] in ("kn.image_permission_queries.v4", "kn.image_permission_queries.v5")
            name = "paired" if double else "single"
            assert cost == cycle_calls(name, legacy)
            cycles[name].append(elapsed)
            elapsed = cost = 0
    assert cursor == cost == elapsed == 0 and all(len(v) == 64 for v in cycles.values())
    return cycles


def check_image_series(rows, earliest, latest):
    image_series(rows, earliest, latest, timed=False)
    changes = [
        (0, "ns", 1), (0, "slice.pages.3.rva", 8192), (1, "lookups", True), (1, "slice.cycle_finished", False),
        (2, "translations", 2), (3, "slice.initial_cursor_rva", 0), (4, "slice.cursor_rva", 16384),
        (5, "slice.pages.1.entry_recheck.result", "entry_changed"), (7, "slice.lookup.source_epoch", "2"),
        (8, "slice.pages.2.candidate", True), (10, "slice.operation_id", "image_permissions:1:1"),
        (2, "slice.positions_remaining", 0), (3, "slice.cycle_finished", False),
        (3, "slice.schema", "kn.image_permission_queries.v4"), (5, "slice.declared_executable", 1),
        (256, "slice.pages.0.process_recheck.creation_read", creation()), (256, "slice.pages.0.used", True),
        (257, "slice.initial_cursor_rva", 4096), (258, "slice.cursor_rva", 12288),
        (258, "slice.pages.0.process_recheck.result", "matched"), (259, "slice.connection_epoch", "1"),
        (259, "slice.pages.0.entry_recheck.source_epoch", "1"), (259, "slice.root_revalidated", False),
        (258, "slice.retry_page", False), (259, "slice.positions_remaining", 2),
    ]
    for index, field, value in changes:
        altered = list(rows)
        altered[index] = replace_field([rows[index]], 0, field, value)[0]
        try:
            image_series(altered, earliest, latest, timed=False)
        except AssertionError:
            continue
        raise AssertionError(f"accepted changed image series {field}")
    # Artificial unit steps exercise the statistics and the timing-file
    # parser only. The interrupted tail must not enter either distribution.
    lines = [json.dumps(dict(row, ns=i + 1 if i < 256 else 1000000), separators=(",", ":")).encode() + b"\n"
             for i, row in enumerate(rows)]
    raw = b"".join(lines)
    summary = summarize_series(raw)
    assert summary["receipt_sha256"] == hashlib.sha256(raw).hexdigest()
    assert summary["slices"] == 260 and summary["interruptions"] == 2
    for name, cost, median, p95, maximum in (("single", 16, 257, 483, 511), ("paired", 20, 257, 487, 507)):
        compare(summary[name], dict(cycles=64, calls_per_cycle=cost, median_ns=median,
                                    p95_ns=p95, p99_ns=maximum, max_ns=maximum), name)
    bad_files = [raw[:-1], raw[len(lines[0]):], raw + lines[0], b" " * 32768 + raw,
                 raw + b"".join(lines[:65]), raw.replace(b"permission_queries.v5", b"permission_queries.v4"),
                 raw.replace(b'"ns":1000000,', b'"ns":18446744073709551616,', 1),
                 b'{"ns":1,' + raw[1:], raw.replace(b'"ns":1,', b'"ns":null,', 1),
                 raw.replace(b'"ns":1,', b'"ns":true,', 1),
                 raw.replace(b'"ns":1,', b'"ns":18446744073709551615,', 1)]
    for bad in bad_files:
        try:
            summarize_series(bad)
        except (AssertionError, ValueError):
            continue
        raise AssertionError("accepted malformed timing series")
    print(f"Simulated image series passed: {len(rows)} slices, {len(changes)} alterations and "
          f"{len(bad_files)} malformed files rejected")


def saved_image_series(path):
    def identity(stat):
        return stat.st_dev, stat.st_ino, stat.st_size, stat.st_mtime_ns

    assert path.is_file()
    limit = 4 << 20
    with path.open("rb") as stream:
        before = identity(os.fstat(stream.fileno()))
        assert 0 < before[2] <= limit
        raw = stream.read(limit + 1)
        assert len(raw) == before[2] and before == identity(os.fstat(stream.fileno())) == identity(path.stat())
    return summarize_series(raw)


def summarize_series(raw):
    assert raw.endswith(b"\n") and raw.count(b"\n") in (260, 325)
    lines = raw.split(b"\n")[:-1]
    assert all(0 < len(line) <= 32768 for line in lines)
    rows = [json.loads(line.decode("utf-8"), object_pairs_hook=unique_object) for line in lines]
    cycles = image_series(rows, 0, (1 << 64) - 1, timed=True)
    report = dict(schema="kn.image_permission_series.v1", receipt_sha256=hashlib.sha256(raw).hexdigest(),
                  slices=len(rows), interruptions=2)
    for name, values in cycles.items():
        values.sort()
        report[name] = dict(cycles=len(values), calls_per_cycle=cycle_calls(name, len(rows) == 325),
                            median_ns=(values[31] + values[32]) // 2,
                            p95_ns=values[60], p99_ns=values[63], max_ns=max(values))
    return report


def validate_connection(rows, earliest, latest):
    assert len(rows) == 1 and type(rows[0]) is dict, "one connection report required"
    row = rows[0]
    levels = row.get("levels")
    assert type(levels) is int and levels in (4, 5), "paging levels"
    trials = row.get("trials")
    assert type(trials) is list and len(trials) == 16, "close trials"
    for trial in trials:
        assert type(trial) is dict and trial.keys() == {"completed", "overlap"}, "trial fields"
        assert all(type(item) is bool for item in trial.values()), "trial outcomes"
    completed = sum(t["completed"] for t in trials)
    overlap = sum(t["overlap"] for t in trials)
    assert overlap, "no overlapping caller intervals observed"
    detailed = row.get("schema") == "kn.native_connection_test.v2"
    schema = "kn.native_connection_test.v2" if detailed else "kn.native_connection_test.v1"
    expected = dict(schema=schema, levels=levels, rounds=16, completed=completed,
                    closed_before_submission=16 - completed, call_intervals_overlap=overlap)
    compare({k: v for k, v in row.items() if k not in ("trials", "slices")}, expected, "connection")

    def data(rva, used):
        return dict(page(rva, False if used else None, nx=True), levels=levels, entries=levels)

    # Error 998 is the observed ERROR_NOACCESS for the reserved third page.
    # Reject an unrelated transport failure even if its byte count is zero.
    cases = {
        "reconnect": case(2, 4096, data(0, True), data(4096, False), stopped="source_changed", epoch="1"),
        "resume": case(2, 0, data(4096, True), page(8192, None, reply=control(0, None, win32=998)),
                       start=4096, finished=True, epoch="2"),
        "cancel": case(1, 0, data(0, False), stopped="cancelled", epoch="2"),
    }
    if detailed:
        for report in cases.values():
            with_walks(report, True)
            for item in report["pages"]:
                status = 0 if item["reply_valid"] else 0xc0000005
                if status:
                    item.update(returned_bytes=312, reply_size=312, transport_win32=0, transport_succeeded=True,
                                validation_reason="translation_failed")
                with_walk(item, walk_status(levels, status))
    validate_slices(row.get("slices"), cases, earliest, latest)
    return expected


def check_connection(rows, earliest, latest, label):
    expected = validate_connection(rows, earliest, latest)
    changes = [
        ("levels", 9), ("rounds", 15), ("trials", []), ("trials.0.overlap", 1),
        ("trials.1.completed", None), ("trials.0.address", 1234),
        ("completed", 17), ("closed_before_submission", -1), ("call_intervals_overlap", 0),
        ("slices.0.pages.1.used", True), ("slices.0.pages.1.source_epoch", "2"),
        ("slices.0.pages.1.reply_valid", False), ("slices.0.cursor_rva", 8192),
        ("slices.1.initial_cursor_rva", 0), ("slices.1.connection_epoch", "1"),
        ("slices.1.pages.1.transport_win32", 5), ("slices.1.pages.1.reply_size", 0),
        ("slices.1.pages.0.driver_abi", 16), ("slices.1.pages.0.all_user", False),
        ("slices.1.pages.0.any_nx", False), ("slices.2.pages.0.candidate", False),
        ("slices.2.stopped", ""), ("slices.2.started_ms", str(1 << 64)),
        ("slices.2.pages.0.root", 1234), ("slices.2.root_revalidated", True),
    ]
    if expected["schema"] == "kn.native_connection_test.v2":
        changes.extend([
            ("schema", "kn.native_connection_test.v1"),
            ("slices.1.pages.1.walk_receipt.walk_status", 0),
            ("slices.1.pages.1.walk_receipt.entry_reads.0.ntstatus", 0xc0000005),
            ("slices.2.pages.0.walk_receipt.entry_reads", []),
        ])
    for path, value in changes:
        altered = replace_field(rows, 0, path, value)
        try:
            validate_connection(altered, earliest, latest)
        except AssertionError:
            continue
        raise AssertionError(f"accepted altered connection {path}")
    print(f"{label} connection oracle passed: {expected['levels']} levels, {expected['completed']} completed, "
          f"{expected['closed_before_submission']} closed, {expected['call_intervals_overlap']} overlapping "
          f"caller intervals, {len(changes)} alterations rejected")


def main():
    if not __debug__:
        raise RuntimeError("The JSON checks require Python assertions")
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--exe")
    source.add_argument("--connection-report", type=Path, help="Replay one private report offline")
    source.add_argument("--entry-report", type=Path, help="Replay six private paired translation reports offline")
    source.add_argument("--image-series", type=Path, help="Replay a private four-page process-image timing series")
    parser.add_argument("--live-connection", action="store_true", help="Also use an already loaded test driver")
    args = parser.parse_args()
    if args.image_series:
        if args.live_connection:
            parser.error("--live-connection requires --exe")
        try:
            report = saved_image_series(args.image_series)
        except (OSError, ValueError, AssertionError, RecursionError, TypeError, KeyError):
            sys.exit("invalid process image series")
        print(json.dumps(report, separators=(",", ":")))
        return
    if args.connection_report or args.entry_report:
        if args.live_connection:
            parser.error("--live-connection requires --exe")
        rows = load_rows((args.connection_report or args.entry_report).read_text(encoding="utf-8"))
        if args.connection_report:
            check_connection(rows, 0, (1 << 64) - 1, "Offline")
        else:
            check_live_entries(rows, 0, (1 << 64) - 1, "Offline", allow_legacy=True)
        return
    validate_reads(run_controls(args.exe))
    # Bound all dynamic fields using the same host clock as the child.
    now = ctypes.windll.kernel32.GetTickCount64 if sys.platform == "win32" else None
    if now is not None:
        now.restype = ctypes.c_uint64
    earliest = now() if now is not None else 0
    rows = run_controls(args.exe, "--permission-json")
    latest = now() if now is not None else (1 << 64) - 1
    validate_permissions(rows, earliest, latest)
    rejected = exercise_rejections(rows, earliest, latest)
    print(f"Image permission JSON oracle passed: {len(rows)} reports, {rejected} alterations rejected")
    earliest = now() if now is not None else 0
    rows = run_controls(args.exe, "--permission-root-json")
    check_roots(rows, earliest, now() if now is not None else (1 << 64) - 1)
    earliest = now() if now is not None else 0
    rows = run_controls(args.exe, "--translation-observation-json")
    check_walks(rows, earliest, now() if now is not None else (1 << 64) - 1)
    earliest = now() if now is not None else 0
    rows = run_controls(args.exe, "--permission-entry-json")
    check_entries(rows, earliest, now() if now is not None else (1 << 64) - 1)
    earliest = now() if now is not None else 0
    rows = run_controls(args.exe, "--permission-series-json")
    check_image_series(rows, earliest, now() if now is not None else (1 << 64) - 1)
    if args.live_connection:
        if now is None:
            parser.error("--live-connection requires Windows")
        earliest = now()
        rows = run_controls(args.exe, "--live-connection-json")
        check_connection(rows, earliest, now(), "Live")
        earliest = now()
        rows = run_controls(args.exe, "--live-entry-json")
        check_live_entries(rows, earliest, now(), "Live")


if __name__ == "__main__":
    main()
