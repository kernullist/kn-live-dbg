"""Locate recorded Windows file names for the operands of qualified file and disk operations."""
from collections import defaultdict
import re

from etl_activity_waits import tick
from etl_disk_waits import Unavailable
from etl_file_operations import CONTEXTS_PER_PAGE, LIMIT, check_page, relation
from owned_module_benchmark import check, fields, uint


NAME_OPS = {0: "name", 32: "create", 35: "delete", 36: "rundown"}


def position(row, start, end):
    n, qpc = row["record_ordinal"], tick(row["raw_timestamp"])
    a, b = start["record_ordinal"], end["record_ordinal"]
    first, last = tick(start["raw_timestamp"]), tick(end["raw_timestamp"])
    if n < a and qpc < first:
        return "before"
    if a < n < b and first < qpc < last:
        return "inside"
    if b < n and last < qpc:
        return "after"
    return "boundary_or_unordered"


def replay(rows, original):
    # Numbering starts over for each query. Preserve the equality relation of both original fields.
    for field in ("packet_label", "file_object_label"):
        previous, current = {}, {}
        for n, r in rows.items():
            old, new = original[n][field], r[field]
            check((old is None) == (new is None) and previous.setdefault(old, new) == new and current.setdefault(new, old) == old,
                  "operation identity changed on replay")
    for n, r in rows.items():
        check(all(type(v) is type(original[n][k]) and v == original[n][k] for k, v in r.items()
                  if k not in ("packet_label", "file_object_label")), "selected operation changed on replay")


def history(query, selected, common, original, operation_ordinals):
    return history_pages(query, selected, common, [original], operation_ordinals)


def history_pages(query, selected, common, originals, operation_ordinals):
    """Check each earlier page separately before using labels from a joint name query."""
    rows = check_page(query, selected, common, name_history=True)
    checked = set()
    for original in originals:
        shared = {n:r for n, r in rows.items() if n in original}
        replay(shared, original)
        checked.update(shared)
    check(checked == set(selected), "name operand missing from original operations")
    h = query["page"]["name_history"]
    fields(h, "scan_matched records_seen buffers_processed loss_marker_records name_records_seen unresolved_keys matching_records "
           "unresolved_spellings omitted_records spelling_bytes operands records", "name history")
    check(h["scan_matched"] is True and all(uint(h[k]) == common[k] for k in ("records_seen", "buffers_processed", "loss_marker_records"))
          and h["loss_marker_records"] == 0, "name scan coverage differs")
    seen = uint(h["name_records_seen"], common["records_seen"])
    matches = uint(h["matching_records"], min(seen, LIMIT))
    check(all(uint(h[k]) == 0 for k in ("unresolved_keys", "unresolved_spellings", "omitted_records")) and
          type(h["records"]) is list and len(h["records"]) == matches, "incomplete name history")
    check(type(h["operands"]) is list and [o["record_ordinal"] for o in h["operands"]] == selected, "name selection differs")
    labels, disks_by_object, disks_by_key = {}, {}, {}
    for o in h["operands"]:
        fields(o, "record_ordinal field status key_label", "name operand")
        n = uint(o["record_ordinal"])
        r = rows[n]
        file = r["layer"] == "file"
        check((file and r["opcode"] in (67, 68, 73) or r["layer"] == "disk" and r["opcode"] in (10, 11, 14)) and
              o["field"] == ("file_key" if file else "disk_file_object"), "unsupported name operand")
        label = o["key_label"]
        if label is None:
            check(o["status"] == "not_reported", "unqualified missing key")
        else:
            check(o["status"] == "observed" and 0 < uint(label, n) and
                  (label == n or labels.get(label) == label) and
                  all(rows[label][k] == r[k] for k in ("logger_id", "pointer_bytes")), "inconsistent name key label")
        if not file:
            obj = r["file_object_label"]
            check((label is None) == (obj is None), "missing disk object differs")
            if obj is not None:
                check(disks_by_object.setdefault(obj, label) == label and disks_by_key.setdefault(label, obj) == obj,
                      "disk object equality differs from the operation records")
        labels[n] = label
    by_key = defaultdict(list)
    last, size = 0, 0
    for name in h["records"]:
        fields(name, "record_ordinal key_label logger_id pointer_bytes version opcode raw_timestamp name_status name_utf16le", "name record")
        n = uint(name["record_ordinal"], common["records_seen"])
        label = uint(name["key_label"])
        check(last < n and n not in operation_ordinals and label > 0 and labels.get(label) == label and uint(name["version"]) == 2 and
              uint(name["opcode"]) in NAME_OPS and all(uint(name[k]) == rows[label][k] for k in ("logger_id", "pointer_bytes")),
              "invalid name record identity")
        tick(name["raw_timestamp"])
        s = name["name_utf16le"]
        check(name["name_status"] == "observed" and type(s) is str and len(s) <= 16384 and len(s) % 4 == 0
              and re.fullmatch("[0-9a-f]*", s) and all(s[i:i+4] != "0000" for i in range(0, len(s), 4)), "invalid recorded name")
        size += len(s)//2
        by_key[label].append(name)
        last = n
    check(size == uint(h["spelling_bytes"], 65536), "name byte coverage differs")
    return labels, by_key


def sightings(labels, by_key, original, start, disk, end):
    file_key, disk_object = labels[start], labels[disk]
    found = []
    for key in dict.fromkeys((file_key, disk_object)):
        for r in by_key.get(key, ()):
            found.append(dict(name_record=r["record_ordinal"], kind=NAME_OPS[r["opcode"]],
                              matches_file_key=key == file_key, matches_disk_object=key == disk_object,
                              position=position(r, original[start], original[end])))
    found.sort(key=lambda s: s["name_record"])
    return relation(file_key, disk_object), found


def measure(native_query, common, file_result):
    result = dict(status="file_operations_unavailable", native_pages=[], summary=None)
    status = file_result["status"]
    if status not in ("no_disk_requests", "compared"):
        return result
    contexts = file_result["summary"]["contexts"]
    output = []
    source_names, operand_histories, scan_totals = {}, {}, set()
    try:
        operation_ordinals = {r["record_ordinal"] for q in file_result["native_pages"] for r in q["page"]["operation_records"]}
        for i, source in zip(range(0, len(contexts), CONTEXTS_PER_PAGE), file_result["native_pages"], strict=True):
            original = {r["record_ordinal"]: r for r in source["page"]["operation_records"]}
            batch = contexts[i:i+CONTEXTS_PER_PAGE]
            selected = sorted({c[k] for c in batch for k in ("file_start_record", "disk_completion_record")})
            query = native_query(selected)
            result["native_pages"].append(query)
            labels, by_key = history(query, selected, common, original, operation_ordinals)
            h = query["page"]["name_history"]
            scan_totals.add(h["name_records_seen"])
            check(len(scan_totals) == 1, "source name count changed between pages")
            for r in h["records"]:
                signature = (r["logger_id"], r["pointer_bytes"], r["opcode"], r["raw_timestamp"], r["name_utf16le"])
                check(source_names.setdefault(r["record_ordinal"], signature) == signature, "source name changed between pages")
            for n, label in labels.items():
                observed = (label is not None, tuple(r["record_ordinal"] for r in by_key.get(label, ())))
                check(operand_histories.setdefault(n, observed) == observed, "operand name history changed between pages")
            for c in batch:
                start, disk, end = (c[k] for k in ("file_start_record", "disk_completion_record", "file_end_record"))
                key_relation, found = sightings(labels, by_key, original, start, disk, end)
                output.append(dict(file_table_row=c["file_table_row"], disk_table_row=c["disk_table_row"], file_start_record=start,
                                   disk_completion_record=disk, file_end_record=end, name_page=len(result["native_pages"]),
                                   key_relation=key_relation, sightings=found))
        result.update(status=status, summary=dict(contexts=output))
    except Unavailable as exc:
        result["status"] = str(exc)
    except (KeyError, ValueError, TypeError, RecursionError):
        result["status"] = "inconsistent_name_evidence"
    return result
