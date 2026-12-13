"""Compare the recorded file names of the public TaskbarLatency ETL with an independent TraceEvent reader."""
import argparse
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
from unittest.mock import patch

import etl_file_names
from etl_traceprocessor import FILE_RECORD_PROGRAM, unpack

HERE = Path(__file__).resolve().parent
FILE = runpy.run_path(str(HERE / "test-etl-file-operations.py"))
PIN, call, pin = (FILE[k] for k in ("PIN", "call", "pin"))
READ_NAMES = {42: 937671, 46: 937671, 52: 937889, 53: 937889, 55: 936292, 56: 936264}


def independent(reader, etl, page, *, include_issuer=False):
    ops, h = page["operation_records"], page["name_history"]
    ns = [r["record_ordinal"] for r in ops]
    selectors = ",".join(str(r["opcode"]) + "@" + r["raw_timestamp"] +
                         ("@" + str(r["issuing_tid"]) if include_issuer and r["layer"] == "file" else "") for r in ops)
    decoded = subprocess.run([reader, etl, "--file-names", selectors], check=True, capture_output=True, timeout=120)
    expected = []
    for i, (r, operand) in enumerate(zip(ops, h["operands"], strict=True), 1):
        label = operand["key_label"]
        local = ns.index(label)+1 if label is not None else 0
        expected.append(dict(operand_index=i, opcode=r["opcode"], raw_timestamp=r["raw_timestamp"], name_key_index=local))
    for r in h["records"]:
        raw = bytes.fromhex(r["name_utf16le"])
        expected.append(dict(name_key_index=ns.index(r["key_label"])+1, opcode=r["opcode"], raw_timestamp=r["raw_timestamp"],
                             spelling_bytes=len(raw), name_spelling_sha256=hashlib.sha256(raw).hexdigest()))
    assert [json.loads(line) for line in decoded.stdout.splitlines()] == expected


def controls(report):
    common = report["pages"][0]["schedule"]["page"]
    result = report["result"]
    base = result["file_names"]["native_pages"][0]

    def compare(query):
        return etl_file_names.measure(lambda _: query, common, result["file_operations"])

    for scope, key, value in (
            ("page", "source_sha256", "0"*64), ("history", "scan_matched", False),
            ("history", "buffers_processed", common["buffers_processed"]-1), ("history", "name_records_seen", 0),
            ("history", "omitted_records", 1), ("history", "unresolved_keys", 1), ("history", "unresolved_spellings", 1),
            ("history", "matching_records", 3), ("history", "spelling_bytes", 65537),
            ("name", "logger_id", 21), ("name", "pointer_bytes", 4), ("name", "record_ordinal", 373168), ("name", "version", 1),
            ("name", "raw_timestamp", "01"), ("name", "name_utf16le", "204"), ("name", "name_utf16le", "0000"),
            ("name", "name_utf16le", "E100"), ("name", "name_utf16le", "1000"*4097), ("name", "opcode", 67),
            ("name", "key_label", 373206), ("operand", "key_label", 373168+1), ("operand", "field", "disk_file_object"),
            ("operation", "issuing_tid", 1), ("operation", "raw_timestamp", "1")):
        q = deepcopy(base)
        p, h = q["page"], q["page"]["name_history"]
        row = dict(page=p, history=h, name=h["records"][0], operand=h["operands"][0], operation=p["operation_records"][0])[scope]
        row[key] = value
        out = compare(q)
        assert out["status"] == "inconsistent_name_evidence" and out["native_pages"] == [q] and out["summary"] is None, (scope, key)
    # Equal disk FileObjects on this page cannot acquire two different key labels.
    q = deepcopy(base)
    h = q["page"]["name_history"]
    last = h["operands"][-1]
    last["key_label"] = last["record_ordinal"]
    assert compare(q)["status"] == "inconsistent_name_evidence"
    q = deepcopy(base)
    q["page"]["status"] = "partial"
    q["reader"]["exit_code"] = 1
    assert compare(q) == dict(status="name_records_unavailable", native_pages=[q], summary=None)

    # An unchanged byte spelling can occur repeatedly or on distinct opaque keys.
    q = deepcopy(base)
    h = q["page"]["name_history"]
    operands = h["operands"]
    for o in (operands[1], operands[3]):
        o["key_label"] = operands[1]["record_ordinal"]
    c = result["file_operations"]["summary"]["contexts"][0]
    start, end = c["file_start_record"], c["file_end_record"]
    original = {r["record_ordinal"]: r for r in result["file_operations"]["native_pages"][0]["page"]["operation_records"]}
    a, b = (int(original[n]["raw_timestamp"]) for n in (start, end))
    template = h["records"][0]
    h["records"] = [dict(template, record_ordinal=n, key_label=label, opcode=op, raw_timestamp=str(t), name_utf16le=spelling)
                    for n, label, op, t, spelling in (
                        (start-3, start, 32, a-1, "00d8"), (start-2, start, 35, b+1, "00d8"),
                        (start-1, start, 32, a, ""), (start+2, start, 0, a+1, "6200"),
                        (end+1, operands[1]["key_label"], 36, b+1, "6200"))]
    h["matching_records"] = len(h["records"])
    h["spelling_bytes"] = sum(len(n["name_utf16le"])//2 for n in h["records"])
    measured = compare(q)["summary"]["contexts"][0]
    assert measured["key_relation"] == "different"
    assert [(r["position"], r["kind"], r["matches_file_key"], r["matches_disk_object"]) for r in measured["sightings"]] == [
        ("before", "create", True, False), ("boundary_or_unordered", "delete", True, False),
        ("boundary_or_unordered", "create", True, False), ("inside", "name", True, False), ("after", "rundown", False, True)]
    h.update(records=[], matching_records=0, spelling_bytes=0)
    assert all(not r["sightings"] for r in compare(q)["summary"]["contexts"])


def paging(report, native, etl):
    common = report["pages"][0]["schedule"]["page"]
    files = deepcopy(report["result"]["file_operations"])
    original, = files["native_pages"]
    files["native_pages"] = []
    replies = {}
    for c in files["summary"]["contexts"]:
        ns = (c["file_start_record"], c["disk_completion_record"])
        endpoints = {*ns, c["disk_init_record"], c["file_end_record"]}
        files["native_pages"].append({"page": {"operation_records": [r for r in original["page"]["operation_records"]
                                                                    if r["record_ordinal"] in endpoints]}})
        page = call([native, etl, PIN, ",".join(map(str, ns)), "--file-names"], 0)
        replies[ns] = dict(reader={"exit_code": 0}, page=page)
    def measure():
        return etl_file_names.measure(lambda ns: replies[tuple(ns)], common, files)
    # Force two pages on the two actual pairs, whose common name has a different local label on each page.
    with patch.object(etl_file_names, "CONTEXTS_PER_PAGE", 1):
        out = measure()
        assert [c["name_page"] for c in out["summary"]["contexts"]] == [1, 2]
        first, second = (q["page"]["name_history"] for q in out["native_pages"])
        a, b = first["records"][0], second["records"][0]
        assert a["key_label"] != b["key_label"] and a["record_ordinal"] == b["record_ordinal"]
        b["name_utf16le"] = "4100" + b["name_utf16le"][4:]
        assert b["name_utf16le"] != a["name_utf16le"] and measure()["status"] == "inconsistent_name_evidence"
        b["name_utf16le"] = a["name_utf16le"]
        first["name_records_seen"] -= 1
        assert measure()["status"] == "inconsistent_name_evidence"
        first["name_records_seen"] += 1
        a["record_ordinal"] = files["summary"]["contexts"][-1]["file_end_record"]
        assert measure()["status"] == "inconsistent_name_evidence"


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for name in ("exe", "etl", "adapter", "traceevent"):
        p.add_argument("--" + name, required=True, type=Path)
    args = p.parse_args()
    exe, etl, adapter, typed = (p.resolve(strict=True) for p in (args.exe, args.etl, args.adapter, args.traceevent))
    assert pin(etl) == PIN
    base = [sys.executable, "-B", FILE["WAITS"]["CLI"], "--exe", exe, "--exe-sha256", pin(exe), "--etl", etl, "--sha256", PIN]
    options = ["--disk-requests", adapter, pin(adapter), "--file-names"]
    observed, sizes = {}, {}
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        (root/"wpt"/"Catalog").mkdir(parents=True)
        unpack(adapter, root, disk=True)
        native = root/FILE_RECORD_PROGRAM
        for a, b in FILE["WINDOWS"]:
            flags = [*base, "--start", str(a), "--stop", str(b)]
            out = root/f"names-{a}.json"
            receipt = call([*flags, *options, "--output", out], 0)
            report = json.loads(out.read_bytes())
            assert (report["schema"], receipt["schema"]) == ("kn.etl_activity_waits.v6", "kn.etl_activity_waits_receipt.v6")
            assert receipt["file_names_status"] == "compared" and receipt["report_sha256"] == pin(out)
            assert report["qualification"]["path_at_io"] is None
            names = report["result"]["file_names"]
            assert len(names["native_pages"]) == 1
            page = names["native_pages"][0]["page"]
            h = page["name_history"]
            assert h["name_records_seen"] == 158749 and h["records_seen"] == 1093447 and h["buffers_processed"] == 115
            independent(typed, etl, page)
            sizes.update((r["record_ordinal"], len(r["name_utf16le"])//2) for r in h["records"])
            for c in names["summary"]["contexts"]:
                assert c["key_relation"] == "equal" and c["name_page"] == 1
                sighting, = c["sightings"]
                n = sighting["name_record"]
                assert sighting == dict(name_record=n, kind="rundown", matches_file_key=True, matches_disk_object=True, position="after")
                observed[c["disk_table_row"]] = n
            if a == 339732:
                controls(report)
                paging(report, native, etl)
                assert call([*flags, *options, "--check-report", pin(out)], 0)["status"] == "matched"
                assert call([*flags, *options, "--output", out], 2) is None and pin(out) == receipt["report_sha256"]
                assert call([*flags, "--file-names", "--output", root/"invalid.json"], 2) is None
                together = root/"faults-and-names.json"
                rr = call([*flags, *options, "--fault-io", "--output", together], 0)
                assert rr["fault_io_status"] == "compared" and json.loads(together.read_bytes())["result"]["file_names"] == names
        assert observed == READ_NAMES and sizes == {936264: 156, 936292: 138, 937671: 236, 937889: 156}
        # Additional original write/flush operands have a preceding create, a later rundown and an unreported disk object.
        ns = [86029, 86038, 86074, 86117, 87737, 87790]
        command = [native, etl, PIN]
        page = call([*command, ",".join(map(str, ns)), "--file-names"], 0)
        independent(typed, etl, page)
        h = page["name_history"]
        assert [o["key_label"] for o in h["operands"]] == [86029, 86038, 86038, 86029, 87737, None]
        assert h["operands"][-1]["status"] == "not_reported"
        assert [(r["record_ordinal"], r["opcode"]) for r in h["records"]] == [(85986, 32), (933564, 36), (936084, 36), (1091192, 36)]
        for bad in ("2,1", "1,1", "-", "01"):
            assert call([*command, bad, "--file-names"], 2) is None
        assert call([native, etl, "0"*64, "86029", "--file-names"], 1) is None
        for n in ("1", "373213", "1999999"):
            partial = call([*command, n, "--file-names"], 1)
            assert partial["status"] == "partial" and partial["name_history"]["operands"][0]["key_label"] is None
        for a, b, code, status in ((87258, 87264, 0, "no_disk_requests"), (726753, 731848, 1, "file_operations_unavailable")):
            out = root/f"control-{a}.json"
            receipt = call([*base, "--start", str(a), "--stop", str(b), *options, "--output", out], code)
            n = json.loads(out.read_bytes())["result"]["file_names"]
            assert receipt["file_names_status"] == n["status"] == status and not n["native_pages"]
            assert n["summary"] == (None if code else dict(contexts=[]))
    print("Marked reads, write and flush controls, exact name bytes, temporal ambiguity, replay and rejection checks passed.")


if __name__ == "__main__":
    main()
