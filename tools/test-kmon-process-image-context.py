"""Compare two owned process generations using archived image and KMON evidence."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import queue
import runpy
import shutil
import struct
import subprocess
import tempfile
import threading


primary = runpy.run_path(str(Path(__file__).with_name("test-process-primary-image-file.py")))
boot = runpy.run_path(str(Path(__file__).with_name("test-snapshot-boot.py")))
compact = primary["compact"]
offline = ["--offline", "!kmon"]


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def run(exe, args, code=0, **streams):
    proc = subprocess.run([exe, *map(str, args)], stdout=streams.get("stdout", subprocess.PIPE),
                          stderr=streams.get("stderr", subprocess.PIPE), timeout=60)
    assert proc.returncode == code, (args[:2], proc.returncode, code, proc.stderr, (proc.stdout or b"")[-150:])
    return proc.stdout


def collect(product, fixture, root, copy_control=False):
    root.mkdir()
    target = subprocess.Popen([fixture, "--write-allocation-bases", root, "--wait-for-image-capture"],
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              creationflags=subprocess.CREATE_NO_WINDOW)
    ready = queue.Queue()

    def wait_for_receipts():
        for line in target.stdout:
            if line.strip() == b"KMON_QUERY_READY":
                ready.put(True)
                return
        ready.put(False)

    threading.Thread(target=wait_for_receipts, daemon=True).start()
    try:
        assert ready.get(timeout=40) and target.poll() is None, "fixture did not publish the KMON originals"
        handle = int(target._handle)
        birth = primary["process_birth"](primary["kernel"], handle)
        base = primary["modules"](handle)[fixture.name.lower()]
        pe = fixture.read_bytes()
        header = struct.unpack_from("<I", pe, 0x3c)[0]
        entry = struct.unpack_from("<I", pe, header + 40)[0]
        def capture(reference, report, case):
            report.write_bytes(run(product, ["--verify-process-image", target.pid, birth, reference, hex(base), hex(entry),
                                             32, case, "--allow-residency"]))

        case, report = root / "image-case", root / "source.json"
        capture(fixture, report, case)
        data = json.loads(report.read_bytes())
        assert data["status"] == "recorded" and data["primary_image_file"]["statement"]["status_code"] == "0"
        if copy_control:
            duplicate = root / "another-file.exe"
            shutil.copyfile(fixture, duplicate)
            assert digest(duplicate) == digest(fixture) and primary["file_id"](duplicate) != primary["file_id"](fixture)
            capture(duplicate, root / "copy.json", root / "copy-case")
            duplicate.unlink()
        target.communicate(b"done\n", timeout=15)
        assert target.returncode == 0
        return report, case, target.pid, birth
    finally:
        if target.poll() is None:
            target.kill()
            target.communicate(timeout=10)


def exercise(cli, fixture, previous, root):
    # The two processes run exactly the same executable and exit before replay.
    first = collect(previous or cli, fixture, root / "first", copy_control=True)
    second = collect(cli, fixture, root / "second")
    saved = {p: digest(p) for p in root.rglob("*") if p.is_file()}
    assert first[2:] != second[2:]
    checks = 0

    def check(value, reason):
        nonlocal checks
        assert value, reason
        checks += 1

    def arguments(image, kmon, label=1, directory=None, report=None, pin=None, extra=()):
        source, image_case = image[:2]
        target_root = kmon[0].parent
        return [*offline, "replay-image-source", report or source, pin or digest(report or source), image_case,
                *extra, "/kmon-query", target_root / "cases" / f"{label}.kncase",
                directory or target_root / "case-mapping-generations", "/json"]

    def context(args, code=0):
        out = json.loads(run(cli, args, code))
        item = out["kmon_process_context"]
        check(item["schema"] == "kn.kmon_process_image_context.v1" and item["page_backing_established"] is False,
              "schema and relationship scope")
        return out, item

    for image in (first, second):
        ordinary = [*offline, "replay-image-source", image[0], digest(image[0]), image[1], "/json"]
        old = run(previous, ordinary) if previous else None
        now = run(cli, ordinary)
        check(old is None or now == old, "unchanged default output on the same original")
        for recorded in (first, second):
            for label, state in ((1, 0x1000), (14, 0x2000), (15, 0x10000)):
                args = arguments(image, recorded, label)
                out, item = context(args)
                bundle_path, receipts = args[-3:-1]
                mapping = receipts / (bundle_path.name + ".knmapping")
                allocation = receipts / (bundle_path.name + ".knallocation")
                native = json.loads(allocation.read_bytes())["statement"]
                original = json.loads(bundle_path.read_bytes())["payload"]
                check(out["original_claim_matched"] and out["primary_image_file"]["status"] == "bound", "image replay")
                check(item["bundle_sha256"] == digest(bundle_path) and item["mapping_receipt_sha256"] == digest(mapping)
                      and item["allocation_receipt_sha256"] == digest(allocation), "all three KMON input digests")
                check(item["query"] == dict(boot_id=boot["os_boot_guid"](), pid=str(recorded[2]),
                                            creation_filetime=str(recorded[3]), state=str(state)), "native query identity")
                check(native["process_id"] == str(recorded[2]) and native["state"] == str(state)
                      and original["origin"]["local_boot_id"] == item["query"]["boot_id"], "source fields")
                if image == recorded:
                    e = item["edge"]
                    check(item["status"] == "supported" and e["kind"] == "same_process_generation", "same process")
                    check(e["from"] == "allocation-query:" + digest(allocation)
                          and e["to"] == out["primary_image_file"]["edge"]["from"], "two original observations")
                    check(e["image_report_sha256"] == digest(image[0]) and e["image_pointer"] == "/primary_image_file/statement"
                          and e["allocation_pointer"] == "/statement" and e["bundle_boot_pointer"] == "/payload/origin/local_boot_id",
                          "original pointers")
                else:
                    check(item["status"] == "contradicted" and item["reason"] == "process_generations_differ"
                          and item["edge"] is None, "same executable and boot in a different process")

    if previous:
        run(previous, arguments(first, first), 2)
    for label, reason in ((5, "mapping_receipt_unverified"), (13, "allocation_receipt_unverified")):
        out, result = context(arguments(first, first, label))
        check(result["reason"] == reason and result["query"] is None and result["edge"] is None
              and out["original_claim_matched"], "unavailable KMON receipt")

    report, case = first[:2]
    copied = (report.with_name("copy.json"), case.with_name("copy-case"))
    out, result = context(arguments(copied, first))
    check(out["primary_image_file"]["status"] == "not_established" and result["reason"] == "creation_file_unverified"
          and result["query"]["pid"] == str(first[2]) and result["edge"] is None, "same PID and original bytes in a different file")
    original_report = json.loads(report.read_bytes())
    altered = root / "altered.json"
    original_receipt = original_report["primary_image_file"]
    for replacement in (None, "missing", "", "different"):
        changed = original_report.copy()
        if replacement == "missing":
            del changed["primary_image_file"]
        elif replacement is None:
            changed["primary_image_file"] = None
        else:
            current = original_receipt["statement"]["boot_id"]
            other = ("1" if current[0] != "1" else "2") + current[1:]
            statement = dict(original_receipt["statement"], boot_id=other if replacement else "")
            sealed = boot["Protection"]().alternate_policy(b"kn.process_primary_image_file.v1:" + compact(statement),
                                                           "LOCAL=user AND LOCAL=machine")
            changed["primary_image_file"] = dict(original_receipt, statement=statement, local_protection=sealed.hex())
        altered.write_bytes(compact(changed))
        out, result = context(arguments(first, first, report=altered))
        reason = {"": "process_scope_incomplete", "different": "boot_ids_differ"}.get(replacement, "creation_file_unverified")
        check(result["reason"] == reason and result["edge"] is None and result["query"] is not None
              and out["original_claim_matched"], "missing or incompatible image evidence")
    out, result = context(arguments(first, first, pin="0" * 64), 1)
    check(out["status"] == "report_digest_mismatch" and result["query"] and result["edge"] is None, "wrong image pin")
    out, result = context(arguments(first, first, extra=["/iat:MissingExport"]))
    check("iat_reference" in out and result["edge"], "independent optional replay fields")

    args = arguments(first, first)
    reverse, _ = context([*args[:-1], "/iat:MissingExport", "/json"])
    check(reverse == out, "either order of optional comparisons")
    run(cli, [*args[:-1], *args[-4:]], 2)
    bundle, receipts = args[-3:-1]
    mapping, allocation = (receipts / (bundle.name + ext) for ext in (".knmapping", ".knallocation"))
    copies = root / "substituted"
    copies.mkdir()
    shutil.copyfile(mapping, copies / mapping.name)
    shutil.copyfile(second[0].parent / receipts.name / allocation.name, copies / allocation.name)
    _, item = context(arguments(first, first, directory=copies))
    check(item["reason"] == "allocation_receipt_unverified" and item["allocation_status"] == "original_bytes_mismatch"
          and item["edge"] is None, "genuine receipt from another process")
    # Check PID reuse without relying on Windows to recycle a PID during this run.
    # Scope the locally protected variants to copies of the three KMON originals.
    other_bundle = copies / bundle.name
    variant = json.loads(bundle.read_bytes())
    variant["payload"]["receipt"]["reference"]["create_time"] = str(first[3] + 1)
    variant["payload_sha256"] = hashlib.sha256(compact(variant["payload"])).hexdigest()
    other_bundle.write_bytes(compact(variant))

    def protect(doc, destination, policy="LOCAL=user AND LOCAL=machine"):
        statement = doc["schema"].encode() + b":" + compact(doc["statement"])
        doc["local_protection"] = boot["Protection"]().alternate_policy(statement, policy).hex()
        destination.write_bytes(compact(doc))

    parent, child = (json.loads(p.read_bytes()) for p in (mapping, allocation))
    parent["statement"]["original_bytes_sha256"] = child["statement"]["original_bytes_sha256"] = digest(other_bundle)
    protect(parent, copies / mapping.name)
    child["statement"]["mapping_receipt_sha256"] = digest(copies / mapping.name)
    child["statement"]["process_create_time"] = str(first[3] + 1)
    protect(child, copies / allocation.name)
    substituted = [*args[:-3], other_bundle, copies, "/json"]
    _, item = context(substituted)
    check(item["allocation_status"] == "bound" and item["query"]["pid"] == str(first[2]) and
          item["reason"] == "process_generations_differ" and item["edge"] is None, "same PID with a different birth")
    protect(child, copies / allocation.name, "LOCAL=user")
    _, item = context(substituted)
    check(item["allocation_status"] == "local_protection_unverified" and item["edge"] is None, "foreign receipt policy")
    other_bundle.write_bytes(bundle.read_bytes() + b"\n")
    shutil.copyfile(mapping, copies / mapping.name)
    _, item = context(substituted)
    check(item["reason"] == "bundle_unavailable_or_corrupt" and item["mapping_status"] == "not_checked"
          and item["edge"] is None, "noncanonical original rejected before receipt checks")
    raw = bundle.read_bytes()
    bom = b"\xef\xbb\xbf"
    other_bundle.write_bytes(raw[len(bom):] if raw.startswith(bom) else bom + raw)
    _, item = context(substituted)
    check(item["mapping_status"] == "original_bytes_mismatch" and item["edge"] is None, "same payload with changed original bytes")
    aliased = 0
    for source in (bundle, mapping, allocation, report, *case.iterdir()):
        if not source.is_file():
            continue
        alias = root / "output-alias"
        os.link(source, alias)
        try:
            with alias.open("ab") as sink:
                run(cli, args, 2, stdout=sink)
                run(cli, [*args[:-1], "/bad", "/json"], 2, stderr=sink)
            aliased += 2
        finally:
            alias.unlink()
    # A distinct output alongside the receipts is permitted.
    with (receipts / "answer.json").open("xb") as sink:
        run(cli, args, stdout=sink)
    check(json.loads((receipts / "answer.json").read_bytes())["kmon_process_context"]["status"] == "supported", "distinct output")
    check(all(digest(p) == before for p, before in saved.items()), "every original digest preserved")

    store = root / "store"
    check(json.loads(run(cli, [*offline, "init-store", store, "/acl-only", "/json"]))["root_acl_verified"], "private store")
    archive = json.loads(run(cli, [*offline, "journal-image-source", report, digest(report), store, "1", case, "/json"]))
    check(archive["closed"] and archive["indexed"], "committed acquisition")
    pin = digest(report)
    direct, _ = context(args)
    assert case.resolve().parent == report.resolve().parent == (root / "first").resolve()
    case.rename(root / "retired-case")
    report.rename(root / "retired-report")
    closed, _ = context([*offline, "replay-image-source", store / archive["report_path"], pin, "/kmon-query", bundle, receipts, "/json"])
    check(closed == direct, "managed image archive without the direct inputs")
    print(f"{checks} checks, 2 owned process generations, {aliased} redirected-input checks, {len(saved)} original digests")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--exe", required=True, type=Path)
    parser.add_argument("--fixture", required=True, type=Path)
    parser.add_argument("--previous", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as folder:
        exercise(args.exe.resolve(strict=True), args.fixture.resolve(strict=True),
                 args.previous.resolve(strict=True) if args.previous else None, Path(folder))
