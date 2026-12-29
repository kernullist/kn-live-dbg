"""Recompute physical file links from the owned full-dump layout and real byte-range locks."""

import argparse
from contextlib import contextmanager, nullcontext
import json
import msvcrt
from pathlib import Path
from runpy import run_path
import subprocess


def distinct(items):
    values = dict(items)
    if len(values) != len(items):
        raise ValueError("duplicate JSON field")
    return values


def exact(actual, expected, name):
    if json.dumps(actual, sort_keys=True, allow_nan=False) != json.dumps(expected, sort_keys=True, allow_nan=False):
        raise ValueError(name)


@contextmanager
def lock_range(path, offset):
    with path.open("rb", buffering=0) as stream:
        stream.seek(offset)
        msvcrt.locking(stream.fileno(), msvcrt.LK_NBLCK, 8)
        try:
            yield
        finally:
            stream.seek(offset)
            msvcrt.locking(stream.fileno(), msvcrt.LK_UNLCK, 8)


def invoke(exe, path, address, size, expected_code):
    result = subprocess.run([exe, "--offline", "!kmon", "dump-read", path, format(address, "x"),
                             str(size), "/receipts", "/json"], capture_output=True, timeout=30)
    if result.returncode != expected_code or result.stderr:
        raise ValueError(f"unexpected dump-read outcome for {path.name}: {result.returncode}")
    return json.loads(result.stdout.decode("utf-8-sig"), object_pairs_hook=distinct)


def check_file_link(link, row, index, offset, status):
    number = str(index)
    expected = dict(physical_receipt=number, file_offset=None if offset is None else str(offset),
                    before_identity_matched=True, before_identity_win32_status=0,
                    seek_win32_status=None if offset is None else 0, read_win32_status=status,
                    after_identity_matched=True, after_identity_win32_status=0)
    exact(link, expected, "file checks")
    read = row["read"]
    exact([row["sequence"], row["source_invoked"], row["completed"], row["abandoned"],
           read["read_receipt_id"], read["identity_revalidated"], read["backend_contract"],
           read["backend_copy_attempted"], read["native_status_domain"], read["native_status"]],
          [number, True, True, False, number, True, "win32_dump_file_read", offset is not None,
           "unavailable" if offset is None else "win32", status], "operation and file statuses")


def expected_reads(levels, leaf, address, length, locked, missing):
    # The fixture maps five table pages starting at physical page one.
    # Its last captured page holds the first virtual page's data.
    positions, payloads, entries = [], [], []
    cursor = address
    while cursor < address + length:
        chunk = min(address + length - cursor, 4096 - cursor % 4096)
        table = []
        for depth, level in enumerate(range(levels, leaf - 1, -1)):
            slot = (cursor >> (12 + (level - 1) * 9)) & 511
            pa = (depth + 1) * 4096 + 8 * slot
            offset = 4096 + pa
            table.append((pa, 8, offset, 33 if offset == locked else 0))
            if offset == locked:
                break
        positions.extend(table)
        if locked == table[-1][2] or missing:
            payloads.append(None)
            entries.append(len(table))
        else:
            positions.extend(table)
            entries.append(2 * len(table))
            base = (0x9000, 0x200000, 0x40000000)[leaf - 1]
            # Adjacent small-page PTEs point to consecutive physical pages.
            pa = base + address % (1 << (12 + (leaf - 1) * 9)) + (cursor - address)
            offset = 0x7000 + cursor % 4096 if cursor == address else None
            positions.append((pa, chunk, offset, None if offset is None else 33 if offset == locked else 0))
            payloads.append(str(len(positions)))
        cursor += chunk
    return positions, payloads, entries


def verify(report, raw, positions, payloads, entries, virtual_status):
    physical = report["physical_read_set"]
    links = report["physical_links"]
    exact([report["schema"], report["read"]["status"], report["read"]["operation_id"],
           physical["recording_complete"], physical["attempts"], physical["charged_source_calls"],
           physical["charged_requested_bytes"]],
          ["kn.dump_read.v1", virtual_status, physical["operation_id"], True, str(len(positions)),
           str(len(positions)), str(sum(q[1] for q in positions))], "result and charges")
    exact(set(links) == {"file_checks", "payload_receipts"}, True, "link keys")
    exact(links["payload_receipts"], payloads, "payload sequence")
    exact([len(links["file_checks"]), len(physical["reads"])], [len(positions)] * 2, "file receipt count")
    exact([len(t["entries"]) for t in report["translations"]], entries, "walk length")
    index = 0
    virtual = report["read"]
    next_address = int(virtual["address"])
    end = next_address + virtual["requested_bytes"]
    virtual_spans = []
    for translation, payload in zip(report["translations"], payloads):
        amount = min(4096 - next_address % 4096, end - next_address)
        exact([translation["virtual_address"], translation["requested_bytes"],
               translation["root"]["source_id"], translation["root"]["target_id"],
               translation["cpu_access_verified"], translation["paging_permissions_known"]],
              [str(next_address), str(amount), virtual["source_id"] + ":physical", virtual["source_id"],
               False, False], "translation source and range")
        for entry in translation["entries"]:
            exact(entry["read"], physical["reads"][index]["read"], "walk link")
            pa, length, offset, error = positions[index]
            value = None if error else str(int.from_bytes(raw[offset:offset + length], "little"))
            exact([entry["entry_address"], entry["entry_value"]], [str(pa), value], "entry content")
            index += 1
        if payload is not None:
            pa, length, offset, error = positions[index]
            exact([translation["physical_address"], translation["status"], translation["entries_revalidated"]],
                  [str(pa), "complete", True], "mapped address")
            state = "not_captured" if offset is None else "read_failed" if error else "complete"
            data = raw[offset:offset + length].hex() if state == "complete" else ""
            index += 1
        else:
            state = "read_failed" if positions[index - 1][3] else "not_present"
            exact([translation["physical_address"], translation["status"], translation["entries_revalidated"]],
                  [None, state, False], "no translation")
            data = ""
        virtual_spans.append(dict(address=str(next_address), requested_bytes=amount, state=state, bytes_hex=data))
        next_address += amount
    exact(virtual["spans"], virtual_spans, "virtual bytes and holes")
    exact(index, len(positions), "unlinked read")
    for i, (pa, length, offset, status) in enumerate(positions):
        row = physical["reads"][i]
        check_file_link(links["file_checks"][i], row, i + 1, offset, status)
        read = row["read"]
        state = "not_captured" if offset is None else "read_failed" if status else "complete"
        content = raw[offset:offset + length].hex() if state == "complete" else ""
        exact([row["address"], row["requested_bytes"], read["address"], read["requested_bytes"],
               read["operation_id"], read["status"], read["transferred_bytes"], read["spans"]],
              [str(pa), str(length), str(pa), length, physical["operation_id"], state,
               None if offset is None else len(content) // 2,
               [dict(address=str(pa), requested_bytes=length, state=state, bytes_hex=content)]], "fixture bytes")


def corruptions(report, raw, expected, state):
    links = report["physical_links"]
    rows = report["physical_read_set"]["reads"]
    rejected = 0
    for index, (link, row) in enumerate(zip(links["file_checks"], rows), 1):
        offset = None if link["file_offset"] is None else int(link["file_offset"])
        status = link["read_win32_status"]
        for field, value in link.items():
            link[field] = 0 if value is None or isinstance(value, bool) else None
            try:
                check_file_link(link, row, index, offset, status)
            except ValueError:
                rejected += 1
            else:
                raise ValueError(f"accepted altered file link: {field}")
            finally:
                link[field] = value
    for obj, key, value in ((links, "payload_receipts", []), (links, "file_checks", links["file_checks"][:-1]),
                            (rows[-1]["read"], "transferred_bytes", -1),
                            (report["read"]["spans"][-1], "bytes_hex", "ff")):
        saved, obj[key] = obj[key], value
        try:
            verify(report, raw, *expected, state)
        except ValueError:
            rejected += 1
        else:
            raise ValueError(f"accepted altered read: {key}")
        finally:
            obj[key] = saved
    return rejected


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--executable", type=Path, required=True)
    parser.add_argument("--fixtures", type=Path, required=True)
    args = parser.parse_args()
    exe, root = args.executable.resolve(strict=True), args.fixtures.resolve(strict=True)
    scan = run_path(str(Path(__file__).with_name("validate-public-content.py")))["inspect"]
    cases = locked_cases = rejected = attempts = 0
    for levels, bits, base in ((4, 48, 0x100000), (5, 57, 0x0010000000100000)):
        for leaf in (1, 2, 3):
            path = root / f"la{bits}-leaf{leaf}.dmp"
            raw = path.read_bytes()
            address = base + 0x234
            normal, _, _ = expected_reads(levels, leaf, address, 8, None, False)
            trials = [(address, 8, None, "complete"), (base + 0xff8, 16, None, "partial")]
            trials.extend((address, 8, pos, "read_failed") for pos in sorted({t[2] for t in normal}))
            for va, size, locked, state in trials:
                expected = expected_reads(levels, leaf, va, size, locked, False)
                with lock_range(path, locked) if locked is not None else nullcontext():
                    report = invoke(exe, path, va, size, int(state != "complete"))
                verify(report, raw, *expected, state)
                links = report["physical_links"]
                rows = report["physical_read_set"]["reads"]
                rejected += corruptions(report, raw, expected, state)
                for obj in (links, links["file_checks"][-1]):
                    if not scan("trace.log", ("record\n" + json.dumps(obj)).encode("utf-8")):
                        raise ValueError("private file link was accepted")
                cases += 1
                locked_cases += int(locked is not None)
                attempts += len(rows)
            exact(path.read_bytes() == raw, True, "fixture changed")
    path = root / "not-present.dmp"
    missing = invoke(exe, path, 0x101000, 8, 1)
    verify(missing, path.read_bytes(), *expected_reads(4, 1, 0x101000, 8, None, True), "not_present")
    attempts += len(missing["physical_read_set"]["reads"])
    unsupported = invoke(exe, root / "la48-leaf1.dmp", 0x800000000000, 8, 1)
    verify(unsupported, b"", [], [], [], "unsupported")
    print(f"Dump file links passed: {cases + 2} cases, {locked_cases} locks, {attempts} physical attempts, "
          f"{rejected} changes rejected")


if __name__ == "__main__":
    main()
