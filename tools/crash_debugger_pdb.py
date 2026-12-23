"""Bind held PDB headers to signed AMD64 crash images and recorded SDK symbol paths."""
import re
import struct
import uuid

from crash_image_reference import Unavailable, require
from owned_module_benchmark import sha


PDB_LIMIT = 128 << 20
MAGIC = b"Microsoft C/C++ MSF 7.00\r\n\x1aDS\0\0\0"


def codeview(image):
    rva, length = image.directories[6]
    require(0 < length <= 28*1024 and length % 28 == 0, "debugger_debug_directory")
    start, _ = image.extent(rva, length)
    records = [v for v in struct.iter_unpack("<IIHHIIII", image.data[start:start+length]) if v[4] == 2]
    require(len(records) == 1, "debugger_codeview_count")
    size, address, pointer = records[0][-3:]
    require(25 <= size <= 65536 and image.extent(address, size)[0] == pointer, "debugger_codeview_extent")
    record = image.data[pointer:pointer+size]
    path, terminator, tail = record[24:].partition(b"\0")
    leaf = path.replace(b"\\", b"/").rsplit(b"/", 1)[-1].lower()
    guid, age = struct.unpack_from("<16sI", record, 4)
    require(record[:4] == b"RSDS" and any(guid) and age and terminator and not any(tail) and
            re.fullmatch(rb"[a-z0-9_][-a-z0-9_.]{0,250}\.pdb", leaf), "debugger_codeview_identity")
    key = (uuid.UUID(bytes_le=guid).hex+format(age, "x")).encode("ascii")
    return (guid, age), (leaf, key, leaf), dict(debugger_rsds_offset=pointer, debugger_rsds_bytes=size,
                                                debugger_rsds_sha256=sha(record))


def pdb_headers(stream, length):
    """Mirror user/PdbBuildIdentity.h. Never ask a native symbol provider to load an input."""
    def read(offset, size):
        require(0 <= offset <= length-size, "debugger_msf_extent")
        stream.seek(offset)
        data = stream.read(size)
        require(len(data) == size, "debugger_msf_short_read")
        return data

    require(56 <= length <= PDB_LIMIT, "debugger_pdb_size")
    magic, block, fpm, blocks, directory_bytes, _, root = struct.unpack("<32s6I", read(0, 56))
    require(magic == MAGIC, "debugger_pdb_format")
    require(block in (512, 1024, 2048, 4096) and fpm in (1, 2) and blocks >= 4 and block*blocks == length
            and 20 <= directory_bytes <= block*(block//4) and directory_bytes % 4 == 0, "debugger_msf_directory")

    # A page in the active free map, in a reserved position or used twice cannot supply evidence.
    occupied = bytearray()
    bitmap_size = (blocks+7)//8
    for pos in range(0, bitmap_size, block):
        occupied.extend(read((fpm+pos)*block, min(block, bitmap_size-pos)))

    def claim(index):
        require(0 < index < blocks and index % block not in (1, 2), "debugger_msf_reserved_page")
        byte, bit = divmod(index, 8)
        require(not occupied[byte] & (1 << bit), "debugger_msf_page_conflict")
        occupied[byte] |= 1 << bit
        return index*block

    def pages(size):
        return (size+block-1)//block

    page_list = read(claim(root), 4*pages(directory_bytes))
    directory = bytearray()
    for (index,) in struct.iter_unpack("<I", page_list):
        directory.extend(read(claim(index), min(block, directory_bytes-len(directory))))

    def word(index):
        return struct.unpack_from("<I", directory, index*4)[0]

    count = word(0)
    words = directory_bytes//4
    require(4 <= count < words and count <= 65536, "debugger_msf_stream_count")
    cursor, headers = count+1, {}
    for stream_id in range(count):
        size = word(1+stream_id)
        n = 0 if size == 0xffffffff else pages(size)
        require(n <= words-cursor, "debugger_msf_stream_extent")
        # Stream zero describes the previous directory and may already have released its pages.
        if stream_id:
            for j in range(n):
                offset = claim(word(cursor+j))
                if not j and stream_id in (1, 3):
                    need = 28 if stream_id == 1 else 64
                    require(size >= need, "debugger_pdb_header_missing")
                    headers[stream_id] = offset
        cursor += n
    require(cursor == words and len(headers) == 2, "debugger_pdb_header_missing")
    info, dbi = read(headers[1], 28), read(headers[3], 64)
    version, _, info_age, guid = struct.unpack("<III16s", info)
    signature, dbi_version, link_age, machine = struct.unpack("<III46xH4x", dbi)
    require((version, signature, dbi_version) == (20000404, 0xffffffff, 19990903), "debugger_pdb_header_version")
    require(machine == 0x8664 and any(guid) and info_age >= link_age > 0, "debugger_pdb_build_mismatch")
    return (guid, link_age), dict(debugger_info_age=info_age, debugger_link_age=link_age,
                                  debugger_info_offset=headers[1], debugger_dbi_offset=headers[3],
                                  debugger_info_sha256=sha(info), debugger_dbi_sha256=sha(dbi))


def bind_pdbs(modules, inputs):
    """Bind by GUID and DBI age, independent of argument order or the input file name."""
    candidates, matches, receipts = {}, {}, []
    for entry, image in modules.items():
        try:
            identity, suffix, location = codeview(image)
            candidates.setdefault(identity, []).append((entry, suffix, location))
        except Unavailable:
            # A different signed image can have no usable CodeView record.
            continue
    for role, stream, length in inputs:
        item = dict(debugger_pdb_role=role, status="unavailable")
        receipts.append(item)
        try:
            identity, headers = pdb_headers(stream, length)
            item.update(headers)
            options = candidates.get(identity, [])
            require(options, "debugger_pdb_no_match")
            require(len(options) == 1, "debugger_pdb_ambiguous_image")
            entry, suffix, location = options[0]
            item.update(location, triage_entry_offset=entry)
            matches.setdefault(entry, []).append((item, suffix))
        except Unavailable as exc:
            item["reason"] = str(exc)
    result = {}
    for entry, group in matches.items():
        if len(group) != 1:
            for item, _ in group:
                item["reason"] = "debugger_pdb_ambiguous_reference"
            continue
        (item, suffix), = group
        item.update(status="matched", debugger_pdb_observed=False)
        result[entry] = item["debugger_pdb_role"], suffix
    return result, receipts


def check_symbol_path(path, binding):
    require(binding is not None, "debugger_pdb_unbound")
    role, suffix = binding
    require(path and re.fullmatch(rb"[a-zA-Z]:\\[^\x00-\x1f/:]+", path), "debugger_pdb_path")
    parts = path[3:].lower().split(b"\\")
    require(all(part and not part.endswith((b".", b" ")) for part in parts) and tuple(parts[-3:]) == suffix,
            "debugger_pdb_store_mismatch")
    return role


def assess_symbols(report, pairs, references):
    """Separate fixed mapping and fixed symbol observations. No pair is a causal attribution."""
    logs = report["debugger_log_comparisons"]
    report["debugger_image_pairs"] = pairs
    report["debugger_pdb_references"] = references
    report["debugger_pdb_use_verified"] = False
    pdb = dict(candidate="recorded_stack_stable_across_pdb_sets", support=[], contrary=[], missing=[],
               next="Keep image mappings fixed and vary one matched PDB at a time.")
    images = dict(candidate="recorded_stack_stable_across_image_sets", support=[], contrary=[], missing=[],
                  next="Keep symbol states fixed and vary one mapped image at a time.")
    report.update(debugger_pdb_assessment=pdb, debugger_image_assessment=images)
    observed = {m["debugger_pdb_role"] for log in logs for m in log.get("debugger_module_receipts", [])
                if "debugger_pdb_role" in m}
    for index, ref in enumerate(references):
        if ref["debugger_pdb_role"] in observed:
            ref["debugger_pdb_observed"] = True
        else:
            pdb["missing"].append(f"/debugger_pdb_references/{index}")

    for index, pair in enumerate(pairs):
        path = f"/debugger_image_pairs/{index}"
        if pair["status"] == "unavailable":
            pdb["missing"].append(path)
            images["missing"].append(path)
            continue
        a, b = (logs[i]["debugger_module_receipts"] for i in pair["debugger_log_indices"])
        pair["debugger_pdb_changes"] = [x["triage_entry_offset"] for x, y in zip(a, b)
                                        if x.get("debugger_pdb_role") != y.get("debugger_pdb_role")]
        if not pair["debugger_mapping_changes"] and pair["debugger_pdb_changes"]:
            pair["debugger_control"] = "fixed_mappings"
            assessment = pdb
        elif pair["debugger_mapping_changes"] and not pair["debugger_symbol_changes"]:
            pair["debugger_control"] = "fixed_symbols"
            assessment = images
        else:
            pair["debugger_control"] = ("mixed" if pair["debugger_mapping_changes"] else
                                        "other_symbols" if pair["debugger_symbol_changes"] else "repeat")
            continue
        bucket = {"agrees_through_zero": "support", "conflict": "contrary", "incomplete": "missing"}[pair["status"]]
        assessment[bucket].append(path)
    for control, assessment in (("fixed_mappings", pdb), ("fixed_symbols", images)):
        if not any(pair.get("debugger_control") == control for pair in pairs):
            assessment["missing"].append("/debugger_image_pairs")
    return bool(pdb["support"] and not pdb["missing"] and
                all(pair["status"] == "agrees_through_zero" for pair in pairs))
