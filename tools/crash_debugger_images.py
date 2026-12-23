"""Check debugger module observations against signed references and compare stack tables privately."""
from collections import deque
from itertools import combinations
import re
import struct

from crash_debugger_pdb import check_symbol_path
from crash_image_reference import require
from owned_module_benchmark import sha


WORD = rb"[a-fA-F0-9]{8}`?[a-fA-F0-9]{8}"
MODULE = re.compile(rb"("+WORD+rb") +("+WORD+rb") +(\S+) +(T +)?\((no symbols|deferred|export symbols)\)(?: +(\S+))?")
PDB_MODULE = re.compile(rb"("+WORD+rb") +("+WORD+rb") +(\S+) +(T +)?\((pdb symbols)\) +(\S.*)")
HEX = rb"[a-fA-F0-9]{8}"
DETAIL = re.compile(rb"(?:File version|Product version|File flags|File OS|File type|File date|Translations|"
                    rb"CompanyName|ProductName|InternalName|OriginalFilename|ProductVersion|FileVersion|"
                    rb"FileDescription|LegalCopyright): +.*")


def number(word):
    return int(word.replace(b"`", b""), 16)


def image_targets(read, modules):
    result = {}
    for entry, image in modules.items():
        base, = struct.unpack("<Q", read(entry+56, 8))
        require(base and base not in result, "ambiguous_debugger_module")
        result[base] = entry, image
    return result


def module_commands(tail, targets):
    require(len(tail) == len(targets)+2 and tail[-2:] == [b"r rip", b"r rsp"], "debugger_module_commands")
    selected = []
    for item in tail[:-2]:
        addr = re.fullmatch(rb"lmv a ("+WORD+rb")", item)
        require(addr and number(addr[1]) in targets, "debugger_module_commands")
        selected.append(number(addr[1]))
    require(len(set(selected)) == len(targets), "debugger_module_commands")
    return selected


def module_observation(lines, base, image, entry, pdbs):
    """Only report what the SDK printed. A path string cannot authenticate a mapped file."""
    require(8 <= len(lines) <= 64 and b" ".join(lines[0].split()) == b"start end module name",
            "invalid_debugger_module")
    row = MODULE.fullmatch(lines[1])
    if not row and pdbs is not None:
        row = PDB_MODULE.fullmatch(lines[1])
    require(row and number(row[1]) == base and number(row[2]) == base+image.size,
            "debugger_module_range_mismatch")
    leaf = image.leaf.encode("ascii")
    kernel = leaf == b"ntoskrnl.exe"
    expected = b"nt" if kernel else leaf.rsplit(b".", 1)[0]
    require(row[3].lower() == expected, "debugger_module_name_mismatch")
    state = {b"no symbols": "none", b"deferred": "deferred", b"export symbols": "exports",
             b"pdb symbols": "pdb"}[row[5]]
    observed = dict(debugger_symbol_state=state)
    if pdbs is not None:
        observed["debugger_timestamp_flag"] = bool(row[4])
    if state == "pdb":
        observed["debugger_pdb_role"] = check_symbol_path(row[6], pdbs.get(entry))
    else:
        require(bool(row[4]) == (state == "none") and bool(row[6]) == (state == "exports"),
                "unsupported_debugger_symbols")

    rest = deque(lines[2:])

    def take(prefix):
        line = rest.popleft() if rest else b""
        value = line[len(prefix):].strip()
        require(line.startswith(prefix) and value, "invalid_debugger_module")
        return value

    loaded = take(b"Loaded symbol image file:").lower() if state != "deferred" else None
    # Deferred symbols can coexist with a reported mapping.
    mapped = bool(rest) and rest[0].startswith(b"Mapped memory image file:")
    path = take(b"Mapped memory image file:") if mapped else None
    image_path = take(b"Image path:").lower()
    name = take(b"Image name:").lower()
    require((name == leaf or (kernel and name == b"ntkrnlmp.exe")) and image_path == name and
            (loaded is None or loaded == name) and (state != "exports" or row[6].lower() == name),
            "debugger_module_name_mismatch")
    if mapped:
        require(re.fullmatch(rb"[A-Za-z]:\\[^\r\n:]+", path) and path.rsplit(b"\\", 1)[-1].lower() == name,
                "debugger_mapping_mismatch")
    require(mapped or state != "exports", "debugger_mapping_mismatch")
    if state == "pdb":
        require(bool(row[4]) == (not mapped), "debugger_pdb_timestamp_flag")
    require(rest and b" ".join(rest.popleft().split()) == b"Browse all global symbols functions data",
            "invalid_debugger_module")
    repro = bool(rest) and rest[0] == b"Image was built with /Brepro flag."
    if repro:
        rest.popleft()
    stamp = take(b"Timestamp:")
    if repro:
        stamp_match = re.fullmatch(rb"("+HEX+rb") \(This is a reproducible build file hash, not a timestamp\)", stamp)
    else:
        stamp_match = re.fullmatch(rb"(?:\*+ Invalid|[A-Za-z]{3} [A-Za-z]{3} +\d{1,2} +\d{1,2}:\d\d:\d\d \d{4})"
                                   rb" \(("+HEX+rb")\)", stamp)
    checksum, size = take(b"CheckSum:"), take(b"ImageSize:")
    require(stamp_match and number(stamp_match[1]) == image.stamp and
            re.fullmatch(HEX, checksum) and number(checksum) == image.checksum and
            re.fullmatch(HEX, size) and number(size) == image.size, "debugger_module_build_mismatch")
    trailing = list(rest)
    if trailing and trailing[-1] == b"Mini Kernel Dump does not contain unloaded driver list":
        trailing.pop()
    marker = b"Information from resource tables:"
    require(trailing.count(marker) == 1 and all(line == marker or DETAIL.fullmatch(line) for line in trailing),
            "invalid_debugger_module")
    observed["debugger_mapping_reported"] = mapped
    return observed


def table_warning(line, raw, offset, index, targets, warnings):
    notice = re.fullmatch(rb"\*\*\* WARNING: Unable to verify timestamp for (\S+)", line)
    require(notice and index and len(warnings) < len(targets), "invalid_debugger_table_notice")
    entries = [entry for entry, image in targets.values() if image.leaf.encode("ascii") == notice[1].lower()]
    require(len(entries) == 1 and all(w["triage_entry_offset"] != entries[0] for w in warnings),
            "invalid_debugger_table_notice")
    warnings.append(dict(triage_entry_offset=entries[0], debugger_row_index=index,
                         debugger_warning_offset=offset, debugger_warning_bytes=len(raw), debugger_warning_sha256=sha(raw)))


def module_receipts(raw, lines, begin, end, offset, selected, targets, registers, mode, pdbs):
    """The final register reads close the listing and must still describe the original context."""
    stride = 2 if mode == "exception" else 1
    stop = end-2*stride
    require(begin < stop and lines[begin] == b"Browse full module list", "incomplete_debugger_table")
    for index, (key, value) in enumerate(zip((b"rip=", b"rsp="), registers)):
        position = stop+stride*index
        if stride == 2:
            require(lines[position] == b"Last set context:", "debugger_final_context_mismatch")
        reg = re.fullmatch(key+rb"("+WORD+rb")", lines[position+stride-1])
        require(reg and number(reg[1]) == value, "debugger_final_context_mismatch")
    outside = (b"mapped memory image file:", b"loaded symbol image file:", b"image name:", b"image path:",
               b"checksum:", b"imagesize:", b"timestamp:", b"browse full module list")
    require(not any(line.lower().startswith(outside) or b" ".join(line.split()) == b"start end module name" or
                    MODULE.fullmatch(line) or (pdbs is not None and PDB_MODULE.fullmatch(line))
                    for line in lines[:begin]), "ambiguous_debugger_modules")
    require(all(not line or re.fullmatch(rb"NatVis script unloaded from '[^']+\.natvis'", line)
                for line in lines[end+1:]), "ambiguous_debugger_modules")
    headers = [i for i in range(begin+1, stop) if b" ".join(lines[i].split()) == b"start end module name"]
    require(len(headers) == len(selected) and headers[0] == begin+1, "debugger_module_count")
    receipts = []
    for start, following, address in zip(headers, headers[1:]+[stop], selected):
        limit = following-int(following < stop and lines[following-1] == b"Browse full module list")
        entry, image = targets[address]
        observed = module_observation(lines[start:limit], address, image, entry, pdbs)
        offset += sum(map(len, raw[begin:start]))
        data = b"".join(raw[start:limit])
        receipts.append(dict(triage_entry_offset=entry, **observed, debugger_module_offset=offset,
                             debugger_module_bytes=len(data), debugger_module_sha256=sha(data)))
        offset += len(data)
        begin = limit
    return receipts


def compare_settings(left, right):
    a, b = left["debugger_module_receipts"], right["debugger_module_receipts"]
    same = ("debugger_kind", "debugger_version", "debugger_stack_command", "debugger_stack_limit")
    if any(left[k] != right[k] for k in same) or [r["triage_entry_offset"] for r in a] != [
            r["triage_entry_offset"] for r in b]:
        return dict(status="unavailable", reason="different_debugger_settings")

    def changes(field):
        return [x["triage_entry_offset"] for x, y in zip(a, b) if x[field] != y[field]]

    return dict(debugger_mapping_changes=changes("debugger_mapping_reported"),
                debugger_symbol_changes=changes("debugger_symbol_state"))


def image_pairs(logs, tables):
    """Compare observed positions directly, even beyond either calculated prefix."""
    pairs = []
    for i, j in combinations(range(len(logs)), 2):
        pair = dict(debugger_log_indices=[i, j], status="unavailable")
        pairs.append(pair)
        if i not in tables or j not in tables:
            pair["reason"] = "missing_debugger_modules"
            continue
        pair.update(compare_settings(logs[i], logs[j]))
        if "reason" in pair:
            continue
        a, b = tables[i], tables[j]
        pair.update(status="incomplete", debugger_matching_rows=0)
        for index, (first, second) in enumerate(zip(a, b)):
            if first != second:
                pair.update(status="conflict", debugger_differing_row=index,
                            debugger_sp_equal=first[0] == second[0], debugger_return_equal=first[1] == second[1])
                break
            pair["debugger_matching_rows"] += 1
            if first[1] == 0:
                # Parser forbids additional rows after a zero return.
                pair["status"] = "agrees_through_zero"
    return pairs


def assess_images(report, pairs):
    """Require a mapping contrast. Identical coverage alone cannot establish stability under a change."""
    report["debugger_image_pairs"] = pairs
    assessment = dict(candidate="recorded_stack_stable_across_image_sets", support=[], contrary=[], missing=[],
                      next="Repeat with one changed mapping and fixed debugger settings. Check symbol state separately.")
    report["debugger_image_assessment"] = assessment
    for index, pair in enumerate(pairs):
        path = f"/debugger_image_pairs/{index}"
        if pair["status"] == "conflict":
            assessment["contrary"].append(path)
        elif pair["status"] == "agrees_through_zero" and pair["debugger_mapping_changes"]:
            assessment["support"].append(path)
        elif pair["status"] != "agrees_through_zero":
            assessment["missing"].append(path)
    if not any(pair.get("debugger_mapping_changes") for pair in pairs):
        assessment["missing"].append("/debugger_image_pairs")
    return bool(assessment["support"] and not assessment["missing"] and not assessment["contrary"])
