"""Decode returned Windows directory notifications and retain original record locations."""
import hashlib
import struct

# Byte offsets of the Windows SDK's FILE_NOTIFY_EXTENDED_INFORMATION fields.
FILE_ID = 64
PARENT_ID = 72
NAME_LENGTH = 80
NAME = 84


def decode_buffer(raw, *, basic=False):
    if not raw:
        return "empty_completion", []
    rows = []
    offset = 0
    name_start, length_at = (12, 8) if basic else (NAME, NAME_LENGTH)
    while offset + name_start <= len(raw):
        following, action = struct.unpack_from("<II", raw, offset)
        name_length = struct.unpack_from("<I", raw, offset+length_at)[0]
        extent = name_start + name_length
        stride = following or len(raw) - offset
        if not name_length or name_length % 2 or stride < extent or offset + stride > len(raw):
            break
        if following and (following % 4 or offset + following + name_start > len(raw)):
            break
        if not following and stride not in (extent, (extent + 3) & ~3):
            # Only the extended Windows structure contains 8-byte-aligned members.
            if basic or stride != ((extent + 7) & ~7):
                break
        record = raw[offset:offset+stride]
        rows.append(dict(buffer_offset=offset, record_bytes=stride, record_sha256=hashlib.sha256(record).hexdigest(),
                         next_entry_offset=following, action=action, file_id_le=None if basic else record[FILE_ID:PARENT_ID].hex(),
                         parent_file_id_le=None if basic else record[PARENT_ID:NAME_LENGTH].hex(), name_utf16le=record[name_start:extent].hex()))
        if not following:
            return "decoded", rows
        offset += following
    # An invalid later entry invalidates the chain, even when its prefix happens to decode.
    return "malformed_buffer", []


def results(rows, waits, *, basic=False):
    satisfied = {g: w["wait_line"] for w in waits for g in w["satisfied_generations"]}
    items = []
    for line, r in enumerate(rows, 1):
        if r["kind"] != "result":
            continue
        raw = r["notification_buffer_hex"]
        if raw is not None:
            data = bytes.fromhex(raw)
            status, entries = decode_buffer(data, basic=basic)
            digest = hashlib.sha256(data).hexdigest()
        else:
            status = {995: "cancelled", 1022: "changes_lost"}.get(r["error"], "result_unavailable")
            digest, entries = None, []
        items.append(dict(generation=r["generation"], result_line=line, satisfied_wait_line=satisfied.get(r["generation"]),
                          buffer_status=status, result_win32=r["error"], returned_bytes=r["bytes"], buffer_sha256=digest, entries=entries))
    return items
