"""One synthetic System event for the WHEA archive test. There is no input log."""

import hashlib
from pathlib import Path
import runpy
import struct
from uuid import UUID
from zlib import crc32


WHEA = runpy.run_path(str(Path(__file__).with_name("test-whea-record.py")))
RECORD_ID = 214527
FILETIME = 132537600001234567
FIXTURE_SHA256 = "c17f9fd6efff44754b2194dac7544cdd2c5d2d90fb12b080b6dd19f40736f134"


def sample():
    return bytes(WHEA["record"](WHEA["sample"]()))


def single_record():
    """Return the fixed test document. No system log writes or imported record bytes."""
    payload = sample()
    chunk = bytearray(512 + 24)
    names, buckets = {}, {}

    def pack(fmt, *args):
        return struct.pack("<" + fmt, *args)

    def patch(pos, fmt, *args):
        struct.pack_into("<" + fmt, chunk, pos, *args)

    def wide(text):
        return text.encode("utf-16le")

    def label(name):
        if name in names:
            chunk.extend(pack("I", names[name]))
            return
        offset = len(chunk) + 4
        names[name] = offset
        key = 0
        for char in name:
            key = (63 * key + ord(char)) & 0xffff
        bucket = key % 64
        chunk.extend(pack("IIHH", offset, buckets.get(bucket, 0), key, len(name)))
        buckets[bucket] = offset
        chunk.extend(wide(name + "\0"))

    def text(value):
        return pack("BBH", 5, 1, len(value)) + wide(value)

    def field(slot, kind):
        return pack("BHB", 14, slot, kind)

    def element(name, attributes=(), value=None, dependency=0xffff):
        start = len(chunk)
        chunk.extend(pack("BHI", 0x41 if attributes else 1, dependency, 0))
        label(name)
        if attributes:
            first = len(chunk)
            chunk.extend(bytes(4))
            for i, (key, data) in enumerate(attributes):
                chunk.append(6 if i + 1 == len(attributes) else 0x46)
                label(key)
                chunk.extend(data)
            patch(first, "I", len(chunk) - first - 4)
        if value is None:
            chunk.append(3)
        else:
            chunk.append(2)
            if callable(value):
                value()
            else:
                chunk.extend(value)
            chunk.append(4)
        patch(start + 3, "I", len(chunk) - start - 7)

    def system():
        element("Provider", [("Name", field(14, 1)), ("Guid", field(15, 15))])
        element("EventID", [("Qualifiers", field(4, 6))], field(3, 6), 3)
        for name, slot, kind in (("Version", 11, 4), ("Level", 0, 4), ("Task", 2, 6),
                                 ("Opcode", 1, 4), ("Keywords", 5, 21)):
            element(name, value=field(slot, kind), dependency=slot)
        element("TimeCreated", [("SystemTime", field(6, 17))])
        element("EventRecordID", value=field(10, 10), dependency=10)
        element("Correlation", [("ActivityID", field(7, 15)), ("RelatedActivityID", field(13, 15))])
        element("Execution", [("ProcessID", field(8, 8)), ("ThreadID", field(9, 8))])
        element("Channel", value=field(16, 1), dependency=16)
        element("Computer", value=text("KnLiveDbg-Owned-Fixture"))
        element("Security", [("UserID", field(12, 19))])

    def event():
        element("System", value=system)
        chunk.extend(field(17, 33))

    def body():
        element("Data", [("Name", text("Length"))], bytes([13, 0, 0, 8]))
        element("Data", [("Name", text("RawData"))], bytes([13, 1, 0, 14]))

    def template(number):
        chunk.extend(b"\x0f\x01\x01\x00")
        start = len(chunk) + 10
        uid = UUID(int=number << 96 | 0x5555666677778888000000000000 | number).bytes_le
        chunk.extend(pack("BBII", 12, 1, struct.unpack_from("<I", uid)[0], start))
        chunk.extend(bytes(4) + uid + bytes(4) + b"\x0f\x01\x01\x00")
        if number == 1:
            element("Event", [("xmlns", text("http://schemas.microsoft.com/win/2004/08/events/event"))], event)
        else:
            element("EventData", value=body)
        chunk.append(0)
        patch(start + 20, "I", len(chunk) - start - 24)
        patch(384 + number * 4, "I", start)

    def fields(items):
        chunk.extend(pack("I", len(items)))
        for kind, data in items:
            chunk.extend(pack("HH", len(data), kind))
        for _, data in items:
            chunk.extend(data)

    # File record 1 deliberately carries a different System/EventRecordID.
    template(1)
    metadata = [(4, b"\x02"), (4, b"\0"), (6, bytes(2)), (6, pack("H", 1)), (0, b""),
                (21, bytes(8)), (17, pack("Q", FILETIME)), (0, b""), (8, pack("I", 12)),
                (8, pack("I", 34)), (10, pack("Q", RECORD_ID)), (4, b"\0"), (0, b""), (0, b""),
                (1, wide("Microsoft-Windows-WHEA-Logger")),
                (15, UUID("c26c4f3c-3f66-4e99-8f8a-39405cfed220").bytes_le), (1, wide("System")), (33, b"")]
    length_slot = len(chunk) + 4 * len(metadata)
    fields(metadata)
    nested = len(chunk)
    template(2)
    fields([(8, pack("I", len(payload))), (14, payload)])
    chunk.append(0)
    patch(length_slot, "H", len(chunk) - nested)
    chunk.append(0)
    while (len(chunk) + 4) % 8:
        chunk.append(0)
    size = len(chunk) + 4 - 512
    chunk.extend(pack("I", size))
    patch(512, "IIQQ", 0x2a2a, size, 1, FILETIME)
    for key, offset in buckets.items():
        patch(128 + key * 4, "I", offset)
    patch(0, "8sQQQQIIII", b"ElfChnk\0", 1, 1, 1, 1, 128, 512, len(chunk), crc32(chunk[512:]))
    patch(124, "I", crc32(chunk[:120] + chunk[128:512]))
    header = bytearray(4096)
    struct.pack_into("<8sQQQIHHHH", header, 0, b"ElfFile\0", 0, 0, 2, 128, 2, 3, 4096, 1)
    struct.pack_into("<I", header, 124, crc32(header[:120]))
    raw = bytes(header + chunk + bytes(65536 - len(chunk)))
    if hashlib.sha256(raw).hexdigest() != FIXTURE_SHA256:
        raise ValueError("unexpected WHEA fixture bytes")
    return raw
