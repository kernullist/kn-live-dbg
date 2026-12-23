"""Fixed synthetic System events for the WHEA archive tests. There is no input log."""

import hashlib
from pathlib import Path
import runpy
import struct
from uuid import UUID
from zlib import crc32


WHEA = runpy.run_path(str(Path(__file__).with_name("test-whea-record.py")))
RECORD_ID = 214527
FILETIME = 132537600001234567
SECOND = 10_000_000
WINDOW_SHA256 = "49e5f34da7cea1457d7e553ea04a842eeaee05ddb08c9b80d0883aca65788eeb"
FIXTURE_SHA256 = "c17f9fd6efff44754b2194dac7544cdd2c5d2d90fb12b080b6dd19f40736f134"


def sample():
    return bytes(WHEA["record"](WHEA["sample"]()))


def single_record():
    return _fixture(False)


def boot_records():
    """Two boot starts with identical WHEA bytes on opposite sides of the second start."""
    return _fixture(True)


def storage_records(*, seconds=0, port=r"\Device\RaidPort1", provider="stornvme", qualifier=32772,
                    body=bytes(range(64)), step=False, shutdown=False, computer=None):
    """A classic System warning on each side of the receiving OS start."""
    return _fixture(True, (seconds, port, provider, qualifier, body, step, shutdown, computer))


def _fixture(window, storage=None):
    payload = sample()
    chunk = bytearray(512)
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
        attrs = [("Name", field(14, 1))]
        if not classic:
            attrs.append(("Guid", field(15, 15)))
        element("Provider", attrs)
        element("EventID", [("Qualifiers", field(4, 6))], field(3, 6), 3)
        for name, slot, kind in (("Version", 11, 4), ("Level", 0, 4), ("Task", 2, 6),
                                 ("Opcode", 1, 4), ("Keywords", 5, 21)):
            element(name, value=field(slot, kind), dependency=slot)
        element("TimeCreated", [("SystemTime", field(6, 17))])
        element("EventRecordID", value=field(10, 10), dependency=10)
        element("Correlation", [("ActivityID", field(7, 15)), ("RelatedActivityID", field(13, 15))])
        element("Execution", [("ProcessID", field(8, 8)), ("ThreadID", field(9, 8))])
        element("Channel", value=field(16, 1), dependency=16)
        element("Computer", value=text(computer if classic and computer else "KnLiveDbg-Owned-Fixture"))
        element("Security", [("UserID", field(12, 19))])

    def event():
        element("System", value=system)
        chunk.extend(field(17, 33))

    def body():
        if classic:
            element("Data", value=pack("BHB", 13, 0, 1))
            element("Binary", value=pack("BHB", 13, 1, 14))
            return
        for i, (name, kind, _) in enumerate(data):
            element("Data", [("Name", text(name))], pack("BHB", 13, i, kind))

    def template(number):
        chunk.extend(b"\x0f\x01\x01\x00")
        start = len(chunk) + 10
        base = 0x66667777888800000000 if window else 0x5555666677778888000000000000
        uid = UUID(int=number << 96 | base | number).bytes_le
        chunk.extend(pack("BBII", 12, 1, struct.unpack_from("<I", uid)[0], start))
        chunk.extend(bytes(4) + uid + bytes(4) + b"\x0f\x01\x01\x00")
        if number % 2:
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

    # File ordinals deliberately differ from System/EventRecordID.
    whea = ("Microsoft-Windows-WHEA-Logger", "c26c4f3c-3f66-4e99-8f8a-39405cfed220")
    general = ("Microsoft-Windows-Kernel-General", "a68ca8b7-004f-d7b6-a698-07e2de0f1f5d")
    power = ("Microsoft-Windows-Kernel-Power", "331c3b3a-2005-44c2-ac5e-77220c37d6b4")
    error = [("Length", 8, pack("I", len(payload))), ("RawData", 14, payload)]

    def start(seconds):
        return [(name, 8, pack("I", value)) for name, value in
                (("MajorVersion", 10), ("MinorVersion", 0), ("BuildVersion", 19041), ("QfeVersion", 1))] + [
                    ("ServiceVersion", 6, bytes(2)), ("BootMode", 8, bytes(4)),
                    ("StartTime", 17, pack("Q", FILETIME + seconds * SECOND))]

    def restart(code, arguments):
        return [("BugcheckCode", 8, pack("I", code))] + [
            (f"BugcheckParameter{i}", 21, pack("Q", value)) for i, value in enumerate(arguments, 1)
        ] + [("SleepInProgress", 8, bytes(4)), ("PowerButtonTimestamp", 10, bytes(8)),
             ("BootAppStatus", 8, bytes(4))]

    unchanged = [(name, 17, pack("Q", FILETIME - 80 * SECOND)) for name in ("NewTime", "OldTime")]
    rows = [(0, whea, 1, 0, error)]
    if window:
        rows = [(-140, power, 41, 3, restart(0, (0, 0, 0, 0))),
                (-120, general, 12, 0, start(-120)),
                (-80, general, 1, 0, unchanged),
                *rows,
                (30, general, 12, 0, start(30)),
                (32, whea, 1, 0, error),
                (40, power, 41, 3, restart(0x124, (5, WHEA["ADDRESS"], 0, 0)))]
    if storage:
        warning_time, port, source, qualifier, payload_bytes, step, shutdown, computer = storage
        warning = [(None, 1, wide(port)), (None, 14, payload_bytes)]
        if step:
            unchanged[0] = ("NewTime", 17, pack("Q", FILETIME - 79 * SECOND))
        if shutdown:
            rows[2] = (-80, general, 13, 0, unchanged)
        rows[3] = (warning_time, (source, None), 129, 0, warning)
        rows[5] = (32, (source, None), 129, 0, warning)
        rows[6] = (40, power, 41, 3, restart(0x124, (16, WHEA["ADDRESS"], 0, 0)))
    for index, (seconds, provider, event_id, version, data) in enumerate(rows):
        classic = provider[1] is None
        ticks = FILETIME + seconds * SECOND
        number = RECORD_ID + index - len(rows) // 2
        pos = len(chunk)
        chunk.extend(bytes(24))
        template(2 * index + 1)
        metadata = [(4, b"\x02"), (4, b"\0"), (6, bytes(2)), (6, pack("H", event_id)), (0, b""),
                    (21, bytes(8)), (17, pack("Q", ticks)), (0, b""), (8, pack("I", 12)),
                    (8, pack("I", 34)), (10, pack("Q", number)), (4, bytes([version])), (0, b""), (0, b""),
                    (1, wide(provider[0])), (0, b"") if classic else (15, UUID(provider[1]).bytes_le),
                    (1, wide("System")), (33, b"")]
        if classic:
            metadata[0] = (4, bytes([3]))
            metadata[4] = (6, pack("H", qualifier))
        length_slot = len(chunk) + 4 * len(metadata)
        fields(metadata)
        nested = len(chunk)
        template(2 * index + 2)
        fields([(kind, value) for _, kind, value in data])
        chunk.append(0)
        patch(length_slot, "H", len(chunk) - nested)
        chunk.append(0)
        while (len(chunk) + 4) % 8:
            chunk.append(0)
        size = len(chunk) + 4 - pos
        chunk.extend(pack("I", size))
        patch(pos, "IIQQ", 0x2a2a, size, index + 1, ticks)
    for key, offset in buckets.items():
        patch(128 + key * 4, "I", offset)
    count = len(rows)
    patch(0, "8sQQQQIIII", b"ElfChnk\0", 1, count, 1, count, 128, pos, len(chunk), crc32(chunk[512:]))
    patch(124, "I", crc32(chunk[:120] + chunk[128:512]))
    header = bytearray(4096)
    struct.pack_into("<8sQQQIHHHH", header, 0, b"ElfFile\0", 0, 0, count + 1, 128, 2, 3, 4096, 1)
    struct.pack_into("<I", header, 124, crc32(header[:120]))
    raw = bytes(header + chunk + bytes(65536 - len(chunk)))
    if not storage and hashlib.sha256(raw).hexdigest() != (WINDOW_SHA256 if window else FIXTURE_SHA256):
        raise ValueError("unexpected WHEA fixture bytes")
    return raw
