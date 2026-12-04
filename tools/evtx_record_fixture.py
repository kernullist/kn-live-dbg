"""Build small record-number test controls from copies of single-chunk exports."""
import os
import struct
import subprocess
from xml.etree import ElementTree
from zlib import crc32


MAX_RECORD_ID = (1 << 64) - 1


def export_records(source, destination, numbers):
    predicate = " or ".join(f"EventRecordID={number}" for number in numbers)
    subprocess.run(["wevtutil.exe", "epl", source, destination, "/lf:true", f"/q:*[System[({predicate})]]"],
                   check=True, capture_output=True, timeout=30)


def _events(path):
    output = subprocess.check_output(["wevtutil.exe", "qe", path, "/lf:true", "/q:*", "/f:xml", "/uni:true"], timeout=30)
    return ElementTree.fromstring("<events>" + output.decode("utf-16le").lstrip("\ufeff") + "</events>")


def numbered_copy(source, destination, pairs):
    """Each pair identifies one record in file order. Originals stay read-only."""
    raw = bytearray(source.read_bytes())
    chunk = memoryview(raw)[4096:]
    assert raw[:8] == b"ElfFile\0" and len(chunk) == 65536 and bytes(chunk[:8]) == b"ElfChnk\0"
    end = struct.unpack_from("<I", chunk, 48)[0]
    assert 512 < end <= len(chunk)
    offset = 512
    for old, new in pairs:
        assert 0 < old <= MAX_RECORD_ID and 0 < new <= MAX_RECORD_ID
        magic, size = struct.unpack_from("<II", chunk, offset)
        assert magic == 0x2a2a and size >= 28 and offset + size <= end
        assert struct.unpack_from("<I", chunk, offset + size - 4)[0] == size
        payload = bytes(chunk[offset + 24:offset + size - 4])
        number = struct.pack("<Q", old)
        assert payload.count(number) == 1
        struct.pack_into("<Q", chunk, offset + 24 + payload.index(number), new)
        offset += size
    assert offset == end
    struct.pack_into("<I", chunk, 52, crc32(chunk[512:end]))
    struct.pack_into("<I", chunk, 124, crc32(bytes(chunk[:120]) + bytes(chunk[128:512])))
    with destination.open("xb") as out:
        out.write(raw)
    if os.name == "nt":
        original, control = _events(source), _events(destination)
        assert len(original) == len(control) == len(pairs)
        for before, after, (old, new) in zip(original, control, pairs):
            locator = before.find("{*}System/{*}EventRecordID")
            assert locator is not None and locator.text == str(old)
            locator.text = str(new)
            assert ElementTree.tostring(before) == ElementTree.tostring(after)
