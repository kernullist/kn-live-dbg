"""Check registered EVTX selections against allocated records in retained original bytes."""
from collections import defaultdict
from contextlib import closing
from datetime import datetime
from hashlib import sha256
import json
import re
import sqlite3
import struct
from tempfile import SpooledTemporaryFile
from xml.etree import ElementTree
from zlib import crc32

from retained_corpus import visit_original


READER_VERSION = "20260705"
NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"
CHUNK = 65536
ZERO_CHUNK = bytes(CHUNK)
STAMP = re.compile(r"([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2})(?:\.([0-9]{1,9}))?Z")
GUID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")


def record_number(text):
    return (type(text) is str and re.fullmatch(r"[1-9][0-9]{0,19}", text) is not None
            and int(text) < 1 << 64)


def allocated_count(stream):
    # Match the decoder's population against independently walked on-disk records.
    header = stream.read(4096)
    if (len(header) != 4096 or header[:8] != b"ElfFile\0" or
            struct.unpack_from("<IHHH", header, 32) not in ((128, 1, 3, 4096), (128, 2, 3, 4096)) or
            crc32(header[:120]) != struct.unpack_from("<I", header, 124)[0]):
        raise ValueError("invalid EVTX header")
    flags = struct.unpack_from("<I", header, 120)[0]
    if flags & ~2:
        raise ValueError("unfinished or unsupported EVTX")
    active_chunks = count = 0
    while block := stream.read(CHUNK):
        if len(block) != CHUNK:
            raise ValueError("incomplete EVTX chunk")
        if block == ZERO_CHUNK:
            continue
        header_size, last, end, checksum = struct.unpack_from("<4I", block, 40)
        if (block[:8] != b"ElfChnk\0" or header_size != 128 or not 512 <= end <= CHUNK or
                crc32(block[:120] + block[128:512]) != struct.unpack_from("<I", block, 124)[0] or
                crc32(block[512:end]) != checksum):
            raise ValueError("invalid EVTX chunk")
        active_chunks += 1
        offset = 512
        previous = None
        while offset < end:
            if end - offset < 28 or block[offset:offset + 4] != b"**\0\0":
                raise ValueError("invalid EVTX record")
            size = struct.unpack_from("<I", block, offset + 4)[0]
            if not 28 <= size <= end - offset or struct.unpack_from("<I", block, offset + size - 4)[0] != size:
                raise ValueError("incomplete EVTX record")
            previous, offset = offset, offset + size
            count += 1
        if previous is not None and previous != last:
            raise ValueError("inconsistent last record offset")
    if active_chunks != struct.unpack_from("<H", header, 42)[0]:
        raise ValueError("incomplete EVTX chunk population")
    return count


def one(parent, name):
    values = parent.findall(NS + name)
    if len(values) != 1:
        raise ValueError("missing or ambiguous Windows event field")
    return values[0]


def event_filetime(system):
    match = STAMP.fullmatch(one(system, "TimeCreated").get("SystemTime", ""))
    if match is None:
        raise ValueError("invalid original time")
    fraction = (match[2] or "").ljust(9, "0")
    delta = datetime.fromisoformat(match[1]) - datetime(1601, 1, 1)
    if delta.days < 0 or fraction[7:] != "00":
        raise ValueError("time outside FILETIME precision")
    return (delta.days * 86400 + delta.seconds) * 10_000_000 + int(fraction[:7])


def origin(system, number):
    computer, channel = one(system, "Computer"), one(system, "Channel")
    if any(len(node) or not node.text or not node.text.strip() for node in (computer, channel)):
        raise ValueError("missing event source")
    ticks = event_filetime(system)
    fields = [computer.text.casefold(), channel.text.casefold(), number, str(ticks)]
    raw = json.dumps(fields, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    return sha256(b"kn.windows-event-origin.v1\0" + raw).hexdigest()


def event_system(event):
    if event.tag != NS + "Event":
        raise ValueError("unexpected Windows event root")
    system = one(event, "System")
    selector = one(system, "EventRecordID")
    if len(selector) or not record_number(selector.text):
        raise ValueError("unidentifiable original record")
    return system, selector.text


def recorded_provider(system):
    try:
        provider = one(system, "Provider")
    except ValueError:
        return None
    guid = provider.get("Guid", "").lower()
    if len(provider) or not (guid.startswith("{") and guid.endswith("}") and GUID.fullmatch(guid[1:-1])):
        return None
    return guid[1:-1]


def recorded_event_id(system):
    try:
        event_id = one(system, "EventID")
    except ValueError:
        return None
    number = (event_id.text or "").strip(" \t\r\n")
    if len(event_id) or not re.fullmatch(r"\+?[0-9]+", number):
        return None
    number = number.lstrip("+0") or "0"
    if len(number) > 10 or int(number) > 0xffffffff:
        return None
    return int(number)


def recorded_type(system):
    """Project only the manifest provider GUID and System/EventID onto the registered task."""
    guid, number = recorded_provider(system), recorded_event_id(system)
    if guid is None or number is None:
        return None
    return dict(provider_guid=guid, event_id=number)


def select_records(xml_records, requested, observe, *, with_types=False):
    selected = {}
    unidentified = 0
    for xml in xml_records:
        event = ElementTree.fromstring(xml)
        system, number = event_system(event)
        try:
            key = origin(system, number)
        except ValueError:
            unidentified += 1
            key = None
        else:
            observe(key, number)
        if number in requested:
            if number in selected:
                selected[number] = dict(status="ambiguous_record")
            elif key is None:
                selected[number] = dict(status="origin_unavailable")
            else:
                selected[number] = dict(status="read", recorded_origin_sha256=key,
                                        decoded_event_xml_sha256=sha256(xml.encode("utf-8")).hexdigest())
                if with_types:
                    selected[number]["source_event_type"] = recorded_type(system)
    return selected, unidentified


def scan_original(stream, pin, extent, selectors, reader, observe, *, with_types=False):
    with SpooledTemporaryFile(max_size=8 << 20, mode="w+b") as original:
        visit_original(stream, pin, extent, original.write)
        if original.tell() != extent[1]:
            raise ValueError("incomplete retained event snapshot")
        original.seek(0)
        try:
            count = allocated_count(original)
            original.seek(0)
            log = reader.file()
            log.open_file_object(original)
            with closing(log):
                if log.is_corrupted() or log.number_of_records != count:
                    raise ValueError("incomplete allocated record population")
                rows, unidentified = select_records((log.get_record(i).xml_string for i in range(count)), selectors,
                                                    observe, with_types=with_types)
                if log.is_corrupted():
                    raise ValueError("incomplete EVTX scan")
        except (ValueError, OverflowError, OSError, ElementTree.ParseError):
            # Any unenumerated record could repeat a selected ID.
            return "archive_scan_incomplete", None, None, {}
    return "read", count, unidentified, rows


def read_sources(stream, originals, cases, reader, *, with_types=False):
    selectors = defaultdict(set)
    partitions = {}
    for case in cases.values():
        pin = case["artifact_sha256"]
        selectors[pin].add(case["windows_event_record_id"])
        partitions[pin] = case["partition"]
    pins = sorted(selectors)
    sources, readings = {}, {}
    # Temporary SQLite storage keeps the full overlap count bounded in memory.
    # Only origin hashes, record selectors and source indices enter this table.
    with closing(sqlite3.connect("")) as db:
        db.execute("CREATE TABLE seen (origin BLOB, side INTEGER, src INTEGER, record TEXT, "
                   "PRIMARY KEY (origin, side)) WITHOUT ROWID")
        for index, pin in enumerate(pins):
            side = int(partitions[pin] == "heldout")

            def observe(key, number):
                db.execute("INSERT INTO seen VALUES (?, ?, ?, ?) ON CONFLICT(origin, side) DO NOTHING",
                           (bytes.fromhex(key), side, index, number))

            count = unidentified = None
            rows = {}
            if pin not in originals:
                status = "original_missing"
            elif reader is None:
                status = "reader_unavailable"
            else:
                db.execute("SAVEPOINT archive")
                status, count, unidentified, rows = scan_original(stream, pin, originals[pin], selectors[pin], reader,
                                                                 observe, with_types=with_types)
                if status != "read":
                    db.execute("ROLLBACK TO archive")
                db.execute("RELEASE archive")
            sources[pin] = dict(partition=partitions[pin], status=status, allocated_records_scanned=count,
                                records_without_origin=unidentified)
            for number in selectors[pin]:
                readings[pin, number] = rows.get(number, dict(status="record_not_found" if status == "read" else status))

        overlap = "FROM seen d JOIN seen h ON d.origin = h.origin WHERE d.side = 0 AND h.side = 1"
        common = db.execute("SELECT count(*) " + overlap).fetchone()[0]
        witnesses = [dict(recorded_origin_sha256=key.hex(), windows_event_record_id=number,
                          development_artifact_sha256=pins[dev], heldout_artifact_sha256=pins[held])
                     for key, number, dev, held in db.execute("SELECT d.origin, d.record, d.src, h.src " + overlap +
                                                              " ORDER BY d.origin LIMIT 32")]
        totals = dict(db.execute("SELECT side, count(*) FROM seen GROUP BY side"))
    population = dict(development_distinct_origins=totals.get(0, 0), heldout_distinct_origins=totals.get(1, 0),
                      shared_origin_count=common, shared_origin_examples=witnesses)
    return sources, readings, population


def verify(stream, originals, cases, *, with_types=False):
    try:
        import pyevtx as reader
        installed = reader.get_version()
    except (ImportError, OSError):
        reader, installed = None, None
    try:
        sources, readings, population = read_sources(stream, originals, cases, reader if installed == READER_VERSION else None,
                                                    with_types=with_types)
    except sqlite3.Error as exc:
        raise ValueError("event origin comparison storage failed") from exc

    events = defaultdict(list)
    rows = []
    for case_id, case in cases.items():
        pin, number = case["artifact_sha256"], case["windows_event_record_id"]
        result = readings[pin, number]
        rows.append(dict(case_id=case_id, artifact_sha256=pin, windows_event_record_id=number, **result))
        if result["status"] == "read":
            events[result["recorded_origin_sha256"]].append((case, result["decoded_event_xml_sha256"]))
    repeats = []
    for key, entries in sorted(events.items()):
        if len(entries) > 1:
            repeats.append(dict(recorded_origin_sha256=key, case_ids=sorted(c["id"] for c, _ in entries),
                                crosses_partitions=len({c["partition"] for c, _ in entries}) > 1,
                                multiple_declared_groups=len({c["independence_group"] for c, _ in entries}) > 1,
                                different_decoded_xml=len({digest for _, digest in entries}) > 1))
    issues = []
    for flag in ("crosses_partitions", "multiple_declared_groups", "different_decoded_xml"):
        if any(row[flag] for row in repeats):
            issues.append(flag)
    if population["shared_origin_count"]:
        issues.append("source_events_cross_partitions")
    if any(source["records_without_origin"] for source in sources.values()):
        issues.append("unidentified_source_events")
    resolved = sum(r["status"] == "read" for r in rows)
    if resolved != len(cases):
        issues.append("unresolved_selection")
    if len({c["partition"] for c in cases.values()}) < 2:
        issues.append("single_partition")
    return dict(verified=not issues, issues=issues, reader="libevtx", reader_version=installed,
                registered_cases=len(cases), resolved_cases=resolved, distinct_selected_origins=len(events),
                sources=sources, cases=rows, repeated_origins=repeats, source_population=population)
