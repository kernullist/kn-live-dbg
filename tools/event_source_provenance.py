"""Bind original EVTX exports and later reader runs to independently enrolled Windows hosts."""
from collections import defaultdict
from contextlib import closing
import ctypes
import io
import os
import re
import uuid
from xml.etree import ElementTree

try:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    from file_read_scope import canonical, hex_value
except ImportError:
    raise ValueError("event source verification requires tools/requirements-native-event-reader.txt") from None
from owned_module_benchmark import check, decimal, fields, sha, uint
import retained_corpus as archive
from retained_windows_events import READER_VERSION, allocated_count, event_system, one, record_number
from saved_etl_comparison import digest


DNS_PLAN = "kn.windows_event_host_plan.v1"
DNS_EXPORT = "kn.windows_event_channel_export.v1"
PLAN = "kn.windows_event_host_plan.v2"
EXPORT = "kn.windows_event_channel_export.v2"
MAX_EXPORT = 64 << 20
MAX_SLOTS = 4096


def local_channel(channel):
    return (type(channel) is str and 0 < len(channel) <= 255 and
            all(part not in ("", ".", "..") for part in channel.split("/")) and
            all(ord(ch) >= 32 and not 0xd800 <= ord(ch) <= 0xdfff and ch not in '\\:*?"<>|\x7f' for ch in channel))


def read_plan(selection, decode):
    path, pin = selection
    raw = archive.document_bytes(path)
    check(sha(raw) == digest(pin), "event host plan pin mismatch")
    plan = decode(raw)
    fields(plan, "schema capture_nonce reader exports", "event host plan")
    check(plan["schema"] in (PLAN, DNS_PLAN), "unsupported event host plan")
    digest(plan["capture_nonce"])
    reader = plan["reader"]
    reader_key = None
    if reader is not None:
        fields(reader, "key_sha256 host_sha256", "enrolled reader")
        reader_key = digest(reader["key_sha256"])
        digest(reader["host_sha256"])
    slots = plan["exports"]
    check(type(slots) is dict and 1 <= len(slots) <= MAX_SLOTS, "invalid registered event exports")
    enrolled = {}
    for name, slot in slots.items():
        check(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}", name), "invalid event export slot")
        fields(slot, "key_sha256 host_sha256 channel first_record_id last_record_id", "enrolled exporter")
        key, host = digest(slot["key_sha256"]), digest(slot["host_sha256"])
        check(key != reader_key and enrolled.setdefault(key, host) == host, "ambiguous exporter or reader key")
        check(local_channel(slot["channel"]), "expected a local channel name")
        first, last = slot["first_record_id"], slot["last_record_id"]
        check(record_number(first) and record_number(last) and 0 <= int(last) - int(first) < 8192,
              "event export must select 1..8192 positive record IDs")
    return plan


def acquisition_plan(plan):
    # Future readers can be enrolled after the local channel export is sealed.
    return canonical(dict(plan, reader=None))


def dns_digest(dns_name, nonce):
    name = dns_name.rstrip(".").lower().encode("utf-8")
    check(name, "missing physical DNS computer name")
    return sha(b"kn.windows_event_host.v1\0" + bytes.fromhex(nonce) + name)


def local_dns_name(nonce):
    from ctypes import wintypes as w
    fn = ctypes.WinDLL("kernel32", use_last_error=True).GetComputerNameExW
    fn.argtypes, fn.restype = [ctypes.c_int, w.LPWSTR, ctypes.POINTER(w.DWORD)], w.BOOL
    size = w.DWORD()
    if fn(7, None, ctypes.byref(size)) or ctypes.get_last_error() != 234 or not 0 < size.value <= 32768:
        raise ValueError("cannot size the physical Windows DNS name")
    name = ctypes.create_unicode_buffer(size.value)
    if not fn(7, name, ctypes.byref(size)):  # ComputerNamePhysicalDnsFullyQualified
        raise ctypes.WinError(ctypes.get_last_error())
    return dns_digest(name.value, nonce)


def system_uuid(raw):
    check(len(raw) >= 8 and (raw[1], raw[2]) >= (2, 6) and int.from_bytes(raw[4:8], "little") == len(raw) - 8,
          "missing or unsupported SMBIOS table")
    offset, identity = 8, None
    while offset + 4 <= len(raw):
        kind, size = raw[offset:offset + 2]
        check(size >= 4 and offset + size <= len(raw), "invalid SMBIOS record")
        end = raw.find(b"\0\0", offset + size)
        check(end != -1, "unterminated SMBIOS strings")
        if kind == 1:
            check(identity is None and size >= 25, "missing or ambiguous SMBIOS system information")
            value = raw[offset + 8:offset + 24]
            check(value not in (bytes(16), b"\xff" * 16), "unavailable SMBIOS system UUID")
            identity = uuid.UUID(bytes_le=value)
        if kind == 127:
            check(identity is not None, "missing SMBIOS system UUID")
            return identity
        offset = end + 2
    raise ValueError("incomplete SMBIOS table")


def local_instance(nonce):
    from ctypes import wintypes as w
    read = ctypes.WinDLL("kernel32", use_last_error=True).GetSystemFirmwareTable
    read.argtypes, read.restype = [w.DWORD, w.DWORD, w.LPVOID, w.DWORD], w.UINT
    provider = int.from_bytes(b"RSMB", "big")
    size = read(provider, 0, None, 0)
    check(8 <= size <= 16 << 20, "cannot size the local SMBIOS table")
    data = ctypes.create_string_buffer(size)
    check(read(provider, 0, data, size) == size, "cannot read the local SMBIOS table")
    identity = system_uuid(data.raw)
    return sha(b"kn.windows_event_system_uuid.v1\0" + bytes.fromhex(nonce) + identity.bytes)


def export_query(slot):
    first, last = slot["first_record_id"], slot["last_record_id"]
    if int(last) == (1 << 64) - 1:
        return f"*[System[EventRecordID > {int(first) - 1}]]"
    return f"*[System[(EventRecordID >= {first} and EventRecordID <= {last})]]"


def inspect_range(raw, slot, nonce, dns_pin):
    try:
        import pyevtx
    except (ImportError, OSError):
        raise ValueError("event source replay requires the registered libevtx reader") from None
    check(pyevtx.get_version() == READER_VERSION, "unexpected event source reader version")
    stream = io.BytesIO(raw)
    count = allocated_count(stream)
    first, last = int(slot["first_record_id"]), int(slot["last_record_id"])
    check(count <= last - first + 1, "more allocated events than registered record numbers")
    stream.seek(0)
    log = pyevtx.file()
    log.open_file_object(stream)
    host_matches = channel_matches = 0
    with closing(log):
        check(not log.is_corrupted() and log.number_of_records == count, "incomplete event export population")
        previous = first - 1
        for index in range(count):
            try:
                system, number = event_system(ElementTree.fromstring(log.get_record(index).xml_string))
            except ElementTree.ParseError:
                raise ValueError("invalid XML in the exported record") from None
            current = int(number)
            check(previous < current <= last, "event export contains an out-of-range or unordered record")
            previous = current
            computer, channel = one(system, "Computer"), one(system, "Channel")
            if not len(computer) and computer.text and computer.text.rstrip("."):
                host_matches += dns_digest(computer.text, nonce) == dns_pin
            if not len(channel) and channel.text:
                channel_matches += channel.text.casefold() == slot["channel"].casefold()
        check(not log.is_corrupted(), "incomplete event export")
    status = "complete" if count == last - first + 1 else "partial_record_range" if count else "empty_export"
    return status, count, host_matches, channel_matches


def read_export(stream, package_pin, plan, acquisition_pin, decode):
    size = os.fstat(stream.fileno()).st_size
    check(size <= MAX_EXPORT + archive.MAX_DOCUMENT + (64 << 10), "event export exceeds the size limit")
    _, envelope, blobs = archive.read(stream, digest(package_pin), acquisition_pin)
    signed = decode(envelope)
    fields(signed, "schema public_key body signature", "signed channel export")
    schema = EXPORT if plan["schema"] == PLAN else DNS_EXPORT
    check(signed["schema"] == schema and hex_value(signed["public_key"], 64) and hex_value(signed["signature"], 128),
          "invalid signed channel export")
    body = signed["body"]
    fields(body, "acquisition_plan_sha256 slot capture_nonce host_sha256 os_build method query started_unix_ns ended_unix_ns elapsed_ns "
                 "artifact_sha256 artifact_bytes win32_error" + (" dns_name_sha256" if schema == EXPORT else ""),
           "local channel export")
    slot_id = body["slot"]
    check(type(slot_id) is str and slot_id in plan["exports"], "unregistered channel export slot")
    slot = plan["exports"][slot_id]
    public = bytes.fromhex(signed["public_key"])
    check(sha(public) == slot["key_sha256"], "untrusted channel exporter key")
    try:
        Ed25519PublicKey.from_public_bytes(public).verify(bytes.fromhex(signed["signature"]), schema.encode() + b"\0" + canonical(body))
    except InvalidSignature:
        raise ValueError("invalid channel export signature") from None
    check((body["acquisition_plan_sha256"], body["capture_nonce"], body["host_sha256"], body["method"], body["query"]) ==
          (acquisition_pin, plan["capture_nonce"], slot["host_sha256"], "EvtExportLogLocalChannel", export_query(slot)),
          "channel export differs from the enrolled host, plan or selector")
    check(uint(body["os_build"], 0xffffffff) > 0, "invalid exporter build")
    check(decimal(body["started_unix_ns"]) > 0 and decimal(body["ended_unix_ns"]) > 0, "missing exporter clock sample")
    decimal(body["elapsed_ns"])
    length = uint(body["artifact_bytes"], MAX_EXPORT)
    artifact = body["artifact_sha256"]
    dns_pin = digest(body["dns_name_sha256"]) if schema == EXPORT else slot["host_sha256"]
    if body["win32_error"] is not None:
        check(uint(body["win32_error"], 0xffffffff) > 0 and artifact is None and length == 0 and not blobs,
              "failed channel export claims original bytes")
        status, count, host_matches, channel_matches = "export_failed", None, None, None
    else:
        check(blobs.keys() == {digest(artifact)} and 0 < length == blobs[artifact][1], "missing or unexpected exported bytes")
        raw, _ = archive.read_small(stream, blobs, artifact, MAX_EXPORT)
        status, count, host_matches, channel_matches = inspect_range(raw, slot, plan["capture_nonce"], dns_pin)
    return dict(slot=slot_id, package_sha256=package_pin, acquisition_plan_sha256=acquisition_pin,
                exporter_key_sha256=slot["key_sha256"], method=body["method"], query=body["query"],
                channel=slot["channel"], first_record_id=slot["first_record_id"], last_record_id=slot["last_record_id"],
                host_sha256=body["host_sha256"], dns_name_sha256=dns_pin, os_build=body["os_build"], artifact_sha256=artifact,
                artifact_bytes=length, win32_error=body["win32_error"], status=status, allocated_records=count,
                records_naming_export_host=host_matches, records_naming_export_channel=channel_matches,
                started_unix_ns=body["started_unix_ns"], ended_unix_ns=body["ended_unix_ns"], elapsed_ns=body["elapsed_ns"]), blobs


def provenance(plan, plan_pin, receipts, body, reader_key, partition, queries, decode):
    check(len(receipts) <= len(plan["exports"]), "more export receipts than registered slots")
    check(reader_key == plan["reader"]["key_sha256"], "native reader key differs from enrollment")
    claimed = body.get("host_enrollment")
    if claimed is not None:
        check(claimed == dict(plan_sha256=plan_pin, host_sha256=plan["reader"]["host_sha256"]),
              "reader host differs from enrollment")
    slots, matches = {}, defaultdict(list)
    total = 0
    acquisition_pin = sha(acquisition_plan(plan))
    for path, pin in receipts:
        with archive.regular_file(path) as stream:
            total += os.fstat(stream.fileno()).st_size
            check(total <= archive.MAX_PACKAGE, "combined event exports exceed the byte budget")
            row, _ = read_export(stream, pin, plan, acquisition_pin, decode)
        name, artifact = row["slot"], row["artifact_sha256"]
        check(name not in slots, "duplicate channel export receipt")
        slots[name] = row
        if artifact is not None:
            matches[artifact].append(name)
    acquired = {}
    origins = {(r["artifact_sha256"], r["windows_event_record_id"]): r["recorded_origin_sha256"]
               for r in partition["cases"] if r["status"] == "read"}
    observed = defaultdict(list)
    for q in queries:
        expected = origins.get((q["artifact_sha256"], q["windows_event_record_id"]))
        observed[q["artifact_sha256"]].append(expected is not None and q["status"] in ("read", "type_unavailable")
                                               and q["observed_origin_sha256"] == expected)
    for artifact, scanned in sorted(partition["sources"].items()):
        names = sorted(matches[artifact])
        attempts = observed[artifact]
        status, relation = "missing_receipt", None
        if len(names) > 1:
            status = "ambiguous_acquisition"
        elif names:
            row = slots[names[0]]
            source_status = scanned["status"]
            status = row["status"] if source_status == "read" else source_status
            if plan["schema"] == PLAN and claimed is not None and source_status == "read" and attempts and all(attempts):
                relation = "same_enrolled_host" if row["host_sha256"] == claimed["host_sha256"] else "different_enrolled_hosts"
        acquired[artifact] = dict(status=status, export_slots=names, reader_host_relation=relation,
                                  registered_reader_queries=len(attempts), matched_reader_queries=sum(attempts))
    complete = (plan["schema"] == PLAN and claimed is not None and len(slots) == len(plan["exports"]) and
                all(row["status"] == "complete" and row["artifact_sha256"] in acquired for row in slots.values()) and
                all(row["status"] == "complete" and row["reader_host_relation"] is not None for row in acquired.values()))
    return dict(host_plan_sha256=plan_pin, acquisition_plan_sha256=acquisition_pin, reader_host_sha256=claimed["host_sha256"] if claimed else None,
                exports={name: slots.get(name) for name in sorted(plan["exports"])}, sources=acquired, complete=complete,
                host_identity_basis="smbios_system_uuid" if plan["schema"] == PLAN else "dns_name_only",
                earlier_custody_verified=False, event_emitter_authenticated=False)
