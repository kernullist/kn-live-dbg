"""Verify the active subscription, durable records, exposure and incident keys of one Windows channel trial."""
from collections import Counter
from contextlib import closing
import io
import struct
from typing import NamedTuple
from xml.etree import ElementTree

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from event_source_provenance import dns_digest, local_channel
from event_type_adjudication import EventTree
from file_read_scope import canonical, hex_value
from owned_module_benchmark import check, decimal, fields, sha, uint
import retained_corpus as archive
from retained_windows_events import GUID, NS, READER_VERSION, allocated_count, event_system, one, origin, recorded_event_id, recorded_provider
from saved_etl_comparison import digest


PLAN = "kn.event_alert_burden_plan.v1"
SIGNED = "kn.windows_event_subscription.v1"
REPORT = "kn.event_alert_burden.v1"
MAX_EVENTS = 8192
MAX_SOURCE = 64 << 20
MAX_XML = 1 << 20
STREAM_MAGIC = b"KNEVSUB1"
HOUR = 36_000_000_000  # Awake 100-nanosecond ticks per hour.
ZERO_GUID = "00000000-0000-0000-0000-000000000000"
FAILURES = {"subscribe", "start_watermark", "subscription_read", "stop_watermark", "drain", "export", "record_limit"}


def registration(raw, pin, decode):
    check(sha(raw) == digest(pin), "burden registration pin mismatch")
    plan = decode(raw)
    fields(plan, "schema capture_nonce collector_key_sha256 host_sha256 channel provider_guid event_ids incident_key duration_ms", "burden plan")
    check(plan["schema"] == PLAN and plan["incident_key"] == "provider_activity_id", "unsupported burden registration")
    for field in ("capture_nonce", "collector_key_sha256", "host_sha256"):
        digest(plan[field])
    check(local_channel(plan["channel"]), "expected a local channel name")
    guid = plan["provider_guid"]
    check(type(guid) is str and GUID.fullmatch(guid) and guid != ZERO_GUID, "invalid registered provider GUID")
    ids = plan["event_ids"]
    check(type(ids) is list and 1 <= len(ids) <= 64 and all(type(i) is int and 0 <= i <= 65535 for i in ids)
          and ids == sorted(set(ids)), "expected unique ordered event IDs")
    check(1 <= uint(plan["duration_ms"]) <= 86_400_000, "duration must be 1..86400000 milliseconds")
    return plan


class Record(NamedTuple):
    number: int
    identity: str
    provider: str | None
    event_id: int | None
    activity: str | None


def project(raw, plan, dns_pin):
    parser = ElementTree.XMLParser(target=EventTree())
    system, number = event_system(ElementTree.fromstring(raw, parser=parser))
    computer, channel = one(system, "Computer"), one(system, "Channel")
    check(channel.text and channel.text.casefold() == plan["channel"].casefold() and computer.text and
          dns_digest(computer.text, plan["capture_nonce"]) == dns_pin, "record belongs to another recorded host or channel")
    provider = recorded_provider(system)
    correlation = system.findall(NS + "Correlation")
    activity = correlation[0].get("ActivityID", "").lower() if len(correlation) == 1 else ""
    if activity.startswith("{") and activity.endswith("}"):
        activity = activity[1:-1]
    return Record(int(number), origin(system, number), provider if provider != ZERO_GUID else None, recorded_event_id(system),
                  activity if GUID.fullmatch(activity) and activity != ZERO_GUID else None)


def pull_records(raw, plan, dns):
    check(raw.startswith(STREAM_MAGIC), "invalid subscription stream header")
    offset, rows = len(STREAM_MAGIC), []
    while offset < len(raw):
        check(len(raw) - offset >= 4 and len(rows) < MAX_EVENTS, "invalid subscription stream extent")
        size = struct.unpack_from("<I", raw, offset)[0]
        offset += 4
        check(0 < size <= MAX_XML and size <= len(raw) - offset, "truncated subscription record")
        rows.append(project(raw[offset:offset + size], plan, dns))
        offset += size
    return rows


def exported_records(raw, plan, dns):
    import pyevtx
    check(pyevtx.get_version() == READER_VERSION, "unexpected EVTX reader version")
    stream = io.BytesIO(raw)
    count = allocated_count(stream)
    check(1 <= count <= MAX_EVENTS + 1, "invalid export population")
    stream.seek(0)
    with closing(pyevtx.file()) as log:
        log.open_file_object(stream)
        check(not log.is_corrupted() and log.number_of_records == count, "incomplete allocated EVTX population")
        rows = [project(log.get_record(i).xml_string, plan, dns) for i in range(count)]
        check(not log.is_corrupted(), "incomplete EVTX traversal")
    return rows


def verify_signature(raw, plan, plan_pin, objects, decode):
    signed = decode(raw)
    fields(signed, "schema public_key signature body", "signed burden capture")
    check(signed["schema"] == SIGNED and hex_value(signed["public_key"], 64) and hex_value(signed["signature"], 128),
          "invalid subscription signature envelope")
    public = bytes.fromhex(signed["public_key"])
    check(sha(public) == plan["collector_key_sha256"], "untrusted burden collector")
    body = signed["body"]
    try:
        Ed25519PublicKey.from_public_bytes(public).verify(bytes.fromhex(signed["signature"]), SIGNED.encode() + b"\0" + canonical(body))
    except InvalidSignature:
        raise ValueError("invalid burden collector signature") from None
    fields(body, "plan_sha256 host_sha256 dns_name_sha256 os_build clock method collector_files_sha256 start stop "
                 "opening_channel_status closing_channel_status subscriber_stream_sha256 export_sha256 failure win32_error",
           "subscription evidence")
    check(body["plan_sha256"] == plan_pin and body["host_sha256"] == plan["host_sha256"] and
          body["clock"] == "QueryUnbiasedInterruptTimePrecise" and body["method"] == "EvtSubscribeStrictFutureLocalChannel",
          "mismatched subscription registration or acquisition method")
    digest(body["dns_name_sha256"])
    check(uint(body["os_build"], 0xffffffff) > 0, "missing collector OS build")
    builds = body["collector_files_sha256"]
    fields(builds, "python capture_module policy_module wevtapi", "collector file digests")
    for pin in builds.values():
        digest(pin)
    for name in ("opening_channel_status", "closing_channel_status"):
        if body[name] is not None:
            uint(body[name], 0xffffffff)
    failure = body["failure"]
    check(failure is None or type(failure) is str and failure in FAILURES, "unknown acquisition failure")
    if body["win32_error"] is not None:
        check(failure is not None and 0 < uint(body["win32_error"], 0xffffffff), "unexpected Windows failure code")
    pins = {digest(body["subscriber_stream_sha256"])}
    for name in ("start", "stop"):
        mark = body[name]
        if mark is not None:
            fields(mark, "before_100ns after_100ns xml_sha256", "channel watermark")
            check(decimal(mark["before_100ns"]) <= decimal(mark["after_100ns"]), "reversed watermark bracket")
            pins.add(digest(mark["xml_sha256"]))
    if body["export_sha256"] is not None:
        pins.add(digest(body["export_sha256"]))
    check(objects.keys() == pins, "missing or unexpected subscription originals")
    check(failure is not None or all(body[k] is not None for k in ("start", "stop", "export_sha256")),
          "missing evidence for a finished subscription")
    return body


def quotient(n, d):
    return dict(numerator=str(n), denominator=str(d), value=n / d)


def open_capture(stream, package_pin, plan_pin, decode):
    raw, signed, objects = archive.read(stream, digest(package_pin), digest(plan_pin))
    plan = registration(raw, plan_pin, decode)
    body = verify_signature(signed, plan, plan_pin, objects, decode)
    return plan, body, objects


def replay(stream, package_pin, plan, body, objects):
    report = dict(schema=REPORT, package_sha256=package_pin, registration=plan, subscription=body,
                  source_reconciled=False, observation_issue=body["failure"], observed_awake_host_hours=None,
                  alert_events=None, linked_activity_incidents=None, unlinked_alert_events=None,
                  unknown_event_types=None, incidents_per_observed_host_hour=None)
    if body["failure"] is not None:
        return report, 1
    if body["opening_channel_status"] != 0 or body["closing_channel_status"] != 0:
        report["observation_issue"] = "unconfirmed_subscription_status"
        return report, 1

    def member(pin, limit):
        data, status = archive.read_small(stream, objects, pin, limit)
        check(status is None, "subscription original exceeds supported extent")
        return data

    first, last = body["start"], body["stop"]
    lo = decimal(last["before_100ns"]) - decimal(first["after_100ns"])
    hi = decimal(last["after_100ns"]) - decimal(first["before_100ns"])
    if lo < plan["duration_ms"] * 10000:
        report["observation_issue"] = "incomplete_awake_interval"
        return report, 1
    dns = body["dns_name_sha256"]
    start_xml, stop_xml = (member(m["xml_sha256"], MAX_XML) for m in (first, last))
    live = member(body["subscriber_stream_sha256"], MAX_SOURCE)
    export = member(body["export_sha256"], MAX_SOURCE)
    try:
        start, stop = project(start_xml, plan, dns), project(stop_xml, plan, dns)
        records = exported_records(export, plan, dns)
        received = pull_records(live, plan, dns)
    except (ValueError, OSError, OverflowError, ElementTree.ParseError, LookupError):
        report["observation_issue"] = "unreadable_or_misbound_original"
        return report, 1
    report.update(exported_records=len(records), subscription_records=len(received))
    if not (records[0] == start and records[-1] == stop and records[1:] == received and
            all(row.number == start.number + index for index, row in enumerate(records))):
        report["observation_issue"] = "subscription_or_export_discontinuity"
        return report, 1
    # Either known field can rule out a match even when a classic record lacks a manifest GUID.
    candidates = [row for row in received if row.provider in (None, plan["provider_guid"]) and
                  (row.event_id is None or row.event_id in plan["event_ids"])]
    alerts = [row for row in candidates if row.provider is not None and row.event_id is not None]
    activities = Counter(row.activity for row in alerts if row.activity)
    unlinked = sum(row.activity is None for row in alerts)
    unknown = len(candidates) - len(alerts)
    report.update(source_reconciled=True, observed_awake_host_hours=dict(minimum=quotient(lo, HOUR), maximum=quotient(hi, HOUR)),
                  alert_events=len(alerts), linked_activity_incidents=len(activities), unlinked_alert_events=unlinked,
                  unknown_event_types=unknown, activity_alert_counts=dict(sorted(activities.items())))
    if unknown or unlinked:
        report["observation_issue"] = "unresolved_event_types_or_incidents"
        return report, 1
    n = len(activities) * HOUR
    report["incidents_per_observed_host_hour"] = dict(minimum=quotient(n, hi), maximum=quotient(n, lo))
    return report, 0
