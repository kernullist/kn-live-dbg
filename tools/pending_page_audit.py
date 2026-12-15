"""Compare the post-unregister page ledger to the six independently pinned page streams."""

from hashlib import sha256
import struct


HEADER = struct.Struct("<4I16s5Q")
PAGE_BYTES = 648
LEDGER = struct.Struct("<4I2Q")
ENTRY = struct.Struct("<4I72s")
LIMIT = 128
SIZE = LEDGER.size + LIMIT * ENTRY.size
REASONS = ("empty", "returned", "foreign_caller", "trace_disabled", "wrong_version",
           "wrong_epoch", "bad_query", "missing_client", "bad_buffer", "input_fault", "output_fault")


def headers(raw):
    if not raw or len(raw) % PAGE_BYTES or len(raw) > 16 * PAGE_BYTES:
        raise ValueError("invalid pending READ page stream")
    return [raw[i:i+HEADER.size] for i in range(0, len(raw), PAGE_BYTES)]


def expected(streams, peer):
    # Use the actual selected ring, frequency and wire version from the checked pages.
    if len(streams) != 6 or not all(streams):
        raise ValueError("expected six nonempty pending READ streams")
    magic, version, size, _, owner, hz, *_ = HEADER.unpack(streams[0][0])
    if (magic != 0x54494e4b or not 1 <= version <= 4 or size != PAGE_BYTES or not hz
            or not any(owner) or not any(peer) or peer == owner or len(peer) != 16):
        raise ValueError("invalid fixture page identity")

    def empty(epoch):
        return HEADER.pack(magic, version, size, 0, epoch, hz, 0, 0, 0, 0)

    def rejection(reason, rejected=0):
        denied = reason in (2, 3)
        return ENTRY.pack(reason, 0xc0000022 if denied else 0xc000000d, 0, rejected, bytes(HEADER.size))

    def reply(header):
        return ENTRY.pack(1, 0, size, 0, header)

    yield "foreign_port", rejection(2)
    yield "legacy_port", rejection(3)
    yield "owner_discovery", reply(empty(owner))
    yield "peer_discovery", reply(empty(peer))
    for previous in range(1, version):
        yield "downgrade", rejection(4, previous)
    yield "foreign_epoch", rejection(5)
    for index, stream in enumerate(streams):
        for page, header in enumerate(stream):
            yield [index, page], reply(header)
    yield "idle_peer", reply(empty(peer))


def assess(raw, peer, streams, totals):
    gaps, entries = [], []
    report = dict(status="partial", gaps=gaps, trace_page_entries=entries, trace_page_recorded=None,
                  trace_page_dropped=None, trace_page_replies_matched=None, trace_page_rejections_matched=None)
    if raw is None or peer is None:
        gaps.append("page_receipts_missing")
        return report
    if len(raw) != SIZE:
        raise ValueError("invalid pending READ page audit length")
    magic, version, size, limit, started, completed = LEDGER.unpack_from(raw)
    if (magic, version, size, limit) != (0x41504e4b, 1, SIZE, LIMIT):
        raise ValueError("invalid pending READ page audit header")
    required = list(expected(streams, peer))
    recorded = min(started, LIMIT)
    report.update(trace_page_recorded=recorded, trace_page_dropped=started-recorded)
    if started > LIMIT:
        gaps.append("page_receipts_overflow")
    if (started != completed or started != len(required) or totals is None
            or (started, completed) != (totals["started"], totals["completed"])):
        gaps.append("page_receipt_count_mismatch")
    if any(raw[LEDGER.size+recorded*ENTRY.size:]):
        gaps.append("page_receipt_unused_data")
    replies = rejected = 0
    for i in range(max(recorded, len(required))):
        source, wanted = required[i] if i < len(required) else (None, None)
        offset = LEDGER.size+i*ENTRY.size
        actual = raw[offset:offset+ENTRY.size] if i < recorded else None
        matched = actual == wanted
        row = dict(ordinal=i+1, source=source, offset=offset if actual else None, matched=matched)
        if actual:
            reason, status, returned, prior, header = ENTRY.unpack(actual)
            row.update(reason=REASONS[reason] if reason < len(REASONS) else "unknown", ntstatus=status,
                       returned_bytes=returned, rejected_version=prior,
                       trace_page_header_sha256=sha256(header).hexdigest() if any(header) else None)
            if matched:
                replies += reason == 1
                rejected += reason != 1
        entries.append(row)
    if not all(row["matched"] for row in entries):
        gaps.append("page_receipt_mismatch")
    report.update(status="partial" if gaps else "evaluated", trace_page_replies_matched=replies,
                  trace_page_rejections_matched=rejected)
    return report
