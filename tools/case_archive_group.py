"""Compact already sealed case packages and recover each ordered input from one stream."""
from collections import Counter
import hashlib
import struct

from case_image_inputs import coverage
from case_image_journal import ImageJournals
from case_inventory_pack import MAX_HEADER, MAX_PACKAGE, Inventory, frame, read_header, take, unpack
from owned_module_benchmark import check, sha
from saved_etl_comparison import digest
from store_recovery import MAX_BYTES, compact, decode


MAGIC = b"KNCASEP3"
REPORT = "kn.case_inventory_transfer.v3"


def descriptor(reader_pin, efs, inputs):
    check(type(inputs) is list and 2 <= len(inputs) <= 4, "case_input_count")
    rows = []
    for item in inputs:
        size, encrypted = item["case_input_file_bytes"], item["case_input_efs"]
        check(type(size) is int and 0 < size <= MAX_PACKAGE, "case_input_size")
        check(type(encrypted) is bool and (efs or not encrypted), "encryption_required")
        rows.append(dict(case_input_sha256=digest(item["case_input_sha256"]), case_input_file_bytes=size,
                         case_input_policy_sha256=digest(item["case_input_policy_sha256"]), case_input_efs=encrypted))
    return dict(schema="kn.case_inventory_pack.v3", case_pack_reader_sha256=digest(reader_pin),
                case_pack_efs=efs, case_pack_inputs=rows)


class Member:
    """Feed the standalone parser while hashing the exact bytes of one original.

    A writer reads from a standalone package. A reader follows the same layout
    in the combined stream, seeking back for payloads first seen in a prior input.
    Metadata, raw digest fields and within-input repetition keep their old framing.
    """
    def __init__(self, stream, locations, writer):
        self.stream, self.locations, self.writer = stream, locations, writer
        self.hasher = hashlib.sha256()
        self.length = 0
        self.keys = set()

    def record(self, data, *, duplicate=False):
        self.length += len(data)
        check(self.length <= MAX_PACKAGE, "case_input_size")
        self.hasher.update(data)
        if self.writer and not duplicate:
            self.writer.append(data)

    def record_frame(self, data):
        self.record(struct.pack("<I", len(data)))
        self.record(data)

    def metadata(self, index, name, limit):
        data = frame(self.stream, limit)
        self.record_frame(data)
        return data

    def original(self, index, name, size, seen):
        raw = take(self.stream, 32)
        self.record(raw)
        key = raw.hex()
        if key in seen:
            return key, self.locations[key][0], None
        offset, data = self.payload(key, size)
        return key, offset, data

    def image(self, key, size):
        return self.payload(key, size)

    def payload(self, key, size):
        duplicate = key in self.locations
        cursor = self.stream.tell()
        if duplicate:
            offset, stored = self.locations[key]
            check(stored == size, "case_object_mismatch")
            if not self.writer:
                self.stream.seek(offset)
        else:
            offset = self.writer.stream.tell() if self.writer else cursor
            self.locations[key] = offset, size
        data = take(self.stream, size)
        if duplicate and not self.writer:
            self.stream.seek(cursor)
        check(sha(data) == key, "case_object_changed")
        self.record(data, duplicate=duplicate)
        self.keys.add(key)
        return offset, data

    def read(self, reader, pin, row):
        magic, raw, header = read_header(self.stream, pin, row["case_input_efs"])
        self.record(magic)
        self.record_frame(raw)
        inventory = Inventory(reader, self, header)
        check(self.length == row["case_input_file_bytes"] and self.hasher.hexdigest() == row["case_input_sha256"],
              "case_input_changed")
        if self.writer:
            check(not self.stream.read(1), "extra_case_archive_bytes")
        return inventory


def append_input(total, child):
    total.named_bytes += child.named_bytes
    check(total.named_bytes <= MAX_BYTES, "case_byte_limit")
    shift = len(total.origins)
    for name, value in child.copies.items():
        prefix, suffix = name.split("-", 1)
        total.copies[f"s{shift + int(prefix[1:])}-{suffix}"] = value
    total.origins.extend(child.origins)
    for row in child.images:
        total.images.append(dict(row, case_image_collection_id=str(len(total.images) + 1)))
    total.locations.update(child.locations)
    total.merged.merge(child.merged)


def combine(reader, header, streams, *, writer=None, selected=None):
    inputs = header["case_pack_inputs"]
    check(selected is None or 1 <= selected <= len(inputs), "case_input_number")
    if writer:
        writer.append(MAGIC)
        writer.frame(compact(header))
    total = Inventory(reader, None, dict(case_pack_sources=[]))
    locations, owners = {}, Counter()
    rows, memberships = [], []
    for number, (row, stream) in enumerate(zip(inputs, streams, strict=True), 1):
        reader.budget()
        source = Member(stream, locations, writer)
        child = source.read(reader, header["case_pack_reader_sha256"], row)
        report = child.report()
        rows.append(dict(**row, case_input_status=report["status"], case_input_closure=report["case_merged_closure"],
                         case_input_source_offset=len(total.origins), case_input_source_count=len(child.origins),
                         case_input_image_offset=len(total.images), case_input_image_count=len(child.images),
                         case_input_members=report["case_pack_members"], case_input_named_bytes=child.named_bytes,
                         case_input_objects=len(source.keys),
                         case_input_object_bytes=sum(locations[k][1] for k in source.keys), **coverage(child.images)))
        memberships.append(source.keys)
        owners.update(source.keys)
        append_input(total, child)
        if selected == number:
            choice = child
            choice.context.update(schema=REPORT, case_selected_input_number=number,
                                  case_selected_input_sha256=row["case_input_sha256"])

    # Even a selective restore validates every other input and the joint audit bound.
    ImageJournals(total)
    if selected is not None:
        return choice
    total.unique_files = len(locations)
    total.unique_bytes = sum(size for _, size in locations.values())
    for row, keys in zip(rows, memberships):
        exclusive = [k for k in keys if owners[k] == 1]
        row.update(case_input_exclusive_objects=len(exclusive),
                   case_input_exclusive_bytes=sum(locations[k][1] for k in exclusive))
    distinct = sum(row["case_input_object_bytes"] for row in rows)
    total.context.update(schema=REPORT, case_pack_inputs=rows,
                         case_pack_input_file_bytes=sum(row["case_input_file_bytes"] for row in rows),
                         case_pack_shared_bytes=sum(locations[k][1] for k in owners if owners[k] > 1),
                         case_pack_cross_input_duplicate_bytes=distinct - total.unique_bytes,
                         case_pack_within_input_duplicate_bytes=total.named_bytes - distinct)
    if any(row["case_input_status"] != "ok" for row in rows):
        total.context["status"] = "partial_inventory"
    return total


def open_package(reader, stream, reader_pin, efs, selected=None):
    stream.seek(0)
    if take(stream, len(MAGIC)) != MAGIC:
        check(selected is None, "case_input_number")
        return unpack(reader, stream, reader_pin, efs)
    raw = frame(stream, MAX_HEADER)
    header = descriptor(reader_pin, efs, decode(raw)["case_pack_inputs"])
    check(raw == compact(header), "case_header_changed")
    result = combine(reader, header, [stream] * len(header["case_pack_inputs"]), selected=selected)
    check(not stream.read(1), "extra_case_archive_bytes")
    return result
