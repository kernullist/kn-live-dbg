"""Exact v1 inventory frames and publication accounting for the case archive CLI."""
from collections import defaultdict
import hashlib
import os
from pathlib import Path
import re
import stat
import struct

import case_image_inputs as images
from owned_module_benchmark import check, sha
from saved_etl_comparison import digest
from store_recovery import MAX_BYTES, MAX_JSON, MAX_PATHS, compact, decode, number
from windows_private_archive import encrypted, verify_single_stream


MAGIC = b"KNCASEP1"
IMAGE_MAGIC = b"KNCASEP2"
ACQUISITION_MAGIC = b"KNCASEP4"
MAX_ACQUISITION_HEADER = 128 << 10
MAX_PACKAGE = 9 << 30
MAX_HEADER = 64 << 10
MAX_CHUNK = 256 << 10
MAX_LEDGER = 32768
BOM = b"\xef\xbb\xbf"


def fit(count):
    # One policy, two directories, the new manifest, its chunks and every
    # restored name must fit the native private store's complete audit.
    check(4 + count + (count + 127) // 128 <= MAX_PATHS, "case_inventory_limit")


def read_file(files, path, limit, efs, *, installed=False):
    with files.hold(path) as stream:
        info = os.fstat(stream.fileno())
        check(stat.S_ISREG(info.st_mode) and info.st_size <= limit and
              (info.st_size > 0 or (installed and limit == 0)), "case_file_size")
        if installed:
            check(info.st_nlink == 1 and encrypted(files, stream) == efs, "invalid_installed_file")
        else:
            check(efs or not encrypted(files, stream), "encryption_required")
        verify_single_stream(files, stream, info.st_size)
        data = stream.read(info.st_size + 1)
        check(len(data) == info.st_size, "case_file_changed")
        return data


def document(raw, expected, schema):
    data = raw.removeprefix(BOM)
    check(sha(data) == digest(expected), "inventory_digest_changed")
    body = decode(data)
    check(body["schema"] == schema, "inventory_schema")
    return body


def entries(fetch, expected):
    """Fetch only the immutable manifest and the chunks it names."""
    manifest = document(fetch("manifest.knindex", MAX_JSON), expected, "kn.evidence_inventory.v1")
    count = number(manifest["entries"], MAX_PATHS)
    fit(count)
    chunks = manifest["chunks"]
    check(manifest["capture"] == "non_atomic_directory_walk" and
          re.fullmatch(r"[0-9]{1,20}:[a-f0-9]{32}", manifest["directory_id"]) and
          type(chunks) is list and len(chunks) == (count + 127) // 128, "invalid_manifest")
    names = set()
    for block in chunks:
        key = digest(block["digest"])
        size = number(block["entries"], 128)
        check(size == min(128, count - len(names)), "invalid_chunk_count")
        chunk = document(fetch(key + ".knchunk", MAX_CHUNK), key, "kn.evidence_inventory_chunk.v1")
        check(type(chunk["entries"]) is list and len(chunk["entries"]) == size, "invalid_chunk_size")
        for row in chunk["entries"]:
            name = row["name"]
            check(type(name) is str and 0 < len(name.encode("utf-16-le")) <= 510 and
                  not re.search(r'[\\/:*?"<>|\x00-\x1f]', name) and not Path(name).is_reserved() and
                  Path(name).suffix in (".kncase", ".knledger") and name not in names, "invalid_inventory_name")
            names.add(name)
            length = number(row["bytes"], MAX_LEDGER if name.endswith(".knledger") else MAX_JSON)
            check(row["valid"] is True and length > 0, "invalid_inventory_member")
            yield name, digest(row["digest"]), length
    check(len(names) == count, "inventory_count_changed")


def publication(raw, case, key):
    canonical = raw.removeprefix(BOM)
    item = decode(canonical)
    if case:
        # The inventory names the hash of the serialized payload. Hash
        # that exact slice, retaining the original envelope and optional BOM.
        check(item["schema"] in ("kmon.bundle.v1", "kmon.bundle.v2") and item["payload_sha256"] == key,
              "invalid_case_envelope")
        prefix = compact(dict(schema=item["schema"], payload_sha256=key))[:-1] + b',"payload":'
        check(canonical.startswith(prefix) and canonical.endswith(b"}") and
              sha(canonical[len(prefix):-1]) == key, "case_payload_changed")
        owner = item["payload"].get("collection_id", "")
        counts = None
    else:
        check(item["schema"] == "kmon.evidence_session.v1" and item["closed"] is True and sha(canonical) == key,
              "ledger_changed")
        owner = item["collection_id"]
        counts = {field: number(item[field], 2**64 - 1) for field in ("admitted", "written", "failed", "dropped", "bytes")}
        check(item["scope"] == "attempted_hunt_bundle_publications" and
              counts["written"] + counts["failed"] == counts["admitted"] and
              counts["written"] <= counts["bytes"] <= 128 << 20, "invalid_ledger_counts")
    check(type(owner) is str and len(owner.encode("utf-16-le")) <= 256 and "\0" not in owner and
          (case or owner), "invalid_case_owner")
    return case, key, owner, len(canonical), counts


class Publications:
    """Group by logical publication identity, independently of raw-file reuse."""
    def __init__(self):
        self.cases = {}
        self.ledgers = {}
        self.case_count = self.ledger_count = 0
        self.bytes = 0

    def add(self, fact, length):
        case, key, owner, size, counts = fact
        self.bytes += length
        if case:
            self.case_count += 1
            self.cases[key] = owner, size
        else:
            self.ledger_count += 1
            self.ledgers[key] = owner, counts

    def merge(self, other):
        self.bytes += other.bytes
        self.case_count += other.case_count
        self.ledger_count += other.ledger_count
        for target, records in ((self.cases, other.cases), (self.ledgers, other.ledgers)):
            for key, value in records.items():
                check(target.setdefault(key, value) == value, "case_publication_mismatch")

    def assessment(self):
        observed = defaultdict(list)
        declarations = defaultdict(list)
        for owner, size in self.cases.values():
            observed[owner].append(size)
        for owner, counts in self.ledgers.values():
            declarations[owner].append(counts)
        unattributed = len(observed.pop("", ()))
        missing = len(observed.keys() - declarations.keys())
        conflicts = sum(len(group) != 1 for group in declarations.values())
        totals = dict(collections=0, admitted=0, written=0, failed=0, dropped=0, reported_bytes=0,
                      observed_canonical_bytes=0, byte_mismatch_collections=0,
                      unavailable_written_bundles=0, unexpected_bundles=0)
        for owner, group in declarations.items():
            if len(group) != 1:
                continue
            declared = group[0]
            actual = observed[owner]
            totals["collections"] += 1
            for field in ("admitted", "written", "failed", "dropped"):
                totals[field] += declared[field]
            totals["reported_bytes"] += declared["bytes"]
            totals["observed_canonical_bytes"] += sum(actual)
            totals["byte_mismatch_collections"] += int(sum(actual) != declared["bytes"])
            totals["unavailable_written_bundles"] += max(0, declared["written"] - len(actual))
            totals["unexpected_bundles"] += max(0, len(actual) - declared["written"])
        known = bool(totals["collections"]) and not any((unattributed, missing, conflicts,
                    totals["byte_mismatch_collections"], totals["unavailable_written_bundles"], totals["unexpected_bundles"]))
        return dict(publication_closure_known=known, invalid_at_build="0", changed_or_missing="0",
                    case_files=str(self.case_count), unique_bundles=str(len(self.cases)),
                    duplicate_case_files=str(self.case_count - len(self.cases)), unattributed_bundles=str(unattributed),
                    ledger_files=str(self.ledger_count), duplicate_ledger_files=str(self.ledger_count - len(self.ledgers)),
                    collections_without_ledger=str(missing), conflicting_collections=str(conflicts),
                    unambiguous_ledger_totals={key: str(value) for key, value in totals.items()})


def take(stream, length):
    data = stream.read(length)
    check(len(data) == length, "truncated_case_archive")
    return data


def frame(stream, limit):
    size, = struct.unpack("<I", take(stream, 4))
    check(0 < size <= limit, "case_frame_size")
    return take(stream, size)


class PrefixWriter:
    """Compare the entire existing prefix, including a cut inside a length field."""
    def __init__(self, stream, readonly):
        self.stream, self.readonly = stream, readonly
        self.existing = os.fstat(stream.fileno()).st_size
        self.hash = hashlib.sha256()
        self.stream.seek(0)

    def append(self, data):
        offset = self.stream.tell()
        check(offset + len(data) <= MAX_PACKAGE, "case_archive_limit")
        keep = min(len(data), max(0, self.existing - offset))
        if keep:
            check(take(self.stream, keep) == data[:keep], "case_prefix_changed")
        if keep < len(data):
            check(not self.readonly and self.stream.write(data[keep:]) == len(data) - keep, "case_write_failed")
        self.hash.update(data)

    def frame(self, data):
        self.append(struct.pack("<I", len(data)))
        self.append(data)

    def finish(self):
        check(self.stream.tell() >= self.existing, "extra_case_archive_bytes")
        return self.hash.hexdigest()


class Capture:
    def __init__(self, files, inputs, writer, efs, image_sources=None):
        self.files, self.inputs, self.writer, self.efs = files, inputs, writer, efs
        self.image_sources = image_sources

    def image(self, key, size):
        offset = self.writer.stream.tell()
        data = self.image_sources.read(key, size)
        self.writer.append(data)
        return offset, data

    def metadata(self, index, name, limit):
        data = read_file(self.files, self.inputs[index][1] / name, limit, self.efs)
        self.writer.frame(data)
        return data

    def original(self, index, name, size, seen):
        data = read_file(self.files, self.inputs[index][0] / name, size, self.efs)
        check(len(data) == size, "case_size_changed")
        key = sha(data)
        self.writer.append(bytes.fromhex(key))
        offset = self.writer.stream.tell()
        if key not in seen:
            self.writer.append(data)
        return key, offset, data


class Packed:
    def __init__(self, stream):
        self.stream = stream

    def image(self, key, size):
        offset = self.stream.tell()
        data = take(self.stream, size)
        check(sha(data) == key, "case_image_object_changed")
        return offset, data

    def metadata(self, index, name, limit):
        return frame(self.stream, limit)

    def original(self, index, name, size, seen):
        key = take(self.stream, 32).hex()
        offset = self.stream.tell()
        data = None if key in seen else take(self.stream, size)
        check(data is None or sha(data) == key, "case_object_changed")
        return key, offset, data


class Inventory:
    def __init__(self, reader, source, header):
        self.context = {}
        self.copies = {}
        self.origins = []
        self.merged = Publications()
        self.unique_bytes = 0
        objects = {}
        for index, record in enumerate(header["case_pack_sources"]):
            publication_set = Publications()

            def fetch(name, limit):
                return source.metadata(index, name, limit)

            snapshot = record["case_source_snapshot_sha256"]
            for ordinal, (name, key, size) in enumerate(entries(fetch, snapshot)):
                reader.budget()
                fit(len(self.copies) + 1)
                check(self.merged.bytes + size <= MAX_BYTES, "case_byte_limit")
                raw, offset, data = source.original(index, name, size, objects)
                case = name.endswith(".kncase")
                if raw not in objects:
                    objects[raw] = offset, size, publication(data, case, key)
                    self.unique_bytes += size
                location, length, fact = objects[raw]
                check(length == size and fact[:2] == (case, key), "case_object_mismatch")
                # Original names remain in the chunks. They never control an
                # output path, even when two snapshots used identical names.
                target = f"s{index + 1}-{ordinal:06d}" + Path(name).suffix
                self.copies[target] = key, size, raw, location
                publication_set.add(fact, size)
                self.merged.add(fact, size)
            self.origins.append(dict(**record, case_source_closure=publication_set.assessment(),
                                     case_source_bytes=publication_set.bytes))
        self.images = header.get("case_pack_images", [])
        self.locations = {}
        self.named_bytes = self.merged.bytes
        # Store the first occurrence only. A reused object must still have
        # the right role and match every row that cites it.
        facts, reports = {}, {}
        for record in self.images:
            claim = images.claim_record(record)
            for key, size in images.members(record):
                reader.budget()
                self.named_bytes += size
                check(self.named_bytes <= MAX_BYTES, "case_byte_limit")
                if key not in self.locations:
                    offset, data = source.image(key, size)
                    self.locations[key] = offset, size
                    self.unique_bytes += size
                    if key == record.get("case_acquisition_sha256"):
                        reports[key] = images.report_facts(decode(data))
                    elif claim and key == claim["case_image_file_sha256"]:
                        facts[key] = images.facts(data)
                    del data
                check(self.locations[key][1] == size, "case_image_size_mismatch")
            if images.is_acquisition(record):
                observed, identifiers = reports[record["case_acquisition_sha256"]]
                check(all(record[k] == v for k, v in observed.items()), "case_acquisition_changed")
                images.check_pair(identifiers, claim)
            if claim:
                observed = facts.get(claim["case_image_file_sha256"])
                check(observed and all(claim.get(k) == v for k, v in observed.items()), "case_image_binding_changed")
        self.unique_files = len(objects) + len(self.locations)

    def report(self):
        merged = self.merged.assessment() if self.origins else None
        complete = merged is None or (merged["publication_closure_known"] and all(
            origin["case_source_closure"]["publication_closure_known"] for origin in self.origins))
        count = len(self.copies) + sum(len(images.members(row)) for row in self.images)
        result = dict(status="ok" if complete else "partial_inventory", case_pack_sources=self.origins,
                      case_merged_closure=merged, case_pack_members=count,
                      case_pack_objects=self.unique_files, case_pack_object_bytes=self.unique_bytes,
                      case_pack_named_bytes=self.named_bytes)
        if self.images:
            result.update(schema="kn.case_inventory_transfer.v2", case_pack_images=self.images)
        result.update(self.context)
        coverage = images.coverage(self.images)
        if coverage:
            result.update(schema="kn.case_inventory_transfer.v4", **coverage)
        return result


def descriptor(reader_pin, efs, records, selections=None):
    check(type(records) is list and len(records) <= 4 and (records or selections) and type(efs) is bool,
          "case_source_count")
    sources = []
    snapshots = set()
    for item in records:
        snapshot = digest(item["case_source_snapshot_sha256"])
        check(snapshot not in snapshots, "case_snapshot_repeated")
        snapshots.add(snapshot)
        policies = [None if item[k] is None else digest(item[k])
                    for k in ("case_source_policy_sha256", "case_inventory_policy_sha256")]
        sources.append(dict(case_source_snapshot_sha256=snapshot, case_source_policy_sha256=policies[0],
                            case_inventory_policy_sha256=policies[1]))
    result = dict(schema="kn.case_inventory_pack.v1", case_pack_reader_sha256=digest(reader_pin),
                  case_pack_efs=efs, case_pack_sources=sources)
    if selections is not None:
        check(type(selections) is list and 1 <= len(selections) <= images.MAX_IMAGES, "case_image_count")
        rows = [images.descriptor(row, i) for i, row in enumerate(selections, 1)]
        result.update(schema="kn.case_inventory_pack.v2", case_pack_images=rows)
        if any(map(images.is_acquisition, rows)):
            result.update(schema="kn.case_inventory_pack.v4")
            check(len(compact(result)) <= MAX_ACQUISITION_HEADER, "case_header_size")
        else:
            check(len(compact(result)) <= MAX_HEADER, "case_header_size")
    return result


def magic_for(header):
    if "case_pack_images" not in header:
        return MAGIC
    return ACQUISITION_MAGIC if header["schema"] == "kn.case_inventory_pack.v4" else IMAGE_MAGIC


def read_header(stream, reader_pin, efs):
    magic = take(stream, len(MAGIC))
    check(magic in (MAGIC, IMAGE_MAGIC, ACQUISITION_MAGIC), "invalid_case_archive")
    raw = frame(stream, MAX_ACQUISITION_HEADER if magic == ACQUISITION_MAGIC else MAX_HEADER)
    document = decode(raw)
    check(magic == MAGIC or document.get("case_pack_images"), "missing_case_images")
    header = descriptor(reader_pin, efs, document["case_pack_sources"],
                        document["case_pack_images"] if magic != MAGIC else None)
    check(magic == magic_for(header) and raw == compact(header), "case_header_changed")
    return magic, raw, header


def unpack(reader, stream, reader_pin, efs):
    stream.seek(0)
    _, _, header = read_header(stream, reader_pin, efs)
    inventory = Inventory(reader, Packed(stream), header)
    check(not stream.read(1), "extra_case_archive_bytes")
    return inventory
