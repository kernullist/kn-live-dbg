"""Rebuild image collections with the native writer and check their complete file sets."""
from collections import defaultdict
from contextlib import ExitStack, contextmanager, nullcontext
import os

from case_image_inputs import PUBLICATION, claim_record, is_acquisition, members, replay, replay_source
from case_inventory_pack import read_file, take
from owned_module_benchmark import check, sha
from store_recovery import MAX_PATHS, compact
from windows_private_archive import encrypted, replay_directory


def exact_names(folder, expected):
    remaining = set(expected)
    with os.scandir(folder) as rows:
        for item in rows:
            check(item.name in remaining, "unexpected_case_entry")
            remaining.remove(item.name)
    check(not remaining, "missing_case_entry")


def envelope(schema, **payload):
    return compact(dict(schema=schema, payload_sha256=sha(compact(payload)), payload=payload))


class ImageJournals:
    """Derive the expected native transactions, ledgers and disposable indexes.

    Native journal commands commit both kinds of collection. Verification constructs expected
    bytes in memory so a missing coordinator or index is never repaired.
    """
    def __init__(self, inventory):
        self.retention = None
        self.rows = inventory.images
        self.locations = inventory.locations
        self.files = {}
        self.children = defaultdict(set)
        self.owners = defaultdict(list)
        self.heads = {}
        self.captures, self.reports, self.ledgers = {}, {}, {}
        if self.rows:
            self.add("store.knstorelock", b"")
        for row in self.rows:
            self.collection(row)
        self.count = len(self.files) + max(0, len(self.children) - 1)
        cases = len(inventory.copies)
        legacy = 3 + cases + (cases + 127) // 128 if inventory.origins else 0
        check(1 + legacy + self.count <= MAX_PATHS, "case_inventory_limit")

    def expect(self, name, key, length):
        check(self.files.setdefault(name, (key, length)) == (key, length), "case_image_conflict")
        parent = ""
        for part in name.split("/"):
            self.children[parent].add(part)
            parent = parent + "/" + part if parent else part
        return key

    def add(self, name, data):
        return self.expect(name, sha(data), len(data))

    def collection(self, row):
        number = row["case_image_collection_id"]
        items = members(row)
        pending = []
        if is_acquisition(row):
            kind, policy = "image_source", "kn.image_source_collection_journal.v1"
            (key, size), *pair = items
            path = f"image-captures/source-{number}-{key}.knsource"
            self.reports[number] = path
            self.expect(path, key, size)
            pending.append((path, "kn.image_capture.v3"))
            ledger = f"image-captures/session-{number}.knsourceledger"
            schema = "kn.image_source_session.v1"
            summary = compact(dict(schema=schema, collection_id=number, report_path=path, report_sha256=key,
                                   capture_status=row["case_acquisition_status"],
                                   source_status=row["case_acquisition_initialization"], archived_attempts="1",
                                   archived_claims="1" if pair else "0", logical_referenced_bytes=str(sum(n for _, n in items)),
                                   denominator_scope="one_supplied_capture_report", collector_authenticated=False))
            capture_path = f"image-captures/case-{number}-{key}.kncapture"
        else:
            kind, policy = "image_capture", "kn.direct_image_collection_journal.v1"
            pair = items
            (key, size), (reference, length) = pair
            capture_path = f"image-captures/capture-{number}-{key}.kncapture"
            ledger = f"image-captures/session-{number}.kncaptureledger"
            schema = "kn.image_capture_session.v1"
            summary = compact(dict(schema=schema, collection_id=number, capture_path=capture_path,
                                   capture_sha256=key, reference_sha256=reference, capture_bytes=str(size),
                                   reference_bytes=str(length), archived_captures="1", logical_referenced_bytes=str(size + length),
                                   original_claim_recorded=row["case_image_schema"] == PUBLICATION,
                                   denominator_scope="one_archived_capture", original_live_attempts_known=False,
                                   semantic_replay_established=False, collector_authenticated=False,
                                   power_loss_durability_established=False))
        if pair:
            (capture, size), (reference, length) = pair
            ref = f"image-references/{reference}.knblob"
            self.captures[number] = capture_path
            self.expect(capture_path, capture, size)
            self.expect(ref, reference, length)
            pending.extend(((capture_path, claim_record(row)["case_image_schema"]), (ref, "raw.bytes")))
        self.ledgers[number] = ledger
        self.add(ledger, summary)

        def member(name, schema):
            self.owners[name].append(number)
            key, count = self.files[name]
            return dict(path=name, sha256=key, bytes=str(count), schema=schema)

        folder = f"collections/{number}/"
        self.add(folder + "writer.knjlock", b"")
        session = self.add(folder + "session.knsession", envelope(
            "kn.evidence_session.v1", collection_id=number, policy=policy,
            hash_basis="exact_file_bytes", collector_authenticated=False, target_coverage_established=False))
        # The native coordinator sorts member and dependency paths.
        first = dict(kind=kind, id=key, members=[member(*part) for part in sorted(pending)], requires=[])
        last = dict(kind="closure", id="0", members=[member(ledger, schema)],
                    requires=sorted(name for name, _ in pending))
        previous, chunks = session, []
        for i, transaction in enumerate((first, last), 1):
            segment = envelope("kn.evidence_journal_segment.v1", collection_id=number, sequence=str(i),
                               previous_sha256=previous, transaction=transaction)
            previous = self.add(folder + f"journal-segments/{i:020}.knjseg", segment)
            chunks.append(previous)
            self.add(folder + f"indexes/chunks/{previous}.knjindex", envelope(
                "kn.evidence_journal_index_chunk.v1", collection_id=number, sequence=str(i),
                segment_sha256=previous, transaction=transaction))
        self.heads[number] = previous
        logical = str(sum(n for _, n in items) + len(summary))
        count = str(len(items) + 1)
        self.add(folder + f"indexes/heads/{previous}.knjindex", envelope(
            "kn.evidence_journal_index.v1", collection_id=number, session_sha256=session, head_sha256=previous,
            committed_segments="2", closed=True, member_references=count, unique_paths=count, logical_bytes=logical,
            unique_content_bytes=logical, chunks=chunks))

    @contextmanager
    def materialize(self, reader, files, stream, workspace, efs, row):
        names = ["report.json"] if is_acquisition(row) else []
        claim = claim_record(row)
        if claim:
            names.extend(("recipe.knverify", claim["case_image_reference_sha256"] + ".knblob"))
        with replay_directory(workspace, prefix=".kncase-recovery-") as source, \
                files.hold(source, directory=True):
            for name, (key, size) in zip(names, members(row), strict=True):
                reader.budget()
                stream.seek(self.locations[key][0])
                data = take(stream, size)
                check(sha(data) == key, "case_image_object_changed")
                with (source / name).open("xb") as output:
                    check(encrypted(files, output) == efs and output.write(data) == size, "case_image_write_failed")
                del data
            yield source

    @staticmethod
    def verify_row(reader, row, report, case, cache):
        claim = claim_record(row)
        if claim:
            key = claim["case_image_file_sha256"]
            if key not in cache:
                cache[key] = replay(reader, case, claim)
            check(cache[key] == claim["case_image_replay_sha256"], "case_image_report_changed")
        if report is not None:
            # Bind both physical hashes. A duplicate report alone is not a
            # reason to skip checking a different attached claim.
            key = (row["case_acquisition_sha256"], claim and claim["case_image_file_sha256"])
            if key not in cache:
                cache[key] = replay_source(reader, report, row, case)
            check(cache[key] == row["case_acquisition_replay_sha256"], "case_acquisition_replay_changed")

    def check_replays(self, reader, files, stream, workspace, efs):
        cache, checked = {}, set()
        for row in self.rows:
            claim = claim_record(row)
            selection = (tuple(members(row)), row.get("case_acquisition_replay_sha256"),
                         claim and claim["case_image_replay_sha256"])
            if selection in checked:
                continue
            with self.materialize(reader, files, stream, workspace, efs, row) as source:
                self.verify_row(reader, row, source / "report.json" if is_acquisition(row) else None,
                                source if claim else None, cache)
            checked.add(selection)

    def complete(self, number, checked):
        return ("store.knstorelock" in checked and self.ledgers[number] in checked and
                all(p in checked for p in self.files if p.startswith(f"collections/{number}/")))

    def install(self, reader, files, stream, folder, efs, *, workspace=None, checked=None):
        # Give the native writer a private input directory for only one capture.
        # No archived string is used as a filename except a validated SHA-256.
        for row in self.rows:
            number = row["case_image_collection_id"]
            # The planned copier already matched all originals and verified
            # every retained journal file by its exact expected digest. Only
            # complete histories may bypass the writer. Always replay below.
            if checked is not None and self.complete(number, checked):
                continue
            # A planned restore has already sealed and checked each original.
            # The source writer can resolve the matching managed claim there,
            # even after an interrupted commit. Avoid a second temporary copy.
            managed = checked is not None and is_acquisition(row)
            inputs = nullcontext(folder) if managed else self.materialize(reader, files, stream, workspace or folder, efs, row)
            with inputs as source:
                if is_acquisition(row):
                    report = source / (self.reports[number] if managed else "report.json")
                    args = [source] if not managed and claim_record(row) else []
                    result = reader.query("journal-image-source", report, row["case_acquisition_sha256"], folder, number, *args)
                    check(result["schema"] == "kn.image_source_collection.v1" and result["report_committed"] is True and
                          result["report_path"] == self.reports[number], "case_acquisition_commit_failed")
                else:
                    result = reader.query("journal-image", source, folder, number)
                    check(result["schema"] == "kn.image_capture_collection.v1" and result["capture_committed"] is True,
                          "case_image_commit_failed")
                check(result["status"] == "archived" and result["closed"] is True and result["indexed"] is True and
                      result["capture_path"] == self.captures.get(number, "") and result["head_sha256"] == self.heads[number],
                      "case_image_commit_failed")

    def verify(self, reader, files, folder, efs):
        if not self.rows:
            return {}
        with ExitStack() as stack:
            # Verify all names and files, including empty coordinators, before
            # the native inventory reader has any reason to open a store lock.
            for name, expected in self.children.items():
                if name:
                    stack.enter_context(files.hold(folder / name, directory=True))
                    exact_names(folder / name, expected)
            for name, (key, size) in self.files.items():
                reader.budget()
                check(sha(read_file(files, folder / name, size, efs, installed=True)) == key, "case_image_file_changed")
            catalog, rows = reader.inventory(folder, None, 4096)
            check({item["id"]: item["head_sha256"] for item in catalog["collections"]} == self.heads and
                  rows.keys() == self.owners.keys(), "case_image_catalog_changed")
            for name, (member, owners, count) in rows.items():
                key, size = self.files[name]
                check(member["sha256"] == key and member["bytes"] == str(size) and count == len(self.owners[name]) and
                      sorted(owners) == sorted(self.owners[name]), "case_image_ownership_changed")
            if self.retention:
                self.retention.verify(catalog)
            for row in self.rows:
                number = row["case_image_collection_id"]
                case = folder / self.captures[number] if number in self.captures else None
                report = folder / self.reports[number] if number in self.reports else None
                self.verify_row(reader, row, report, case, {})
            return dict(case_pack_image_catalog_sha256=catalog["catalog_sha256"],
                        case_pack_image_artifacts_sha256=catalog["artifacts_sha256"])
