"""Rebuild direct-image collections with the native writer and check their complete file sets."""
from collections import defaultdict
from contextlib import ExitStack, contextmanager
import os

from case_image_inputs import PUBLICATION, members, replay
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
    """Derive the expected direct-v1 transactions, ledgers and disposable indexes.

    Only journal-image writes managed files. Verification constructs expected
    bytes in memory so a missing coordinator or index is never repaired.
    """
    def __init__(self, inventory):
        self.rows = inventory.images
        self.locations = inventory.locations
        self.files = {}
        self.children = defaultdict(set)
        self.owners = defaultdict(list)
        self.heads = {}
        self.captures = {}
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
        (capture, size), (reference, length) = members(row)
        path = f"image-captures/capture-{number}-{capture}.kncapture"
        ref = f"image-references/{reference}.knblob"
        ledger = f"image-captures/session-{number}.kncaptureledger"
        self.captures[number] = path
        self.expect(path, capture, size)
        self.expect(ref, reference, length)
        summary = compact(dict(schema="kn.image_capture_session.v1", collection_id=number, capture_path=path,
                               capture_sha256=capture, reference_sha256=reference, capture_bytes=str(size),
                               reference_bytes=str(length), archived_captures="1", logical_referenced_bytes=str(size + length),
                               original_claim_recorded=row["case_image_schema"] == PUBLICATION,
                               denominator_scope="one_archived_capture", original_live_attempts_known=False,
                               semantic_replay_established=False, collector_authenticated=False,
                               power_loss_durability_established=False))
        self.add(ledger, summary)

        def member(name, schema):
            self.owners[name].append(number)
            key, count = self.files[name]
            return dict(path=name, sha256=key, bytes=str(count), schema=schema)

        folder = f"collections/{number}/"
        self.add(folder + "writer.knjlock", b"")
        session = self.add(folder + "session.knsession", envelope(
            "kn.evidence_session.v1", collection_id=number, policy="kn.direct_image_collection_journal.v1",
            hash_basis="exact_file_bytes", collector_authenticated=False, target_coverage_established=False))
        first = dict(kind="image_capture", id=capture,
                     members=[member(path, row["case_image_schema"]), member(ref, "raw.bytes")], requires=[])
        last = dict(kind="closure", id="0", members=[member(ledger, "kn.image_capture_session.v1")], requires=[path, ref])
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
        logical = str(size + length + len(summary))
        self.add(folder + f"indexes/heads/{previous}.knjindex", envelope(
            "kn.evidence_journal_index.v1", collection_id=number, session_sha256=session, head_sha256=previous,
            committed_segments="2", closed=True, member_references="3", unique_paths="3", logical_bytes=logical,
            unique_content_bytes=logical, chunks=chunks))

    @contextmanager
    def materialize(self, reader, files, stream, workspace, efs, row):
        names = ("recipe.knverify", row["case_image_reference_sha256"] + ".knblob")
        with replay_directory(workspace, prefix=".kncase-recovery-") as source, \
                files.hold(source, directory=True):
            for name, (key, size) in zip(names, members(row)):
                reader.budget()
                stream.seek(self.locations[key][0])
                data = take(stream, size)
                check(sha(data) == key, "case_image_object_changed")
                with (source / name).open("xb") as output:
                    check(encrypted(files, output) == efs and output.write(data) == size, "case_image_write_failed")
                del data
            yield source

    def check_replays(self, reader, files, stream, workspace, efs):
        reports = {}
        for row in self.rows:
            key = row["case_image_file_sha256"]
            if key not in reports:
                with self.materialize(reader, files, stream, workspace, efs, row) as source:
                    reports[key] = replay(reader, source, row)
            check(reports[key] == row["case_image_replay_sha256"], "case_image_report_changed")

    def install(self, reader, files, stream, folder, efs, *, workspace=None, checked=None):
        # Give the native writer a private input directory for only one capture.
        # No archived string is used as a filename except a validated SHA-256.
        for row in self.rows:
            number = row["case_image_collection_id"]
            # The planned copier already matched both originals and verified
            # every retained journal file by its exact expected digest. Only
            # complete histories may bypass the writer. Always replay below.
            if checked is not None and "store.knstorelock" in checked and \
                    f"image-captures/session-{number}.kncaptureledger" in checked and \
                    all(p in checked for p in self.files if p.startswith(f"collections/{number}/")):
                continue
            # Keep disposable native inputs outside a planned resumable tree.
            with self.materialize(reader, files, stream, workspace or folder, efs, row) as source:
                result = reader.query("journal-image", source, folder, number)
                check(result["schema"] == "kn.image_capture_collection.v1" and result["status"] == "archived" and
                      result["capture_committed"] is True and result["closed"] is True and result["indexed"] is True and
                      result["capture_path"] == self.captures[number] and result["head_sha256"] == self.heads[number],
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
            for row in self.rows:
                path = folder / self.captures[row["case_image_collection_id"]]
                check(replay(reader, path, row) == row["case_image_replay_sha256"], "case_image_report_changed")
            return dict(case_pack_image_catalog_sha256=catalog["catalog_sha256"],
                        case_pack_image_artifacts_sha256=catalog["artifacts_sha256"])
