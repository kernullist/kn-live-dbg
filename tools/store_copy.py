"""Restart a bounded original-file copy in a verified Windows recovery stage."""
from contextlib import ExitStack
import hashlib
import os
from pathlib import Path

from etl_reader_process import file_hash
from owned_module_benchmark import check, sha
from retained_corpus import CHUNK
from saved_etl_comparison import digest
from store_checkpoint import COORDINATOR, checked_record, path_identity, present, validate_selection
from store_recovery import MAX_BYTES, MAX_JSON, MAX_PATHS, Restore, compact, decode, number
from windows_private_archive import (encrypted, held, private_archive_stream, seal_archive,
                                     verify_pending_file)


class CopyPlan:
    """An immutable sibling of the publication record. Hold exclusively while preparing."""

    def __init__(self, checkpoint, roots, policies, survey, efs, origins):
        self.checkpoint = checkpoint
        self.path = checkpoint.path.with_suffix(".knstoreplan")
        self.efs = efs
        self.sources = sha(compact([[path_identity(checkpoint.files, p), policy]
                                    for p, policy in zip(roots, policies)]))
        self.survey = sha(compact(survey))
        self.retention = sha(compact(origins)) if origins is not None else None

    def record(self, stage_id, stage_policy, replays):
        validate_selection(stage_id, replays)
        cp = self.checkpoint
        record = dict(schema="kn.evidence_store_copy_plan.v1", debugger_sha256=cp.program,
                      install_stage_id=stage_id, install_target_sha256=cp.target,
                      install_record_policy_sha256=cp.policy["policy_sha256"],
                      install_stage_policy_sha256=digest(stage_policy), prepared_replay_paths=replays,
                      copy_record_name_sha256=sha(cp.path.name.encode()), copy_efs_required=self.efs,
                      copy_sources_sha256=self.sources, copy_survey_sha256=self.survey)
        if self.retention is not None:
            record.update(schema="kn.evidence_store_copy_plan.v2", copy_retention_sha256=self.retention)
        if cp.allowance is not None:
            record.update(schema="kn.evidence_store_copy_plan.v3", **cp.allowance)
        if cp.irp_coverage:
            record.update(schema="kn.evidence_store_copy_plan.v4", prepared_irp_coverage=cp.irp_coverage)
        return record

    def open(self, expected, *, prepared=False):
        cp = self.checkpoint
        # A second preparer must not start writing while another is
        # checking prefixes or handing off the publication checkpoint.
        lease = cp.stack.enter_context(private_archive_stream(cp.files, self.path, cp.policy))
        data, raw = checked_record(lease, cp.files, cp.policy, expected)
        canonical = self.record(raw["install_stage_id"], raw["install_stage_policy_sha256"],
                                raw["prepared_replay_paths"])
        check(compact(canonical) == data, "copy_plan_mismatch")
        cp.recheck()
        if not prepared:
            check(not present(cp.path), "checkpoint_exists")
        return canonical

    def save(self, stage_id, policy, replays):
        record = self.record(stage_id, policy["policy_sha256"], replays)
        expected = self.checkpoint.write_record(self.path, record)
        check(self.open(expected) == record, "copy_plan_readback")
        return dict(status="copy_planned", copy_plan_sha256=expected, debugger_sha256=self.checkpoint.program)


class CopyPaused(Exception):
    """The requested new-byte budget was exhausted before preparation finished."""


def pending_name(name):
    # Include the suffix. Files such as .knreads and .knslice can share a stem.
    return name.with_name(sha(name.as_posix().encode()) + ".knstorepart")


class PlannedRestore(Restore):
    resume_indexes = True

    def __init__(self, reader, files, destination, protection, limit):
        super().__init__(reader, files, destination, protection)
        self.policy = protection
        self.limit = MAX_BYTES if limit is None else limit
        self.written = self.reused = self.completed = self.reused_files = 0

    def progress(self, expected):
        return dict(copy_plan_sha256=expected, copy_written_bytes=self.written, copy_reused_bytes=self.reused,
                    copy_completed_files=self.completed, copy_reused_files=self.reused_files)

    def extend(self, original, output, size, destination, member):
        # The stored length is only a candidate offset. Compare every
        # existing byte to this invocation's held original before appending.
        offset = os.fstat(output.fileno()).st_size
        check(offset <= size, "copy_prefix_too_long")
        checksum = hashlib.sha256()
        while original.tell() < offset:
            self.reader.budget()
            block = original.read(min(CHUNK, offset - original.tell()))
            check(block and output.read(len(block)) == block, "copy_prefix_mismatch")
            checksum.update(block)
        self.reused += offset
        output.seek(offset)
        while original.tell() < size:
            self.reader.budget()
            if self.written == self.limit:
                output.flush()
                os.fsync(output.fileno())
                check(file_hash(output) == checksum.hexdigest(), "copy_prefix_readback")
                raise CopyPaused()
            count = min(CHUNK, size - original.tell(), self.limit - self.written)
            block = original.read(count)
            check(len(block) == count and output.write(block) == count, "incomplete_copy")
            checksum.update(block)
            self.written += count
        actual = checksum.hexdigest()
        if member is not None:
            check(actual == member["sha256"], "source_hash_changed")
        seal_archive(output, destination, actual)
        return actual

    def copy(self, source, name, member=None):
        destination = self.root / name
        pending = self.root / pending_name(destination.relative_to(self.root))
        with held(self.files, source / name) as original, ExitStack() as stack:
            size = os.fstat(original.fileno()).st_size
            check(0 < size <= self.reader.remaining, "copy_budget")
            if member is not None:
                check(size == number(member["bytes"]), "source_size_changed")
            else:
                check(size <= MAX_JSON, "record_too_large")
            check(self.efs or not encrypted(self.files, original), "encryption_required")
            self.reader.remaining -= size
            directory = self.root
            for part in destination.relative_to(self.root).parts[:-1]:
                directory /= part
                directory.mkdir(exist_ok=True)
                stack.enter_context(self.files.hold(directory, directory=True))

            complete, partial = present(destination), present(pending)
            check(not (complete and partial), "copy_name_conflict")
            if complete:
                actual = file_hash(original)
                if member is not None:
                    check(actual == member["sha256"], "source_hash_changed")
                self.reused += size
                self.reused_files += 1
            else:
                if not partial and self.written == self.limit:
                    raise CopyPaused()
                with private_archive_stream(self.files, pending, self.policy, create=not partial) as output:
                    actual = self.extend(original, output, size, destination, member)
            with self.files.hold(destination) as copied:
                verify_pending_file(self.files, copied, self.policy)
                check(os.fstat(copied.fileno()).st_size == size, "copy_length_mismatch")
                if member is None:
                    data = copied.read(size + 1)
                    check(sha(data) == actual, "journal_copy_mismatch")
                    self.completed += 1
                    return actual, decode(data)
                check(file_hash(copied) == actual, "member_copy_mismatch")
                self.completed += 1


def index_entry(schema, payload):
    record = dict(schema=schema, payload_sha256=sha(compact(payload)), payload=payload)
    data = compact(record)
    return len(data), sha(data)


class PreparedRestore(Restore):
    """Check the original inputs against a complete tree without repair or publication."""

    def __init__(self, reader, files, destination, protection, rows):
        super().__init__(reader, files, destination, protection)
        self.rows = rows
        self.chunks = []

    def original(self, path, size, actual, stream, journal):
        check(self.rows[path.as_posix()] == (size, actual),
              "prepared_journal_changed" if journal else "installed_artifact_changed")

    def index(self, path, expected, issue):
        check(self.rows[path.as_posix()] == expected, issue)

    def copy(self, source, name, member=None):
        # Derive the session, segments and indexes from the pinned sources,
        # never from a digest supplied by the stage or checkpoint.
        self.reader.budget()
        with held(self.files, source / name) as original:
            size = os.fstat(original.fileno()).st_size
            check(0 < size <= self.reader.remaining, "copy_budget")
            check(self.efs or not encrypted(self.files, original), "encryption_required")
            self.reader.remaining -= size
            if member is not None:
                check(size == number(member["bytes"]) and file_hash(original) == member["sha256"],
                      "source_changed")
                self.original(Path(name), size, member["sha256"], original, False)
                return
            check(size <= MAX_JSON, "record_too_large")
            data = original.read(size + 1)
            check(len(data) == size, "prepared_journal_changed")
            actual = sha(data)
            self.original(name, size, actual, original, True)
        record = decode(data)
        if name.suffix == ".knjseg":
            payload = record["payload"]
            chunk = dict(collection_id=payload["collection_id"], sequence=payload["sequence"],
                         segment_sha256=actual, transaction=payload["transaction"])
            key = name.parent.parent / "indexes" / "chunks" / (actual + ".knjindex")
            self.index(key, index_entry("kn.evidence_journal_index_chunk.v1", chunk), "prepared_chunk_changed")
            self.chunks.append(actual)
        return actual, record

    def indexes(self, folder, entry):
        # /index could create missing files. Reproduce the native envelope,
        # including the segment order and the exact encoded counters, here.
        head = dict(collection_id=entry["id"], session_sha256=entry["session_sha256"],
                    head_sha256=entry["head_sha256"], committed_segments=entry["committed_segments"],
                    closed=entry["closed"], member_references=entry["member_references"],
                    unique_paths=entry["unique_paths"], logical_bytes=entry["logical_bytes"],
                    unique_content_bytes=entry["unique_content_bytes"], chunks=self.chunks)
        key = folder / "indexes" / "heads" / (entry["head_sha256"] + ".knjindex")
        self.index(key, index_entry("kn.evidence_journal_index.v1", head), "prepared_head_changed")
        self.chunks.clear()


class CopyInspection(PreparedRestore):
    """Compare a possibly sparse stage to every pinned source, without creating names."""

    def __init__(self, reader, files, destination, policy, tree):
        rows, self.directories = tree
        super().__init__(reader, files, destination, policy, rows)
        self.names, self.parents, self.parts = set(), set(), set()
        self.completed = self.total = self.reused = self.partial = 0
        self.entries = self.index_count = 0
        marker = self.expect(Path("store.knprivacy"))
        check(marker in rows and rows[marker][1] == policy["policy_sha256"], "installed_policy_changed")
        self.lock(Path(COORDINATOR))

    def expect(self, path):
        key = path.as_posix()
        check(key not in self.names, "duplicate_copy_entry")
        self.names.add(key)
        self.parents.update(p.as_posix() for p in path.parents if p != Path("."))
        check(len(self.names) + len(self.parents) <= MAX_PATHS, "snapshot_entry_limit")
        return key

    def lock(self, name):
        # Native recovery may not have created these yet.
        key = self.expect(name)
        check(key not in self.rows or self.rows[key][0] == 0, "invalid_copy_lock")

    def original(self, path, size, actual, stream, journal):
        key = self.expect(path)
        pending = pending_name(path).as_posix()
        self.total += 1
        if key in self.rows:
            check(pending not in self.rows, "copy_name_conflict")
            check(self.rows[key][0] == size, "copy_length_mismatch")
            check(self.rows[key][1] == actual, "journal_copy_mismatch" if journal else "member_copy_mismatch")
            self.completed += 1
            self.reused += size
        elif pending in self.rows:
            # Even a full-length prefix is unsealed. A gap elsewhere must
            # not hide a conflict here or turn this into a completed file.
            length, checksum = self.rows[pending]
            check(length <= size, "copy_prefix_too_long")
            stream.seek(0)
            prefix = hashlib.sha256()
            while stream.tell() < length:
                self.reader.budget()
                block = stream.read(min(CHUNK, length - stream.tell()))
                check(block, "copy_prefix_mismatch")
                prefix.update(block)
            check(prefix.hexdigest() == checksum, "copy_prefix_mismatch")
            self.partial += length
            self.parts.add(pending)

    def index(self, path, expected, issue):
        key = self.expect(path)
        self.index_count += 1
        if key in self.rows:
            super().index(path, expected, issue)
            self.entries += 1

    def indexes(self, folder, entry):
        self.lock(folder / "writer.knjlock")
        super().indexes(folder, entry)

    def measure(self, roots, journals, members):
        for name, (member, index) in members.items():
            self.copy(roots[index], name, member)
        for _, (entry, stores) in sorted(journals.items()):
            self.collection(roots[stores[0]], entry, members, stores)
        check(self.rows.keys() <= self.names | self.parts and self.directories <= self.parents,
              "unexpected_copy_layout")
        if self.completed != self.total:
            phase = "originals"
        elif self.entries != self.index_count:
            phase = "indexes"
        else:
            phase = "verification"
        return dict(copy_phase=phase, copy_written_bytes=0, copy_total_files=self.total,
                    copy_total_bytes=MAX_BYTES - self.reader.remaining, copy_completed_files=self.completed,
                    copy_reused_files=self.completed, copy_reused_bytes=self.reused + self.partial,
                    copy_partial_files=len(self.parts), copy_partial_bytes=self.partial,
                    copy_index_entries=self.entries, copy_total_index_entries=self.index_count)
