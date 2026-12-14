"""Bind a stopped private store, its publication target and replay order to a held checkpoint."""
from contextlib import contextmanager
import ctypes as c
import os
from pathlib import Path
import re
import time

from owned_module_benchmark import check, sha
from saved_etl_comparison import digest, local_path
from store_recovery import REPLAYS, compact, decode, relative
from store_retention import checked_sources
from windows_private_archive import RenameInfo, publish_archive, set_file_info, verified_protection, verify_pending_file


MAX_CHECKPOINT = 128 << 10
MAX_RETENTION_CHECKPOINT = 2 << 20  # Up to four histories of 1,024 closed collections.
STAGE_PREFIX = ".knstore-recovery-"


COORDINATOR = "store.knstorelock"


@contextmanager
def coordinator(files, root, *, exclusive=False, busy="store_busy"):
    # Pin the existing name without requesting data access during the
    # native read. Native inventory takes an exclusive OPEN_ALWAYS lease.
    # We must never let it recreate a disappeared coordinator.
    access, share = (0x80000000, 0) if exclusive else (0x80, 3)
    handle = files.create(str(root / COORDINATOR), access, share, None, 3, 0x00300000, None)
    if handle == c.c_void_p(-1).value:
        error = c.get_last_error()
        check(error != 32, busy)
        check(error not in (2, 3), "missing_store_coordinator")
        raise c.WinError(error)
    try:
        info = (c.c_uint32 * 2)()
        check(files.info(handle, 9, info, c.sizeof(info)) and
              not info[0] & (0x10 | 0x400 | 0x1000 | 0x40000 | 0x400000), "invalid_store_coordinator")
        identity = (c.c_ubyte * 24)()
        check(files.info(handle, 18, identity, c.sizeof(identity)) and any(identity[8:]), "invalid_store_coordinator")
        yield bytes(identity)
    finally:
        files.close(handle)


def present(path):
    # Treat an inaccessible or ambiguous object as an error, never as a free name.
    try:
        path.lstat()
        return True
    except FileNotFoundError:
        return False


def directory_identity(files, handle):
    # Match the native private-root identity, including the creation time
    # in case the filesystem recycles a previously used directory ID.
    basic, file_id = (c.c_longlong * 5)(), (c.c_ubyte * 24)()
    if not (files.info(handle, 0, basic, c.sizeof(basic)) and files.info(handle, 18, file_id, c.sizeof(file_id))):
        raise c.WinError(c.get_last_error())
    check(basic[4] & 0x10 and not basic[4] & (0x400 | 0x1000 | 0x40000 | 0x400000), "invalid_directory")
    volume = int.from_bytes(bytes(file_id[:8]), "little")
    check(basic[0] and any(file_id[8:]), "missing_directory_identity")
    return f"{volume}:{bytes(file_id[8:]).hex()}:{basic[0]}"


def publish(files, stage, destination, identity):
    # Reacquire DELETE only after the readers have closed. Bind that very
    # handle to the volume, file ID and birth time from native init-store.
    check(stage.parent == destination.parent, "different_publication_parent")
    handle = files.create(str(stage), 0x10080, 3, None, 3, 0x02300000, None)
    if handle == c.c_void_p(-1).value:
        raise c.WinError(c.get_last_error())
    try:
        check(directory_identity(files, handle) == identity, "stage_identity_changed")
        name = str(destination).encode("utf-16-le")
        buffer = c.create_string_buffer(RenameInfo.name.offset + len(name) + 2)
        info = RenameInfo.from_buffer(buffer)
        info.length = len(name)
        c.memmove(c.addressof(buffer) + RenameInfo.name.offset, name, len(name))
        # FileRenameInfo on a zeroed buffer leaves ReplaceIfExists false.
        # An open descendant can temporarily block the rename even with
        # DELETE access on this directory. Follow native init-store's
        # bounded retry, keeping the same handle and never replacing a name.
        deadline = time.monotonic() + 2
        while True:
            try:
                set_file_info(handle, 3, buffer)
                break
            except OSError as exc:
                if exc.winerror not in (5, 32) or time.monotonic() >= deadline or present(destination):
                    raise
                time.sleep(0.025)
                check(directory_identity(files, handle) == identity, "stage_identity_changed")
    finally:
        files.close(handle)


def path_identity(files, directory):
    # The caller holds the entire existing parent chain through publication.
    handle = files.create(str(directory), 0x80, 3, None, 3, 0x02300000, None)
    if handle == c.c_void_p(-1).value:
        raise c.WinError(c.get_last_error())
    try:
        return directory_identity(files, handle)
    finally:
        files.close(handle)


def target_digest(files, destination):
    return sha(compact([path_identity(files, destination.parent), str(destination)]))


def checked_record(source, files, policy, expected, limit=MAX_CHECKPOINT):
    verify_pending_file(files, source, policy)
    check(0 < os.fstat(source.fileno()).st_size <= limit, "checkpoint_size")
    source.seek(0)
    data = source.read(limit + 1)
    check(sha(data) == digest(expected), "checkpoint_digest_mismatch")
    return data, decode(data)


def validate_selection(stage_id, replays):
    check(type(stage_id) is str and re.fullmatch("[0-9a-f]{32}", stage_id), "checkpoint_stage_id")
    check(type(replays) is list and len(replays) <= 128 and
          all(Path(relative(item)).suffix in REPLAYS for item in replays) and
          len(replays) == len(set(replays)), "checkpoint_replays")


class Checkpoint:
    def __init__(self, reader, files, stack, destination, args, *, prepared=False):
        path = local_path(args.checkpoint)
        check(path.suffix == ".knstorecheckpoint" and not path.name.startswith("."), "checkpoint_name")
        files.parents(stack, path.parent, set())
        check(not any(p.samefile(path.parent) for p in destination.parents), "checkpoint_overlaps_target")
        self.path, self.reader, self.files, self.stack = path, reader, files, stack
        self.target = target_digest(files, destination)
        self.program = args.debugger_sha256
        self.retention = args.retention
        self.irp_coverage = getattr(args, "irp_coverage", None)
        budget = getattr(args, "budget", None)
        self.allowance = budget.binding if budget else None
        self.limit = MAX_RETENTION_CHECKPOINT if self.retention else MAX_CHECKPOINT
        self.policy = verified_protection(reader.query("privacy", path.parent))
        if args.resume_to is None:
            if prepared:
                check(present(path), "checkpoint_missing")
                self.lease = stack.enter_context(files.hold(path))
                verify_pending_file(files, self.lease, self.policy)
            else:
                check(not present(path), "checkpoint_exists")
            check(args.acl_only or self.policy["efs_required"], "checkpoint_requires_encryption")
            check(not any(p != Path(p.anchor) and path.parent.samefile(p) for p in reader.program.parents),
                  "output_parent_holds_debugger")

    def record(self, stage_id, stage_policy, snapshot, replays, origins):
        validate_selection(stage_id, replays)
        check(self.retention == (origins is not None), "checkpoint_retention_mode")
        record = dict(schema="kn.evidence_store_checkpoint.v1", debugger_sha256=self.program,
                      install_stage_id=stage_id, install_target_sha256=self.target,
                      install_stage_policy_sha256=digest(stage_policy),
                      install_record_policy_sha256=self.policy["policy_sha256"],
                      prepared_snapshot_sha256=digest(snapshot), prepared_replay_paths=replays)
        if self.retention:
            record.update(schema="kn.evidence_store_checkpoint.v2", source_retention=checked_sources(origins))
        if self.allowance is not None:
            record.update(schema="kn.evidence_store_checkpoint.v3", **self.allowance)
        if self.irp_coverage:
            record.update(schema="kn.evidence_store_checkpoint.v4", prepared_irp_coverage=self.irp_coverage)
        return record

    def read(self, expected):
        # No path, replay selection or status from the file is used before
        # its bytes match the operator's independently retained digest.
        expected = digest(expected)
        source = self.stack.enter_context(self.files.hold(self.path))
        data, raw = checked_record(source, self.files, self.policy, expected, self.limit)
        record = self.record(raw["install_stage_id"], raw["install_stage_policy_sha256"],
                             raw["prepared_snapshot_sha256"], raw["prepared_replay_paths"], raw.get("source_retention"))
        check(compact(record) == data, "checkpoint_binding_mismatch")
        self.recheck()
        return record

    def recheck(self):
        current = verified_protection(self.reader.query("privacy", self.path.parent))
        check(current["policy_sha256"] == self.policy["policy_sha256"], "checkpoint_policy_changed")

    def write_record(self, path, record):
        data = compact(record)
        check(len(data) <= (self.limit if path == self.path else MAX_CHECKPOINT), "checkpoint_size")
        expected = sha(data)

        def write(stream):
            check(stream.write(data) == len(data), "checkpoint_write")
            self.recheck()
            return dict(archive_sha256=expected)

        publish_archive(path, self.files, self.policy, write, pending_prefix=path.suffix + ".pending-")
        return expected

    def save(self, stage_id, policy, snapshot, replays, origins):
        record = self.record(stage_id, policy["policy_sha256"], snapshot["installed_snapshot_sha256"], replays, origins)
        expected = self.write_record(self.path, record)
        check(self.read(expected) == record, "checkpoint_readback")
        return expected

    def confirm(self, stage_id, policy, snapshot, replays, origins):
        # Do not take a path, stage identity or replay selection from an
        # unacknowledged record. The independently verified plan supplies them.
        record = self.record(stage_id, policy["policy_sha256"], snapshot["installed_snapshot_sha256"], replays, origins)
        expected = compact(record)
        checksum = sha(expected)
        data, _ = checked_record(self.lease, self.files, self.policy, checksum, self.limit)
        check(data == expected, "checkpoint_binding_mismatch")
        self.recheck()
        return checksum
