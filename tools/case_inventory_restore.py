"""Pinned restart of a private installation from a sealed case inventory archive."""
import os
from pathlib import Path
import re
import uuid

from case_image_journal import exact_names
from case_inventory_pack import MAX_CHUNK, PrefixWriter, read_file, take
from etl_reader_process import file_hash
from owned_module_benchmark import check, sha
from retained_corpus import CHUNK
from saved_etl_comparison import digest, local_path
from store_checkpoint import checked_record, present, publish, target_digest
from store_recovery import MAX_BYTES, MAX_JSON, compact, number
from windows_private_archive import (private_archive_stream, publish_archive, replay_directory, seal_archive,
                                     verified_protection, verify_pending_file)


STAGE = ".kncase-recovery-"
PLAN_SCHEMA = "kn.case_inventory_restore_plan.v1"


def protection(reader, folder, audit=False):
    policy = verified_protection(reader.query("privacy", folder, *(["/audit"] if audit else [])))
    check(not audit or policy["audit_complete"] is True, "case_restore_audit")
    return policy


class RestorePlan:
    def __init__(self, reader, files, stack, target, args, archive_policy, retention):
        self.reader, self.files, self.target = reader, files, target
        self.path = local_path(args.plan)
        self.archive_root = local_path(args.archive).parent
        check(self.path.suffix == ".kncaseplan" and not self.path.name.startswith("."), "case_plan_name")
        files.parents(stack, self.path.parent, set())
        check(not any(p.samefile(self.path.parent) for p in target.parents), "case_plan_overlaps_target")
        self.policy = protection(reader, self.path.parent)
        self.efs = not args.acl_only
        check(not self.efs or self.policy["efs_required"], "case_plan_requires_encryption")
        self.scope = dict(schema=PLAN_SCHEMA, case_pack_reader_sha256=args.debugger_sha256,
                          case_pack_sha256=args.archive_sha256, case_restore_efs=self.efs,
                          case_restore_archive_policy_sha256=archive_policy["policy_sha256"],
                          case_restore_record_policy_sha256=self.policy["policy_sha256"],
                          case_restore_path_sha256=target_digest(files, self.path),
                          case_restore_target_sha256=target_digest(files, target))
        if retention:
            schema = "kn.case_inventory_restore_plan.v3" if retention.pool else "kn.case_inventory_restore_plan.v2"
            self.scope.update(schema=schema, **retention.binding)
        if args.input_number is not None:
            self.scope["case_selected_input_number"] = args.input_number
        if args.command == "plan-restore":
            check(not present(target), "destination_exists")
            check(not present(self.path), "case_plan_exists")
            key = uuid.uuid4().hex
            self.stage = target.with_name(STAGE + key)
            result = reader.query("init-store", self.stage, *([] if self.efs else ["/acl-only"]))
            check(result["initialized"] is True, "case_stage_initialization")
            with files.hold(self.stage, directory=True):
                policy = self.check_stage(self.stage, verified_protection(result)["policy_sha256"])
                exact_names(self.stage, {"store.knprivacy"})
                data = self.document(key, policy["policy_sha256"])
                self.pin = sha(data)

                def write(stream):
                    if retention:
                        retention.confirm()
                    check(stream.write(data) == len(data), "case_plan_write")
                    self.confirm()
                    check(not present(target), "destination_exists")
                    return dict(archive_sha256=self.pin)

                publish_archive(self.path, files, self.policy, write, pending_prefix=".kncaseplan.pending-")
            stream = stack.enter_context(files.hold(self.path))
        else:
            self.pin = digest(args.plan_sha256)
            # No sharing for the entire retry, including the final rename.
            stream = stack.enter_context(private_archive_stream(files, self.path, self.policy))
        data, saved = checked_record(stream, files, self.policy, self.pin, 4096)
        key = saved["case_restore_stage_id"]
        self.stage_pin = digest(saved["case_restore_stage_policy_sha256"])
        check(type(key) is str and re.fullmatch("[0-9a-f]{32}", key) and
              data == self.document(key, self.stage_pin), "case_plan_mismatch")
        self.stage = target.with_name(STAGE + key)
        self.confirm()

    def document(self, key, pin):
        return compact(dict(**self.scope, case_restore_stage_id=key, case_restore_stage_policy_sha256=pin))

    def confirm(self):
        check(protection(self.reader, self.archive_root)["policy_sha256"] == self.scope["case_restore_archive_policy_sha256"],
              "private_policy_changed")
        check(protection(self.reader, self.path.parent)["policy_sha256"] == self.policy["policy_sha256"],
              "case_plan_policy_changed")
        self.reader.budget()

    def check_stage(self, folder, expected):
        policy = protection(self.reader, folder, audit=True)
        check(policy["policy_sha256"] == expected and policy["efs_required"] is self.efs, "case_stage_changed")
        raw = read_file(self.files, folder / "store.knprivacy", MAX_JSON, self.efs, installed=True)
        check(sha(raw) == expected, "case_stage_changed")
        return policy


def payloads(inventory, journals):
    # One physical destination per case name and capture. A shared image
    # reference is written only once even when selected many times.
    result = {"cases/" + p: (raw, size, offset) for p, (_, size, raw, offset) in inventory.copies.items()}
    for path, (key, length) in journals.files.items():
        if path.endswith((".kncapture", ".knblob", ".knsource")):
            offset, size = inventory.locations[key]
            check(size == length, "case_image_size_mismatch")
            result[path] = key, size, offset
    return result


def pending(name):
    return Path(name).with_name(sha(name.encode()) + ".kncasepart").as_posix()


class PayloadCopy:
    def __init__(self, plan, stream, inventory, journals, limit):
        self.plan, self.stream = plan, stream
        self.files, self.reader, self.root = plan.files, plan.reader, plan.stage
        self.items = payloads(inventory, journals)
        self.total = sum(size for _, size, _ in self.items.values())
        self.limit = MAX_BYTES if limit is None else limit
        self.reused = self.written = self.completed = self.reused_files = 0
        self.journal_files = set()

    def counters(self):
        return dict(case_restore_plan_sha256=self.plan.pin, case_restore_total_bytes=self.total,
                    case_restore_written_bytes=self.written, case_restore_reused_bytes=self.reused,
                    case_restore_completed_files=self.completed, case_restore_reused_files=self.reused_files)

    def inspect(self, journals, cases):
        # Examine only known directories, holding each before descending.
        # A plan never adopts stray files or an out-of-order completed suffix.
        parts = {pending(p) for p in self.items}
        directories = set(journals.children) - {""}
        if cases:
            directories.update(("cases", "inventory"))
        seen = set()
        derived = False

        def walk(prefix):
            nonlocal derived
            with os.scandir(self.root / prefix) as entries:
                for item in entries:
                    self.reader.budget()
                    path = prefix + item.name
                    if path in directories:
                        with self.files.hold(self.root / path, directory=True):
                            if path == "inventory":
                                derived = True
                            else:
                                walk(path + "/")
                    elif path in self.items or path in parts:
                        seen.add(path)
                    elif path in journals.files:
                        derived = True
                        key, size = journals.files[path]
                        data = read_file(self.files, self.root / path, size, self.plan.efs, installed=True)
                        check(sha(data) == key, "case_journal_changed")
                        self.journal_files.add(path)
                    else:
                        check(path == "store.knprivacy", "unexpected_case_entry")

        walk("")
        incomplete = False
        for name in self.items:
            partial, complete = pending(name) in seen, name in seen
            check(not (complete and partial) and not (incomplete and (complete or partial)), "case_copy_conflict")
            incomplete |= not complete
        check(not (incomplete and derived), "case_copy_conflict")
        return seen

    def measure(self, policy, seen):
        # A full but unsealed part still needs a rename. Never invoke the
        # writer, even when the prefix already covers the entire object.
        for name, (key, size, offset) in self.items.items():
            self.reader.budget()
            part = pending(name)
            if name not in seen and part not in seen:
                return False
            dest = self.root / name
            with self.files.hold(dest.parent, directory=True):
                if name in seen:
                    self.check_sealed(dest, policy, key, size)
                    self.reused += size
                    self.reused_files += 1
                    self.completed += 1
                    continue
                with self.files.hold(self.root / part) as source:
                    verify_pending_file(self.files, source, policy)
                    writer = PrefixWriter(source, True)
                    check(writer.existing <= size, "case_prefix_too_long")
                    self.compare(writer, offset, writer.existing)
                    writer.finish()
                    self.reused += writer.existing
                return False
        check(self.reused == self.total, "case_copy_accounting")
        return True

    def check_sealed(self, dest, policy, key, size):
        with self.files.hold(dest) as copied:
            verify_pending_file(self.files, copied, policy)
            check(os.fstat(copied.fileno()).st_size == size and file_hash(copied) == key, "case_copy_changed")

    def compare(self, writer, offset, left):
        self.stream.seek(offset)
        while left:
            self.reader.budget()
            count = min(left, CHUNK)
            writer.append(take(self.stream, count))
            left -= count

    def copy(self, policy):
        for name, (key, size, offset) in self.items.items():
            self.reader.budget()
            dest = self.root / name
            dest.parent.mkdir(exist_ok=True)
            with self.files.hold(dest.parent, directory=True):
                part = self.root / pending(name)
                done, started = present(dest), present(part)
                check(not (done and started), "case_copy_conflict")
                if not done:
                    if not started and self.written == self.limit:
                        return False
                    with private_archive_stream(self.files, part, policy, create=not started) as out:
                        if not self.extend(out, dest, key, size, offset):
                            return False
                self.check_sealed(dest, policy, key, size)
                if done:
                    self.reused += size
                    self.reused_files += 1
                self.completed += 1
        check(self.reused + self.written == self.total, "case_copy_accounting")
        return True

    def extend(self, out, destination, key, size, offset):
        writer = PrefixWriter(out, False)
        check(writer.existing <= size, "case_prefix_too_long")
        allowed = min(size - writer.existing, self.limit - self.written)
        self.compare(writer, offset, writer.existing + allowed)
        self.reused += writer.existing
        self.written += allowed
        actual = writer.finish()
        if allowed + writer.existing < size:
            out.flush()
            os.fsync(out.fileno())
            check(file_hash(out) == actual, "case_prefix_readback")
            return False
        check(actual == key, "case_object_changed")
        seal_archive(out, destination, key)
        return True

    def index(self, policy, *, inspect_only=False):
        # Generate canonical native chunks for this exact cases directory.
        # The native builder only sees a fresh scratch path. Compare a previous
        # attempt with the regenerated bytes and publish the manifest last.
        cases, index = self.root / "cases", self.root / "inventory"
        if inspect_only and not present(index):
            return None
        check(not present(index) or present(cases), "case_copy_conflict")
        if not inspect_only:
            cases.mkdir(exist_ok=True)
            index.mkdir(exist_ok=True)
        with self.files.hold(cases, directory=True), self.files.hold(index, directory=True), \
                replay_directory(self.plan.path.parent, prefix=STAGE) as scratch:
            exact_names(cases, {Path(p).name for p in self.items if p.startswith("cases/")})
            fresh = scratch / "inventory"
            built = self.reader.query("inventory", cases, fresh)
            count = sum(p.startswith("cases/") for p in self.items)
            check(built["status"] == "ok" and built["invalid_files"] == "0" and
                  number(built["entries"]) == count, "case_rebuild_failed")
            snapshot = digest(built["snapshot_digest"])
            with self.files.hold(fresh, directory=True):
                manifest = "manifest.knindex"
                chunks = sorted(p.name for p in fresh.iterdir() if re.fullmatch("[a-f0-9]{64}\\.knchunk", p.name))
                check(len(chunks) == (count + 127) // 128, "case_rebuild_failed")
                names = [*chunks, manifest]
                exact_names(fresh, names)
                present_names = {p.name for p in index.iterdir()}
                check(present_names <= set(names).union(map(pending, names)), "unexpected_case_entry")

                def canonical(name):
                    key, size = (snapshot, MAX_JSON) if name == manifest else (name.removesuffix(".knchunk"), MAX_CHUNK)
                    data = read_file(self.files, fresh / name, size, self.plan.policy["efs_required"], installed=True)
                    check(sha(data) == key, "case_rebuild_failed")
                    return data, size

                # Check the entire existing index before filling any holes.
                # A bad later chunk or manifest must leave earlier gaps intact.
                for name in names:
                    self.reader.budget()
                    part = pending(name)
                    if name in present_names:
                        check(part not in present_names, "case_copy_conflict")
                        data, size = canonical(name)
                        check(read_file(self.files, index / name, size, self.plan.efs, installed=True) == data,
                              "case_index_changed")
                    elif part in present_names:
                        data, _ = canonical(name)
                        with self.files.hold(index / part) as source:
                            verify_pending_file(self.files, source, policy)
                            prefix = PrefixWriter(source, True)
                            prefix.append(data[:prefix.existing])
                            prefix.finish()

                if inspect_only:
                    return snapshot if present_names == set(names) else None
                for name in names:
                    if name in present_names:
                        continue
                    self.reader.budget()
                    data, size = canonical(name)
                    dest, part = index / name, index / pending(name)
                    with private_archive_stream(self.files, part, policy, create=not present(part)) as out:
                        writer = PrefixWriter(out, False)
                        writer.append(data)
                        seal_archive(out, dest, writer.finish())
                    check(read_file(self.files, dest, size, self.plan.efs, installed=True) == data, "case_index_changed")
                exact_names(index, names)
            return snapshot


def planned_restore(reader, files, stack, stream, args, target, inventory, journals, archive_policy, verify):
    plan = RestorePlan(reader, files, stack, target, args, archive_policy, journals.retention)
    copy = PayloadCopy(plan, stream, inventory, journals, args.copy_bytes)
    package = inventory.report()

    def progress(state):
        row = dict(case_pack_state=state, case_pack_sha256=args.archive_sha256, status=package["status"], **copy.counters())
        for key in ("schema", "case_selected_input_number", "case_selected_input_sha256"):
            if key in package:
                row[key] = package[key]
        return row

    def inspection(phase, complete):
        return dict(case_restore_phase=phase, case_restore_total_files=len(copy.items),
                    case_restore_complete_journals=complete, case_restore_total_journals=len(journals.rows))

    if args.command == "plan-restore":
        check(not present(target) and present(plan.stage), "case_plan_changed")
        return progress("restore_planned")
    staged, published = present(plan.stage), present(target)
    check(staged != published, "ambiguous_case_restore" if staged else "case_restore_missing")
    if staged:
        if journals.retention and journals.retention.pool:
            journals.retention.pool.separate(plan.stage)
        with files.hold(plan.stage, directory=True):
            policy = plan.check_stage(plan.stage, plan.stage_pin)
            seen = copy.inspect(journals, bool(inventory.origins))
            if args.command == "inspect-restore":
                complete = sum(journals.complete(key, copy.journal_files) for key in journals.ledgers)
                phase = "payload"
                if copy.measure(policy, seen):
                    snapshot = copy.index(policy, inspect_only=True) if inventory.origins else None
                    if inventory.origins and snapshot is None:
                        phase = "inventory"
                    elif complete < len(journals.rows):
                        phase = "journals"
                    else:
                        checked = verify(reader, files, plan.stage, inventory, plan.efs, journals)
                        check(checked[:2] == (snapshot, plan.stage_pin), "case_stage_changed")
                        phase = "staged"
                plan.check_stage(plan.stage, plan.stage_pin)
                plan.confirm()
                check(not present(target), "destination_exists")
                return dict(**progress("restore_inspected"), **inspection(phase, complete))
            if not copy.copy(policy):
                plan.check_stage(plan.stage, plan.stage_pin)
                plan.confirm()
                check(not present(target), "destination_exists")
                return progress("restore_paused")
            snapshot = copy.index(policy) if inventory.origins else None
            journals.install(reader, files, stream, plan.stage, plan.policy["efs_required"],
                             workspace=plan.path.parent, checked=copy.journal_files)
            expected = verify(reader, files, plan.stage, inventory, plan.efs, journals)
            check(expected[:2] == (snapshot, plan.stage_pin), "case_stage_changed")
            plan.confirm()
            if journals.retention:
                journals.retention.confirm()
        publish(files, plan.stage, target, policy["root_identity"])

    # A retry after a lost reply can verify the same directory, but cannot
    # attribute the rename to an earlier invocation.
    with files.hold(target, directory=True):
        plan.check_stage(target, plan.stage_pin)
        verified = verify(reader, files, target, inventory, plan.efs, journals)
        check(not staged or verified == expected, "case_install_changed")
        check(not present(plan.stage), "ambiguous_case_restore")
        plan.confirm()
    if published:
        copy.reused = copy.total
        copy.reused_files = copy.completed = len(copy.items)
    details = inspection("published", len(journals.rows)) if args.command == "inspect-restore" else {}
    return dict(**package, case_pack_state="restored" if staged else "verified", case_pack_sha256=args.archive_sha256,
                case_pack_verified_snapshot_sha256=verified[0], case_pack_verified_policy_sha256=verified[1],
                **verified[2], **copy.counters(), **details)
