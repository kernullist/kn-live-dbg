"""Pack or combine stopped case inventories, restore a private copy or verify it without the originals."""
import argparse
from contextlib import ExitStack
import os
import re
import stat
import subprocess
import sys
import uuid

import case_archive_group as group
from case_budget_pool import CaseBudgetPool
from case_image_inputs import MAX_IMAGES, ImageSources, members
from case_image_journal import ImageJournals, exact_names
from case_inventory_pack import (BOM, MAX_PACKAGE, Capture, Inventory, PrefixWriter, descriptor, entries, magic_for,
                                 read_file, take)
from case_inventory_restore import planned_restore
from case_retention import CaseRetention
from etl_reader_process import WindowsFiles, file_hash
from owned_module_benchmark import check, encoded, sha
from saved_etl_comparison import digest, local_path, write_result
from store_checkpoint import present, publish
from store_recovery import MAX_BYTES, MAX_JSON, MAX_PATHS, Reader, compact, decode, disjoint, number
from windows_private_archive import (held, native_result, private_archive_stream, seal_archive, verified_protection,
                                     verify_pending_file)


def closure(reader, cases, index, expected):
    result = native_result(reader.program, "evidence", cases, "/inventory", index, "/closure", timeout=reader.budget())
    reader.budget()
    report = decode(result.stdout)
    check((result.returncode, report["status"]) in ((0, "ok"), (1, "partial_inventory")) and
          report["schema"] == "kn.evidence_inventory_closure.v1" and report["scope"] == "all_snapshot_members" and
          report["collector_authenticated"] is False and report["snapshot_sha256"] == expected, "snapshot_unavailable")
    assessment = report["assessment"]
    check(assessment["invalid_at_build"] == assessment["changed_or_missing"] == "0" and
          assessment["publication_closure_known"] is (result.returncode == 0) and
          number(report["snapshot_entries"], MAX_PATHS) == number(report["inspected_files"], MAX_PATHS),
          "incomplete_snapshot")
    return assessment, number(report["read_bytes"])


def protected(reader, path, encrypted):
    if not present(path / "store.knprivacy"):
        return None
    policy = verified_protection(reader.query("privacy", path))
    check(encrypted or not policy["efs_required"], "encryption_required")
    return policy["policy_sha256"]


def seal(reader, files, stack, args, archive, policy):
    check(len(args.snapshot) <= 4 and (args.snapshot or args.recipe or args.acquisition), "case_source_count")
    check(len(args.recipe) + len(args.acquisition) <= MAX_IMAGES, "case_image_count")
    inputs = [(local_path(folder), local_path(index), digest(pin)) for folder, index, pin in args.snapshot]
    roots = [folder for pair in inputs for folder in pair[:2]]
    directories = set()
    for folder in roots:
        files.parents(stack, folder, directories)
    # Two different snapshots of the same stopped source are allowed.
    for folder in roots:
        disjoint([archive.parent, folder])
    for _, index, _ in inputs:
        stack.enter_context(files.hold(index / "manifest.knindex"))
    efs = policy["efs_required"]

    def header():
        sources = [dict(case_source_snapshot_sha256=pin, case_source_policy_sha256=protected(reader, cases, efs),
                        case_inventory_policy_sha256=protected(reader, index, efs)) for cases, index, pin in inputs]
        return descriptor(args.debugger_sha256, efs, sources, images.records or None)

    def observations():
        return [closure(reader, *triple) for triple in inputs]

    def image_policy(root):
        disjoint([archive.parent, root])
        return protected(reader, root, efs)

    images = ImageSources(reader, files, stack, args.recipe, args.acquisition, efs, image_policy)
    initial = header()
    before = observations()
    image_bytes = sum(size for row in images.records for _, size in members(row))
    check(sum(size for _, size in before) + image_bytes <= MAX_BYTES, "case_byte_limit")

    def capture(writer):
        writer.append(magic_for(initial))
        writer.frame(compact(initial))
        captured = Inventory(reader, Capture(files, inputs, writer, efs, images), initial)
        return captured

    def confirm(restored):
        check(before == [(entry["case_source_closure"], entry["case_source_bytes"]) for entry in restored.origins],
              "case_readback_changed")
        images.confirm()
        check(observations() == before and header() == initial, "case_source_changed")

    return publish_package(reader, files, args, archive, policy, capture, confirm)


def combine_packages(reader, files, stack, args, archive, policy):
    check(2 <= len(args.input) <= 4, "case_input_count")
    seen, parents, leases = set(), set(), []

    def observe(path, stream, pin):
        reader.budget()
        protection = verified_protection(reader.query("privacy", path.parent))
        verify_pending_file(files, stream, protection)
        size = os.fstat(stream.fileno()).st_size
        check(0 < size <= MAX_PACKAGE and file_hash(stream) == pin, "case_archive_pin_mismatch")
        return dict(case_input_sha256=pin, case_input_file_bytes=size,
                    case_input_policy_sha256=protection["policy_sha256"], case_input_efs=protection["efs_required"])

    for name, expected in args.input:
        path = local_path(name)
        check(path.suffix == ".kncasepack", "case_archive_extension")
        files.parents(stack, path.parent, parents)
        stream = stack.enter_context(files.hold(path))
        identity = files.file_key(stream)
        check(any(identity[1]) and identity not in seen and
              not (present(archive) and archive.samefile(path)), "case_input_repeated")
        seen.add(identity)
        leases.append((path, stream, digest(expected)))

    def header():
        return group.descriptor(args.debugger_sha256, policy["efs_required"], [observe(*lease) for lease in leases])

    initial = header()

    def capture(writer):
        streams = []
        for _, stream, _ in leases:
            stream.seek(0)
            streams.append(stream)
        return group.combine(reader, initial, streams, writer=writer)

    def confirm(restored):
        check(header() == initial, "case_input_changed")

    return publish_package(reader, files, args, archive, policy, capture, confirm)


def publish_package(reader, files, args, archive, policy, capture, confirm_sources):
    efs = policy["efs_required"]
    pending = archive.with_suffix(".kncasepart")
    sealed, partial = present(archive), present(pending)
    check(not (sealed and partial) and (args.resume or not (sealed or partial)), "case_archive_conflict")
    context = (files.hold(archive) if sealed else
               private_archive_stream(files, pending, policy, create=not partial))
    with context as stream:
        verify_pending_file(files, stream, policy)
        writer = PrefixWriter(stream, sealed)
        captured = capture(writer)
        ImageJournals(captured)  # The complete derived tree must fit the private audit before sealing.
        checksum = writer.finish()
        if not sealed:
            stream.flush()
            os.fsync(stream.fileno())
        restored = group.open_package(reader, stream, args.debugger_sha256, efs)
        check(restored.report() == captured.report() and restored.copies == captured.copies and
              restored.locations == captured.locations, "case_readback_changed")
        if args.command == "combine":
            ImageJournals(restored).check_replays(reader, files, stream, archive.parent, efs)

        def confirm():
            confirm_sources(restored)
            same_policy(reader, archive.parent, policy)
            verify_pending_file(files, stream, policy)
            reader.budget()

        if sealed:
            confirm()
        else:
            seal_archive(stream, archive, checksum, before_rename=confirm)
    with files.hold(archive) as stream:
        verify_pending_file(files, stream, policy)
        check(file_hash(stream) == checksum and not present(pending), "case_publication_changed")
    return dict(**restored.report(), case_pack_state="packed", case_pack_sha256=checksum,
                case_pack_reused_bytes=writer.existing)


def same_policy(reader, path, expected):
    policy = verified_protection(reader.query("privacy", path))
    check(policy["policy_sha256"] == expected["policy_sha256"], "private_policy_changed")


def verify_root(reader, files, folder, inventory, encrypted, journals):
    with files.hold(folder, directory=True):
        policy = verified_protection(reader.query("privacy", folder, "/audit"))
        efs = policy["efs_required"]
        check(efs or not encrypted, "encryption_required")
        count = len(inventory.copies)
        expected = 1 + journals.count
        names = {"store.knprivacy", *journals.children.get("", ())}
        if inventory.origins:
            expected += 3 + count + (count + 127) // 128
            names.update(("cases", "inventory"))
        check(policy["audit_complete"] is True and number(policy["checked_entries"]) == expected,
              "unexpected_case_layout")
        exact_names(folder, names)
        policy_bytes = read_file(files, folder / "store.knprivacy", MAX_JSON, efs, installed=True)
        check(sha(policy_bytes) == policy["policy_sha256"], "private_policy_changed")
        snapshot = verify_cases(reader, files, folder, inventory, efs) if inventory.origins else None
        images = journals.verify(reader, files, folder, efs)
        same_policy(reader, folder, policy)
        return snapshot, policy["policy_sha256"], images


def verify_cases(reader, files, folder, inventory, efs):
    cases, index = folder / "cases", folder / "inventory"
    with files.hold(cases, directory=True), files.hold(index, directory=True):
        exact_names(cases, inventory.copies)

        def read(path, limit):
            return read_file(files, path, limit, efs, installed=True)

        manifest = read(index / "manifest.knindex", MAX_JSON)
        snapshot = sha(manifest)
        metadata = set()

        def fetch(name, limit):
            metadata.add(name)
            data = manifest if name == "manifest.knindex" else read(index / name, limit)
            # A legacy input may have a BOM. The pinned builder emits none.
            check(not data.startswith(BOM), "generated_index_changed")
            return data

        expected = dict(inventory.copies)
        for name, key, size in entries(fetch, snapshot):
            reader.budget()
            logical, length, raw, _ = expected.pop(name)
            check((key, size) == (logical, length) and sha(read(cases / name, size)) == raw, "restored_case_changed")
        check(not expected, "missing_restored_case")
        exact_names(index, metadata)
        check(closure(reader, cases, index, snapshot) == (inventory.merged.assessment(), inventory.merged.bytes),
              "merged_closure_changed")
        return snapshot


def install(reader, files, stream, folder, inventory, acl_only, journals):
    check(not present(folder), "destination_exists")
    stage = folder.with_name(".kncase-recovery-" + uuid.uuid4().hex)
    flags = ["/acl-only"] if acl_only else []
    policy = verified_protection(reader.query("init-store", stage, *flags))
    check(policy["efs_required"] is not acl_only, "unexpected_restore_policy")
    cases, index = stage / "cases", stage / "inventory"
    with files.hold(stage, directory=True):
        same_policy(reader, stage, policy)
        snapshot = None
        if inventory.origins:
            cases.mkdir()
            with files.hold(cases, directory=True):
                for name, (_, length, raw, offset) in inventory.copies.items():
                    reader.budget()
                    stream.seek(offset)
                    data = take(stream, length)
                    check(sha(data) == raw, "case_object_changed")
                    with (cases / name).open("xb") as target:
                        check(target.write(data) == length, "restore_write_failed")
                built = reader.query("inventory", cases, index)
                check(built["status"] == "ok" and built["invalid_files"] == "0" and
                      number(built["entries"]) == len(inventory.copies), "case_rebuild_failed")
            snapshot = digest(built["snapshot_digest"])
        journals.install(reader, files, stream, stage, not acl_only)
        expected = verify_root(reader, files, stage, inventory, not acl_only, journals)
        check(expected[:2] == (snapshot, policy["policy_sha256"]), "case_stage_changed")
        if journals.retention:
            journals.retention.confirm()
    publish(files, stage, folder, policy["root_identity"])
    return expected


def recover(reader, files, stack, stream, args, archive, policy, inventory, journals):
    if args.command == "assess-retention":
        return dict(**inventory.report(), case_pack_state="retention_assessed", case_pack_sha256=args.archive_sha256)
    efs = policy["efs_required"]
    folder = local_path(args.to)
    check(folder.name and not folder.name.lower().startswith(".kncase-recovery-"), "invalid_destination")
    files.parents(stack, folder.parent, set())
    expected = None
    if args.command in ("restore", "plan-restore", "inspect-restore"):
        check(not (efs and args.acl_only), "encryption_required")
        for parent in (folder.parent, *folder.parent.parents):
            check(not os.path.samestat(parent.stat(), archive.parent.stat()), "overlapping_roots")
    if args.plan is not None:
        return planned_restore(reader, files, stack, stream, args, folder, inventory, journals, policy, verify_root)
    if args.command == "restore":
        expected = install(reader, files, stream, folder, inventory, args.acl_only, journals)
    stack.enter_context(files.hold(folder, directory=True))
    disjoint([archive.parent, folder])
    verified = verify_root(reader, files, folder, inventory, efs, journals)
    check(expected is None or verified == expected, "case_install_changed")
    return dict(**inventory.report(), case_pack_state="restored" if expected else "verified",
                case_pack_sha256=args.archive_sha256, case_pack_verified_snapshot_sha256=verified[0],
                case_pack_verified_policy_sha256=verified[1], **verified[2])


def run(args):
    check(os.name == "nt", "windows_required")
    program, archive = local_path(args.debugger), local_path(args.archive)
    check(archive.suffix == ".kncasepack", "case_archive_extension")
    files = WindowsFiles()
    reader = Reader(program, files if args.retention else None)
    with ExitStack() as stack:
        binary = stack.enter_context(held(files, program))
        check(file_hash(binary) == digest(args.debugger_sha256), "debugger_pin_mismatch")
        files.parents(stack, archive.parent, set())
        policy = verified_protection(reader.query("privacy", archive.parent))
        if args.command == "pack":
            report = seal(reader, files, stack, args, archive, policy)
        elif args.command == "combine":
            report = combine_packages(reader, files, stack, args, archive, policy)
        else:
            stream = stack.enter_context(files.hold(archive))
            verify_pending_file(files, stream, policy)
            check(0 < os.fstat(stream.fileno()).st_size <= MAX_PACKAGE and
                  file_hash(stream) == digest(args.archive_sha256), "case_archive_pin_mismatch")
            efs = policy["efs_required"]
            inventory = group.open_package(reader, stream, args.debugger_sha256, efs, args.input_number)
            journals = ImageJournals(inventory)
            if args.retention:
                pool = CaseBudgetPool(reader, files, stack, args, archive) if args.budget_store else None
                journals.retention = CaseRetention(reader, stream, inventory, journals, args.max_routine_bytes, pool)
            report = recover(reader, files, stack, stream, args, archive, policy, inventory, journals)
            if journals.retention:
                journals.retention.confirm()
                report.update(case_retention=journals.retention.summary, **journals.retention.binding,
                              case_retention_verified=report["case_pack_state"] in ("restored", "verified"))
            verify_pending_file(files, stream, policy)
        same_policy(reader, archive.parent, policy)
        reader.budget()
        return report


def main(argv=None):
    if sys.stdout is None or any(stat.S_ISREG(os.fstat(s.fileno()).st_mode)
                                 for s in (sys.stdout, sys.stderr) if s is not None):
        return 2
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--debugger", required=True, help="installed offline KnLiveDbg executable")
    parser.add_argument("--debugger-sha256", required=True, help="independent SHA-256 of this reader")
    parser.add_argument("--archive", required=True, help="file ending in .kncasepack under a private store")
    parser.set_defaults(retention=False, max_routine_bytes=None, budget_store=[])
    commands = parser.add_subparsers(dest="command", required=True)
    pack = commands.add_parser("pack", allow_abbrev=False, help="capture pinned snapshots, recipes and acquisition reports")
    pack.add_argument("--snapshot", action="append", default=[], nargs=3, metavar=("CASES", "INDEX", "SHA256"),
                      help="up to four completed v1 inventories")
    pack.add_argument("--recipe", action="append", default=[], nargs=2, metavar=("DIRECTORY", "SHA256"),
                      help="up to 64 direct image directories and the physical hash of each recipe.knverify")
    pack.add_argument("--acquisition", action="append", default=[], nargs="+", metavar="INPUT",
                      help="REPORT SHA256 plus CASE CLAIM_SHA256 for a recorded or interrupted image. "
                           "CASE is a directory or managed .kncapture. Up to 64 recipes and reports combined")
    pack.add_argument("--resume", action="store_true", help="compare the entire prefix or check a completed pack")
    combine = commands.add_parser("combine", allow_abbrev=False, help="compact two to four pinned v1, v2 or v4 packages")
    combine.add_argument("--input", required=True, action="append", nargs=2, metavar=("PACKAGE", "SHA256"),
                         help="one sealed input in the desired order, repeat for each file")
    combine.add_argument("--resume", action="store_true", help="compare the entire prefix or check a completed combination")
    for name, help_text in (("assess-retention", "estimate the restored file budget without creating a destination"),
                            ("restore", "restore once or continue an independently pinned plan"),
                            ("inspect-restore", "check a pinned restore without extending or publishing it"),
                            ("verify", "check a published directory against the package"),
                            ("plan-restore", "bind a fresh private staging directory before copying any payload")):
        command = commands.add_parser(name, allow_abbrev=False, help=help_text)
        command.add_argument("--archive-sha256", required=True, help="previously retained pack digest")
        command.add_argument("--input-number", type=int, help="recover just this one-based input of a combined package")
        command.add_argument("--budget-store", action="append", default=[], metavar="ROOT",
                             help="include one stopped store in the routine allowance, up to three in order")
        if name == "assess-retention":
            command.set_defaults(retention=True)
            continue
        command.add_argument("--to", required=True, help="private recovery root, new for restore")
        command.add_argument("--retention", action="store_true", help="compare predicted and installed retention classes")
        command.add_argument("--max-routine-bytes", type=int, help="reject a larger routine allocation, implies --retention")
        command.set_defaults(copy_bytes=None, plan=None)
        if name != "verify":
            command.add_argument("--acl-only", action="store_true", help="omit EFS for an ACL-only pack")
            command.add_argument("--plan", required=name in ("plan-restore", "inspect-restore"),
                                 help="private .kncaseplan file, new for plan-restore")
        if name in ("restore", "inspect-restore"):
            command.add_argument("--plan-sha256", required=name == "inspect-restore",
                                 help="independently retained plan digest, required with --plan")
        if name == "restore":
            command.add_argument("--copy-bytes", type=int, help="limit newly written payload bytes on a planned retry")
    args = parser.parse_args(argv)
    if len(args.budget_store) > 3:
        parser.error("--budget-store accepts at most three stopped stores")
    if args.max_routine_bytes is not None:
        maximum = MAX_BYTES * (1 + len(args.budget_store))
        if not 0 <= args.max_routine_bytes <= maximum:
            parser.error(f"--max-routine-bytes requires a limit from 0 through {maximum}")
    if args.max_routine_bytes is not None or args.budget_store:
        args.retention = True
    if args.command == "pack":
        if not (args.snapshot or args.recipe or args.acquisition):
            parser.error("pack requires --snapshot, --recipe or --acquisition")
        if any(len(row) not in (2, 4) for row in args.acquisition):
            parser.error("--acquisition needs REPORT SHA256 [CASE CLAIM_SHA256]")
    if args.command == "restore":
        if (args.plan is None) != (args.plan_sha256 is None):
            parser.error("restore needs both --plan and --plan-sha256 for a planned copy")
        if args.copy_bytes is not None and (args.plan is None or not 1 <= args.copy_bytes <= MAX_BYTES):
            parser.error("--copy-bytes requires a plan and a limit from 1 through 8589934592")
    report = dict(schema="kn.case_inventory_transfer.v1", status="unavailable", deletion_authorized=False,
                  collector_authenticated=False, power_loss_durability_established=False, execution_observed=False)
    try:
        report.update(run(args))
    except (OSError, subprocess.TimeoutExpired):
        report["issue"] = "case_io_unavailable"
    except (KeyError, IndexError, TypeError, AttributeError, RecursionError, OverflowError):
        report["issue"] = "invalid_case_record"
    except ValueError as exc:
        report["issue"] = str(exc) if re.fullmatch(r"[a-z_]+", str(exc)) else "invalid_case_input"
    return write_result(encoded(report)) or int(report["status"] != "ok")


if __name__ == "__main__":
    sys.exit(main())
