"""Install a new private Windows evidence store or check it without the source stores."""
import argparse
from copy import copy
from contextlib import ExitStack
import os
from pathlib import Path
import stat
import sys
import uuid

import store_irp_replay as irp
from etl_reader_process import file_hash
from owned_module_benchmark import check, sha
from saved_etl_comparison import digest, local_path
from store_budget import budget_cli
from store_checkpoint import Checkpoint, STAGE_PREFIX, coordinator, present, publish
from store_copy import CopyInspection, CopyPaused, CopyPlan, PlannedRestore, PreparedRestore
from store_recovery import (MAX_BYTES, MAX_COLLECTIONS, MAX_PATHS, MAX_SEGMENTS, REPLAYS, Restore, check_sources,
                            compact, disjoint, number, open_reader, plan, recheck_sources, reconstruct, sources)
from store_retention import check_closures, check_history
from windows_private_archive import encrypted, verified_protection, verify_pending_file, verify_single_stream


def physical(reader, files, root, policy, *, planned=False):
    # Check every local name, including the derived index. The privacy
    # audit independently bounds the walk and verifies inherited ACLs.
    rows, directories = {}, set()
    remaining = 2 * MAX_BYTES

    def walk(parent, depth):
        nonlocal remaining
        check(depth <= 4, "unexpected_directory")
        with os.scandir(parent) as entries:
            for entry in entries:
                reader.budget()
                check(len(rows) + len(directories) < MAX_PATHS, "snapshot_entry_limit")
                path = parent / entry.name
                name = path.relative_to(root).as_posix()
                check(name not in rows and name not in directories, "snapshot_changed")
                if entry.is_dir(follow_symlinks=False):
                    directories.add(name)
                    with files.hold(path, directory=True, share_directory_writes=False):
                        walk(path, depth + 1)
                else:
                    with files.hold(path) as stream:
                        meta = os.fstat(stream.fileno())
                        if planned:
                            if path.suffix in (".knprivacy", ".knstorelock", ".knjlock", ".knjindex"):
                                verify_single_stream(files, stream, meta.st_size)
                            else:
                                verify_pending_file(files, stream, policy)
                        check(stat.S_ISREG(meta.st_mode) and meta.st_nlink == 1 and meta.st_size <= remaining and
                              encrypted(files, stream) == policy["efs_required"], "invalid_install_file")
                        remaining -= meta.st_size
                        rows[name] = (meta.st_size, file_hash(stream))

    walk(root, 0)
    check(len(rows) + len(directories) == number(policy["checked_entries"], MAX_PATHS), "snapshot_changed")
    return rows, directories


def layout(collections, members, tree, policy):
    rows, directories = tree
    expected = {"store.knprivacy", "store.knstorelock", *members}
    check(rows["store.knprivacy"][1] == policy["policy_sha256"] and rows["store.knstorelock"][0] == 0,
          "installed_policy_changed")
    for name, (member, *_) in members.items():
        check(rows[name] == (number(member["bytes"]), member["sha256"]), "installed_artifact_changed")
    count = 0
    check(0 < len(collections) <= MAX_COLLECTIONS, "collection_count")
    for entry in collections:
        key = number(entry["id"], (1 << 64) - 1)
        prefix = f"collections/{key}/"
        session, lock = prefix + "session.knsession", prefix + "writer.knjlock"
        expected.update((session, lock))
        check(key and entry["status"] == "verified_prefix" and entry["closed"] is True and
              entry["pending_files"] == "0" and rows[session][1] == entry["session_sha256"] and
              rows[lock][0] == 0, "installed_journal_changed")
        segments = number(entry["committed_segments"], MAX_SEGMENTS)
        check(segments and count + segments + 1 <= MAX_PATHS, "segment_count")
        for n in range(1, segments + 1):
            segment = prefix + f"journal-segments/{n:020}.knjseg"
            expected.update((segment, prefix + "indexes/chunks/" + rows[segment][1] + ".knjindex"))
        check(rows[segment][1] == entry["head_sha256"], "installed_head_changed")
        expected.add(prefix + "indexes/heads/" + entry["head_sha256"] + ".knjindex")
        count += segments + 1
    parents = {p.as_posix() for name in expected for p in Path(name).parents if p != Path(".")}
    check(rows.keys() == expected and directories == parents, "unexpected_install_layout")
    return count


def inspect(reader, files, root, args, *, staging=False, expected_tree=None):
    policy = verified_protection(reader.query("privacy", root, "/audit"))
    check(policy["audit_complete"] is True, "installed_privacy_incomplete")
    # Native store reads take the coordinator exclusively and may create
    # it if absent. Require it in the stopped tree before calling them.
    tree = physical(reader, files, root, policy, planned=expected_tree is not None)
    check(expected_tree is None or tree == expected_tree, "snapshot_changed")
    check(tree[0].get("store.knstorelock", (None,))[0] == 0, "missing_store_coordinator")
    header, members = reader.inventory(root, None, args.page_size)
    check(sha(compact(header["collections"])) == header["catalog_sha256"], "catalog_digest_mismatch")
    count = layout(header["collections"], members, tree, policy)
    if staging:
        # Bind the derived bytes to native reuse before publication.
        # The read-only verification path never invokes /index.
        for entry in header["collections"]:
            folder = root / "collections" / entry["id"]
            reply = reader.query("journal", folder, "/index")
            check(reply["index_status"] == "ready" and reply["index_created"] == "0" and
                  reply["index_reused"] == str(1 + number(entry["committed_segments"])) and
                  reply["head_sha256"] == entry["head_sha256"], "installed_index_changed")
    restore = Restore(reader, files, root, policy)
    restore.owners.update((name, set(owners)) for name, (_, owners, _) in members.items() if owners)
    mode = getattr(args, "irp_coverage", None)
    names = irp.paths(mode, args.replay, members, bound=not getattr(args, "verify_installed", None))
    selection = restore.selection(names, members, mode)
    check(physical(reader, files, root, policy, planned=expected_tree is not None) == tree, "snapshot_changed")
    check(verified_protection(reader.query("privacy", root, "/audit")) == policy, "installed_privacy_changed")
    view = dict(debugger_sha256=args.debugger_sha256, installed_efs=policy["efs_required"],
                installed_files=len(tree[0]), installed_index_entries=count,
                recovered_artifacts_sha256=header["artifacts_sha256"], recovered_catalog_sha256=header["catalog_sha256"],
                **selection)
    if reader.retention_files:
        check_closures(reader, root, header["collections"],
                       {row["collection_id"]: row for row in header["stable_retention"]["retention_roots"]})
        view["recovered_retention"] = header["stable_retention"]
    domain = "kn.store_install.v2" if reader.retention_files else "kn.store_install.v1"
    budget = getattr(args, "budget", None)
    if budget:
        domain = "kn.store_install.v3"
        view.update(budget.report(view["recovered_retention"]))
    if mode:
        domain = "kn.store_install.v4"
    fingerprint = sha(compact([domain, policy["root_identity"], sorted(tree[0].items()), view]))
    return dict(installed_snapshot_sha256=fingerprint, **view)


def output_path(reader, files, stack, value):
    destination = local_path(value)
    files.parents(stack, destination.parent, set())
    # The executable lease denies directory writes on every non-volume
    # ancestor. Windows needs a writable parent to publish both renames.
    check(not any(p != Path(p.anchor) and destination.parent.samefile(p) for p in reader.program.parents),
          "output_parent_holds_debugger")
    return destination


def finish(reader, files, stage, destination, identity, args, snapshot):
    # Never remove a path on failure. A late conflict or interruption can
    # leave a private staging directory for the owner to inspect.
    reader.budget()
    if getattr(args, "budget", None):
        args.budget.pool.seal()
    publish(files, stage, destination, identity)
    with files.hold(destination, directory=True):
        check(inspect(reader, files, destination, args) == snapshot, "published_store_changed")
        if args.resume_to is not None:
            check(not present(stage), "checkpoint_copy_ambiguous")


def install(reader, files, stack, args):
    check(args.snapshot_sha256 is None, "pin_only_for_verification")
    planning, continuing = args.plan_to is not None, args.copy_plan_sha256 is not None
    recovering = args.recover_prepared_to is not None
    inspection = getattr(args, "inspect_copy_to", None)
    target = next(p for p in (args.plan_to, args.prepare_to, inspection,
                              args.recover_prepared_to, args.install_to) if p is not None)
    destination = output_path(reader, files, stack, target)
    check(not present(destination), "destination_exists")
    roots = sources(files, stack, args)
    budget = getattr(args, "budget", None)
    if budget:
        private = [local_path(args.checkpoint).parent] if args.checkpoint else []
        budget.open(reader, files, stack, sources=roots, target=destination, private=private)
    checkpoint = None
    if planning or args.prepare_to is not None or recovering or inspection is not None:
        checkpoint = Checkpoint(reader, files, stack, destination, args, prepared=recovering)
        disjoint([checkpoint.path.parent, *roots])
        if not planning and not continuing:
            check(not present(checkpoint.path.with_suffix(".knstoreplan")), "copy_plan_pin_required")
    for parent in destination.parents:
        check(not any(parent.samefile(root) for root in roots), "overlapping_roots")
    if continuing:
        # Native comparison opens coordinators with OPEN_ALWAYS. The plan
        # already observed these stores. Never recreate a missing lock.
        for root in roots:
            stack.enter_context(coordinator(files, root))
    efs = not args.acl_only
    policies = check_sources(reader, roots, efs)
    initial = reader.paths(roots)
    planned = plan(reader, roots, initial, args.page_size)
    journals, members, observations = planned

    def recheck():
        recheck_sources(reader, roots, initial, planned, args.page_size)
        check(check_sources(reader, roots, efs) == policies, "source_changed")
        check(not present(destination), "destination_exists")
        reader.budget()

    if planning or continuing:
        job = CopyPlan(checkpoint, roots, policies, initial, efs, observations)
    args = copy(args)
    mode = getattr(args, "irp_coverage", None)
    if continuing:
        record = job.open(args.copy_plan_sha256, prepared=recovering)
        stage_id = record["install_stage_id"]
        args.replay = irp.paths(mode, record["prepared_replay_paths"], members, bound=True)
    else:
        args.replay = irp.paths(mode, args.replay, members)
        if planning:
            check(not present(job.path), "copy_plan_exists")
            check(all(name in members and Path(name).suffix in REPLAYS for name in args.replay),
                  "unsupported_replay_selection")
        stage_id = uuid.uuid4().hex

    stage = destination.with_name(STAGE_PREFIX + stage_id)
    if budget:
        budget.pool.separate(stage)
    if not continuing:
        created = verified_protection(reader.query("init-store", stage, *(["/acl-only"] if args.acl_only else [])))
        check(created["initialized"] is True and created["efs_required"] == efs, "install_policy")
    with files.hold(stage, directory=True):
        policy = verified_protection(reader.query("privacy", stage, "/audit"))
        expected = record["install_stage_policy_sha256"] if continuing else created["policy_sha256"]
        check(policy["audit_complete"] is True and policy["policy_sha256"] == expected and
              policy["efs_required"] == efs, "stage_identity_changed")
        if planning:
            recheck()
            if budget:
                budget.pool.seal()
            return job.save(stage_id, policy, args.replay)

        restore = tree = None
        if recovering:
            # No mutating journal operation, even when a lock or index is
            # missing. Require the exact layout before opening the store.
            tree = physical(reader, files, stage, policy, planned=True)
            layout([entry for entry, _ in journals.values()], members, tree, policy)
            restore = PreparedRestore(reader, files, stage, policy, tree[0])
        elif continuing:
            # Validate the whole tree before the first mutating operation.
            # The independent read pass must not spend the copy byte limit.
            existing = physical(reader, files, stage, policy, planned=True)
            survey = CopyInspection(copy(reader), files, stage, policy, existing)
            progress = survey.measure(roots, journals, members)
            recheck()
            if budget:
                budget.pool.confirm()
            checkpoint.recheck()
            check(not present(checkpoint.path), "checkpoint_exists")
            check(physical(reader, files, stage, policy, planned=True) == existing and
                  verified_protection(reader.query("privacy", stage, "/audit")) == policy, "snapshot_changed")
            if inspection is not None:
                return dict(status="copy_inspected", debugger_sha256=args.debugger_sha256,
                            copy_plan_sha256=args.copy_plan_sha256, **progress)
            restore = PlannedRestore(reader, files, stage, policy, args.copy_bytes)
        try:
            result = reconstruct(reader, files, args, roots, initial, planned, stage, stage, policy, restore=restore,
                                 peer_workspace=checkpoint.path.parent if continuing else None)
        except CopyPaused:
            recheck()
            checkpoint.recheck()
            audit = verified_protection(reader.query("privacy", stage, "/audit"))
            check(audit["audit_complete"] is True and audit["policy_sha256"] == expected, "stage_identity_changed")
            # A gap can precede already complete originals. Count the
            # verified later entries even if this call never reached them.
            return dict(status="copy_paused", debugger_sha256=args.debugger_sha256,
                        copy_plan_sha256=args.copy_plan_sha256, copy_written_bytes=restore.written,
                        copy_reused_bytes=progress["copy_reused_bytes"], copy_reused_files=progress["copy_reused_files"],
                        copy_completed_files=progress["copy_completed_files"] + restore.completed - restore.reused_files)
        snapshot = inspect(reader, files, stage, args, staging=not recovering, expected_tree=tree)
        check(all(result[k] == snapshot[k] for k in result.keys() & snapshot.keys()), "snapshot_changed")
        recheck()
        if budget:
            budget.pool.seal()
        if recovering:
            checksum = checkpoint.confirm(stage_id, policy, snapshot, args.replay, observations)
            check(not present(destination), "destination_exists")
            result.update(status="prepared", install_checkpoint_sha256=checksum, install_checkpoint_recovered=True,
                          copy_plan_sha256=args.copy_plan_sha256)
            return result
        if checkpoint:
            if continuing:
                check(restore.written + restore.reused == result["recovery_copy_bytes"], "copy_accounting")
                result.update(restore.progress(args.copy_plan_sha256))
            if not continuing:
                check(not present(checkpoint.path.with_suffix(".knstoreplan")), "copy_plan_pin_required")
            checksum = checkpoint.save(stage_id, policy, snapshot, args.replay, observations)
            result.update(status="prepared", install_checkpoint_sha256=checksum)
            return result
    finish(reader, files, stage, destination, policy["root_identity"], args, snapshot)
    result.update(snapshot, status="installed")
    return result


def resume(reader, files, stack, args):
    check(not args.store and not args.replay and not args.acl_only and args.snapshot_sha256 is None and
          args.checkpoint_sha256 is not None, "resume_options")
    destination = output_path(reader, files, stack, args.resume_to)
    budget = getattr(args, "budget", None)
    if budget:
        budget.open(reader, files, stack, target=destination, private=[local_path(args.checkpoint).parent])
    checkpoint = Checkpoint(reader, files, stack, destination, args)
    record = checkpoint.read(args.checkpoint_sha256)
    stage = destination.with_name(STAGE_PREFIX + record["install_stage_id"])
    if budget:
        budget.pool.separate(stage)
    pending, final = present(stage), present(destination)
    check(pending or final, "checkpoint_copy_missing")
    check(not (pending and final), "checkpoint_copy_ambiguous")
    candidate = stage if pending else destination
    options = copy(args)
    options.replay = record["prepared_replay_paths"]
    with files.hold(candidate, directory=True):
        policy = verified_protection(reader.query("privacy", candidate))
        check(policy["policy_sha256"] == record["install_stage_policy_sha256"], "checkpoint_store_mismatch")
        check(checkpoint.policy["efs_required"] or not policy["efs_required"], "checkpoint_requires_encryption")
        snapshot = inspect(reader, files, candidate, options)
        check(snapshot["installed_snapshot_sha256"] == record["prepared_snapshot_sha256"], "checkpoint_snapshot_mismatch")
        history = {}
        if reader.retention_files:
            check_history(record["source_retention"], snapshot["recovered_retention"])
            history["source_retention"] = record["source_retention"]
        checkpoint.recheck()
        if final:
            # A lost acknowledgement cannot prove which process renamed
            # the directory. Only attest to the verified destination.
            check(not present(stage), "checkpoint_copy_ambiguous")
            snapshot.update(status="verified", install_checkpoint_sha256=args.checkpoint_sha256, **history)
            return snapshot
    finish(reader, files, stage, destination, policy["root_identity"], options, snapshot)
    snapshot.update(status="installed", install_checkpoint_sha256=args.checkpoint_sha256, **history)
    return snapshot


def run(args):
    with ExitStack() as stack:
        reader, files = open_reader(args, stack)
        recovering = args.recover_prepared_to is not None
        inspecting = getattr(args, "inspect_copy_to", None) is not None
        check(not (recovering or inspecting) or args.copy_plan_sha256 is not None, "copy_plan_pin_required")
        check(args.copy_plan_sha256 is None or ((args.prepare_to is not None or recovering or inspecting)
                                                and not args.replay), "copy_plan_options")
        check(args.copy_bytes is None or (args.prepare_to is not None and args.copy_plan_sha256 is not None and
                                          1 <= args.copy_bytes <= MAX_BYTES), "copy_byte_limit")
        checkpointed = recovering or inspecting or any(
            target is not None for target in (args.plan_to, args.prepare_to, args.resume_to))
        check(checkpointed == (args.checkpoint is not None) and
              (args.resume_to is not None or args.checkpoint_sha256 is None), "checkpoint_options")
        if args.resume_to is not None:
            result = resume(reader, files, stack, args)
        elif args.install_to is not None or checkpointed:
            result = install(reader, files, stack, args)
        else:
            check(not args.store and not args.acl_only and args.snapshot_sha256 is not None, "verification_options")
            expected = digest(args.snapshot_sha256)
            root = local_path(args.verify_installed)
            files.parents(stack, root, set())
            if getattr(args, "budget", None):
                args.budget.open(reader, files, stack, target=root)
            result = inspect(reader, files, root, args)
            check(result["installed_snapshot_sha256"] == expected, "installed_snapshot_mismatch")
            result.update(status="verified")
        if getattr(args, "budget", None):
            args.budget.finish(result)
        reader.budget()
        return result


def main(argv):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument("--install-to", help="new directory under an existing local parent")
    action.add_argument("--plan-to", help="reserve a verified private stage and bind a restartable copy plan")
    parser.add_argument("--copy-plan-sha256", help="pinned plan digest to start or continue a planned preparation")
    parser.add_argument("--copy-bytes", type=int, help="maximum new original bytes for this planned preparation")
    action.add_argument("--inspect-copy-to", help="check a pinned copy and all staged prefixes without writing")
    action.add_argument("--prepare-to", help="prepare a verified sibling and checkpoint for a planned destination")
    action.add_argument("--recover-prepared-to", help="recheck a lost preparation reply with the pinned plan and originals")
    action.add_argument("--resume-to", help="publish or recheck the prepared store at the same destination")
    parser.add_argument("--checkpoint", help="private .knstorecheckpoint file for preparation and resumption")
    parser.add_argument("--checkpoint-sha256", help="independently retained checkpoint digest for resumption")
    action.add_argument("--verify-installed", help="reopen the installed directory without the sources")
    parser.add_argument("--snapshot-sha256", help="independently retained installation digest for verification")
    parser.add_argument("--store", action="append", default=[], help="two to four stopped inputs for installation")
    parser.add_argument("--acl-only", action="store_true", help="explicitly install without EFS for unencrypted inputs")
    return budget_cli(parser, argv, "kn.evidence_store_install.v1", run)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
