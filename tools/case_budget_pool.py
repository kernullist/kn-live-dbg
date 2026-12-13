"""Share a case restore allowance with explicitly named, stopped evidence stores."""
import os
import stat

from etl_reader_process import file_hash
from owned_module_benchmark import check, sha
from saved_etl_comparison import local_path
from store_checkpoint import COORDINATOR, coordinator, path_identity, present
from store_recovery import MAX_BYTES, MAX_PATHS, compact, disjoint
from windows_private_archive import verified_protection, verify_single_stream


def witness(reader, files, root):
    # Only a transient comparison. File names and timestamps never go
    # into the reply. Include new collections and unowned files too.
    values = {}
    remaining = 2 * MAX_BYTES

    def walk(parent, depth):
        nonlocal remaining
        check(depth <= 8, "case_budget_store_limit")
        with os.scandir(parent) as entries:
            for item in entries:
                reader.budget()
                path = parent / item.name
                name = path.relative_to(root).as_posix()
                check(name not in values and len(values) < MAX_PATHS, "case_budget_store_limit")
                if name == COORDINATOR:
                    meta = item.stat(follow_symlinks=False)
                    check(stat.S_ISREG(meta.st_mode) and meta.st_size == 0, "invalid_store_coordinator")
                    values[name] = ()
                elif item.is_dir(follow_symlinks=False):
                    with files.hold(path, directory=True):
                        values[name] = (path.stat().st_ino,)
                        walk(path, depth + 1)
                else:
                    with files.hold(path) as stream:
                        meta = os.fstat(stream.fileno())
                        check(stat.S_ISREG(meta.st_mode) and meta.st_nlink == 1 and meta.st_size <= remaining,
                              "case_budget_store_limit")
                        verify_single_stream(files, stream, meta.st_size)
                        remaining -= meta.st_size
                        values[name] = (meta.st_ino, meta.st_mtime_ns, meta.st_size, file_hash(stream))

    walk(root, 0)
    check(COORDINATOR in values, "missing_store_coordinator")
    return sha(compact(sorted(values.items())))


class CaseBudgetPool:
    def __init__(self, reader, files, stack, args, archive):
        self.reader, self.files = reader, files
        self.roots = [local_path(path) for path in args.budget_store]
        self.peers, self.stamps = [], []
        directories = set()
        for root in self.roots:
            files.parents(stack, root, directories)
        disjoint([archive.parent, *self.roots])
        if args.command != "assess-retention":
            target = local_path(args.to)
            files.parents(stack, target.parent, directories)
            self.separate(target)
            if args.plan:
                folder = local_path(args.plan).parent
                files.parents(stack, folder, directories)
                disjoint([folder, *self.roots])

        for root in self.roots:
            pinned = stack.enter_context(coordinator(files, root, busy="case_budget_store_busy"))
            with files.hold(root / COORDINATOR) as stream:
                meta = os.fstat(stream.fileno())
                check(meta.st_size == 0 and meta.st_nlink == 1, "invalid_store_coordinator")
                verify_single_stream(files, stream, 0)
            before = witness(reader, files, root)
            policy = None
            if present(root / "store.knprivacy"):
                policy = verified_protection(reader.query("privacy", root))["policy_sha256"]
            header = reader.inventory(root, None, 4096, budget_peer=True)[0]
            # Keep each participant locked from the handoff until the last
            # result check. A publisher in the handoff gap invalidates the
            # comparison if it changed any file.
            current = stack.enter_context(coordinator(files, root, exclusive=True, busy="case_budget_store_busy"))
            check(current == pinned and witness(reader, files, root) == before, "case_budget_store_changed")
            self.stamps.append(before)
            check(sha(compact(header["collections"])) == header["catalog_sha256"], "catalog_digest_mismatch")
            facts = header["stable_retention"]
            routine, = [row for row in facts["retention_classes"] if row["retention_priority"] == "routine_only"]
            identity = path_identity(files, root)
            binding = sha(compact([identity, policy, header["catalog_sha256"], header["artifacts_sha256"], facts]))
            self.peers.append(dict(case_store_retention_sha256=binding,
                                   case_routine_bytes=routine["retention_named_bytes"]))

    def separate(self, path):
        if present(path):
            disjoint([path, *self.roots])
        else:
            for parent in path.parents:
                check(not any(parent.samefile(root) for root in self.roots), "overlapping_roots")

    def confirm(self):
        for root, stamp in zip(self.roots, self.stamps, strict=True):
            check(witness(self.reader, self.files, root) == stamp, "case_budget_store_changed")
