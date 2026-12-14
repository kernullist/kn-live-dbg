"""Account for verified journal recovery and optional stopped stores on Windows."""
from contextlib import ExitStack
import os
import stat

from etl_reader_process import file_hash
from owned_module_benchmark import check, sha
from saved_etl_comparison import local_path
from store_checkpoint import COORDINATOR, coordinator, path_identity, present
from store_recovery import MAX_BYTES, MAX_PATHS, cli, compact, disjoint
from windows_private_archive import verified_protection, verify_single_stream


def witness(reader, files, root, limit_issue):
    # Only a transient comparison. File names and timestamps never go
    # into the reply. Include new collections and unowned files too.
    values = {}
    remaining = 2 * MAX_BYTES

    def walk(parent, depth):
        nonlocal remaining
        check(depth <= 8, limit_issue)
        with os.scandir(parent) as entries:
            for item in entries:
                reader.budget()
                path = parent / item.name
                name = path.relative_to(root).as_posix()
                check(name not in values and len(values) < MAX_PATHS, limit_issue)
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
                              limit_issue)
                        verify_single_stream(files, stream, meta.st_size)
                        remaining -= meta.st_size
                        values[name] = (meta.st_ino, meta.st_mtime_ns, meta.st_size, file_hash(stream))

    walk(root, 0)
    check(COORDINATOR in values, "missing_store_coordinator")
    return sha(compact(sorted(values.items())))


def routine_bytes(facts):
    row, = [r for r in facts["retention_classes"] if r["retention_priority"] == "routine_only"]
    return row["retention_named_bytes"]


class StoppedStores:
    """Pin the identities, native inventories and routine charges of an ordered set of stores."""

    def __init__(self, reader, files, stack, paths, *, role, target=None, private=(), sources=()):
        self.reader, self.files, self.stack = reader, files, stack
        self.busy = role + "_budget_store_busy"
        self.changed = role + "_budget_store_changed"
        self.limit = role + "_budget_store_limit"
        self.roots = [local_path(path) for path in paths]
        self.charges, self.stamps, self.pending = [], [], []
        directories = set()
        for root in self.roots:
            files.parents(stack, root, directories)
        disjoint(self.roots)
        for folder in private:
            files.parents(stack, folder, directories)
            disjoint([folder, *self.roots])
        if target is not None:
            files.parents(stack, target.parent, directories)
            self.separate(target)
        for source in sources:
            disjoint([source, *(p for p in self.roots if not source.samefile(p))])

        for root in self.roots:
            # A store may also supply originals. The native source comparison
            # must take its own exclusive lease. Keep the coordinator identity
            # pinned until the final handoff even for these shared inputs.
            with ExitStack() as temporary:
                is_source = any(root.samefile(p) for p in sources)
                identity = self.observe(root, temporary if is_source else stack)
                if is_source:
                    self.pending.append((root, identity))

    def observe(self, root, lease):
        reader, files = self.reader, self.files
        pinned = self.stack.enter_context(coordinator(files, root, busy=self.busy))
        with files.hold(root / COORDINATOR) as stream:
            meta = os.fstat(stream.fileno())
            check(meta.st_size == 0 and meta.st_nlink == 1, "invalid_store_coordinator")
            verify_single_stream(files, stream, 0)
        before = witness(reader, files, root, self.limit)
        policy = None
        if present(root / "store.knprivacy"):
            policy = verified_protection(reader.query("privacy", root))["policy_sha256"]
        header = reader.inventory(root, None, 4096, budget_peer=True)[0]
        current = lease.enter_context(coordinator(files, root, exclusive=True, busy=self.busy))
        check(current == pinned and witness(reader, files, root, self.limit) == before, self.changed)
        self.stamps.append(before)
        check(sha(compact(header["collections"])) == header["catalog_sha256"], "catalog_digest_mismatch")
        facts = header["stable_retention"]
        binding = sha(compact([path_identity(files, root), policy, header["catalog_sha256"],
                               header["artifacts_sha256"], facts]))
        self.charges.append((binding, routine_bytes(facts)))
        return pinned

    def separate(self, path):
        if present(path):
            disjoint([path, *self.roots])
        else:
            for parent in path.parents:
                check(not any(parent.samefile(root) for root in self.roots), "overlapping_roots")

    def confirm(self):
        for root, stamp in zip(self.roots, self.stamps, strict=True):
            check(witness(self.reader, self.files, root, self.limit) == stamp, self.changed)

    def seal(self):
        # Source queries have finished. Reacquire all shared inputs before
        # comparing the trees and keep them locked through publication.
        for root, pinned in self.pending:
            current = self.stack.enter_context(coordinator(self.files, root, exclusive=True, busy=self.busy))
            check(current == pinned, self.changed)
        self.pending.clear()
        self.confirm()


class RecoveryBudget:
    """Bind a journal installation policy before copying. Charge the verified union once."""

    def __init__(self, limit, paths):
        self.limit, self.paths = limit, paths

    def open(self, reader, files, stack, *, sources=(), target=None, private=()):
        self.pool = StoppedStores(reader, files, stack, self.paths, role="recovery",
                                  sources=sources, target=target, private=private)
        peers = [dict(recovery_store_retention_sha256=binding, recovery_routine_bytes=amount)
                 for binding, amount in self.pool.charges]
        self.binding = dict(recovery_max_routine_bytes=self.limit, recovery_budget_stores=peers)
        self.existing = sum(amount for _, amount in self.pool.charges)
        self.check(self.existing)

    def check(self, total):
        check(self.limit is None or total <= self.limit, "recovery_routine_budget_exceeded")

    def report(self, retention):
        # Local ownership and missing-input classifications can change
        # after merging. Only a complete, audited inventory is chargeable.
        amount = routine_bytes(retention)
        total = self.existing + amount
        self.check(total)
        return dict(**self.binding, recovery_budget_verified=True,
                    recovery_routine_bytes=amount, recovery_pool_routine_bytes=total)

    def finish(self, result):
        self.pool.seal()
        if result["status"] in ("copy_planned", "copy_paused", "copy_inspected"):
            result.update(**self.binding, recovery_budget_verified=False)
        else:
            result.update(self.report(result["recovered_retention"]))


def budget_cli(parser, argv, schema, operation):
    parser.add_argument("--max-routine-bytes", type=int,
                        help="cap active routine bytes across the verified union and listed stores")
    parser.add_argument("--budget-store", action="append", default=[], metavar="ROOT",
                        help="count one retained stopped store separately, up to three in order")

    def run(args):
        limit, paths = args.max_routine_bytes, args.budget_store
        check(len(paths) <= 3, "recovery_budget_store_limit")
        check(limit is None or 0 <= limit <= (len(paths) + 1) * MAX_BYTES, "recovery_budget_limit")
        if limit is not None or paths:
            args.retention = True
            args.budget = RecoveryBudget(limit, paths)
        return operation(args)

    return cli(parser, argv, schema, run)
