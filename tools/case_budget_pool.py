"""Share a case restore allowance with explicitly named, stopped evidence stores."""
from saved_etl_comparison import local_path
from store_budget import StoppedStores


class CaseBudgetPool(StoppedStores):
    def __init__(self, reader, files, stack, args, archive):
        target = None if args.command == "assess-retention" else local_path(args.to)
        private = [archive.parent]
        if target is not None and args.plan:
            private.append(local_path(args.plan).parent)
        super().__init__(reader, files, stack, args.budget_store, role="case", target=target, private=private)
        self.peers = [dict(case_store_retention_sha256=binding, case_routine_bytes=amount)
                      for binding, amount in self.charges]
