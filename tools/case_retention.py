"""Predict the restored case store's budget and reconcile it with the native inventory."""
from collections import Counter, defaultdict
import re

from case_image_inputs import claim_record, is_acquisition
from case_inventory_pack import take
from owned_module_benchmark import check, sha
from store_recovery import compact, decode
from store_retention import PRIORITIES, usage


def priority(source):
    """Match the native source policy. An unknown result never becomes routine."""
    if source["status"] in ("failed", "interrupted"):
        return "observation_gap"
    result = source["result"]
    if not isinstance(result, dict):
        return "unclassified"
    amounts = [result.get(k) for k in ("requested_bytes", "compared_bytes", "skipped_bytes", "failed_bytes")]
    flags = {k: True for k in ("reference_qualified", "attempted", "inventory_available", "traversal_complete")}
    flags["ranges_truncated"] = False
    if not all(isinstance(n, str) and re.fullmatch("0|[1-9][0-9]{0,3}", n) for n in amounts):
        return "unclassified"
    requested, compared, skipped, failed = map(int, amounts)
    if not 0 < requested <= 4096 or compared + skipped + failed > requested or \
            any(type(result.get(k)) is not bool for k in flags):
        return "unclassified"
    ownership = result.get("ownership")
    if ownership == "owned_unverified":
        return "observation_gap"
    if ownership not in ("owned_modified", "owned_verified"):
        return "unclassified"
    full = compared == requested and all(result[k] == expected for k, expected in flags.items())
    return "first_observation" if full else "observation_gap"


def classifications(reader, stream, inventory):
    classes, copies, outcomes = {}, {}, {}
    groups = defaultdict(list)
    for row in inventory.images:
        key = row["case_image_collection_id"]
        if not is_acquisition(row):
            classes[key] = "unclassified"
            continue
        digest = row["case_acquisition_sha256"]
        if digest not in outcomes:
            reader.budget()
            offset, size = inventory.locations[digest]
            stream.seek(offset)
            data = take(stream, size)
            check(sha(data) == digest, "case_image_object_changed")
            outcomes[digest] = priority(decode(data))
        claim = claim_record(row)
        groups[digest, claim and claim["case_image_file_sha256"], claim and claim["case_image_reference_sha256"]].append(key)

    # Group after input selection and renumbering. A peer that will not be
    # restored cannot protect the first local observation.
    for (report, claim, reference), keys in groups.items():
        keeper = min(keys, key=int)
        for key in keys:
            lane = outcomes[report]
            classes[key] = lane if key == keeper or lane == "unclassified" else "routine_only"
            copies[key] = dict(report_sha256=report, claim_file_sha256=claim, reference_sha256=reference,
                               retained_collection_id=keeper, active_copies=str(len(keys)))
    return classes, copies


class CaseRetention:
    def __init__(self, reader, stream, inventory, journals, limit, pool=None):
        self.pool = pool
        classes, self.copies = classifications(reader, stream, inventory)
        paths, sizes, routine, exclusive = Counter(), Counter(), Counter(), Counter()
        ledgers = set(journals.ledgers.values())
        for path, owners in journals.owners.items():
            size = journals.files[path][1]
            lane = "ledger" if path in ledgers else min((classes[k] for k in owners), key=PRIORITIES.index)
            paths[lane] += 1
            sizes[lane] += size
            if lane == "routine_only":
                routine.update(owners)
                if len(owners) == 1:
                    exclusive[owners[0]] += size
        # The native store covers image journals only. Legacy names are
        # independently verified against the restored inventory and closure.
        for name, (_, size, _, _) in inventory.copies.items():
            lane = "legacy_ledger" if name.endswith(".knledger") else "legacy_case"
            paths[lane] += 1
            sizes[lane] += size

        def total(lane):
            return usage(paths[lane], sizes[lane])

        roots = []
        for key in sorted(classes, key=int):
            row = dict(collection_id=key, head_sha256=journals.heads[key], retention_priority=classes[key],
                       case_routine_paths=routine[key], case_exclusive_routine_bytes=exclusive[key])
            if key in self.copies:
                source = self.copies[key]
                row.update(case_retained_collection_id=source["retained_collection_id"],
                           case_active_copies=int(source["active_copies"]))
            roots.append(row)
        self.summary = dict(schema="kn.case_restore_retention.v1", case_retention_roots=roots,
                            retention_classes=[dict(retention_priority=k, **total(k)) for k in PRIORITIES],
                            retention_failure_ledgers=total("ledger"), case_legacy_cases=total("legacy_case"),
                            case_legacy_ledgers=total("legacy_ledger"), case_retention_paths=sum(paths.values()),
                            case_retention_named_bytes=sum(sizes.values()), case_routine_bytes=sizes["routine_only"])
        charged = sizes["routine_only"]
        if pool:
            charged += sum(peer["case_routine_bytes"] for peer in pool.peers)
            self.summary.update(schema="kn.case_restore_retention.v2", case_budget_stores=pool.peers,
                                case_pool_routine_bytes=charged)
        self.binding = dict(case_retention_sha256=sha(compact(self.summary)), case_max_routine_bytes=limit)
        check(limit is None or charged <= limit, "case_routine_budget_exceeded")

    def confirm(self):
        if self.pool:
            self.pool.confirm()

    def verify(self, catalog):
        # Reader.inventory has already checked the native class totals
        # against every member, owner, closed head and terminal file time.
        actual = catalog["stable_retention"]
        for key in ("retention_classes", "retention_failure_ledgers"):
            check(actual[key] == self.summary[key], "case_retention_totals_changed")
        roots = {item["collection_id"]: item for item in catalog["collection_retention"]["roots"]}
        check(len(roots) == len(self.summary["case_retention_roots"]), "case_retention_roots_changed")
        for predicted in self.summary["case_retention_roots"]:
            key = predicted["collection_id"]
            row = roots[key]
            check(row["class"] == predicted["retention_priority"] and
                  row["routine_paths"] == str(predicted["case_routine_paths"]) and
                  row["exclusive_routine_bytes"] == str(predicted["case_exclusive_routine_bytes"]) and
                  row.get("source_copies") == self.copies.get(key), "case_retention_root_changed")
