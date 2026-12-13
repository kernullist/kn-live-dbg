"""Prepare a private collection retirement or file GC policy from a stopped-store inventory."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re


def collection(snapshot, identifier):
    if not re.fullmatch(r"(?:0|[1-9][0-9]{0,19})", identifier):
        raise ValueError("invalid collection ID")
    roots = [row for row in snapshot["collections"] if row["id"] == identifier]
    if len(roots) != 1 or roots[0]["closed"] is not True:
        raise ValueError("a single closed collection is required")
    return roots[0]


def file_policy(args, snapshot, guards):
    retired = args.from_retired_collection
    rows = snapshot["artifacts"]
    paths = args.paths
    if args.gc_retired_routine:
        retired, rows = routine_files(args, snapshot, guards)
        paths = [row["artifact"]["path"] for row in rows]
    if (snapshot["artifacts_included"] is not True or not 0 < args.byte_limit <= 128 * 1024 * 1024 or
            not 0 < len(paths) <= 128 or len(set(paths)) != len(paths)):
        raise ValueError("invalid file selection")
    if retired is None:
        policy = {"schema": "kn.evidence_gc_policy.v1", "policy": "kn.gc_explicit_uncommitted.v1"}
        retention = "uncommitted_requires_policy"
    else:
        root = collection(snapshot, retired)
        if root["status"] != "retired" or not re.fullmatch("[0-9a-f]{64}", root["retirement_sha256"]):
            raise ValueError("verified retirement receipt required")
        policy = {"schema": "kn.evidence_gc_policy.v2", "policy": "kn.gc_explicit_retired.v1",
                  "retired_collection_id": root["id"], "retirement_sha256": root["retirement_sha256"]}
        retention = "retired_requires_policy"
    selected = []
    for path in sorted(paths):
        found = [row for row in rows if row["artifact"]["path"] == path]
        if (len(found) != 1 or found[0]["verified"] is not True or found[0]["retention"] != retention or
                found[0]["collections"] or found[0]["journal_references"] != "0" or
                (retired is not None and (found[0]["retired_original_matched"] is not True or
                 retired not in found[0]["retired_collections"]))):
            raise ValueError("selected path is absent, duplicated, omitted or protected")
        member = found[0]["artifact"]
        if (any(not isinstance(member[key], str) for key in ("path", "sha256", "bytes", "schema")) or
                not member["bytes"].isascii() or not member["bytes"].isdigit() or
                not 0 < int(member["bytes"]) <= 64 * 1024 * 1024 or str(int(member["bytes"])) != member["bytes"]):
            raise ValueError("malformed inventory member")
        selected.append({key: member[key] for key in ("path", "sha256", "bytes", "schema")})
    if sum(int(member["bytes"]) for member in selected) > args.byte_limit:
        raise ValueError("selected files exceed the byte limit")
    return dict(policy, reason=args.reason, minimum_age_seconds=str(args.minimum_age_seconds),
                byte_limit=str(args.byte_limit), members=selected)


def count(row, field):
    value = row[field]
    if not isinstance(value, str) or not re.fullmatch(r"0|[1-9][0-9]{0,19}", value) or int(value) > 2**64 - 1:
        raise ValueError("invalid inventory counter")
    return int(value)


def routine_candidate(snapshot, target, age, cap):
    report = snapshot["collection_retention"]
    if (report["schema"] != "kn.evidence_collection_retention.v1" or report["status"] != "verified" or
            not 0 <= target <= 8 * 1024**3 or not 0 <= cap <= 1024**3 or
            any(not re.fullmatch("[0-9a-f]{64}", snapshot[key]) for key in ("catalog_sha256", "artifacts_sha256"))):
        raise ValueError("a verified store retention report is required")
    lanes = [row for row in report["classes"] if row["class"] == "routine_only"]
    if len(lanes) != 1 or count(lanes[0], "named_bytes") <= target:
        raise ValueError("routine bytes are within target or unknown")
    eligible = routine_choices(report, count(report, "observed_filetime"), age, cap)
    if not eligible:
        raise ValueError("no eligible routine collection")
    return min(eligible)[2]


def routine_choices(report, observed, age, cap):
    eligible = []
    seen = set()
    for row in report["roots"]:
        identifier = row["collection_id"]
        if not re.fullmatch(r"0|[1-9][0-9]{0,19}", identifier) or identifier in seen:
            raise ValueError("invalid or duplicated budget owner")
        seen.add(identifier)
        written = count(row, "closure_last_write_filetime")
        if (row["class"] == "routine_only" and 0 < count(row, "exclusive_routine_bytes") <= cap and
                0 < written <= observed and (observed - written) // 10_000_000 >= age):
            eligible.append((written, int(identifier), identifier))
    return eligible


def canonical(data):
    return json.dumps(data, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode("utf-8")


def unique_fields(items):
    result = dict(items)
    if len(result) != len(items):
        raise ValueError("duplicate JSON field")
    return result


def read_document(path, limit):
    if not path.is_file() or path.stat().st_size > limit:
        raise ValueError("expected a bounded report file")
    with path.open("rb") as source:
        data = source.read(limit + 1)
    if len(data) > limit:
        raise ValueError("report too large")
    return data, json.loads(data.decode("utf-8-sig"), object_pairs_hook=unique_fields)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def comparison_sources(path, snapshot):
    # Every comparison page repeats all source identities. The collector
    # recomputes dependencies while the participating stores are held.
    report = read_document(path, 64 * 1024**2)[1]
    if (report["schema"] != "kn.evidence_store_comparison.v1" or report["status"] != "verified" or
            report["issue"] != "" or report["deletion_authorized"] is not False or
            report["scope"] != "image_and_irp_collection_namespace" or report["scope"] != snapshot["scope"] or
            report["coordination"] != "participating_publishers" or report["coordination"] != snapshot["coordination"]):
        raise ValueError("a verified store comparison is required")
    sources = report["comparison_sources"]
    if not isinstance(sources, list) or not 2 <= len(sources) <= 4:
        raise ValueError("expected a target and one to three peers")
    stores = []
    for source in sources:
        if any(not re.fullmatch("[0-9a-f]{64}", source[key])
               for key in ("directory_sha256", "catalog_sha256", "artifacts_sha256")):
            raise ValueError("invalid source digest")
        for field in ("artifact_count", "unreadable_catalogs", "missing_inputs", "mismatched_inputs"):
            count(source, field)
        identity = dict(directory_sha256=source["directory_sha256"])
        if identity in stores:
            raise ValueError("duplicate store")
        stores.append(identity)
    if (any(sources[0][key] != snapshot[key] for key in ("catalog_sha256", "artifacts_sha256")) or
            count(sources[0], "artifact_count") != count(snapshot, "observed_artifact_files")):
        raise ValueError("first comparison source does not match the selected inventory")
    return sources


def pooled_usage(snapshot):
    report = snapshot["collection_retention"]
    names = ("first_observation", "observation_gap", "unclassified", "routine_only", "empty")
    if tuple(row["class"] for row in report["classes"]) != names:
        raise ValueError("unexpected retention priorities")
    paths = size = 0
    for row in [*report["classes"], report["failure_ledgers"]]:
        n, amount = count(row, "paths"), count(row, "named_bytes")
        if n > amount or bool(n) != bool(amount):
            raise ValueError("invalid retention counters")
        paths += n
        size += amount
    if (size > 8 * 1024**3 or size != count(snapshot, "unique_path_bytes") or
            paths + count(snapshot, "unattributed_files") + count(snapshot, "retired_only_files") !=
            count(snapshot, "observed_artifact_files")):
        raise ValueError("retention totals disagree with the inventory")
    lane = report["classes"][3]
    owned = exclusive = 0
    for row in report["roots"]:
        n, amount = count(row, "routine_paths"), count(row, "exclusive_routine_bytes")
        if (row["class"] not in names or (row["class"] != "routine_only" and n) or (amount and not n) or
                n > count(lane, "paths") or not count(row, "closure_last_write_filetime")):
            raise ValueError("invalid routine owner")
        owned += n
        exclusive += amount
    if owned < count(lane, "paths") or exclusive > count(lane, "named_bytes"):
        raise ValueError("routine ownership disagrees with the budget")
    return count(lane, "named_bytes")


def pooled_choice(args, first):
    # Comparison order identifies the inventories. Put the selected store first
    # in the policy and preserve the remaining order for /pool arguments.
    sources = comparison_sources(args.pool_stores, first)
    if len(sources) != 1 + len(args.pool_inventory):
        raise ValueError("one retention inventory required per comparison source")
    inventories = [first, *(read_document(path, 64 * 1024**2)[1] for path in args.pool_inventory)]
    observed = min(count(item["collection_retention"], "observed_filetime") for item in inventories)
    if not observed:
        raise ValueError("invalid observation time")
    stores, eligible = [], []
    total = 0
    for index, (snapshot, source) in enumerate(zip(inventories, sources)):
        report = snapshot["collection_retention"]
        if (snapshot["schema"] != "kn.evidence_store_inventory.v1" or snapshot["status"] != "verified" or
                snapshot["scope"] != "image_and_irp_collection_namespace" or snapshot["coordination"] != "participating_publishers" or
                any(snapshot[k] is not True for k in ("catalog_complete", "membership_complete", "artifact_inventory_complete")) or
                any(source[k] != snapshot[k] for k in ("catalog_sha256", "artifacts_sha256")) or
                count(source, "artifact_count") != count(snapshot, "observed_artifact_files") or
                digest(canonical(snapshot["collections"])) != source["catalog_sha256"] or
                report["schema"] != "kn.evidence_collection_retention.v1" or report["status"] != "verified"):
            raise ValueError("retention inventory does not match comparison")
        active = {c["id"] for c in snapshot["collections"] if c["status"] == "verified_prefix" and c["closed"] is True}
        if (len(snapshot["collections"]) != count(snapshot, "collections_observed") or
                len(active) != len(report["roots"]) or active != {r["collection_id"] for r in report["roots"]} or
                any(c["status"] not in ("verified_prefix", "retired") or c["closed"] is not True for c in snapshot["collections"])):
            raise ValueError("incomplete retention roots")
        size = pooled_usage(snapshot)
        total += size
        directory = source["directory_sha256"]
        # Keep the native field order and all closure times. Only the query
        # clock varies across two otherwise identical reports.
        stable = dict(report, observed_filetime="0")
        stores.append(dict(directory_sha256=directory, catalog_sha256=source["catalog_sha256"],
                           artifacts_sha256=source["artifacts_sha256"], retention_sha256=digest(canonical(stable)),
                           routine_named_bytes=str(size)))
        for when, key, _ in routine_choices(report, observed, args.minimum_age_seconds, args.byte_limit):
            eligible.append((when, key, directory, index))
    if not 0 <= args.retire_excess_routine < total or not eligible:
        raise ValueError("no excess or no eligible routine collection")
    _, key, _, index = min(eligible)
    stores.insert(0, stores.pop(index))
    return inventories[index], str(key), stores, index + 1


def validate_pool(rule, guards):
    rows = rule["routine_stores"]
    if (not isinstance(rows, list) or not 2 <= len(rows) <= 4 or
            [row["directory_sha256"] for row in rows] != [row["directory_sha256"] for row in guards]):
        raise ValueError("pooled receipt requires the matching guarded directories")
    total = 0
    for row in rows:
        size = count(row, "routine_named_bytes")
        if size > 8 * 1024**3 or any(not re.fullmatch("[0-9a-f]{64}", row[k]) for k in
                                   ("directory_sha256", "catalog_sha256", "artifacts_sha256", "retention_sha256")):
            raise ValueError("invalid routine store accounting")
        total += size
    return total


def routine_receipts(snapshot, paths, guards):
    # These are the original receipts, never the preflight result or a
    # reconstruction of the policy. Their inventory digests predate retirement.
    if not 1 <= len(paths) <= 1024:
        raise ValueError("invalid receipt count")
    reviewed = {}
    for path in paths:
        data, record = read_document(path, 128 * 1024)
        body = record["payload"]
        rule = body["policy"]
        key = rule["collection_id"]
        root = collection(snapshot, key)
        pooled = record["schema"] == "kn.evidence_retirement.v3"
        prefix = "pooled_" if pooled else ""
        if pooled:
            total = validate_pool(rule, guards)
            target = rule["routine_stores"][0]
        else:
            target = rule
        if (key in reviewed or root["status"] != "retired" or root["retirement_sha256"] != digest(data) or
                record["schema"] not in ("kn.evidence_retirement.v2", "kn.evidence_retirement.v3") or
                record["payload_sha256"] != digest(canonical(body)) or
                rule["schema"] != ("kn.evidence_retirement_policy.v3" if pooled else "kn.evidence_retirement_policy.v2") or
                rule["policy"] != f"kn.retire_{prefix}routine_excess.v1" or
                any(rule[field] != root[field] for field in ("session_sha256", "head_sha256")) or
                any(target[field] != body[field] or not re.fullmatch("[0-9a-f]{64}", target[field])
                    for field in ("catalog_sha256", "artifacts_sha256"))):
            raise ValueError("a matching routine retirement receipt is required")
        observed = count(body, "observed_filetime")
        written = count(body, "closure_last_write_filetime")
        before = count(body, prefix + "routine_named_bytes_before")
        exclusive = count(body["exclusive_nonledger"], "named_bytes")
        groups = [body[field] for field in ("exclusive_nonledger", "shared_nonledger", "failure_ledgers")]
        if (not 0 < written <= observed or (observed - written) // 10_000_000 < count(rule, "minimum_age_seconds") or
                sum(count(group, "paths") for group in groups) != count(root, "unique_paths") or
                any(count(group, "paths") > count(group, "named_bytes") for group in groups) or
                not count(body["failure_ledgers"], "paths") or not count(body["exclusive_nonledger"], "paths") or
                count(rule, prefix + "routine_named_byte_target") >= before or
                (pooled and (total != before or exclusive > count(target, "routine_named_bytes"))) or
                (not pooled and before > 8 * 1024**3) or
                not 0 < exclusive <= count(rule, "exclusive_byte_limit") <= 1024**3 or
                before - exclusive != count(body, prefix + "routine_named_bytes_after")):
            raise ValueError("inconsistent routine retirement accounting")
        reviewed[key] = (observed, int(key))
    return reviewed


def check_catalog(page, catalog, total):
    roots = page["collections"]
    retired = {r["id"] for r in roots if r["status"] == "retired"}
    if (not isinstance(roots, list) or not 1 <= len(roots) <= 1024 or
            len({r["id"] for r in roots}) != len(roots) or digest(canonical(roots)) != catalog or
            any(r["closed"] is not True or r["status"] not in ("retired", "verified_prefix") for r in roots) or
            len(roots) != count(page, "collections_observed") or len(retired) != count(page, "retired_collections") or
            len(roots) - len(retired) != count(page, "closed_collections") or count(page, "observed_artifact_files") != total or
            any(count(page, field) for field in ("open_collections", "unresolved_collections", "unverified_artifact_files",
                                                 "retired_unobserved_paths"))):
        raise ValueError("inventory totals disagree with the catalog")
    return retired


def artifact_pages(first, rest):
    """Reassemble one inventory in native path order without retaining the full report."""
    total = count(first, "artifact_rows_total")
    catalog = first["catalog_sha256"]
    artifacts = first["artifacts_sha256"]
    if not 1 <= total <= 65536 or len(rest) >= total:
        raise ValueError("invalid inventory size")
    rows_hash = hashlib.sha256(b"[")
    offset = 0
    previous = ""
    counters = ("retired_declared_paths", "retired_absent_paths", "retired_changed_paths",
                "retired_only_files", "retired_only_named_bytes")
    expected = tuple(count(first, field) for field in counters)
    present = changed = files = named_bytes = 0
    for filename in (None, *rest):
        page = first if filename is None else read_document(filename, 64 * 1024**2)[1]
        retired = check_catalog(page, catalog, total)
        rows = page["artifacts"]
        end = offset + len(rows)
        if (page["schema"] != "kn.evidence_store_inventory.v1" or page["status"] != "verified" or
                page["scope"] != "image_and_irp_collection_namespace" or page["catalog_complete"] is not True or
                page["membership_complete"] is not True or page["artifact_inventory_complete"] is not True or
                page["artifacts_included"] is not True or page["deletion_authorized"] is not False or
                page["catalog_sha256"] != catalog or page["artifacts_sha256"] != artifacts or
                tuple(count(page, field) for field in counters) != expected or count(page, "artifact_rows_total") != total or
                not isinstance(rows, list) or not 1 <= len(rows) <= 4096 or end > total or
                count(page, "artifact_row_offset") != offset or count(page, "artifact_rows_emitted") != len(rows) or
                count(page, "artifact_rows_omitted") != total - len(rows) or count(page, "artifact_rows_remaining") != total - end):
            raise ValueError("incomplete or inconsistent inventory page")
        token = ""
        if end < total:
            seal = digest(f"kn.store_artifact_cursor.v1|{catalog}|{artifacts}|{end}".encode("ascii"))
            token = f"kns1.{end}.{seal}"
        if page["artifact_page_status"] != ("more" if token else "complete") or page["next_artifact_cursor"] != token:
            raise ValueError("invalid inventory continuation")
        for row in rows:
            name = row["artifact"]["path"]
            if row["verified"] is not True or not isinstance(name, str) or name <= previous:
                raise ValueError("unverified or unordered artifact")
            if "retired_collections" in row:
                owners = row["retired_collections"]
                if (not isinstance(owners, list) or not owners or len(set(owners)) != len(owners) or
                        not retired.issuperset(owners) or not isinstance(row["retired_original_matched"], bool)):
                    raise ValueError("inconsistent historical owners")
                present += 1
                if not row["retired_original_matched"]:
                    changed += 1
                elif count(row, "journal_references") == 0:
                    files += 1
                    named_bytes += count(row["artifact"], "bytes")
            if previous:
                rows_hash.update(b",")
            rows_hash.update(canonical(row))
            previous = name
            yield row
        offset = end
    rows_hash.update(b"]")
    declared, absent, changed_paths, only_files, only_bytes = expected
    if present + absent != declared or (changed, files, named_bytes) != (changed_paths, only_files, only_bytes):
        raise ValueError("retirement totals disagree with physical files")
    if offset != total or rows_hash.hexdigest() != artifacts:
        raise ValueError("complete inventory digest required")


def routine_files(args, snapshot, guards):
    if args.from_retired_collection is not None or not 0 < args.byte_limit <= 128 * 1024**2:
        raise ValueError("invalid routine file selection")
    reviewed = routine_receipts(snapshot, args.gc_retired_routine, guards)
    best = None
    candidates = []
    # Consume the complete sequence even when the first page would fill a batch.
    for row in artifact_pages(snapshot, args.inventory_page):
        if row["retention"] != "retired_requires_policy":
            continue
        owners = row["retired_collections"]
        member = row["artifact"]
        name = member["path"]
        size = count(member, "bytes")
        if (row["collections"] != [] or row["journal_references"] != "0" or row["retired_original_matched"] is not True or
                any(field in row for field in ("irp_referrers", "uncommitted_image_referrers", "uncommitted_approval_referrers")) or
                name.endswith("ledger") or len(name) > 180 or not re.fullmatch(r"(?:[a-z0-9-]+/)?[a-z0-9-]+\.[a-z0-9]+", name) or
                not re.fullmatch("[0-9a-f]{64}", member["sha256"]) or not 0 < size <= 64 * 1024**2):
            raise ValueError("inconsistent retired file")
        if (size > args.byte_limit or not all(key in reviewed for key in owners) or
                any(row[field] != "resolved" for field in ("image_catalog", "approval_catalog", "irp_catalog") if field in row)):
            continue
        # A v2 GC policy binds one receipt. Never mix collections in a batch.
        rank = min(reviewed[key] for key in owners)
        if best is None or rank < best:
            best = rank
            candidates = []
        if rank == best:
            candidates.append((size, name, row))
    if best is None:
        raise ValueError("no eligible routine files")
    selected = []
    remaining = args.byte_limit
    for size, _, row in sorted(candidates, key=lambda item: (-item[0], item[1])):
        if size <= remaining:
            selected.append(row)
            remaining -= size
            if len(selected) == 128 or not remaining:
                break
    return str(best[1]), selected


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--inventory", type=Path, required=True)
    parser.add_argument("--pool-stores", type=Path, metavar="COMPARISON",
                        help="apply --retire-excess-routine to named bytes across two to four compared stores")
    parser.add_argument("--pool-inventory", type=Path, action="append", default=[], metavar="INVENTORY",
                        help="next /retention inventory after --inventory in comparison order (one per additional store)")
    parser.add_argument("--guard-stores", type=Path, metavar="COMPARISON",
                        help="bind file GC to a /compare report, target first, then one to three required peers")
    parser.add_argument("--inventory-page", type=Path, action="append", default=[],
                        help="next /artifacts page in order for --gc-retired-routine (repeat for later pages)")
    selection = parser.add_mutually_exclusive_group(required=True)
    selection.add_argument("--path", action="append", dest="paths")
    selection.add_argument("--gc-retired-routine", type=Path, action="append", metavar="RECEIPT",
                           help="prepare a single GC batch from reviewed routine retirement receipts (repeatable)")
    selection.add_argument("--retire-collection", metavar="ID")
    selection.add_argument("--retire-excess-routine", metavar="TARGET_BYTES", type=int,
                           help="select one closed routine collection when its store-wide byte budget is exceeded")
    parser.add_argument("--from-retired-collection", metavar="ID", help="bind selected file paths to this collection's retirement receipt")
    parser.add_argument("--reason", required=True)
    parser.add_argument("--minimum-age-seconds", type=int, default=86400)
    parser.add_argument("--byte-limit", type=int, default=128 * 1024 * 1024)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    try:
        if (bool(args.pool_stores) != bool(args.pool_inventory) or
                (args.pool_stores and (args.retire_excess_routine is None or len(args.pool_inventory) > 3))):
            raise ValueError("pooling requires a comparison and ordered inventories with --retire-excess-routine")
        if args.inventory_page and not args.gc_retired_routine:
            raise ValueError("additional pages require routine file selection")
        if args.guard_stores and not (args.paths or args.gc_retired_routine):
            raise ValueError("peer protection applies to file GC only")
        snapshot = read_document(args.inventory, 64 * 1024**2)[1]
        if (snapshot["schema"] != "kn.evidence_store_inventory.v1" or snapshot["status"] != "verified" or
                snapshot["scope"] not in ("image_collection_namespace", "image_and_irp_collection_namespace") or snapshot["catalog_complete"] is not True or
                snapshot.get("artifact_page_status", "complete") not in ("not_requested", "complete", "more") or
                snapshot["membership_complete"] is not True or snapshot["artifact_inventory_complete"] is not True):
            raise ValueError("a complete store inventory is required")
        if (not args.reason or "\0" in args.reason or len(args.reason.encode("utf-16-le")) > 1024 or
                not 0 <= args.minimum_age_seconds <= 10 * 366 * 86400):
            raise ValueError("invalid explicit policy bounds")
        budget = args.retire_excess_routine
        if args.retire_collection is None and budget is None:
            sources = comparison_sources(args.guard_stores, snapshot) if args.guard_stores else []
            guards = [dict(directory_sha256=item["directory_sha256"]) for item in sources]
            policy = file_policy(args, snapshot, guards)
            if guards:
                policy = dict(schema="kn.evidence_gc_policy.v3", policy="kn.gc_preserve_peer_inputs.v1",
                              guarded_stores=guards, selection=policy)
        else:
            if args.pool_stores:
                snapshot, identifier, stores, position = pooled_choice(args, snapshot)
            else:
                identifier = args.retire_collection if budget is None else routine_candidate(
                    snapshot, budget, args.minimum_age_seconds, args.byte_limit)
            root = collection(snapshot, identifier)
            if (args.from_retired_collection is not None or root["status"] != "verified_prefix" or not 0 <= args.byte_limit <= 1024**3 or
                    any(not re.fullmatch("[0-9a-f]{64}", root[key]) for key in ("session_sha256", "head_sha256"))):
                raise ValueError("invalid retirement selection")
            policy = dict(schema="kn.evidence_retirement_policy.v1", collection_id=root["id"], session_sha256=root["session_sha256"],
                          head_sha256=root["head_sha256"], reason=args.reason, minimum_age_seconds=str(args.minimum_age_seconds),
                          exclusive_byte_limit=str(args.byte_limit))
            if args.pool_stores:
                policy.update(schema="kn.evidence_retirement_policy.v3", policy="kn.retire_pooled_routine_excess.v1",
                              pooled_routine_named_byte_target=str(budget), routine_stores=stores)
            elif budget is not None:
                policy.update(schema="kn.evidence_retirement_policy.v2", policy="kn.retire_routine_excess.v1",
                              routine_named_byte_target=str(budget), catalog_sha256=snapshot["catalog_sha256"],
                              artifacts_sha256=snapshot["artifacts_sha256"])
        raw = canonical(policy)
        if len(raw) > 128 * 1024:
            raise ValueError("policy too large")
        # Create-new only. An interrupted partial file is rejected by the collector;
        # it cannot authorize any deletion and is never silently overwritten here.
        with args.output.open("xb") as file:
            file.write(raw)
            file.flush()
            os.fsync(file.fileno())
    except (OSError, ValueError, KeyError, TypeError, UnicodeError, RecursionError) as error:
        print("Policy creation failed (" + type(error).__name__ + "); no deletion was requested.")
        return 1
    command = "gc" if args.paths or args.gc_retired_routine else "retire-collection"
    print(f"Private policy created. Preflight it with --offline !kmon {command}.")
    if args.pool_stores:
        print(f"Target is comparison store {position} (1-based). Supply /pool <root> for all others in comparison order.")
    if args.guard_stores:
        print("Supply /peer <root> for each peer in comparison order at preflight, apply and retry.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
