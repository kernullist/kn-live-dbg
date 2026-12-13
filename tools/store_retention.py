"""Stable retention observations for stopped source and recovered Windows stores."""
from collections import Counter
import ctypes as c
import os
import re

from etl_reader_process import file_hash
from owned_module_benchmark import check
from saved_etl_comparison import digest
from windows_private_archive import held


PRIORITIES = ("first_observation", "observation_gap", "unclassified", "routine_only", "empty")
LEDGERS = {"kn.image_read_session.v1", "kn.irp_capture_session.v1", "kn.image_capture_session.v1",
           "kn.image_approval_session.v1", "kn.image_scope_approval_session.v1", "kn.image_source_session.v1"}
MAX_COLLECTIONS = 1024
MAX_BYTES = 8 << 30
MAX_JSON = 2 << 20
MAX_PATHS = 65536


def positive(value):
    check(type(value) is str and re.fullmatch("[1-9][0-9]{0,19}", value) and int(value) < 1 << 64,
          "invalid_retention_number")
    return int(value)


def check_closures(reader, root, entries, observations):
    """Read FILE_BASIC_INFO and the digest from the same held terminal segment."""
    import msvcrt
    files = reader.retention_files
    for entry in entries:
        reader.budget()
        key = entry["id"]
        positive(key)
        count = positive(entry["committed_segments"])
        check(entry["closed"] is True and entry["status"] == "verified_prefix", "retention_not_closed")
        name = root / "collections" / key / "journal-segments" / f"{count:020}.knjseg"
        with held(files, name) as stream:
            basic = (c.c_longlong * 5)()
            handle = msvcrt.get_osfhandle(stream.fileno())
            check(files.info(handle, 0, basic, c.sizeof(basic)) and
                  basic[2] == positive(observations[key]["closure_last_write_filetime"]), "closure_time_changed")
            check(0 < os.fstat(stream.fileno()).st_size <= MAX_JSON and file_hash(stream) == entry["head_sha256"],
                  "closure_segment_changed")


def stable_page(page):
    # The inventory observation time changes on each call. The final
    # segment's own last-write time is a different value and must agree.
    report = page["collection_retention"]
    check(report["schema"] == "kn.evidence_collection_retention.v1" and report["status"] == "verified",
          "retention_unavailable")
    positive(report.pop("observed_filetime"))
    return report


def usage(paths, size):
    return dict(retention_paths=paths, retention_named_bytes=size)


def summarize(reader, root, header, members):
    report = header["collection_retention"]
    entries = header["collections"]
    check(len(entries) == len(report["roots"]) <= MAX_COLLECTIONS, "retention_root_count")
    roots = {row["collection_id"]: row for row in report["roots"]}
    check(len(roots) == len(entries) and roots.keys() == {entry["id"] for entry in entries} and
          all(row["class"] in PRIORITIES for row in roots.values()), "retention_roots_changed")
    check_closures(reader, root, entries, roots)
    observations = [dict(collection_id=entry["id"], head_sha256=digest(entry["head_sha256"]),
                         retention_priority=roots[entry["id"]]["class"],
                         closure_last_write_filetime=roots[entry["id"]]["closure_last_write_filetime"])
                    for entry in sorted(entries, key=lambda row: int(row["id"]))]

    # Charge a named original once at its strongest active owner. A
    # failure ledger never consumes a class's original-file budget.
    paths, sizes, routine, exclusive = Counter(), Counter(), Counter(), Counter()
    for member, owners, _ in members.values():
        if not owners:
            continue
        check(len(set(owners)) == len(owners) and roots.keys() >= set(owners), "retention_owner_mismatch")
        lane = "ledger" if member["schema"] in LEDGERS else min(
            (roots[key]["class"] for key in owners), key=PRIORITIES.index)
        size = positive(member["bytes"])
        paths[lane] += 1
        sizes[lane] += size
        if lane == "routine_only":
            routine.update(owners)
            if len(owners) == 1:
                exclusive[owners[0]] += size
    check(str(sum(sizes.values())) == header["unique_path_bytes"] and
          str(len(members) - sum(paths.values())) == header["unattributed_files"], "retention_coverage")
    check(all(row["routine_paths"] == str(routine[key]) and row["exclusive_routine_bytes"] == str(exclusive[key])
              for key, row in roots.items()), "retention_routine_mismatch")
    check([row["class"] for row in report["classes"]] == list(PRIORITIES), "retention_classes_changed")
    for lane, item in zip((*PRIORITIES, "ledger"), [*report["classes"], report["failure_ledgers"]]):
        check(item["paths"] == str(paths[lane]) and item["named_bytes"] == str(sizes[lane]),
              "retention_budget_mismatch")
    return dict(retention_roots=observations,
                retention_classes=[dict(retention_priority=k, **usage(paths[k], sizes[k])) for k in PRIORITIES],
                retention_failure_ledgers=usage(paths["ledger"], sizes["ledger"]))


def checked_sources(sources):
    """Bound the historical facts decoded from a separately pinned checkpoint."""
    check(type(sources) is list and 2 <= len(sources) <= 4, "retention_source_count")
    directories = set()
    result = []
    for source in sources:
        directory = digest(source["directory_sha256"])
        check(directory not in directories, "retention_source_repeated")
        directories.add(directory)
        rows = source["retention_roots"]
        check(type(rows) is list and len(rows) <= MAX_COLLECTIONS, "retention_root_count")
        previous, roots = 0, []
        for row in rows:
            key = positive(row["collection_id"])
            check(key > previous and row["retention_priority"] in PRIORITIES, "invalid_retention_root")
            previous = key
            positive(row["closure_last_write_filetime"])
            roots.append(dict(collection_id=row["collection_id"], head_sha256=digest(row["head_sha256"]),
                              retention_priority=row["retention_priority"],
                              closure_last_write_filetime=row["closure_last_write_filetime"]))
        classes = source["retention_classes"]
        check(type(classes) is list and len(classes) == len(PRIORITIES), "invalid_retention_classes")
        totals = []
        for row in [*classes, source["retention_failure_ledgers"]]:
            paths, size = row["retention_paths"], row["retention_named_bytes"]
            check(type(paths) is int and type(size) is int and 0 <= paths <= size and bool(paths) == bool(size),
                  "invalid_retention_usage")
            totals.append(usage(paths, size))
        check(sum(t["retention_paths"] for t in totals) <= MAX_PATHS and
              sum(t["retention_named_bytes"] for t in totals) <= MAX_BYTES, "retention_usage_limit")
        result.append(dict(directory_sha256=directory, retention_roots=roots,
                           retention_classes=[dict(retention_priority=k, **t) for k, t in zip(PRIORITIES, totals[:-1])],
                           retention_failure_ledgers=totals[-1]))
    return result


def check_history(sources, recovered):
    # A collection may be present under several origins with different
    # local write times and priorities, but it can only have one history.
    heads = {row["collection_id"]: row["head_sha256"] for row in recovered["retention_roots"]}
    covered = set()
    for source in sources:
        for row in source["retention_roots"]:
            key = row["collection_id"]
            check(heads.get(key) == row["head_sha256"], "retention_history_changed")
            covered.add(key)
    check(covered == heads.keys(), "retention_history_incomplete")
