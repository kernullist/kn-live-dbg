"""Compare enclosing file operations and competing read explanations for shared scheduler windows."""
from collections import defaultdict

from etl_disk_waits import Unavailable
import etl_file_operations as operations
from mutex_wait_evidence import tick
from owned_module_benchmark import check
from scheduler_file_reader import Records


MAX_REFERENCES = 65536
VERDICTS = ("one_match", "several_matches", "different", "incomplete", "no_read")


def duration(span):
    a, b = map(tick, span["qpc"])
    check(a < b, "empty file comparison")
    return b-a


def strings(values):
    return {k:str(v) for k, v in values.items()}


def file_coverage(disks, contexts):
    """Evaluate the active requests as a set. Nested file activities must not multiply elapsed time."""
    by_disk = defaultdict(list)
    for i, c in enumerate(contexts):
        by_disk[c["disk_index"]].append(i)
    rows = []
    references = 0
    counts = [dict(all_enclosed=0, some_enclosed=0, none_enclosed=0) for _ in range(2)]
    for n, span in enumerate(disks["fragments"]):
        active = [[], []]
        for j in span["disk_indices"]:
            active[disks["requests"][j]["actor"]].append(j)
        links = []
        for side, group in enumerate(active):
            if not group:
                continue
            known = [i for j in group for i in by_disk[j]]
            missing = [j for j in group if not by_disk[j]]
            references += len(known)+len(missing)
            if references > MAX_REFERENCES:
                raise Unavailable("file_link_budget")
            state = "none_enclosed" if not known else "some_enclosed" if missing else "all_enclosed"
            counts[side][state] += duration(span)
            links.append(dict(actor=side, file_coverage=state, context_indices=known, disks_without_context=missing))
        rows.append(dict(disk_fragment=n, file_links=links))
    totals = []
    for side, bucket in enumerate(counts):
        check(sum(bucket.values()) == int(disks["totals"]["actors"][side]["disk_union_ticks"]),
              "file coverage differs from disk union")
        totals.append(dict(actor=side, file_coverage_ticks=strings(bucket)))
    return rows, dict(actors=totals, requests_without_file_context=[j for j in range(len(disks["requests"])) if not by_disk[j]])


def candidates(report):
    """Build only same-actor pairs observed together in a guarded fragment. Share pairs across all such fragments."""
    disks, faults = report["scheduler_disk"], report["scheduler_faults"]
    if disks["fault_overlaps"] is None:
        raise Unavailable("file_fault_overlap_unavailable")
    lookup, entries, references = {}, [], 0
    for n, intersection in enumerate(disks["fault_overlaps"]):
        disk = disks["fragments"][intersection["disk_fragment"]]
        fault = faults["fragments"][intersection["fault_fragment"]]
        for side in intersection["shared_actors"]:
            reads = [j for j in disk["disk_indices"] if disks["requests"][j]["actor"] == side
                     and disks["requests"][j]["operation"] == "read"]
            selected = [i for i in fault["fault_indices"] if faults["selected"][i]["actor"] == side]
            references += 1+len(reads)*len(selected)
            if references > MAX_REFERENCES:
                raise Unavailable("fault_file_link_budget")
            indices = []
            for j in reads:
                for i in selected:
                    k = lookup.setdefault((i, j), len(lookup))
                    indices.append(k)
            entries.append(dict(disk_fault_overlap=n, actor=side, read_pairs=indices))
    return list(lookup), entries


def verdict(results):
    if not results:
        return "no_read"
    if results.count(True) > 1:
        return "several_matches"
    if None in results:
        return "incomplete"
    return "one_match" if any(results) else "different"


def compare(report, reader):
    disks = report["scheduler_disk"]
    keys, spans = candidates(report)
    pairs = reader.comparisons(keys)
    actors = []
    for side in (0, 1):
        disk_ticks, file_ticks = dict.fromkeys(VERDICTS, 0), dict.fromkeys(VERDICTS, 0)
        positive, negative, open_items = [], [], []
        for index, span in enumerate(spans):
            if span["actor"] != side:
                continue
            selected = [pairs[i] for i in span["read_pairs"]]
            disk = verdict([p["disk_fields"]["disk_read_fields_match"] for p in selected])
            file = verdict([value for p in selected for value in
                            ([c["file_read_fields_match"] for c in p["file_reads"]] or [None])])
            elapsed = duration(disks["fault_overlaps"][span["disk_fault_overlap"]])
            span.update(disk_verdict=disk, file_verdict=file)
            disk_ticks[disk] += elapsed
            file_ticks[file] += elapsed
            if file == "one_match":
                positive.append(index)
            elif file == "different":
                negative.append(index)
            else:
                open_items.append(index)
        check(sum(file_ticks.values()) == sum(disk_ticks.values()) ==
              int(disks["totals"]["actors"][side]["concurrent_fault_ticks"]), "fault and file totals differ")
        actors.append(dict(actor=side, disk_verdict_ticks=strings(disk_ticks), file_verdict_ticks=strings(file_ticks),
            hypothesis="one_enclosing_file_read_matches_fault_fields", supporting_file_spans=positive,
            contrary_file_spans=negative, unresolved_file_spans=open_items,
            unobserved="persistent_file_identity_and_wait_dependency",
            next_observation="verify_file_lifetime_and_completion_to_wakeup_path", attributed_delay_ticks=None))
    return dict(pairs=pairs, spans=spans, actors=actors)


def locate(report, result):
    disks = report["scheduler_disk"]
    point = disks["point"]
    if point is None:
        return None
    current = point["disk_fragment"]
    indices = None
    comparison = result["fault_comparison"]
    if comparison is not None:
        indices = []
        for n, entry in enumerate(comparison["spans"]):
            part = disks["fault_overlaps"][entry["disk_fault_overlap"]]
            if part["disk_fragment"] == current and tick(part["qpc"][0]) <= tick(point["qpc"]) < tick(part["qpc"][1]):
                indices.append(n)
    return dict(point, file_fragment=current, fault_file_spans=indices)


def measure(report, runtime, file_reader, etl, folder, files, with_faults, limit):
    disks = report["scheduler_disk"]
    gaps = set(disks["scope_gaps"])
    result = dict(file_record_reader_sha256=file_reader[1], file_tables=operations.TABLES,
                  file_queries=[], operation_pages=[], contexts=[], fragments=[], totals=None, point=None,
                  compare_faults=with_faults, fault_comparison=None, same_file_identity_established=False,
                  causal_wait_established=False)
    try:
        if disks["totals"] is None:
            raise Unavailable("file_disk_comparison_unavailable")
        source = Records(report, runtime, file_reader[0], etl, folder, files, result, limit)
        contexts = source.contexts()
        fragments, totals = file_coverage(disks, contexts)
        result.update(contexts=contexts, fragments=fragments, totals=totals)
        if with_faults:
            result["fault_comparison"] = compare(report, source)
    except Unavailable as exc:
        gaps.add(str(exc))
    if result["totals"] is not None:
        result["point"] = locate(report, result)
    result.update(scope_gaps=sorted(gaps), status="partial" if gaps else "evaluated")
    return result
