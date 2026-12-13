"""Compare recorded file open intervals, names and file keys across scheduler wait fragments."""
from etl_disk_waits import Unavailable
import etl_file_names as names
from owned_module_benchmark import check
from scheduler_files import duration, strings
import scheduler_lifetime_reader as reader


def collect(report, result, runtime, file_reader, limit, gaps):
    operations = report["scheduler_files"]
    if operations["totals"] is None:
        raise Unavailable("enclosing_operations_unavailable")
    contexts = operations["contexts"]
    if len(contexts) > limit:
        raise Unavailable("file_lifetime_budget")
    if not contexts:
        return [], []
    exe, image, etl, directory, files = runtime
    common = report["scheduler_disk"]["source"]
    pages = {i:{r["record_ordinal"]:r for r in q["page"]["operation_records"]}
             for i, q in enumerate(operations["operation_pages"]) if not q["includes_faults"]}
    ordinals = {n for q in operations["operation_pages"] for n in q["operation_selectors"]}
    selected = sorted({c[k] for c in contexts for k in ("file_start_record", "disk_completion_record")})
    query = dict(name_selectors=selected)
    result["name_query"] = query
    try:
        reader.read(*file_reader, [etl, common["source_sha256"], ",".join(map(str, selected)), "--file-names"], directory, files, query)
        labels, by_key = names.history_pages(query, selected, common, pages.values(), ordinals)
        joint = {r["record_ordinal"]:r for r in query["page"]["operation_records"]}
        ordinals.update(r["record_ordinal"] for r in query["page"]["name_history"]["records"])
    except Unavailable:
        # A missing name scan cannot invalidate the independent lifetime passes.
        gaps.add("name_records_unavailable")
        joint = None
    queries = result["lifetime_queries"]
    bindings, generations = [], []
    seen, histories, owners, completions, intervals = {}, {}, {}, {}, {}
    boundary_rows, header = {}, None
    for index, c in enumerate(contexts):
        n, disk, end = (c[k] for k in ("file_start_record", "disk_completion_record", "file_end_record"))
        original = pages[c["operation_page"]]
        key, found = names.sightings(labels, by_key, original, n, disk, end) if joint else (None, None)
        if n not in seen:
            item = dict(lifetime_selector=n, file_generation=None)
            seen[n] = len(queries)
            queries.append(item)
            reader.read(exe, image, ["--etl-file-lifetime", etl, "--sha256", common["source_sha256"], "--record", n],
                        directory, files, item)
            observed = reader.validate(item, common, original[n], original[end], ordinals)
            check(header is None or header == observed, "lifetime source changed across file operations")
            header = observed
            p = item["page"]
            scope = None if joint else c["operation_page"]
            obj = (joint or original)[n]["file_object_label"]
            if obj is not None:
                signature = (p["matching_boundaries"], p["unplaced_boundaries"], p["boundary_records"])
                check(histories.setdefault((scope, obj), signature) == signature, "file object history changed between operations")
                for row in p["boundary_records"]:
                    record = row["record_ordinal"]
                    check(record not in completions and owners.setdefault((scope, record), obj) == obj
                          and boundary_rows.setdefault(record, signature) == signature, "reused file boundary")
            opened = p["open_completion"]
            if opened["packet_status"] == "completed":
                stamp = opened["candidate_end"]["record_ordinal"]
                check(stamp not in boundary_rows and completions.setdefault(stamp, p["create_record"]) == p["create_record"],
                      "reused open completion")
            if p["lifetime_status"] == "bracketed":
                # An equal object label can span multiple close/create cycles.
                create = p["create_record"]
                if create not in intervals:
                    intervals[create] = len(generations)
                    generations.append(dict(create_record=create, open_end_record=opened["candidate_end"]["record_ordinal"],
                                            cleanup_record=p["cleanup_record"], close_record=p["close_record"], lifetime_indices=[]))
                item["file_generation"] = intervals[create]
                members = generations[intervals[create]]["lifetime_indices"]
                if members:
                    prior = queries[members[0]]["page"]
                    check(all(prior[k] == p[k] for k in ("open_completion", "cleanup_record", "close_record",
                                                         "open_path_status", "open_path_utf16le")), "different open evidence")
                members.append(seen[n])
        bindings.append(dict(file_context=index, lifetime_index=seen[n], key_relation=key, sightings=found))
    return bindings, generations


def fault_links(operations, bindings):
    matches = operations["fault_comparison"]
    if matches is None:
        return None
    rows = []
    for j, pair in enumerate(matches["pairs"]):
        disk = pair["disk_fields"]["fault_disk_object_value"]
        for f in pair["file_reads"]:
            i = f["file_context"]
            key = bindings[i]["key_relation"]
            # The disk completion is present in the name query and in the joint fault query.
            # Two unequal comparisons with that value imply nothing about the other operands.
            value = "unknown"
            if key == "equal" and disk in ("equal", "different"):
                value = disk
            elif disk == "equal" and key == "different":
                value = "different"
            rows.append(dict(fault_read_pair=j, file_context=i, fault_file_key_value=value,
                             fault_file_object_value=f["fault_file_object_value"]))
    return rows

def account(report, result, bindings):
    operations = report["scheduler_files"]
    disk = report["scheduler_disk"]
    generations = [result["lifetime_queries"][b["lifetime_index"]]["file_generation"] for b in bindings]
    rows = []
    counts = [dict(all_bracketed=0, some_bracketed=0, none_bracketed=0, no_context=0) for _ in range(2)]
    overlap = dict(shared_open=0, separate_opens=0, unresolved=0)
    support, contrary, unknown = [], [], []
    for i, part in enumerate(operations["fragments"]):
        elapsed = duration(disk["fragments"][i])
        active = []
        for link in part["file_links"]:
            candidates = [generations[j] for j in link["context_indices"]]
            confirmed = sorted({n for n in candidates if n is not None})
            if not candidates:
                state = "no_context"
            elif not confirmed:
                state = "none_bracketed"
            elif None in candidates or link["disks_without_context"]:
                state = "some_bracketed"
            else:
                state = "all_bracketed"
            counts[link["actor"]][state] += elapsed
            active.append(dict(actor=link["actor"], lifetime_coverage=state, file_generations=confirmed))
        common, verdict = [], None
        if len(active) == 2:
            common = sorted(set(active[0]["file_generations"]).intersection(active[1]["file_generations"]))
            if common:
                verdict = "shared_open"
                support.append(i)
            elif all(a["lifetime_coverage"] == "all_bracketed" for a in active):
                verdict = "separate_opens"
                contrary.append(i)
            else:
                verdict = "unresolved"
                unknown.append(i)
            overlap[verdict] += elapsed
        rows.append(dict(file_fragment=i, active_lifetimes=active, shared_generations=common, open_comparison=verdict))
    for actor, values in enumerate(counts):
        check(sum(values.values()) == int(disk["totals"]["actors"][actor]["disk_union_ticks"]),
              "file lifetime and request coverage differ")
    check(sum(overlap.values()) == int(disk["totals"]["by_side_ticks"]["both"]), "joint file coverage differs")
    totals = dict(actors=[dict(actor=i, lifetime_coverage_ticks=strings(values)) for i, values in enumerate(counts)],
                  shared_request_ticks=strings(overlap), hypothesis="at_least_one_observed_open_in_common",
                  supporting_open_fragments=support, contrary_open_fragments=contrary, unresolved_open_fragments=unknown,
                  unobserved="path_at_io_and_wait_dependency",
                  next_observation="capture_open_to_close_and_waited_object_completion", attributed_delay_ticks=None)
    return rows, totals


def measure(report, runtime, file_reader, limit):
    operations = report["scheduler_files"]
    gaps = set(operations["scope_gaps"])
    result = dict(context_limit=limit, name_query=None, lifetime_queries=[], context_bindings=None,
                  observed_opens=None, fault_key_links=None, fragments=None, totals=None, point=None,
                  persistent_file_identity_established=False, path_at_io=None, causal_wait_established=False)
    try:
        bindings, generations = collect(report, result, runtime, file_reader, limit, gaps)
        links = fault_links(operations, bindings)
        rows, totals = account(report, result, bindings)
        if any(q["file_generation"] is None for q in result["lifetime_queries"]):
            gaps.add("file_lifetime_unconfirmed")
        if operations["totals"]["requests_without_file_context"]:
            gaps.add("disk_without_enclosing_file")
        result.update(context_bindings=bindings, observed_opens=generations, fault_key_links=links, fragments=rows, totals=totals)
        if operations["point"] is not None:
            point = operations["point"]
            current = point["file_fragment"]
            indices = [] if current is None else [j for link in operations["fragments"][current]["file_links"]
                                                    for j in link["context_indices"]]
            result["point"] = dict(point, lifetime_bindings=indices)
    except Unavailable as exc:
        gaps.add(str(exc))
    result.update(scope_gaps=sorted(gaps), status="partial" if gaps else "evaluated")
    return result
