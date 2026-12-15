"""Check file and disk generations against the issuer's observed waits in a marked ETL."""
from collections import defaultdict

from etl_activity_waits import tick
from etl_disk_waits import MAX_INTERSECTIONS, Unavailable
from etl_file_operations import CONTEXTS_PER_PAGE, LIMIT, OPS
from owned_module_benchmark import check, decimal, fields, uint
from saved_etl_comparison import MIB
import scheduler_lifetime_reader as lifetime
from scheduler_io_wake import position


ENDPOINTS = ("file_start_record", "disk_init_record", "disk_completion_record", "file_end_record")
INCOMPLETE = ("file_completion_unconfirmed", "disk_completion_unconfirmed", "file_start_unverified",
              "issuer_lifetime_unconfirmed", "containment_unconfirmed")
MAX_PAGE_BYTES = 16*MIB


def packet_neighbors(disk):
    # The SDK labels the entire history of each selected packet, including
    # other issuers. Map its disk ordinals back to original ETW ordinals.
    events = {e["disk_event_ordinal"]: e for q in disk["native_pages"] for e in q["page"]["disk_events"]}
    histories = defaultdict(list)
    for e in disk["sdk_query"]["page"]["events"]:
        key = (e["packet_first_ordinal"], e["logger_id"], e["pointer_bytes"])
        histories[key].append(events[e["disk_ordinal"]])
    adjacent = {}
    for rows in histories.values():
        for i, event in enumerate(rows):
            if event["phase"] == "initiation":
                adjacent[event["record_ordinal"]] = (event, rows[i-1] if i else None, rows[i+1:i+3])
    return adjacent


def disk_record(row, original, start, count, *, terminal=False):
    op = lifetime.envelope(row, start, (original["opcode"],), count)
    w = start["pointer_bytes"]
    size = 36+2*w if op in (10, 11) else 20+w if op == 14 else 4+w
    count_bytes = original["transfer_bytes"] if terminal and op != 14 else None
    check(all(row[k] == original[k] for k in ("record_ordinal", "raw_timestamp", "logger_id", "pointer_bytes", "version"))
          and uint(row["issuing_tid"]) == original["reported_issuing_tid"] and row["payload_bytes"] == size
          and row["file_offset"] is row["requested_bytes"] is row["ntstatus"] is None
          and row["transferred_bytes"] == (str(count_bytes) if count_bytes is not None else None),
          "different disk packet endpoint")


def disk_history(view, start, count, request, adjacent):
    init, prior, following = adjacent[request["init_record"]]
    end = view["disk_candidate_end"]
    check(following and following[0]["phase"] == "completion" and
          following[0]["record_ordinal"] == request["complete_record"], "conflicting SDK packet generation")
    done = following[0]
    disk_record(view["disk_init"], init, start, count)
    disk_record(end, done, start, count, terminal=True)
    check(uint(view["disk_number"]) == done["disk_number"] and
          view["disk_response_ticks"] == request["reported_response_ticks"], "different disk completion")
    for key, neighbor, phase in (("same_value_previous_end", prior, "completion"),
                                 ("same_value_next_init", following[1] if len(following) > 1 else None, "initiation")):
        row = view[key]
        if neighbor is None:
            check(row is None, "extra disk generation")
            continue
        check(neighbor["phase"] == phase, "ambiguous disk generation")
        disk_record(row, neighbor, start, count)
        check(lifetime.before(row, view["disk_init"]) if phase == "completion" else lifetime.before(end, row),
              "overlapping disk generation")


def issuer(view, window, start, count):
    pair = window["thread_evidence"]
    check(view["thread_bracket"] == pair["relation"] and uint(view["issuing_pid"]) == pair["paired_record_pid"],
          "different issuing process")
    for side in ("before", "after"):
        row, point = view["issuer_"+side], pair[side]
        lifetime.validate_row(row, start, (point["opcode"],), count)
        check(row["issuing_tid"] is None and row["payload_bytes"] >= 16+7*start["pointer_bytes"] and
              all(row[k] == point[k] for k in ("record_ordinal", "raw_timestamp", "logger_id")),
              "different issuing thread generation")


def validate_pair(query, common, window, context, original, ordinals, request, histories, names):
    page = query["page"]
    start, init, done, end = (original[context[k]] for k in ENDPOINTS)
    header = lifetime.validate(query, common, start, end, ordinals, file_disk=True)
    view = page["file_disk_lifetime"]
    fields(view, "requested_disk_init relation_status disk_provider_guid thread_provider_guid disk_packet_status "
           "unplaced_disk_records first_disk_conflict disk_init disk_candidate_end disk_number disk_response_ticks "
           "same_value_previous_end same_value_next_init thread_bracket issuing_pid issuer_before issuer_after "
           "file_disk_candidate same_request_established cause_established", "file and disk observation")
    status, edge = view["relation_status"], view["file_disk_candidate"]
    check(uint(view["requested_disk_init"]) == init["record_ordinal"] and
          view["disk_provider_guid"] == "3d6fa8d4-fe05-11d0-9dda-00c04fd7ba7c" and
          view["thread_provider_guid"] == "3d6fa8d1-fe05-11d0-9dda-00c04fd7ba7c" and
          view["same_request_established"] is view["cause_established"] is False, "different selector, provider or claim")
    if status in INCOMPLETE:
        check(edge is None, "candidate on incomplete evidence")
        raise Unavailable(status)
    check(status == "temporal_candidate" and view["disk_packet_status"] == page["io_completion"]["packet_status"] == "completed"
          and not uint(view["unplaced_disk_records"]) and view["first_disk_conflict"] is None, "incomplete packet history")
    count = common["records_seen"]
    issuer(view, window, start, count)
    disk_history(view, start, count, request, histories)
    fields(edge, "file_start_record disk_init_record disk_completion_record file_end_record before_disk_ticks disk_elapsed_ticks "
           "after_disk_ticks packet_value file_object_value file_key_to_disk_object", "native nesting")
    check(all(uint(edge[k]) == context[k] for k in ENDPOINTS) and
          all(edge[k] == context[k] for k in ("packet_value", "file_object_value")) and
          edge["file_key_to_disk_object"] in ("equal", "different", "unreported"), "different cross-layer comparison")
    if names is not None:
        check(names["key_relation"] == edge["file_key_to_disk_object"] and
              all(names[k] == context[k] for k in ("file_start_record", "disk_completion_record", "file_end_record")),
              "different name operands")
    points = (start, init, done, end)
    check(tuple(p["opcode"] for p in points) == (*OPS[request["operation"]], 76) and
          all(p["issuing_tid"] == window["start"]["header_thread_id"] for p in points[:3]),
          "different operation or issuer")
    for left, right, k in zip(points, points[1:], ("before_disk_ticks", "disk_elapsed_ticks", "after_disk_ticks")):
        check(lifetime.before(left, right) and edge[k] == context[k] and
              decimal(edge[k]) == tick(right["raw_timestamp"])-tick(left["raw_timestamp"]), "different nested duration")
    return header


def collect(read, common, window, disk, operations, names, result, gaps):
    contexts = operations["summary"]["contexts"]
    if not contexts:
        return
    if len(contexts) > LIMIT:
        raise Unavailable("file_context_limit")
    histories = packet_neighbors(disk)
    requests = {r["table_row"]: r for r in disk["summary"]["requests"]}
    batches = [{r["record_ordinal"]: r for r in q["page"]["operation_records"]} for q in operations["native_pages"]]
    ordinals = set().union(*batches)
    by_file, by_disk, by_record = {}, {}, {}
    header, size = None, 0
    for i, context in enumerate(contexts):
        start, init = context["file_start_record"], context["disk_init_record"]
        query = read(start, init)
        result["native_queries"].append(query)
        query["file_context"] = i
        receipt = query["reader"]
        size += uint(receipt["stdout_bytes"])
        if size > MAX_PAGE_BYTES:
            query.update(page=None, binding_status="lifetime_page_budget")
            raise Unavailable("lifetime_page_budget")
        try:
            page = query["page"]
            if page is None or receipt["exit_code"] not in (0, 1) or receipt["stderr_bytes"]:
                raise Unavailable("file_disk_reader_unavailable")
            original = batches[i//CONTEXTS_PER_PAGE]
            request = requests[context["disk_table_row"]]
            named = names["summary"]["contexts"][i] if names and names["status"] == "compared" else None
            observed = validate_pair(query, common, window, context, original, ordinals, request, histories, named)
            check(header is None or header == observed, "file and disk coverage changed")
            header = observed
            view = page["file_disk_lifetime"]
            # Multiple enclosing writes and multiple disk requests per file
            # are both valid. Their repeated source observations must agree.
            file_part = {k: v for k, v in page.items() if k != "file_disk_lifetime"}
            disk_part = {k: v for k, v in view.items() if k != "file_disk_candidate"}
            check(by_file.setdefault(start, file_part) == file_part and by_disk.setdefault(init, disk_part) == disk_part,
                  "inconsistent repeated lifetime")
            for k in ("issuer_before", "issuer_after", "disk_init", "disk_candidate_end",
                      "same_value_previous_end", "same_value_next_init"):
                point = view[k]
                if point:
                    check(by_record.setdefault(point["record_ordinal"], point["payload_sha256"]) == point["payload_sha256"],
                          "different payload on repeated original event")
            query["binding_status"] = "temporal_candidate"
        except Unavailable as exc:
            query["binding_status"] = str(exc)
            gaps.add(str(exc))


def placement(index, query, episode):
    result = dict(file_context=index, interval_ordinal=episode["interval_ordinal"],
                  request_wait_order="unresolved", request_wait_records=None, endpoint_phases=None, segment_ticks=None)
    if query["binding_status"] != "temporal_candidate":
        return result
    page = query["page"]
    view = page["file_disk_lifetime"]
    points = (page["file_start"], view["disk_init"], view["disk_candidate_end"], page["io_completion"]["candidate_end"])
    ordered = (points[0], points[1], episode["switch_out"], points[2], episode["ready_event"],
               episode["switch_in"], points[3])
    labels = ("file_start", "disk_init", "switch_out", "disk_end", "ready", "switch_in", "file_end")
    result["request_wait_records"] = {name: p["record_ordinal"] for name, p in zip(labels, ordered)}
    phases = [position(p["record_ordinal"], tick(p["raw_timestamp"]), episode) for p in points]
    result["endpoint_phases"] = dict(zip(ENDPOINTS, phases))
    if "unresolved" in phases:
        return result
    if phases != ["before_wait", "before_wait", "waiting", "after_dispatch"]:
        result["request_wait_order"] = "other_order"
        return result
    check(all(lifetime.before(a, b) for a, b in zip(ordered, ordered[1:])), "invalid request and wait ordering")
    labels = ("file_to_disk_init", "disk_init_to_switch_out", "switch_out_to_disk_end",
              "disk_end_to_ready", "ready_to_switch_in", "switch_in_to_file_end")
    result.update(request_wait_order="observed", segment_ticks={
        name: str(tick(b["raw_timestamp"])-tick(a["raw_timestamp"])) for name, a, b in zip(labels, ordered, ordered[1:])})
    return result


def account(summary, operations, queries, episodes, gaps):
    # A wait may overlap multiple disk rows and a row may recur in many
    # fragments. Never sum the per-pair segment durations across requests.
    contexts = defaultdict(list)
    for i, c in enumerate(operations["summary"]["contexts"]):
        contexts[c["disk_table_row"]].append(i)
    requests = {r["table_row"] for r in summary["requests"]}
    missing = sorted(requests-contexts.keys())
    check(missing == operations["summary"]["disk_rows_without_file_context"], "missing disk rows changed")
    if missing:
        gaps.add("disk_without_file_context")
    active, placed = set(), {}
    fragments, comparisons = [], []
    totals = dict(observed=0, other_order=0, unresolved=0)
    refs = last = 0
    for j, span in enumerate(summary["overlaps"]):
        if span["state"] != "waiting_before_ready":
            continue
        lo, hi = tick(span["start_qpc"]), tick(span["stop_qpc"])
        episode = episodes[span["switch_start_record"]]
        check(last <= lo < hi and tick(episode["switch_out"]["raw_timestamp"]) <= lo < hi <= tick(episode["ready_event"]["raw_timestamp"])
              and span["ready_record"] == episode["ready_event"]["record_ordinal"]
              and span["switch_stop_record"] == episode["switch_in"]["record_ordinal"], "different waiting overlap")
        last = hi
        indices, absent = [], []
        for row in span["table_rows"]:
            active.add(row)
            if not contexts[row]:
                absent.append(row)
            for i in contexts[row]:
                refs += 1
                if refs > MAX_INTERSECTIONS:
                    raise Unavailable("request_wait_link_limit")
                key = (i, episode["interval_ordinal"])
                if key not in placed:
                    placed[key] = len(comparisons)
                    value = placement(i, queries[i], episode)
                    comparisons.append(value)
                    if value["request_wait_order"] == "unresolved":
                        gaps.add("request_wait_order_unresolved")
                indices.append(placed[key])
        orders = {comparisons[i]["request_wait_order"] for i in indices}
        if "observed" in orders:
            state = "observed"
        elif absent or "unresolved" in orders:
            state = "unresolved"
        else:
            state = "other_order"
        totals[state] += hi-lo
        fragments.append(dict(disk_overlap=j, interval_ordinal=episode["interval_ordinal"], comparison_indices=indices,
                              unresolved_disk_rows=absent, request_wait_order=state))
    check(sum(totals.values()) == decimal(summary["waiting_before_ready_ticks"]), "request wait accounting differs")
    return dict(comparisons=comparisons, waiting_fragments=fragments, disk_rows_without_file_context=missing,
                disk_rows_without_wait_overlap=sorted(requests-active),
                request_wait_ticks={k: str(v) for k, v in totals.items()})


def measure(read, common, window, result, episodes):
    disk, operations = result["disk_requests"], result["file_operations"]
    out = dict(status="file_operations_unavailable", native_queries=[], summary=None, gaps=[],
               same_request_established=False, cause_established=False, attributed_delay_ticks=None)
    if operations["status"] not in ("compared", "no_disk_requests"):
        return out
    gaps = set()
    try:
        collect(read, common, window, disk, operations, result.get("file_names"), out, gaps)
        out["summary"] = account(disk["summary"], operations, out["native_queries"], episodes, gaps)
        out["status"] = "partial" if gaps else operations["status"]
    except Unavailable as exc:
        out["status"] = str(exc)
    except (KeyError, TypeError, IndexError, ValueError, RecursionError):
        out["status"] = "inconsistent_file_disk_evidence"
    out["gaps"] = sorted(gaps)
    return out
