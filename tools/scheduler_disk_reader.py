"""Compare disk requests with both selected thread generations and a single original disk event stream."""
import etl_disk_waits as disk
from etl_reader_process import reader_receipt, run_reader
from mutex_wait_evidence import decode, tick
from owned_module_benchmark import check
from saved_etl_comparison import MIB, original


def read(program, binary, args, folder, files, entry):
    attempt = run_reader(program, list(map(str, args)), folder, 60000, 2*MIB, files, binary)
    receipt = reader_receipt(attempt)
    entry.update(reader=receipt, page=None)
    raw, complete = original(attempt["stdout"], 2*MIB)
    if (receipt["state"] != "exited" or receipt["exit_code"] != 0 or receipt["stderr_bytes"] or not raw or not complete
            or receipt["image_binding"] != dict(status="matched", win32_status=0)):
        raise disk.Unavailable("disk_reader_unavailable")
    entry["page"] = decode(raw)
    return entry


def scopes(report):
    """One SDK filter per contributing thread bracket, from the first guarded tick to the last exclusive stop."""
    processes = report["scheduler_processes"]
    grouped = {}
    for i, (link, window) in enumerate(zip(processes["phase_links"], report["scheduler_phases"]["windows"], strict=True)):
        check(link["phase_window"] == i, "wrong process window")
        for side, n in enumerate(link["actor_bindings"]):
            if n is None:
                raise disk.Unavailable("disk_issuer_process_unconfirmed")
            actor = report["actors"][side]
            binding = processes["bindings"][n]
            ep = actor["episodes"][window["episode_indices"][side]]
            check(binding["actor"] == side and binding["tid"] == actor["tid"] and
                  ep["thread_records"] == binding["thread_records"], "different disk issuer generation")
            grouped.setdefault(n, [side, window["qpc"][0], None])[2] = window["qpc"][1]
    for n, (side, lo, hi) in grouped.items():
        a = report["actors"][side]
        records = processes["bindings"][n]["thread_records"]
        left, right = [r for r in a["lifetimes"]["boundaries"] if r["record_ordinal"] in records]
        check(tick(left["raw_timestamp"]) < tick(lo) < tick(hi) < tick(right["raw_timestamp"]),
              "disk range outside thread generation")
        # Use the same filter interface as activity waits. These are query bounds, never marker observations.
        window = dict(start=dict(header_process_id=a["pid"], header_thread_id=a["tid"], logger_id=left["logger_id"],
                                 raw_timestamp=lo), stop=dict(raw_timestamp=hi), thread_evidence=dict(before=left, after=right))
        yield n, side, window


def collect(report, reader, runtime, result, limit):
    exe, image, etl, folder, files = reader
    common = result["source"]
    pages = result["native_pages"]
    projections = result["disk_queries"]
    work = list(scopes(report))
    result["requested_disk_queries"] = len(work)
    if not work:
        raise disk.Unavailable("no_guarded_phase_window")
    if len(work) > limit:
        raise disk.Unavailable("disk_query_budget")

    def page(cursor, count):
        index = cursor//128
        if index == len(pages):
            pages.append({})
            read(exe, image, ["--etl-disk-io", etl, "--sha256", common["source_sha256"], "--after", cursor,
                              "--limit", count], folder, files, pages[index])
        return pages[index]

    requests = []
    events, used, histories = {}, set(), {}
    prior = None
    for n, side, window in work:
        a, b = window["start"], window["stop"]
        pid, tid = a["header_process_id"], a["header_thread_id"]
        query = dict(issuer_binding=n, actor=side, disk_filter_qpc=[a["raw_timestamp"], b["raw_timestamp"]])
        projections.append(query)
        doc = read(*runtime[:2], [etl, pid, tid, *query["disk_filter_qpc"]], folder, files, query)["page"]
        packets, activities = disk.projection(doc, common, window)
        identity = (doc["activity_rows"], doc["disk_events"], doc["clock"]["reference_qpc"], doc["clock"]["reference_ns"])
        check(prior is None or prior == identity, "disk table changed between queries")
        prior = identity
        native = disk.native_endpoints(page, doc, common, tid, [])
        if not doc["disk_events"]:
            raise disk.Unavailable("disk_events_unobserved")
        for key, stream in packets.items():
            check(histories.setdefault(key, stream) == stream, "inconsistent disk packet history")
            for event in stream:
                check(events.setdefault(event["disk_ordinal"], event) == event, "inconsistent disk event projection")
        selected = disk.pairs(window, packets, activities)
        for row in disk.bind(window, selected, native):
            keys = [("table", row["table_row"]), ("event", row["init_disk_ordinal"]), ("event", row["complete_disk_ordinal"])]
            check(used.isdisjoint(keys), "reused disk table row or endpoint")
            used.update(keys)
            del row["following_ready_in_wait"]
            row.update(actor=side, issuer_binding=n, disk_query=len(projections)-1)
            requests.append(row)
    return sorted(requests, key=lambda r: r["init_record"])
