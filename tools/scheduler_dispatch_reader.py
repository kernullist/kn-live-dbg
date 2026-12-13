"""Check the original CSwitch endpoints, thread generations and SDK CPU slices before dispatch."""
from bisect import bisect_right
from collections import defaultdict

import etl_traceprocessor as sdk
from mutex_wait_evidence import decode, tick
from owned_module_benchmark import check, fields, uint


PROVIDER = "3d6fa8d1-fe05-11d0-9dda-00c04fd7ba7c"
LIMIT = 768
HEADER = ("schema source_sha256 source_bytes qpc_hz lost_events lost_buffers provider "
          "loaded_processing_modules switch_rows boundary_rows slice_rows unsupported_count")


class Unavailable(Exception):
    """The selected Ready periods cannot be measured completely."""


def target(report, side, index):
    actor = report["actors"][side]
    episode = actor["episodes"][index]
    end = episode["switch_in"]
    if end["cpu_field"] != "processor_index" or episode["sdk_status"] != "matched":
        raise Unavailable("dispatch_processor_unconfirmed")
    start, stop = tick(episode["ready_event"]["raw_timestamp"]), tick(end["raw_timestamp"])
    return dict(actor=side, episode=index, cpu=end["cpu"], tid=actor["tid"], logger=end["logger_id"],
                start=start, stop=stop, key=f'{end["cpu"]},{start},{stop}')


def targets(report):
    """Select one range per distinct Ready episode, in first-window order."""
    work = {}
    for w in report["scheduler_phases"]["windows"]:
        for side, index in enumerate(w["episode_indices"]):
            if w["states"][side] != "ready" or (side, index) in work:
                continue
            work[side, index] = target(report, side, index)
    return list(work.values())


def edges(a, b, logger, doc):
    for r in (a, b):
        fields(r, "switch_row processor_row sequence cpu logger_id version qpc incoming_tid outgoing_tid "
                  "incoming_priority outgoing_priority", "dispatch CSwitch")
        check(0 < uint(r["processor_row"]) <= uint(r["switch_row"], doc["switch_rows"]) <=
              uint(r["sequence"], doc["switch_rows"]+doc["boundary_rows"]) and uint(r["logger_id"]) == logger and
              2 <= uint(r["version"]) <= 5 and uint(r["qpc"]) > 0, "unqualified switch coordinate")
        uint(r["cpu"], 65535)
        for prefix in ("incoming", "outgoing"):
            uint(r[prefix+"_tid"], 0xfffffffe)
            p = r[prefix+"_priority"]
            check(type(p) is int and -128 <= p <= 127, "invalid priority byte")
    check(a["cpu"] == b["cpu"] and a["processor_row"]+1 == b["processor_row"] and
          a["switch_row"] < b["switch_row"] and a["sequence"] < b["sequence"] and
          a["qpc"] < b["qpc"] and a["incoming_tid"] == b["outgoing_tid"], "nonadjacent dispatch endpoints")


def boundaries(doc, logger, tids):
    values = defaultdict(list)
    previous = sequence = 0
    rows = doc["boundaries"]
    check(type(rows) is list and len(rows) <= 2*LIMIT, "too many dispatch boundaries")
    for r in rows:
        fields(r, "boundary_row sequence opcode logger_id qpc tid pid", "dispatch lifetime")
        check(previous < uint(r["boundary_row"], doc["boundary_rows"]) <=
              uint(r["sequence"], doc["switch_rows"]+doc["boundary_rows"]) and sequence < r["sequence"] and
              uint(r["logger_id"]) == logger and uint(r["tid"]) in tids and
              0 < uint(r["pid"], 0xfffffffe) and uint(r["qpc"]) and 1 <= uint(r["opcode"]) <= 4,
              "invalid dispatch lifetime row")
        previous, sequence = r["boundary_row"], r["sequence"]
        values[r["tid"]].append(r)
    return values


def generation(a, b, s, lifetimes):
    """A TID alone cannot identify a thread. Keep missing brackets as unattributed time."""
    tid = a["incoming_tid"]
    check(uint(s["incoming_tid"]) == tid == uint(s["outgoing_tid"]), "switch and slice disagree on thread")
    for field in ("tid", "pid", "thread_pid", "created", "exited"):
        if s[field] is not None:
            uint(s[field])
    if tid == 0:
        check(all(s[k] == 0 for k in ("tid", "pid", "thread_pid")), "inconsistent idle context")
        return "idle", None
    rows = lifetimes.get(tid, [])
    pos = bisect_right(rows, a["sequence"], key=lambda r: r["sequence"])
    if not 0 < pos < len(rows):
        return "unresolved", None
    left, right = rows[pos-1], rows[pos]
    check(left["opcode"] in (1, 3) and right["opcode"] in (2, 4) and left["pid"] == right["pid"] and
          left["sequence"] < a["sequence"] < b["sequence"] < right["sequence"] and
          left["qpc"] < a["qpc"] < b["qpc"] < right["qpc"], "conflicting thread generation")
    if any(s[k] is None for k in ("tid", "pid", "thread_pid")):
        return "unresolved", None
    check(tid == s["tid"] and left["pid"] == s["pid"] == s["thread_pid"] and
          (s["created"] is None or (left["opcode"] == 1 and left["qpc"] == s["created"])) and
          (s["exited"] is None or (right["opcode"] == 2 and right["qpc"] == s["exited"])),
          "inconsistent dispatch owner")
    return "thread", [left["boundary_row"], right["boundary_row"]]


def chains(ranges, pairs):
    """Demand contiguous original pairs from Ready through the selected dispatch."""
    by_cpu = defaultdict(list)
    for index, p in enumerate(pairs):
        by_cpu[p["dispatch_begin"]["cpu"]].append(index)
    used, paths = set(), []
    for r in ranges:
        cursor = r["start"]
        chain = []
        for i in by_cpu[r["cpu"]]:
            a, b = pairs[i]["dispatch_begin"], pairs[i]["dispatch_end"]
            if b["qpc"] <= r["start"] or a["qpc"] >= r["stop"]:
                continue
            check(max(r["start"], a["qpc"]) == cursor and b["qpc"] <= r["stop"] and
                  (not chain or pairs[chain[-1]]["dispatch_end"] == a), "incomplete processor schedule")
            chain.append(i)
            cursor = b["qpc"]
        check(chain and cursor == r["stop"] and pairs[chain[-1]]["dispatch_end"]["incoming_tid"] == r["tid"],
              "unconfirmed dispatch")
        paths.append(dict(actor=r["actor"], episode=r["episode"], dispatch_pairs=chain))
        used.update(chain)
    check(len(used) == len(pairs), "unrequested dispatch pair")
    return paths

def compare(doc, report, ranges):
    fields(doc, HEADER+" requested_ranges selected_pairs selected_slices reason pairs boundaries slices", "dispatch projection")
    check(doc["schema"] == "kn.dispatch_slices.v1" and doc["provider"] == PROVIDER and
          doc["source_sha256"] == report["etl_sha256"] and uint(doc["source_bytes"]) == report["etl_bytes"] and
          doc["requested_ranges"] == [r["key"] for r in ranges], "wrong dispatch query")
    sdk.verify_cpu_modules(doc["loaded_processing_modules"])
    if doc["reason"] is not None:
        check(doc["reason"] in ("trace_loss", "clock_unqualified", "dispatch_format_unavailable", "dispatch_slice_limit",
                                "dispatch_boundary_limit", "dispatch_time_unqualified", "dispatch_endpoints_unavailable"),
              "unknown dispatch gap")
        return dict(status="partial", reason=doc["reason"])
    check(uint(doc["qpc_hz"]) == tick(report["qpc_hz"]) and uint(doc["boundary_rows"], 262144) and
          uint(doc["switch_rows"]) and uint(doc["slice_rows"]) and not any(uint(doc[k]) for k in
          ("unsupported_count", "lost_events", "lost_buffers")), "unqualified dispatch input")
    logger = ranges[0]["logger"]
    for r in ranges:
        episode = report["actors"][r["actor"]]["episodes"][r["episode"]]
        batch = report["scheduler_phases"]["sdk_queries"][episode["sdk_batch"]]["projection"]
        check(doc["slice_rows"] == batch["slice_total"] and logger == r["logger"], "inconsistent processor scope")
    pairs, slices = doc["pairs"], doc["slices"]
    check(type(pairs) is list and type(slices) is list and
          0 < len(pairs) == len(slices) == uint(doc["selected_pairs"], LIMIT) == uint(doc["selected_slices"]),
          "dispatch row count mismatch")
    table = {}
    previous = 0
    for s in slices:
        fields(s, "dispatch_slice_row cpu start_qpc stop_qpc incoming_tid outgoing_tid tid pid thread_pid created exited", "CPU slice")
        key = uint(s["cpu"], 65535), uint(s["start_qpc"]), uint(s["stop_qpc"])
        check(previous < uint(s["dispatch_slice_row"], doc["slice_rows"]) and key not in table, "reused CPU slice")
        previous = s["dispatch_slice_row"]
        table[key] = s
    last, tids = 0, set()
    for p in pairs:
        fields(p, "dispatch_begin dispatch_end", "dispatch endpoints")
        a, b = p["dispatch_begin"], p["dispatch_end"]
        edges(a, b, logger, doc)
        check(last < b["switch_row"], "reordered processor schedule")
        last = b["switch_row"]
        if a["incoming_tid"]:
            tids.add(a["incoming_tid"])
    bounds = boundaries(doc, logger, tids)
    links = []
    for p in pairs:
        a, b = p["dispatch_begin"], p["dispatch_end"]
        s = table.pop((a["cpu"], a["qpc"], b["qpc"]))
        kind, records = generation(a, b, s, bounds)
        links.append(dict(dispatch_slice_row=s["dispatch_slice_row"], residency=kind,
                          generation_rows=records, observed_pid=s["pid"] if kind == "thread" else None))
    return dict(status="matched", links=links, ranges=chains(ranges, pairs))


def collect(report, result, runtime, etl, folder, files, limit, *, work=None, previous=()):
    if work is None:
        work = targets(report)
    if not work:
        raise Unavailable("no_guarded_ready_window")
    result["adapter"] = dict(runtime[2], tables=[PROVIDER, "ICpuSchedulingDataSource.CpuTimeSlices"])
    result["requested_episodes"] = len(work)
    seen = {}

    def unique(key, item):
        if seen.setdefault(key, item) != item:
            raise Unavailable("inconsistent_dispatch_batches")

    def register(query):
        doc, verified = query["projection"], query["correspondence"]
        unique("source", {k:doc[k] for k in HEADER.split()})
        for row in doc["slices"]:
            unique(("slice", row["dispatch_slice_row"]), row)
        for r in doc["boundaries"]:
            unique(("sequence", r["sequence"]), r)
            unique(("life", r["boundary_row"]), r)
        for pair, link in zip(doc["pairs"], verified["links"], strict=True):
            for edge in pair.values():
                unique(("sequence", edge["sequence"]), edge)
                unique(("switch", edge["switch_row"]), edge)
                unique(("cpu", edge["cpu"], edge["processor_row"]), edge)
            unique(("interval", pair["dispatch_begin"]["switch_row"]), link)

    for earlier in previous:
        register(earlier)
    lookup = {}
    for batch, start in enumerate(range(0, len(work), 128)):
        if batch >= limit:
            raise Unavailable("dispatch_query_budget")
        ranges = work[start:start+128]
        args = [str(etl), "--dispatch-slices", report["etl_sha256"], *(r["key"] for r in ranges)]
        query = sdk.read_query(args, None, runtime, folder, 60000, files, decode, lambda doc: compare(doc, report, ranges))
        result["queries"].append(query)
        if query["reader"]["stderr_bytes"] or query["status"] not in ("matched", "partial"):
            raise Unavailable("dispatch_query_unconfirmed")
        if query["status"] == "partial":
            raise Unavailable(query["correspondence"]["reason"])
        register(query)
        for path in query["correspondence"]["ranges"]:
            lookup[path["actor"], path["episode"]] = (batch, path["dispatch_pairs"])
    return lookup
