"""Bind scheduler windows to observed process brackets within one pinned ETL."""
from collections import defaultdict

from mutex_wait_evidence import tick
from owned_module_benchmark import check, uint


RELATIONS = ("same_generation", "different_generation", "unresolved")


def ordered(rows, logger):
    history = [r for r in rows if r["opcode"] != 39]
    return (all(uint(r["logger_id"]) == logger for r in rows)
            and all(tick(a["raw_timestamp"]) < tick(b["raw_timestamp"]) for a, b in zip(rows, rows[1:]))
            and all((a["opcode"] in (1, 3)) != (b["opcode"] in (1, 3)) for a, b in zip(history, history[1:])))


def enclosing(process, thread):
    """Require the whole observed thread, not merely the clipped time, inside one adjacent process pair."""
    left, right = thread
    for a, b in zip(process, process[1:]):
        if (a["opcode"] in (1, 3) and b["opcode"] in (2, 4)
                and a["record_ordinal"] < left["record_ordinal"] < right["record_ordinal"] < b["record_ordinal"]
                and tick(a["raw_timestamp"]) < tick(left["raw_timestamp"]) < tick(right["raw_timestamp"]) < tick(b["raw_timestamp"])
                and a["version"] == b["version"] and a["key_record"] == b["key_record"] == a["record_ordinal"]):
            return a, b
    return None


class Registry:
    def __init__(self, result, gaps):
        self.result, self.gaps = result, gaps
        self.processes, self.threads, self.originals = {}, {}, {}
        self.generations, self.bindings = {}, {}

    def source(self, pid, tid, life, logger):
        check((life["selected_pid"], life["selected_tid"]) == (pid, tid), "wrong lifetime selection")
        if any(life[k] for k in ("omitted_boundaries", "unsupported_process_boundaries", "unsupported_thread_boundaries")):
            self.gaps.add("process_coverage_unqualified")
            return None
        rows = life["boundaries"]
        proc, thread = [], []
        previous = 0
        for r in rows:
            i = uint(r["record_ordinal"])
            check(previous < i and self.originals.setdefault(i, r) == r, "inconsistent original boundary")
            previous = i
            op, version = uint(r["opcode"]), uint(r["version"])
            uint(r["payload_pid"])
            if r["payload_tid"] is None:
                check(r["payload_pid"] == pid and (op in (1, 2, 3, 4, 39)) and 2 <= version <= (5 if op == 39 else 4),
                      "invalid process record")
                if r["key_record"] is not None:
                    check(0 < uint(r["key_record"]) <= i, "invalid process equality label")
                proc.append(r)
            else:
                check(uint(r["payload_tid"]) == tid and 1 <= op <= 4, "invalid thread record")
                thread.append(r)
        check(self.processes.setdefault(pid, proc) == proc and self.threads.setdefault(tid, thread) == thread,
              "lifetime queries disagree")
        if not (ordered(proc, logger) and ordered(thread, logger)):
            self.gaps.add("process_history_unqualified")
            return None
        return proc, thread

    def bind(self, streams, pid, tid, start, stop, records, *, actor=None, peer_query=None, ordinals=None):
        if streams is None:
            return None
        proc, thread = streams
        candidates = [(a, b) for a, b in zip(thread, thread[1:])
                      if a["opcode"] in (1, 3) and b["opcode"] in (2, 4)
                      and a["payload_pid"] == b["payload_pid"] == pid
                      and tick(a["raw_timestamp"]) < start < stop < tick(b["raw_timestamp"])]
        check(len(candidates) == 1, "no unique native thread bracket")
        left, right = candidates[0]
        check(records == [left["record_ordinal"], right["record_ordinal"]], "different thread generation")
        if ordinals is not None:
            check(records[0] < ordinals[0] < ordinals[1] < records[1], "episode outside thread records")
        pair = enclosing(proc, candidates[0])
        if pair is None:
            self.gaps.add("process_bracket_unavailable")
            return None
        a, b = pair
        key = (a["record_ordinal"], b["record_ordinal"])
        if key not in self.generations:
            self.generations[key] = len(self.generations)
            self.result["generations"].append(dict(pid=pid, logger_id=a["logger_id"], process_records=list(key),
                key_record=a["key_record"], process_opcodes=[a["opcode"], b["opcode"]],
                observed_process_qpc=[a["raw_timestamp"], b["raw_timestamp"]],
                includes_rundown=a["opcode"] == 3 or b["opcode"] == 4))
        index = self.generations[key]
        binding = dict(actor=actor, peer_query=peer_query, tid=tid, thread_records=records, process_generation=index)
        if tuple(records) not in self.bindings:
            self.bindings[tuple(records)] = len(self.bindings)
            self.result["bindings"].append(binding)
        n = self.bindings[tuple(records)]
        check(self.result["bindings"][n] == binding, "thread assigned more than once")
        return n

    def relation(self, first, second):
        if first is None or second is None:
            return "unresolved"
        a, b = (self.result["bindings"][i]["process_generation"] for i in (first, second))
        if a == b:
            return "same_generation"
        check(self.result["generations"][a]["pid"] != self.result["generations"][b]["pid"],
              "concurrent process generations have the same PID")
        return "different_generation"


def selected(registry, report, logger):
    actors = report["actors"]
    sources = [registry.source(a["pid"], a["tid"], a["lifetimes"], logger) for a in actors]
    cache = {}
    for i, w in enumerate(report["scheduler_phases"]["windows"]):
        ids = []
        for side, n in enumerate(w["episode_indices"]):
            if (side, n) not in cache:
                actor = actors[side]
                ep = actor["episodes"][n]
                a, b = ep["switch_out"], ep["switch_in"]
                check(a["logger_id"] == b["logger_id"] == logger, "actor logger changed")
                cache[side, n] = registry.bind(sources[side], actor["pid"], actor["tid"],
                    tick(a["raw_timestamp"]), tick(b["raw_timestamp"]), ep["thread_records"], actor=side,
                    ordinals=(a["record_ordinal"], b["record_ordinal"]))
            ids.append(cache[side, n])
        yield dict(phase_window=i, actor_bindings=ids, process_relation=registry.relation(*ids))


def peer_sources(registry, report, participants, logger, read, limit):
    sources = {}
    for pair in sorted(participants)[:limit]:
        view = read(pair)
        index = len(registry.result["peer_queries"])
        registry.result["peer_queries"].append(dict(pid=pair[0], tid=pair[1], pages=view["pages"],
            lifetimes=view["lifetimes"], gaps=view["gaps"]))
        if view["gaps"]:
            registry.gaps.add("process_query_unavailable")
            continue
        check((view["pid"], view["tid"]) == pair and view["qpc_hz"] == report["qpc_hz"]
              and view["log_mode"] == report["actors"][0]["log_mode"], "wrong peer source")
        streams = registry.source(*pair, view["lifetimes"], logger)
        if streams is not None:
            sources[pair] = index, streams
    if len(participants) > limit:
        registry.gaps.add("process_query_budget")
    return sources

def corroborate(rows, thread):
    """Match the complete ordered TID history, including generations that belonged to another PID."""
    check(len(rows) == len(thread), "incomplete SDK thread history")
    table = {}
    for sdk, native in zip(rows, thread, strict=True):
        check(native["version"] == 3 and (sdk["tid"], sdk["pid"], sdk["opcode"], sdk["logger_id"], sdk["qpc"]) ==
              (native["payload_tid"], native["payload_pid"], native["opcode"], native["logger_id"], tick(native["raw_timestamp"])),
              "SDK and native thread histories differ")
        table[sdk["boundary_row"]] = native["record_ordinal"]
    return table


def dispatch(registry, report, logger, read, limit):
    section = report["scheduler_dispatch"]
    boundaries = defaultdict(list)
    for j, q in enumerate(section["queries"]):
        for r in q["projection"]["boundaries"]:
            boundaries[j, r["tid"]].append(r)

    def context(part):
        q = section["queries"][part["dispatch_batch"]]
        i = part["dispatch_pair"]
        pair = q["projection"]["pairs"][i]
        link = q["correspondence"]["links"][i]
        return link, pair["dispatch_begin"], pair["dispatch_end"]

    needed = set()
    for p in section["parts"]:
        link, a, _ = context(p)
        if link["residency"] == "thread":
            needed.add((link["observed_pid"], a["incoming_tid"]))
    registry.result["requested_peers"] = len(needed)
    sources = peer_sources(registry, report, needed, logger, read, limit)
    tables = {}
    for i, part in enumerate(section["parts"]):
        link, a, b = context(part)
        check(a["logger_id"] == b["logger_id"] == logger, "dispatch logger changed")
        actor = registry.result["phase_links"][part["phase_window"]]["actor_bindings"][part["actor"]]
        owner = None
        status = link["residency"]
        if status == "thread":
            pair = link["observed_pid"], a["incoming_tid"]
            if pair in sources:
                query, streams = sources[pair]
                key = part["dispatch_batch"], pair[1]
                if key not in tables:
                    tables[key] = corroborate(boundaries[key], streams[1])
                records = [tables[key][r] for r in link["generation_rows"]]
                owner = registry.bind(streams, *pair, a["qpc"], b["qpc"], records, peer_query=query)
            status = registry.relation(actor, owner)
        elif status == "unresolved":
            registry.gaps.add("dispatch_owner_unresolved")
        else:
            check(status == "idle" and a["incoming_tid"] == 0, "invalid idle context")
        yield dict(dispatch_part=i, owner_binding=owner, process_relation=status)


def grouped(rows, links, keys):
    totals = dict.fromkeys(keys, 0)
    for row, link in zip(rows, links, strict=True):
        a, b = map(tick, row["qpc"])
        totals[link["process_relation"]] += b-a
    return {name:str(n) for name, n in totals.items()}


def account(report, result):
    phases = report["scheduler_phases"]
    amounts = grouped(phases["windows"], result["phase_links"], RELATIONS)
    check(sum(map(int, amounts.values())) == int(phases["totals"]["guarded_overlap_ticks"]), "process coverage differs")
    ready = None
    if result["dispatch_links"] is not None:
        section = report["scheduler_dispatch"]
        ready = []
        for side in (0, 1):
            indices = [i for i, p in enumerate(section["parts"]) if p["actor"] == side]
            values = grouped([section["parts"][i] for i in indices], [result["dispatch_links"][i] for i in indices],
                             (*RELATIONS, "idle"))
            check(sum(map(int, values.values())) == int(section["totals"]["actors"][side]["ready_ticks"]),
                  "process coverage differs from Ready time")
            ready.append(values)
    return dict(overlap_by_process_ticks=amounts, ready_by_process_ticks=ready)


def measure(report, read, limit):
    phases, section = report["scheduler_phases"], report.get("scheduler_dispatch")
    gaps = set(phases["scope_gaps"])
    result = dict(peer_queries=[], requested_peers=None, generations=[], bindings=[], phase_links=[], dispatch_links=None,
                  point=None, totals=None, launch_identity_established=False, competing_process_cause_established=False)
    if phases["totals"] is not None:
        registry = Registry(result, gaps)
        logger = report["actors"][0]["episodes"][0]["switch_in"]["logger_id"]
        result["phase_links"] = list(selected(registry, report, logger))
        if section is not None:
            gaps.update(section["scope_gaps"])
            if section["totals"] is not None:
                result["dispatch_links"] = list(dispatch(registry, report, logger, read, limit))
        result["totals"] = account(report, result)
        point = phases["point"]
        if point and point["phase_window"] is not None:
            links = None
            if result["dispatch_links"] is not None:
                links = [None if i is None else result["dispatch_links"][i] for i in section["point"]["dispatch_parts"]]
            result["point"] = dict(qpc=point["qpc"], process_phase=result["phase_links"][point["phase_window"]],
                                   scheduled_processes=links)
    result.update(status="partial" if gaps else "evaluated", scope_gaps=sorted(gaps))
    return result
