"""Cross-check an owned method's coexisting JIT bodies at four work intervals."""
from collections import Counter
from itertools import combinations

from managed_sample_trace import (Cursor, MAX_TRACE, METHOD, Recording, positive, verify_controller,
                                  verify_read, verify_supervision)
from owned_module_benchmark import check, encoded, fields, sha, uint


TARGET = (METHOD[0], "ComputeVersion", METHOD[2])
ROUNDS = 5
MAX_BUNDLE = 4 + ROUNDS * (4 + MAX_TRACE)
RUN = "kn.managed_version_run.v1"
RESULT = "kn.managed_sample_replay.v4"


def read_sessions(bundle):
    cursor = Cursor(bundle)
    check(cursor.take(4) == b"KJV1", "version archive")
    sessions = []
    for _ in range(ROUNDS):
        trace = cursor.take(positive(cursor.u32(), MAX_TRACE))
        sessions.append((sha(trace), Recording(TARGET).parse(trace)))
    check(not cursor.remaining(), "trailing version bytes")
    return sessions


def compare_loads(data, typed, window):
    # NetTrace blocks may interleave JIT workers differently than TraceEvent.
    # Match all coordinates, including the native range, without using file order.
    loads = {}
    for match, flags, row in data.methods:
        if not match:
            continue
        version = row["rejit_id"]
        check(flags & 8 and row["method_id"] == window["method_id"] and row["token"] == window["token"] and
              row["instance"] and data.start <= row["tick"] <= data.end and
              65536 <= row["start_address"] < row["start_address"] + positive(row["size"], 1024) < 1 << 47 and
              version not in loads and len(loads) < 8, "unexpected version load")
        loads[version] = dict(row, flags=flags)
    check(type(typed) is list and len(typed) == len(loads), "version count disagreement")
    seen = set()
    for row in typed:
        check(type(row) is dict and all(type(n) is int for n in row.values()), "invalid typed load")
        version = row["rejit_id"]
        check(version not in seen and version in loads and "flags" not in row and
              dict(row, flags=loads[version]["flags"]) == loads[version], "JIT decoder disagreement")
        seen.add(version)
    return loads


def conflict(sessions, versions):
    def overlaps(a, b):
        return (a["start_address"] < b["start_address"] + b["size"] and
                b["start_address"] < a["start_address"] + a["size"])

    if any(overlaps(a, b) for a, b in combinations(versions, 2)):
        return True
    for data in sessions:
        if data.other_transition:
            return True
        for match, _, other in data.methods:
            if not match and any(other["method_id"] == m["method_id"] or overlaps(other, m) for m in versions):
                return True
    return False


def compare_readings(earlier, current):
    if earlier is None:
        return "not_bracketed"
    mapping, code = earlier
    other, new_code = current
    if code != new_code:
        return "code_changed"
    if mapping == other:
        return "consistent"
    # Keep the extent in the evidence and withhold the affected interval.
    if mapping[:3] == other[:3] and mapping[4:] == other[4:]:
        return "region_extent_changed"
    return "mapping_changed"


def compare_rounds(control, main, typed, lost, bundle):
    w = control["code_window"]
    fields(w, "challenge collector_pid target_pid target_tid process_created thread_created begin_qpc ready_qpc "
           "method_id token rounds", "version window")
    commitment, committed, tid = main.window
    check(tid == control["target_tid"] and commitment == sha(encoded(w)[:-1]), "version marker disagreement")
    for name in ("challenge", "collector_pid", "target_pid", "target_tid", "process_created", "thread_created"):
        check(positive(w[name]) == control[name], "wrong version owner")
    check(positive(w["token"]) >> 24 == 6 and positive(w["method_id"]) and
          type(w["rounds"]) is list and len(w["rounds"]) == ROUNDS, "version window size or identity")
    bodies = compare_loads(main, typed, w)
    check(0 in bodies and bodies[0]["tid"] == tid, "missing initial version")
    first = bodies[0]
    check(all(m["module_id"] == first["module_id"] and m["instance"] == first["instance"]
              for m in bodies.values()), "different module or runtime")

    for slot, (index, nonce, issued, tick, writer) in enumerate(main.checkpoints, 1):
        check((index, nonce, writer) == (slot, control["challenge"], tid) and issued <= tick,
              "version checkpoint identity")
    start, started, end, finished = control["marker_limits"]
    p1, r1, p2, r2, p3, r3 = main.checkpoints
    intervals = [(started, p1[2]), (r1[3], p2[2]), (r2[3], p3[2]), (r3[3], end)]
    check(all(lo < hi for lo, hi in intervals), "empty workload interval")
    timeline = [(w["begin_qpc"], w["ready_qpc"]),
                (control["release_qpc"], start, started, p1[2], p1[3]),
                (r1[2], r1[3], p2[2], p2[3]), (r2[2], r2[3], p3[2], p3[3]),
                (r3[2], r3[3], end, finished, control["finished_qpc"])]
    sessions = read_sessions(bundle)
    clocks = [main.start]
    rounds, known, previous = [], {}, {}
    gaps = main.gaps + lost
    for i, ((pin, aux), record) in enumerate(zip(sessions, w["rounds"])):
        fields(record, "slot trace_sha256 records events_lost loads reads", "version round")
        check(uint(record["slot"]) == i and pin == record["trace_sha256"] and
              (aux.pid, aux.frequency, aux.records) == (main.pid, main.frequency, uint(record["records"])) and
              not (aux.samples or aux.stamps or aux.supervisor or aux.window), "wrong auxiliary session")
        gaps += aux.gaps + uint(record["events_lost"], 0x7fffffff)
        clocks.extend((aux.start, *timeline[i], aux.end))
        additions = compare_loads(aux, record["loads"], w)
        for version, row in additions.items():
            check(version not in known and version in bodies and
                  row == dict(bodies[version], tick=row["tick"]), "different version in auxiliary session")
            lo, hi = (w["begin_qpc"], w["ready_qpc"]) if i == 0 else (aux.start, aux.end)
            check(lo <= row["tick"] <= hi and lo <= bodies[version]["tick"] <= hi, "load outside round")
            known[version] = i
        reads = record["reads"]
        check(0 in known and type(reads) is list and len(reads) == len(known), "incomplete version observations")
        observed = {}
        for version, read in zip(sorted(known), reads):
            fields(read, "rejit_id start_address size observation", "version read")
            body = bodies[version]
            check(all(uint(read[k]) == body[k] for k in ("rejit_id", "start_address", "size")),
                  "incorrect read range")
            obs = read["observation"]
            current = verify_read(obs, body["start_address"], body["size"])
            clocks.extend((obs["begin_qpc"], obs["end_qpc"]))
            state = "initial" if not i else compare_readings(previous.get(version), current)
            observed[version] = dict(rejit_id=version, comparison=state,
                                     **{k: v for k, v in obs.items() if k != "jit_code_hex"})
            previous[version] = current
        rounds.append(dict(slot=i, trace_sha256=pin, begin_qpc=aux.start, end_qpc=aux.end,
                           sequence_gaps=aux.gaps, events_lost=record["events_lost"],
                           loads=sorted(additions.values(), key=lambda m: (m["tick"], m["rejit_id"])),
                           observations=observed))
    clocks.extend((committed, main.end))
    check([positive(t) for t in clocks] == sorted(clocks), "unordered version timeline")

    states = {o["comparison"] for r in rounds for o in r["observations"].values()}
    if gaps:
        invalid = "recording_loss"
    elif known.keys() != bodies.keys():
        invalid = "unpaired_load"
    elif conflict([main] + [aux for _, aux in sessions], bodies.values()):
        invalid = "mapping_ambiguous"
    elif "code_changed" in states or "mapping_changed" in states:
        invalid = "code_changed" if "code_changed" in states else "mapping_changed"
    else:
        invalid = None
    return bodies, known, rounds, intervals, invalid


def transition(hits, bodies, rounds):
    # Both sessions must independently put the new load between the hits.
    # Their event timestamps can differ even on the same QPC clock.
    auxiliary = {row["rejit_id"]: row["tick"] for r in rounds for row in r["loads"]}
    codes = rounds[-1]["observations"]
    conflict = False
    for newer in sorted(hits, key=hits.get):
        after, after_ordinal = hits[newer]
        first, last = sorted((bodies[newer]["tick"], auxiliary[newer]))
        for older in sorted(hits, key=hits.get):
            if codes[older]["jit_code_sha256"] == codes[newer]["jit_code_sha256"]:
                continue
            before, before_ordinal = hits[older]
            if before < first and last < after:
                return "distinct_sampled_bodies", dict(before_ordinal=before_ordinal, after_ordinal=after_ordinal,
                                                       first_load_qpc=first, last_load_qpc=last)
            if before < after and first <= before <= last:
                conflict = True
    return "load_time_conflict" if conflict else "insufficient_samples", None


def analyze_versions(raw, control, bundle, challenge):
    check(type(control) is dict and control.get("nettrace_sha256") == sha(raw), "version trace mismatch")
    main = Recording(TARGET, max_checkpoints=6).parse(raw)
    typed, lost = verify_controller(control, main, True, versions=True)
    supervision = verify_supervision(control, main, challenge)
    bodies, known, rounds, intervals, invalid = compare_rounds(control, main, typed, lost, bundle)
    rows, hits = [], {}
    for sample in main.samples:
        pc, tick = sample["leaf_pc"], sample["tick"]
        check(main.start <= tick <= main.end, "version sample outside session")
        slot = next((i for i, (lo, hi) in enumerate(intervals) if lo < tick < hi), None)
        version = offset = pair = None
        if sample["tid"] != control["target_tid"]:
            reason = "other_thread"
        elif slot is None:
            reason = "outside_work"
        elif pc is None:
            reason = "missing_stack"
        elif invalid:
            reason = invalid
        else:
            reason = "outside_method"
            for key, body in bodies.items():
                if not body["start_address"] <= pc < body["start_address"] + body["size"]:
                    continue
                read = rounds[slot + 1]["observations"].get(key)
                if tick <= body["tick"]:
                    reason = "before_load"
                elif read is None or read["comparison"] != "consistent":
                    reason = read["comparison"] if read else "not_bracketed"
                else:
                    reason = "reported_version_range"
                    version, offset, pair = key, pc - body["start_address"], [slot, slot + 1]
                    hit = tick, sample["ordinal"]
                    hits[key] = min(hits.get(key, hit), hit)
                break
        rows.append(dict(**sample, relation=reason, version_rejit_id=version, method_offset=offset, code_read_pair=pair))

    status, witness = transition(hits, bodies, rounds)
    status = invalid or ("single_body" if len(bodies) == 1 else status)
    for r in rounds:
        r["observations"] = list(r["observations"].values())
    ordered = sorted(bodies.values(), key=lambda m: (m["tick"], m["rejit_id"]))
    return dict(status="matched" if witness else "partial", version_status=status, version_witness=witness,
                profile_kind="eventpipe_thread_time", nettrace_records=main.records, nettrace_begin_qpc=main.start,
                nettrace_end_qpc=main.end, sequence_gaps=main.gaps, events_lost=lost, sample_count=len(rows),
                sample_relations=dict(Counter(r["relation"] for r in rows)), samples=rows,
                version_archive_sha256=sha(bundle), code_window_sha256=main.window[0], workload_intervals=intervals,
                jit_versions=[dict(body, first_observation=known.get(body["rejit_id"])) for body in ordered],
                version_rounds=rounds, execution_observed=False, collector_authenticated=False,
                cpu_sample=False, runtime_mapping_verified=False, verified_level="unqualified", **supervision)
