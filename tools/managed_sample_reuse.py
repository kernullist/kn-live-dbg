"""Verify successive collectible .NET modules without joining reused IDs or addresses."""
from collections import Counter

from managed_sample_trace import (Cursor, MAX_TRACE, Recording, method_record, positive, verify_controller,
                                  verify_read, verify_supervision)
from owned_module_benchmark import check, encoded, fields, sha, uint
from saved_etl_comparison import digest


COUNT = 4
MAX_BUNDLE = 4 + COUNT * 2 * (4 + MAX_TRACE)
RUN = "kn.managed_reuse_run.v1"
RESULT = "kn.managed_sample_replay.v5"
TYPE = "KnLiveDbg.SampleBodies.Bodies"
ASSEMBLY = "SampleBodies, Version=1.0.0.0, Culture=neutral, PublicKeyToken=null"


def loader_record(payload, event, tick, tid):
    # Retain only coordinates and the digest. Other assemblies may have paths.
    data = Cursor(payload)
    module = domain = 0
    if event in (154, 155):
        assembly, domain, binding, flags = data.values("QQQI")
        name = data.wide()
        owned = name.startswith("SampleBodies,")
        check(not owned or (name == ASSEMBLY and not binding), "wrong assembly")
    else:
        module, assembly = data.values("QQ")
        if event == 151:
            domain, = data.values("Q")
        flags, reserved = data.values("II")
        il, native = data.wide(), data.wide()
        owned = il == "SampleBodies"
        check(not owned or (not reserved and not native), "wrong module")
    instance, = data.values("H")
    if event in (152, 153):
        for _ in range(2):
            data.take(20)  # PDB signature and age
            data.wide()
    check(not data.remaining(), "unexpected loader payload")
    return dict(tick=tick, tid=tid, event_id=event, assembly_id=assembly, module_id=module, domain_id=domain,
                instance=instance, flags=flags, owned=owned, payload_sha256=sha(payload))


class ReuseRecording(Recording):
    allow_loader = True

    def __init__(self):
        super().__init__(max_checkpoints=6 * COUNT)
        self.loader = []
        self.bodies = []
        self.others = []
        self.runtime_ticks = []

    def runtime_event(self, event, version, tick, tid, emitter, payload):
        self.runtime_ticks.append(tick)
        if event in (151, 152, 153, 154, 155):
            check(tid == emitter and len(self.loader) < 128, "bad loader writer or count")
            self.loader.append(loader_record(payload, event, tick, tid))
        elif event in (143, 144):
            names, flags, row = method_record(payload, version, tick, tid)
            if names[0] == TYPE and event == 143:
                check(tid == emitter and names[1] in ("First", "Second") and names[2] == "int64  (int32)" and
                      flags & 8 and len(self.bodies) < COUNT, "bad collectible method")
                self.bodies.append((names[1], flags, row))
            else:
                self.others.append((event, flags, row))
        elif event in (141, 142):
            self.other_transition = True

    def loaders(self, typed):
        check(all(self.start <= tick <= self.end for tick in self.runtime_ticks), "runtime event outside session")
        check(type(typed) is list and sorted(map(encoded, typed)) == sorted(map(encoded, self.loader)),
              "loader decoder disagreement")
        return sorted((r for r in self.loader if r["owned"]), key=lambda r: r["tick"])


def read_aux(cursor, summary, main, loading):
    fields(summary, "trace_sha256 records events_lost loader" + (" body" if loading else ""), "reuse session")
    raw = cursor.take(positive(cursor.u32(), MAX_TRACE))
    check(summary["trace_sha256"] == sha(raw), "wrong reuse recording")
    aux = ReuseRecording().parse(raw)
    check((aux.pid, aux.frequency, aux.records) == (main.pid, main.frequency, positive(summary["records"])) and
          not (aux.stamps or aux.samples or aux.supervisor or aux.window) and len(aux.bodies) == int(loading),
          "unexpected reuse session")
    if loading:
        check(encoded(summary["body"]) == encoded(aux.bodies[0][2]), "auxiliary method disagreement")
    return aux, aux.loaders(summary["loader"]), aux.gaps + uint(summary["events_lost"], 0x7fffffff)


def inside(lo, seq, hi):
    ticks = [lo, *(row["tick"] for row in seq), hi]
    check(ticks == sorted(ticks), "transition outside its checkpoints")


def check_lifetime(session_rows, before, after, body, duplicate, tid, domain, markers):
    # The module, assembly, method and ReJIT IDs can all repeat. Match the
    # complete sequence in each isolated generation, including the finalizer.
    check([r["event_id"] for r in session_rows] == [154, 152, 151, 153, 155] and
          len(before) == 3 and len(after) == 2, "incomplete module lifetime")
    aux_rows = before + after
    for a, b in zip(session_rows, aux_rows):
        check(a == dict(b, tick=a["tick"]), "different loader records")
    assembly, module, link, retired, unloaded = session_rows
    check(assembly["assembly_id"] and domain and body["instance"] and
          {r["assembly_id"] for r in session_rows} == {assembly["assembly_id"]} and
          {r["domain_id"] for r in (assembly, link, unloaded)} == {domain} and
          {r["module_id"] for r in (module, link, retired)} == {body["module_id"]} and
          {r["instance"] for r in session_rows} == {body["instance"]} and
          {r["flags"] for r in session_rows} == {8} and
          {r["tid"] for r in session_rows[:3]} == {tid} and retired["tid"] == unloaded["tid"] != tid and
          assembly["payload_sha256"] == unloaded["payload_sha256"] and
          module["payload_sha256"] == retired["payload_sha256"], "loader identity mismatch")
    for rows, method in ((session_rows, body), (aux_rows, duplicate)):
        inside(markers[0][3], [*rows[:3], method], markers[1][2])
        inside(markers[4][3], rows[3:], markers[5][2])


def conflicting(records, body, loaders, loading):
    start = body["start_address"]
    for data in records:
        if data.other_transition:
            return True
        for event, flags, row in data.others:
            # The runtime may reclaim dynamic helpers before a collectible
            # module uses those pages. A prior unload cannot overlap this
            # lifetime. Never use it to dismiss a load or a shared identity.
            if (event == 144 and flags & 1 and not row["token"] and row["tick"] < loading and
                    row["method_id"] != body["method_id"] and row["module_id"] != body["module_id"]):
                continue
            if (row["method_id"] == body["method_id"] or row["module_id"] == body["module_id"] or
                    (row["start_address"] < start + body["size"] and start < row["start_address"] + row["size"])):
                return True
        for row in data.loader:
            if not row["owned"] and (row["module_id"] == body["module_id"] or
                                     row["assembly_id"] == loaders[0]["assembly_id"]):
                return True
    return False


def release_state(query, base, size):
    fields(query, "begin_qpc end_qpc region region_size state", "retirement observation")
    region, span, state = (uint(query[k]) for k in ("region", "region_size", "state"))
    check(region == (base & ~4095) and 0 < span <= (1 << 47) - region and not span % 4096 and
          state in (0x1000, 0x2000, 0x10000), "invalid retirement region")
    if region + span < base + size:
        return "incomplete_range"
    return {0x1000: "committed", 0x2000: "reserved", 0x10000: "free"}[state]


def generation_window(control, main, extra="", *, count=COUNT):
    w = control["code_window"]
    fields(w, "challenge collector_pid target_pid target_tid process_created thread_created generations " + extra,
           "generation window")
    commitment, committed, tid = main.window
    check(tid == control["target_tid"] and commitment == sha(encoded(w)[:-1]), "reuse marker mismatch")
    for name in ("challenge", "collector_pid", "target_pid", "target_tid", "process_created", "thread_created"):
        check(positive(w[name]) == control[name], "wrong reuse owner")
    check(type(w["generations"]) is list and len(w["generations"]) == count, "generation count")
    for number, (index, nonce, issued, tick, writer) in enumerate(main.checkpoints, 1):
        check((index, nonce, writer) == (number, control["challenge"], tid) and issued <= tick,
              "reuse checkpoint identity")
    return w, tid, committed


def generation_reads(row, body, marks, entry, exit_session, clocks, previous, issues):
    base, size = body["start_address"], positive(body["size"], 1024)
    check(65536 <= base < base + size < 1 << 47, "wrong reuse range")
    first, last, retired = row["initial"], row["final"], row["retired"]
    before, old = verify_read(first, base, size)
    after, new = verify_read(last, base, size)
    if before != after:
        issues.add("mapping_changed")
    if old != new:
        issues.add("code_changed")
    state = release_state(retired, base, size)

    load, ready, run, done, retiring, released = marks
    clocks.extend((entry.start, load[2], load[3], ready[2], ready[3], entry.end,
                   first["begin_qpc"], first["end_qpc"], exit_session.start, run[2], run[3],
                   done[2], done[3], last["begin_qpc"], last["end_qpc"], retiring[2], retiring[3],
                   released[2], released[3], exit_session.end, retired["begin_qpc"], retired["end_qpc"]))
    check(run[3] < done[2] and released[3] < retired["begin_qpc"] and
          (previous is None or previous["retired"]["end_qpc"] < load[2]),
          "uncertain generation boundary")
    return first, last, retired, state


def verify_generations(control, main, typed, lost, archive):
    w, tid, committed = generation_window(control, main, "bodies_sha256")
    digest(w["bodies_sha256"])
    check(len(main.bodies) == COUNT and encoded(typed) == encoded([m for _, _, m in main.bodies]),
          "collectible method disagreement")
    loader = main.loaders(control["traceevent"]["loader"])
    check(len(loader) == COUNT * 5, "unexpected number of loader records")
    frames = Cursor(archive)
    check(frames.take(4) == b"KJR1", "reuse archive")
    clocks = [main.start, control["release_qpc"], control["marker_limits"][1]]
    generations, issues = [], set()
    if main.gaps or lost:
        issues.add("recording_loss")
    for i, row in enumerate(w["generations"]):
        fields(row, "index name method_id token entry initial final exit collections retired", "generation")
        check(uint(row["index"]) == i and 3 <= uint(row["collections"]) <= 12, "generation number or collection count")
        entry, loaded, pre_loss = read_aux(frames, row["entry"], main, True)
        exit_session, unloaded, post_loss = read_aux(frames, row["exit"], main, False)
        if pre_loss or post_loss:
            issues.add("recording_loss")
        name, flags, body = main.bodies[i]
        other_name, other_flags, duplicate = entry.bodies[0]
        check(name == other_name == row["name"] == ("First", "Second")[i % 2] and
              body["token"] == positive(row["token"]) == 0x06000001 + i % 2 and
              body["method_id"] == positive(row["method_id"]) and body["tid"] == tid and
              body["rejit_id"] == 0 and body["instance"] == main.bodies[0][2]["instance"] and
              flags == other_flags and body == dict(duplicate, tick=body["tick"]), "wrong generation method")
        marks = main.checkpoints[6*i:6*i+6]
        records = loader[5*i:5*i+5]
        check_lifetime(records, loaded, unloaded, body, duplicate, tid, loader[0]["domain_id"], marks)
        if conflicting((main, entry, exit_session), body, records, marks[0][2]):
            issues.add("ambiguous_mapping")

        first, last, retired, state = generation_reads(row, body, marks, entry, exit_session, clocks,
                                                        generations[-1] if i else None, issues)
        if state not in ("free", "reserved"):
            issues.add("release_unconfirmed")
        run, done = marks[2:4]
        generations.append(dict(index=i, name=name, method=body, flags=flags, loader=records,
                                entry_trace_sha256=row["entry"]["trace_sha256"],
                                exit_trace_sha256=row["exit"]["trace_sha256"], entry_load_qpc=duplicate["tick"],
                                auxiliary_loader=loaded + unloaded, entry_loss=pre_loss, exit_loss=post_loss,
                                work_begin_qpc=run[3], work_end_qpc=done[2],
                                reads=[{k: v for k, v in obs.items() if k != "jit_code_hex"} for obs in (first, last)],
                                collections=row["collections"], retired=retired, release_state=state))
    clocks.extend((control["marker_limits"][2], control["finished_qpc"], committed, main.end))
    check(not frames.remaining() and [positive(t) for t in clocks] == sorted(clocks), "unordered generation timeline")
    return generations, sorted(issues)


def witness(generations, hits, observations, *, same_identity=False):
    # Require different bytes inside the actual overlap, with a sample
    # from each lifetime falling in that overlap.
    fallback, status = None, "no_adjacent_reuse"
    for i in range(len(generations) - 1):
        left, right = (generations[j]["method"] for j in (i, i + 1))
        if left["start_address"] != right["start_address"]:
            continue
        if same_identity and any(left[k] != right[k] for k in ("method_id", "module_id", "instance")):
            continue
        if status == "no_adjacent_reuse":
            status = "same_overlap_bytes"
        length = min(left["size"], right["size"])
        a, b = (observations[j]["initial"]["jit_code_hex"][:2*length] for j in (i, i + 1))
        if a == b:
            continue
        status = "insufficient_samples"
        before, after = ([r for r in hits[j] if r["method_offset"] < length] for j in (i, i + 1))
        if not before or not after:
            continue
        by_pc = {}
        for row in before:
            by_pc.setdefault(row["leaf_pc"], row)
        same = next((row for row in after if row["leaf_pc"] in by_pc), None)
        older, newer = (by_pc[same["leaf_pc"]], same) if same else (before[0], after[0])
        pair = dict(before_generation=i, after_generation=i+1, before_ordinal=older["ordinal"],
                    after_ordinal=newer["ordinal"], shared_start=left["start_address"], overlap_size=length,
                    same_leaf=same is not None)
        if same:
            return "sampled_reuse", pair
        fallback = fallback or pair
    return ("sampled_reuse", fallback) if fallback else (status, None)


def associate_samples(control, main, generations, issues):
    rows, hits = [], [[] for _ in generations]
    for sample in main.samples:
        pc, tick = sample["leaf_pc"], sample["tick"]
        check(main.start <= tick <= main.end, "reuse sample outside session")
        current = next((g for g in generations if g["work_begin_qpc"] < tick < g["work_end_qpc"]), None)
        generation = offset = None
        if sample["tid"] != control["target_tid"]:
            reason = "other_thread"
        elif current is None:
            reason = "outside_work"
        elif pc is None:
            reason = "missing_stack"
        elif issues:
            reason = "unresolved_lifetime"
        elif not 0 <= pc - current["method"]["start_address"] < current["method"]["size"]:
            reason = "outside_method"
        else:
            reason = "reported_generation_range"
            generation = current["index"]
            offset = pc - current["method"]["start_address"]
        row = dict(**sample, relation=reason, method_generation=generation, method_offset=offset)
        rows.append(row)
        if generation is not None:
            hits[generation].append(row)
    return rows, hits


def analyze_reuse(raw, control, archive, challenge):
    check(type(control) is dict and control.get("nettrace_sha256") == sha(raw), "wrong reuse recording")
    main = ReuseRecording().parse(raw)
    typed, lost = verify_controller(control, main, True, reuse=True)
    supervision = verify_supervision(control, main, challenge)
    generations, issues = verify_generations(control, main, typed, lost, archive)
    rows, hits = associate_samples(control, main, generations, issues)
    window = control["code_window"]
    status, pair = ("unresolved_lifetime", None) if issues else witness(generations, hits, window["generations"])
    return dict(status="matched" if pair else "partial", reuse_status=status, reuse_witness=pair, reuse_issues=issues,
                profile_kind="eventpipe_thread_time", nettrace_records=main.records, nettrace_begin_qpc=main.start,
                nettrace_end_qpc=main.end, sequence_gaps=main.gaps, events_lost=lost, sample_count=len(rows),
                sample_relations=dict(Counter(r["relation"] for r in rows)), samples=rows,
                reuse_archive_sha256=sha(archive), code_window_sha256=main.window[0],
                bodies_sha256=window["bodies_sha256"], method_generations=generations,
                execution_observed=False, collector_authenticated=False, cpu_sample=False,
                runtime_mapping_verified=False, verified_level="unqualified", **supervision)
