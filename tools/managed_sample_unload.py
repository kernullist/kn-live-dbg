"""Match individual dynamic method retirements across two concurrent EventPipe recordings."""
from collections import Counter
import re

from managed_sample_reuse import (COUNT, MAX_BUNDLE, ReuseRecording, associate_samples, generation_reads,
                                  generation_window, witness)
from managed_sample_trace import (Cursor, MAX_TRACE, method_record, positive, verify_controller, verify_supervision)
from owned_module_benchmark import check, encoded, fields, sha, uint


RUN = "kn.managed_unload_run.v1"
RESULT = "kn.managed_sample_replay.v6"


def expression_name(challenge, index):
    return f"KnSample_{challenge:016x}_{index}"


def warmup(index):
    value = 17
    for n in reversed(range(32)):
        value = (value * (72313, 63211)[index % 2] + 39423) ^ n
    return (value + (1 << 63)) % (1 << 64) - (1 << 63)


def jit_start(payload, version, tick, tid):
    data = Cursor(payload)
    method, module, token, size = data.values("QQII")
    names = data.wide(), data.wide(), data.wide()
    instance = data.values("H")[0] if version else 0
    check(not data.remaining() and method and module, "invalid JIT start")
    return names, size, dict(tick=tick, tid=tid, method_id=method, module_id=module, token=token,
                             start_address=0, size=0, rejit_id=0, instance=instance)


class UnloadRecording(ReuseRecording):
    strict_jit = True

    def __init__(self, run_id=None):
        super().__init__()
        self.run_id = run_id
        self.count = 6 if run_id else COUNT
        if run_id:
            self.max_checkpoints = self.count * 6
            self.max_samples = 16384
            self.max_points = 32
        self.expressions = []
        self.starts = []
        self.last_tick = {}
        self.clock_reversal = False

    def event(self, item):
        super().event(item)
        # Check physical writer order before grouping transitions by name.
        # Events on different writers can be interleaved out of time order.
        writer, tick = item[2], item[6]
        if tick < self.last_tick.get(writer, 0):
            self.clock_reversal = True
        self.last_tick[writer] = tick

    def runtime_event(self, event, version, tick, tid, emitter, payload):
        if event not in (143, 144, 145):
            return super().runtime_event(event, version, tick, tid, emitter, payload)
        self.runtime_ticks.append(tick)
        parse = jit_start if event == 145 else method_record
        names, info, row = parse(payload, version, tick, tid)
        namespace, name, signature = names
        arithmetic = self.run_id and name.startswith("KnArithmetic_")
        if not arithmetic and not name.startswith("KnSample_"):
            if event == 145:
                self.starts.append(row)
            else:
                self.others.append((event, info, row, sha(payload)))
            return
        argument = "int64" if arithmetic else "int32"
        check(tid == emitter and version == 1 and namespace == "dynamicClass" and len(self.expressions) < 32 and
              re.fullmatch(r"int64  \(pMT: [0-9A-F]{16}," + argument + r"\)", signature) and
              row["token"] == row["rejit_id"] == 0 and row["instance"] and
              (info == 0 if event == 145 else info & 9 == 9), "invalid dynamic event")
        typed = dict(event_id=event, name=name, method=row, payload_sha256=sha(payload))
        self.expressions.append((typed, signature, info, self.records, self.sequences[tid]))

    def compare(self, typed, loader):
        self.loaders(loader)
        check(type(typed) is list and sorted(map(encoded, typed)) == sorted(encoded(e[0]) for e in self.expressions),
              "dynamic method decoder disagreement")

    def select(self, name):
        return sorted((e for e in self.expressions if e[0]["name"] == name), key=lambda e: e[0]["method"]["tick"])

    def name(self, challenge, index):
        if self.run_id and index < self.count:
            return f"KnArithmetic_{self.run_id}_{index+1}"
        return expression_name(challenge, index)


def auxiliary(frames, row, main):
    fields(row, "trace_sha256 records events_lost loader methods", "dynamic method recording")
    raw = frames.take(positive(frames.u32(), MAX_TRACE))
    check(sha(raw) == row["trace_sha256"], "wrong dynamic recording")
    session = UnloadRecording(main.run_id).parse(raw)
    check((session.pid, session.frequency, session.records) == (main.pid, main.frequency, positive(row["records"])) and
          not (session.stamps or session.supervisor or session.samples or session.window), "wrong auxiliary session")
    session.compare(row["methods"], row["loader"])
    return session, session.gaps + uint(row["events_lost"], 0x7fffffff)


def start_and_load(events, tid, lo, hi):
    check([e[0]["event_id"] for e in events] == [145, 143], "expected JIT and load")
    start, load = (e[0]["method"] for e in events)
    check(start == dict(load, tick=start["tick"], size=0, start_address=0) and load["tid"] == tid and
          events[0][1] == events[1][1] and events[0][4] < events[1][4] and
          lo < start["tick"] < load["tick"] < hi, "unbound dynamic method")
    return load


def location(event):
    typed, _, _, ordinal, sequence = event
    return dict(ordinal=ordinal, writer_sequence=sequence, tick=typed["method"]["tick"],
                tid=typed["method"]["tid"], event_id=typed["event_id"], payload_sha256=typed["payload_sha256"])


def match_unload(events, load, lo, hi, issues):
    if not events:
        issues.add("missing_method_unload")
        return None
    check(len(events) == 1 and events[0][0]["event_id"] == 144, "unexpected method transitions")
    retired, loaded = events[0][0], load[0]
    end, begin = retired["method"], loaded["method"]
    check(retired["payload_sha256"] == loaded["payload_sha256"] and
          end == dict(begin, tick=end["tick"], tid=end["tid"]) and end["tid"] != begin["tid"] and
          lo < end["tick"] < hi, "unload identity or time mismatch")
    return location(events[0])


def verify_sibling(main, challenge, tid, limits):
    allowed = {main.name(challenge, i) for i in range(main.count + 1)}
    check({e[0]["name"] for e in main.expressions} == allowed, "expression census")
    rows = main.select(main.name(challenge, main.count))
    body = start_and_load(rows, tid, limits[1], main.checkpoints[0][2])
    link = sorted((r for r in main.loader if r["module_id"] == body["module_id"]), key=lambda r: r["tick"])
    check([r["event_id"] for r in link] == [152, 151] and
          all(r["tid"] == tid and r["instance"] == body["instance"] and r["flags"] == 12 for r in link) and
          link[0]["assembly_id"] == link[1]["assembly_id"] != 0 and link[1]["domain_id"] and
          limits[1] <= link[0]["tick"] <= link[1]["tick"] < rows[0][0]["method"]["tick"],
          "wrong dynamic module")
    assembly = [r for r in main.loader if r["assembly_id"] == link[0]["assembly_id"] and r["event_id"] in (154, 155)]
    check(len(assembly) == 1 and assembly[0]["event_id"] == 154 and assembly[0]["instance"] == body["instance"] and
          assembly[0]["domain_id"] == link[1]["domain_id"] and assembly[0]["tid"] == tid and
          limits[1] <= assembly[0]["tick"] <= link[0]["tick"], "wrong dynamic assembly")
    return body, assembly + link


def overlaps(a, b):
    return (a["method_id"] == b["method_id"] or
            a["start_address"] < b["start_address"] + b["size"] and
            b["start_address"] < a["start_address"] + a["size"])


def prior_helpers(session, lo, hi, body):
    # First collection may release framework invocation stubs. Require
    # the same retirement on both streams before dismissing an overlap.
    found = {}
    for event, flags, row, digest in session.others:
        if (event == 144 and flags & 9 == 9 and not row["token"] and row["instance"] == body["instance"] and
                lo < row["tick"] < hi and row["module_id"] != body["module_id"] and
                row["method_id"] != body["method_id"] and overlaps(row, body)):
            found.setdefault((row["tid"], digest), []).append(row["tick"])
    return found


def conflict(sessions, generation, sibling, assembly, previous):
    body = generation["method"]
    if overlaps(sibling, body):
        return True
    ignored = set()
    for i, old in enumerate(previous):
        lo, hi = old["unload_begin_qpc"], old["unload_end_qpc"]
        aux = 2 * i + 2
        continuous = prior_helpers(sessions[0], lo, hi, body)
        short = prior_helpers(sessions[aux], lo, hi, body)
        for key in continuous.keys() & short.keys():
            if len(continuous[key]) == len(short[key]) == 1:
                ignored.add((0, key, continuous[key][0]))
                ignored.add((aux, key, short[key][0]))
    for j, session in enumerate(sessions):
        if session.other_transition or any(m["method_id"] == body["method_id"] for m in session.starts):
            return True
        for event, _, m, digest in session.others:
            if overlaps(m, body) and not (event == 144 and (j, (m["tid"], digest), m["tick"]) in ignored):
                return True
        if j and any(r["module_id"] == body["module_id"] or r["assembly_id"] == assembly for r in session.loader):
            return True
    return False


def verify_lifetimes(control, main, lost, archive):
    extra = "run_id arithmetic_etl_sha256" if main.run_id else ""
    w, tid, committed = generation_window(control, main, extra, count=main.count)
    challenge = w["challenge"]
    limits = control["marker_limits"]
    sibling, loader = verify_sibling(main, challenge, tid, limits)
    frames = Cursor(archive)
    check(frames.take(4) == (b"KJA1" if main.run_id else b"KJU1"), "expected dynamic method archive")
    clocks = [main.start, control["release_qpc"], limits[1], sibling["tick"]]
    generations, issues = [], set()
    sessions = [main]
    if main.gaps or lost:
        issues.add("recording_loss")
    for i, row in enumerate(w["generations"]):
        fields(row, "index warmup entry initial final exit collections retired", "dynamic method window")
        expected = (7*(i+1)+9)*1_000_000 if main.run_id else warmup(i)
        check(uint(row["index"]) == i and type(row["warmup"]) is int and row["warmup"] == expected and
              3 <= uint(row["collections"]) <= 12, "wrong arithmetic result or collection count")
        entry, pre_loss = auxiliary(frames, row["entry"], main)
        exit_session, post_loss = auxiliary(frames, row["exit"], main)
        sessions.extend((entry, exit_session))
        if pre_loss or post_loss:
            issues.add("recording_loss")
        name = main.name(challenge, i)
        check(all(e[0]["name"] == name for s in (entry, exit_session) for e in s.expressions), "wrong generation")
        marks = main.checkpoints[6*i:6*i+6]
        load, ready, run, done, retiring, released = marks
        observed = main.select(name)
        early, late = entry.select(name), exit_session.select(name)
        body = start_and_load(observed[:2], tid, load[3], ready[2])
        duplicate = start_and_load(early, tid, load[3], ready[2])
        check(body == dict(duplicate, tick=body["tick"]) and
              (body["module_id"], body["instance"]) == (sibling["module_id"], sibling["instance"]) and
              all(a[0]["payload_sha256"] == b[0]["payload_sha256"] for a, b in zip(observed, early)),
              "different JIT records")
        end = match_unload(observed[2:], observed[1], retiring[3], released[2], issues)
        duplicate_end = match_unload(late, early[1], retiring[3], released[2], issues)
        if end and duplicate_end:
            check(end["tid"] == duplicate_end["tid"], "different unload writers")
        first, last, retired, state = generation_reads(row, body, marks, entry, exit_session, clocks,
                                                        generations[-1] if i else None, issues)
        if state == "incomplete_range":
            issues.add("incomplete_range")
        generations.append(dict(index=i, name=name, method=body, flags=observed[1][2],
                                jit=location(observed[0]), load=location(observed[1]), unload=end,
                                auxiliary_jit=location(early[0]), auxiliary_load=location(early[1]),
                                auxiliary_unload=duplicate_end, entry_loss=pre_loss, exit_loss=post_loss,
                                entry_trace_sha256=row["entry"]["trace_sha256"],
                                exit_trace_sha256=row["exit"]["trace_sha256"],
                                work_begin_qpc=run[3], work_end_qpc=done[2],
                                unload_begin_qpc=retiring[3], unload_end_qpc=released[2],
                                reads=[{k: v for k, v in obs.items() if k != "jit_code_hex"} for obs in (first, last)],
                                collections=row["collections"], retired=retired, release_state=state))
    clocks.extend((limits[2], control["finished_qpc"], committed, main.end))
    check(not frames.remaining() and [positive(t) for t in clocks] == sorted(clocks), "unordered dynamic timeline")
    if any(session.clock_reversal for session in sessions):
        issues.add("writer_clock_reversal")
    for i, generation in enumerate(generations):
        if conflict(sessions, generation, sibling, loader[0]["assembly_id"], generations[:i]):
            issues.add("ambiguous_mapping")
    return generations, sorted(issues), sibling, loader


def analyze_unload(raw, control, archive, challenge):
    check(type(control) is dict and control.get("nettrace_sha256") == sha(raw), "wrong dynamic recording")
    main = UnloadRecording().parse(raw)
    typed, lost = verify_controller(control, main, True, unload=True)
    main.compare(typed, control["traceevent"]["loader"])
    supervision = verify_supervision(control, main, challenge)
    generations, issues, sibling, loader = verify_lifetimes(control, main, lost, archive)
    return summarize(control, main, archive, lost, supervision, generations, issues, sibling, loader)


def summarize(control, main, archive, lost, supervision, generations, issues, sibling, loader):
    rows, hits = associate_samples(control, main, generations, issues)
    if issues:
        status, pair = "unresolved_lifetime", None
    else:
        status, pair = witness(generations, hits, control["code_window"]["generations"], same_identity=True)
    if pair:
        left, right = (generations[pair[k]] for k in ("before_generation", "after_generation"))
        pair.update(method_id=left["method"]["method_id"], module_id=left["method"]["module_id"],
                    unload_ordinal=left["unload"]["ordinal"], reload_ordinal=right["load"]["ordinal"],
                    latest_unload_qpc=max(left["unload"]["tick"], left["auxiliary_unload"]["tick"]),
                    earliest_jit_qpc=min(right["jit"]["tick"], right["auxiliary_jit"]["tick"]))
    return dict(status="matched" if pair else "partial", unload_status=status, unload_witness=pair, unload_issues=issues,
                profile_kind="eventpipe_thread_time", nettrace_records=main.records, nettrace_begin_qpc=main.start,
                nettrace_end_qpc=main.end, sequence_gaps=main.gaps, events_lost=lost, sample_count=len(rows),
                sample_relations=dict(Counter(r["relation"] for r in rows)), samples=rows,
                unload_archive_sha256=sha(archive), code_window_sha256=main.window[0],
                sibling_method=sibling, dynamic_loader=loader, method_generations=generations,
                execution_observed=False, collector_authenticated=False, cpu_sample=False,
                runtime_mapping_verified=False, verified_level="unqualified", **supervision)
