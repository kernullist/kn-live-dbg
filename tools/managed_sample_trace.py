"""Read the bounded Windows x64 NetTrace v4 subset emitted by ManagedSamples."""
from collections import Counter
import struct

from owned_module_benchmark import check, encoded, fields, sha, uint


MAX_TRACE = 4 << 20
MAX_RECORDS = 32768
MASK = (1 << 64) - 1
PROFILER = "Microsoft-DotNETCore-SampleProfiler"
RUNTIME = "Microsoft-Windows-DotNETRuntime"
MARKERS = "KnLiveDbg-ManagedSample"
METHOD = ("KnLiveDbg.ManagedSamples.Target", "ComputeSample", "int64  (int32)")
PREFIX = b"Nettrace\x14\0\0\0!FastSerialization.1"


class Cursor:
    def __init__(self, data):
        self.data = data
        self.pos = 0

    def remaining(self):
        return len(self.data) - self.pos

    def take(self, size):
        check(0 <= size <= self.remaining(), "short NetTrace field")
        self.pos += size
        return self.data[self.pos-size:self.pos]

    def values(self, fmt):
        fmt = "<" + fmt
        return struct.unpack(fmt, self.take(struct.calcsize(fmt)))

    def u32(self):
        return self.values("I")[0]

    def var(self, bits=32):
        value = 0
        for shift in range(0, bits, 7):
            byte = self.take(1)[0]
            value |= (byte & 127) << shift
            if byte < 128:
                check(value < 1 << bits and (shift == 0 or byte), "noncanonical counter")
                return value
        raise ValueError("unterminated counter")

    def wide(self):
        begin = self.pos
        for _ in range(4096):
            if self.take(2) == b"\0\0":
                return self.data[begin:self.pos-2].decode("utf-16le")
        raise ValueError("oversized NetTrace name")


def object_type(stream):
    check(stream.take(3) == b"\5\5\1", "invalid NetTrace object")
    version, minimum, size = stream.values("III")
    check(size <= 16, "bad object width")
    tag = stream.take(size)
    check(version == minimum == (4 if tag == b"Trace" else 2) and stream.take(1) == b"\6", "block version")
    return tag


def compressed(block):
    # Timestamp deltas can wrap when different recording threads are
    # interleaved. The capture sequence is local to a physical writer.
    header, flags, low, high = block.values("HHQQ")
    check(header == 20 and flags == 1 and 0 < low <= high and block.remaining(), "bad event block")
    meta = seq = emitter = cpu = tid = stack = tick = size = 0
    while block.remaining():
        flags = block.take(1)[0]
        if flags & 1:
            meta = block.var()
        if flags & 2:
            seq = (seq + block.var()) & 0xffffffff
            emitter = block.var(64)
            cpu = block.var()
        if meta:
            seq = (seq + 1) & 0xffffffff
        if flags & 4:
            tid = block.var(64)
        if flags & 8:
            stack = block.var()
        tick = (tick + block.var(64)) & MASK
        check(low <= tick <= high, "tick outside event block")
        if flags & 16:
            block.take(16)
        if flags & 32:
            block.take(16)
        if flags & 128:
            size = block.var()
        yield meta, seq, emitter, cpu, tid, stack, tick, block.take(size)


def register(table, payload, allow_loader=False, strict_jit=False):
    meta = Cursor(payload)
    key, provider, event, name = meta.u32(), meta.wide(), meta.u32(), meta.wide()
    keywords, version, level = meta.values("QII")
    check(key and key not in table and len(table) < 128, "invalid metadata key")
    if provider == MARKERS:
        if event in (2, 4):
            label, field = ("CodeWindow", "digest") if event == 2 else ("Supervisor", "nonce")
            check((name, version, level, meta.u32(), meta.u32(), meta.wide()) ==
                  (label, 0, 4, 1, 18, field), "string marker layout")
        else:
            check((event, name) in ((1, "Stamp"), (3, "Checkpoint")) and
                  (version, level, meta.u32()) == (0, 4, 3), "bad marker definition")
            for field in ("slot", "challenge", "tick"):
                check(meta.u32() == 11 and meta.wide() == field, "marker layout")
    elif provider == PROFILER:
        check((event, name, keywords, version, level, meta.u32()) == (0, "", 0, 0, 4, 0), "bad profiler definition")
    elif provider == RUNTIME and allow_loader and event in (151, 152, 153, 154, 155):
        check(not name and level == 4 and meta.u32() == 0 and
              (version, keywords) == ((2, 0x20000008) if event in (152, 153) else (1, 8)), "loader definition")
    elif provider == RUNTIME:
        check(event in (141, 142, 143, 144, 145, 146) and version in (0, 1, 2) and
              keywords & 16 and meta.u32() == 0, "unexpected runtime definition")
        if strict_jit and event in (143, 144, 145):
            check(not name and (keywords, level) == ((16, 5) if event == 145 else (48, 4)), "JIT definition")
    else:
        check(provider == "Microsoft-DotNETCore-EventPipe" and event == 1 and name == "ProcessInfo", "other provider")
        # ProcessInfo contains command line and OS text. Never return it.
        meta.take(meta.remaining())
    check(not meta.remaining(), "extra metadata bytes")
    table[key] = provider, event, version


def method_record(payload, version, tick, tid):
    data = Cursor(payload)
    method, module, base, length, token, flags = data.values("QQQIII")
    names = data.wide(), data.wide(), data.wide()
    instance = data.values("H")[0] if version else 0
    rejit = data.values("Q")[0] if version == 2 else 0
    check(not data.remaining() and method and module and 0 < base < base + length < 1 << 63, "method range")
    return names, flags, dict(tick=tick, tid=tid, method_id=method, module_id=module, token=token,
                              start_address=base, size=length, rejit_id=rejit, instance=instance)


class Recording:
    allow_loader = False
    strict_jit = False
    max_samples = 4096
    max_points = 1

    def __init__(self, method=METHOD, max_checkpoints=4):
        self.method = method
        self.max_checkpoints = max_checkpoints
        self.metadata = {}
        self.frames = {}
        self.sequences = {}
        self.points = []
        self.writers = set()
        self.high_tick = 0
        self.gaps = self.records = self.end = 0
        self.stamps = []
        self.checkpoints = []
        self.window = None
        self.supervisor = None
        self.samples = []
        self.methods = []
        self.other_transition = False

    def stacks(self, block):
        first, number = block.values("II")
        check(first == len(self.frames) + 1 and 0 < number <= MAX_RECORDS - len(self.frames), "bad stack table")
        for index in range(first, first + number):
            size = block.u32()
            check(size <= 8192 and not size % 8, "bad x64 stack")
            stack = block.take(size)
            self.frames[index] = (struct.unpack_from("<Q", stack)[0] if size else None, size // 8)

    def finish(self, block):
        stamp, count = block.values("QI")
        check(len(self.points) < self.max_points, "too many sequence points")
        if self.max_points > 1:
            check(stamp > (self.end or self.start) and stamp >= self.high_tick, "sequence point clock conflict")
        self.end = stamp
        check(0 < count <= 4096, "bad final sequence count")
        seen = set()
        for _ in range(count):
            emitter, seq = block.values("QI")
            previous = self.sequences.get(emitter, 0)
            check(0 < emitter <= 0xffffffff and emitter not in seen and previous <= seq, "invalid sequence point")
            self.gaps += seq - previous
            seen.add(emitter)
            # Sequence bounds account for abandoned records. Advance the
            # cursor so the next event does not count the same gap again.
            if self.max_points > 1:
                self.sequences[emitter] = seq
        check(self.writers <= seen, "incomplete sequence point")
        self.points.append(stamp)
        self.writers.clear()
        self.frames.clear()

    def event(self, item):
        meta, seq, emitter, cpu, tid, stack, tick, payload = item
        self.records += 1
        check(self.records <= MAX_RECORDS and meta in self.metadata and 0 < tid <= 0xffffffff and
              0 < emitter <= 0xffffffff and (not stack or stack in self.frames), "invalid event reference")
        previous = self.sequences.get(emitter, 0)
        check(seq > previous, "repeated or restarted writer sequence")
        self.gaps += seq - previous - 1
        self.sequences[emitter] = seq
        self.writers.add(emitter)
        if self.max_points > 1:
            check(tick >= (self.end or self.start), "event before its sequence interval")
            self.high_tick = max(self.high_tick, tick)
        provider, event, version = self.metadata[meta]
        if provider == PROFILER:
            check(len(payload) == 4 and len(self.samples) < self.max_samples, "sample size or count")
            kind, = struct.unpack("<I", payload)
            check(kind in (1, 2), "unknown profiler sample")
            pc, depth = self.frames.get(stack, (None, 0))
            self.samples.append(dict(ordinal=self.records, tick=tick, tid=tid, capture_tid=emitter,
                                     capture_sequence=seq, stack_id=stack, depth=depth, leaf_pc=pc, sample_type=kind))
            if self.max_points > 1:
                self.samples[-1]["stack_interval"] = len(self.points)+1
        elif provider == MARKERS and event in (2, 4):
            check(tid == emitter and len(payload) == 130 and payload[-2:] == b"\0\0", "string marker payload")
            row = (payload[:-2].decode("utf-16le"), tick, tid)
            if event == 2:
                check(self.window is None and len(self.stamps) == 2, "invalid code marker")
                self.window = row
            else:
                check(self.supervisor is None and not self.stamps, "invalid supervisor marker")
                self.supervisor = row
        elif provider == MARKERS:
            active = self.checkpoints if event == 3 else self.stamps
            check(tid == emitter and len(payload) == 24 and
                  (len(active) < self.max_checkpoints and len(self.stamps) == 1 if event == 3 else len(active) < 2),
                  "invalid marker")
            slot, nonce, issued = struct.unpack("<qqq", payload)
            active.append((slot, nonce, issued, tick, tid))
        elif provider == RUNTIME:
            self.runtime_event(event, version, tick, tid, emitter, payload)
        # ProcessorNumber describes the physical recorder, never the sampled thread.

    def runtime_event(self, event, version, tick, tid, emitter, payload):
        if event == 143:
            names, flags, row = method_record(payload, version, tick, tid)
            self.methods.append((names == self.method, flags, row))
        elif event in (141, 142, 144):
            self.other_transition = True

    def parse(self, raw):
        check(len(raw) <= MAX_TRACE, "oversized recording")
        stream = Cursor(raw)
        check(stream.take(len(PREFIX)) == PREFIX and object_type(stream) == b"Trace", "unsupported trace")
        stream.take(16)  # UTC sync fields are not used to join clocks.
        self.start, self.frequency, width, self.pid, cpus, _ = stream.values("QQIIII")
        check(width == 8 and cpus > 0 and stream.take(1) == b"\6", "unexpected trace header")
        tag = None
        while stream.remaining() > 1:
            check(len(self.points) < self.max_points, "records after final sequence point")
            tag = object_type(stream)
            size = stream.u32()
            padding = -stream.pos % 4
            check(stream.take(padding) == bytes(padding), "nonzero alignment")
            block = Cursor(stream.take(size))
            if tag == b"StackBlock":
                self.stacks(block)
            elif tag == b"SPBlock":
                self.finish(block)
            elif tag in (b"MetadataBlock", b"EventBlock"):
                for item in compressed(block):
                    if tag == b"MetadataBlock":
                        check(item[0] == 0, "metadata reference")
                        register(self.metadata, item[-1], self.allow_loader, self.strict_jit)
                    else:
                        self.event(item)
            else:
                raise ValueError("unsupported trace block")
            check(not block.remaining() and stream.take(1) == b"\6", "invalid end of block")
        check(tag == b"SPBlock" and self.end > self.start and stream.take(1) == b"\1", "missing final sequence point")
        return self


def positive(value, maximum=(1 << 63) - 1):
    check(uint(value, maximum) > 0, "missing coordinate")
    return value


def verify_controller(control, recorded, has_code, *, versions=False, reuse=False, unload=False, arithmetic=False):
    fields(control, "schema collector_pid target_pid target_tid process_created thread_created thread_exited process_exited "
           "challenge qpc_frequency launch_qpc session_start_qpc release_qpc marker_limits finished_qpc stopped_qpc "
           "exit_observed_qpc runtime traceevent nettrace_sha256" + (" code_window" if has_code else ""), "managed controller")
    schema = "kn.managed_controller.v3" if versions else "kn.managed_controller.v2" if has_code else "kn.managed_controller.v1"
    if reuse:
        schema = "kn.managed_controller.v4"
    if unload:
        schema = "kn.managed_controller.v6" if arithmetic else "kn.managed_controller.v5"
    check(control["schema"] == schema and
          (recorded.window is not None) == has_code and
          len(recorded.checkpoints) == (recorded.max_checkpoints if has_code else 0) and
          isinstance(control["runtime"], str) and
          control["runtime"].startswith("10.0.") and control["runtime"][5:].isascii() and
          control["runtime"][5:].isdigit() and len(control["runtime"]) < 14, "runtime contract")
    pid, tid = (positive(control[key], 0xffffffff) for key in ("target_pid", "target_tid"))
    check(pid == recorded.pid and pid != positive(control["collector_pid"], 0xffffffff) and
          positive(control["qpc_frequency"]) == recorded.frequency, "process or clock mismatch")
    times = [positive(control[key]) for key in ("process_created", "thread_created", "thread_exited", "process_exited")]
    check(times == sorted(times), "target times unordered")
    limits = control["marker_limits"]
    check(type(limits) is list and len(limits) == 4 and len(recorded.stamps) == 2, "missing workload limits")
    nonce = positive(control["challenge"])
    ticks = []
    for index, row in enumerate(recorded.stamps):
        slot, marker, issued, tick, writer = row
        check((slot, marker, issued, writer) == (index + 1, nonce, limits[index * 2], tid), "marker mismatch")
        ticks.append(tick)
    clocks = [control["launch_qpc"], control["session_start_qpc"], recorded.start, control["release_qpc"],
              limits[0], ticks[0], limits[1], limits[2], ticks[1], limits[3], control["finished_qpc"],
              recorded.end, control["stopped_qpc"], control["exit_observed_qpc"]]
    check([positive(v) for v in clocks] == sorted(clocks) and limits[1] < limits[2], "marker outside target lifetime")

    typed = control["traceevent"]
    fields(typed, "records events_lost markers methods sample_count sample_stacks_sha256" +
           (" loader" if reuse or unload else ""), "TraceEvent comparison")
    keys = sorted((s["tick"], s["tid"], s["sample_type"], s["leaf_pc"] or 0) for s in recorded.samples)
    check(uint(typed["records"]) == recorded.records and typed["markers"] == ticks and
          all(type(n) is int for n in typed["markers"]) and uint(typed["sample_count"]) == len(keys) and
          typed["sample_stacks_sha256"] == sha(b"".join(struct.pack("<qiiQ", *key) for key in keys)),
          "sample or marker decoder disagreement")
    if versions or reuse or unload:
        return typed["methods"], uint(typed["events_lost"], 0x7fffffff)
    methods = [method for match, flags, method in recorded.methods if match]
    check(len(methods) == 1 and typed["methods"] == methods and
          all(type(n) is int for n in typed["methods"][0].values()), "ambiguous or unmatched JIT method")
    method = methods[0]
    base, length = method["start_address"], method["size"]
    check(method["tid"] == tid and (has_code or limits[1] <= method["tick"] < limits[2]) and
          method["token"] >> 24 == 6 and method["instance"] and method["rejit_id"] == 0 and
          all(flags & 8 for match, flags, _ in recorded.methods if match), "unexpected JIT load")
    for match, _, other in recorded.methods:
        if match:
            continue
        addr = other["start_address"]
        if other["method_id"] == method["method_id"] or (addr < base + length and base < addr + other["size"]):
            recorded.other_transition = True
    return method, uint(typed["events_lost"], 0x7fffffff)


def verify_read(read, base, size):
    fields(read, "begin_qpc end_qpc allocation initial_protect region region_size state protect type "
           "jit_code_hex jit_code_sha256", "code read")
    mapping = tuple(positive(read[k]) for k in
                    ("allocation", "initial_protect", "region", "region_size", "state", "protect", "type"))
    allocation, initial, page, span, state, protect, kind = mapping
    check(65536 <= allocation <= page <= base < base + size <= page + span <= 1 << 47 and
          allocation % 65536 == page % 4096 == span % 4096 == 0 and initial <= 0xffffffff and
          state == 0x1000 and protect in (0x20, 0x40, 0x80) and kind in (0x20000, 0x40000),
          "unbound mapping")
    text = read["jit_code_hex"]
    check(type(text) is str and len(text) == 2 * size, "wrong code length")
    code = bytes.fromhex(text)
    check(code.hex() == text and sha(code) == read["jit_code_sha256"], "code digest mismatch")
    return mapping, code


def verify_supervision(control, data, challenge):
    limits = control["marker_limits"]
    supervision = {}
    if challenge is None:
        check(data.supervisor is None, "signed receipt required")
    else:
        check(data.supervisor is not None, "missing supervisor marker")
        nonce, tick, tid = data.supervisor
        check(nonce == challenge and tid == control["target_tid"] and
              control["release_qpc"] <= tick <= limits[0], "wrong supervisor marker")
        supervision["supervisor_marker_qpc"] = tick
    return supervision


def verify_code(control, data, method, lost, jit_trace):
    window = control["code_window"]
    fields(window, "challenge collector_pid target_pid target_tid process_created thread_created preparation reads",
           "code observations")
    digest, committed, writer = data.window
    check(digest == sha(encoded(window)[:-1]) and writer == control["target_tid"], "code marker mismatch")
    for key in ("challenge", "collector_pid", "target_pid", "target_tid", "process_created", "thread_created"):
        check(positive(window[key]) == control[key], "wrong observation owner")

    # The same JIT notification is written separately to the two sessions.
    # Its QPC values need not be identical. Both must be inside preparation.
    prep = window["preparation"]
    fields(prep, "jit_trace_sha256 records begin_qpc ready_qpc method_id token load_qpc start_address size",
           "JIT preparation")
    check(prep["jit_trace_sha256"] == sha(jit_trace), "wrong preparation recording")
    short = Recording().parse(jit_trace)
    check(short.pid == data.pid and short.frequency == data.frequency and
          short.records == positive(prep["records"]) and not (short.samples or short.stamps or short.window or short.supervisor),
          "unexpected preparation recording")
    for key in ("method_id", "token", "start_address", "size"):
        check(positive(prep[key]) == method[key], "JIT record mismatch")
    loads = [(flags, row) for match, flags, row in short.methods if match]
    original_flags = next(flags for match, flags, _ in data.methods if match)
    check(len(loads) == 1 and loads[0][0] == original_flags and
          loads[0][1] == dict(method, tick=positive(prep["load_qpc"])), "different prepared method")
    base, size = method["start_address"], positive(method["size"], 1024)
    check(65536 <= base < base + size < 1 << 47, "unsupported code address")
    reads = window["reads"]
    check(type(reads) is list and len(reads) == 4, "expected four reads")
    mappings, codes = set(), set()
    for read in reads:
        mapping, code = verify_read(read, base, size)
        mappings.add(mapping)
        codes.add(code)

    first, last = reads[0], reads[-1]
    limits = control["marker_limits"]
    clocks = [data.start, short.start, prep["begin_qpc"], *sorted((prep["load_qpc"], method["tick"])),
              prep["ready_qpc"], short.end, first["begin_qpc"], first["end_qpc"], control["release_qpc"], limits[1]]
    intervals = []
    lower = limits[1]
    for i, read in enumerate(reads[1:3]):
        pause, resume = data.checkpoints[i*2:i*2+2]
        for n, row in enumerate((pause, resume), 2*i + 1):
            check((row[0], row[1], row[4]) == (n, control["challenge"], writer), "checkpoint identity")
        clocks.extend((pause[2], pause[3], read["begin_qpc"], read["end_qpc"], resume[2], resume[3]))
        intervals.append((lower, pause[2]))
        lower = resume[3]
    intervals.append((lower, limits[2]))
    clocks.extend((limits[2], control["finished_qpc"], last["begin_qpc"], last["end_qpc"], committed, data.end))
    check([positive(t) for t in clocks] == sorted(clocks) and all(lo < hi for lo, hi in intervals),
          "unbracketed workload")

    ambiguous = short.other_transition or any(
        not match and (row["method_id"] == method["method_id"] or
                       (row["start_address"] < base + size and base < row["start_address"] + row["size"]))
        for match, _, row in short.methods)
    if short.gaps:
        status = "preparation_loss"
    elif ambiguous:
        status = "preparation_ambiguous"
    elif data.gaps or lost:
        status = "recording_loss"
    elif data.other_transition:
        status = "recording_ambiguous"
    elif len(mappings) > 1:
        status = "mapping_changed"
    elif len(codes) > 1:
        status = "code_changed"
    else:
        status = "consistent"
    return dict(jit_trace_sha256=prep["jit_trace_sha256"], code_window_sha256=digest, code_window_status=status,
                preparation_sequence_gaps=short.gaps, workload_intervals=intervals,
                code_reads=[{key: value for key, value in r.items() if key != "jit_code_hex"} for r in reads])


def analyze(raw, control, jit_trace=None, challenge=None):
    check(type(control) is dict and control.get("nettrace_sha256") == sha(raw), "recording mismatch")
    data = Recording().parse(raw)
    method, lost = verify_controller(control, data, jit_trace is not None)
    window = verify_code(control, data, method, lost, jit_trace) if jit_trace is not None else {}
    limits = control["marker_limits"]
    supervision = verify_supervision(control, data, challenge)
    rows = []
    for sample in data.samples:
        pc = sample["leaf_pc"]
        tick = sample["tick"]
        interval = next((i for i, (lo, hi) in enumerate(window.get("workload_intervals", ())) if lo < tick < hi), None)
        check(data.start <= tick <= data.end, "sample outside session")
        if sample["tid"] != control["target_tid"]:
            reason = "other_thread"
        elif not limits[1] < tick < limits[2]:
            reason = "outside_markers"
        elif pc is None:
            reason = "missing_stack"
        elif data.gaps or lost:
            reason = "loss"
        elif data.other_transition:
            reason = "mapping_ambiguous"
        elif window and window["code_window_status"] != "consistent":
            reason = window["code_window_status"]
        elif window and interval is None:
            reason = "checkpoint"
        elif tick <= method["tick"]:
            reason = "before_load"
        elif not method["start_address"] <= pc < method["start_address"] + method["size"]:
            reason = "outside_method"
        else:
            reason = "reported_jit_range"
        rows.append(dict(**sample, relation=reason, method_offset=pc - method["start_address"]
                         if reason == "reported_jit_range" else None))
        if window:
            rows[-1]["code_read_pair"] = [interval, interval + 1] if reason == "reported_jit_range" else None
    counts = Counter(row["relation"] for row in rows)
    return dict(status="matched" if counts["reported_jit_range"] else "partial",
                profile_kind="eventpipe_thread_time", nettrace_records=data.records,
                nettrace_begin_qpc=data.start, nettrace_end_qpc=data.end, sequence_gaps=data.gaps, events_lost=lost,
                transitions_unresolved=data.other_transition, sample_count=len(rows), sample_relations=dict(counts),
                observed_method=method, samples=rows, execution_observed=False, collector_authenticated=False,
                cpu_sample=False, runtime_mapping_verified=False, verified_level="unqualified", **window, **supervision)
