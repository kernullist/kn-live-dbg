"""Read the bounded Windows x64 NetTrace v4 subset emitted by ManagedSamples."""
from collections import Counter
import struct

from owned_module_benchmark import check, fields, sha, uint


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


def register(table, payload):
    meta = Cursor(payload)
    key, provider, event, name = meta.u32(), meta.wide(), meta.u32(), meta.wide()
    keywords, version, level = meta.values("QII")
    check(key and key not in table and len(table) < 128, "invalid metadata key")
    if provider == MARKERS:
        check((event, name, version, level) == (1, "Stamp", 0, 4) and meta.u32() == 3, "bad marker definition")
        for field in ("slot", "challenge", "tick"):
            check(meta.u32() == 11 and meta.wide() == field, "marker layout")
    elif provider == PROFILER:
        check((event, name, keywords, version, level, meta.u32()) == (0, "", 0, 0, 4, 0), "bad profiler definition")
    elif provider == RUNTIME:
        check(event in (141, 142, 143, 144, 145, 146) and version in (0, 1, 2) and
              keywords & 16 and meta.u32() == 0, "unexpected runtime definition")
    else:
        check(provider == "Microsoft-DotNETCore-EventPipe" and event == 1 and name == "ProcessInfo", "other provider")
        # ProcessInfo contains command line and OS text. Never return it.
        meta.take(meta.remaining())
    check(not meta.remaining(), "extra metadata bytes")
    table[key] = provider, event, version


def load_method(payload, version, tick, tid):
    data = Cursor(payload)
    method, module, base, length, token, flags = data.values("QQQIII")
    names = data.wide(), data.wide(), data.wide()
    instance = data.values("H")[0] if version else 0
    rejit = data.values("Q")[0] if version == 2 else 0
    check(not data.remaining() and method and module and 0 < base < base + length < 1 << 63, "method range")
    # Retain no names of unrelated runtime methods.
    return names == METHOD, flags, dict(tick=tick, tid=tid, method_id=method, module_id=module, token=token,
                                        start_address=base, size=length, rejit_id=rejit, instance=instance)


class Recording:
    def __init__(self):
        self.metadata = {}
        self.frames = {}
        self.sequences = {}
        self.gaps = self.records = self.end = 0
        self.stamps = []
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
        self.end, count = block.values("QI")
        check(0 < count <= 4096, "bad final sequence count")
        seen = set()
        for _ in range(count):
            emitter, seq = block.values("QI")
            previous = self.sequences.get(emitter, 0)
            check(0 < emitter <= 0xffffffff and emitter not in seen and previous <= seq, "invalid sequence point")
            self.gaps += seq - previous
            seen.add(emitter)
        check(self.sequences.keys() <= seen, "incomplete sequence point")

    def event(self, item):
        meta, seq, emitter, cpu, tid, stack, tick, payload = item
        self.records += 1
        check(self.records <= MAX_RECORDS and meta in self.metadata and 0 < tid <= 0xffffffff and
              0 < emitter <= 0xffffffff and (not stack or stack in self.frames), "invalid event reference")
        previous = self.sequences.get(emitter, 0)
        check(seq > previous, "repeated or restarted writer sequence")
        self.gaps += seq - previous - 1
        self.sequences[emitter] = seq
        provider, event, version = self.metadata[meta]
        if provider == PROFILER:
            check(len(payload) == 4 and len(self.samples) < 4096, "sample size or count")
            kind, = struct.unpack("<I", payload)
            check(kind in (1, 2), "unknown profiler sample")
            pc, depth = self.frames.get(stack, (None, 0))
            self.samples.append(dict(ordinal=self.records, tick=tick, tid=tid, capture_tid=emitter,
                                     capture_sequence=seq, stack_id=stack, depth=depth, leaf_pc=pc, sample_type=kind))
        elif provider == MARKERS:
            check(tid == emitter and len(payload) == 24 and len(self.stamps) < 2, "invalid marker")
            slot, nonce, issued = struct.unpack("<qqq", payload)
            self.stamps.append((slot, nonce, issued, tick, tid))
        elif provider == RUNTIME:
            if event == 143:
                self.methods.append(load_method(payload, version, tick, tid))
            elif event in (141, 142, 144):
                self.other_transition = True
        # ProcessorNumber describes the physical recorder, never the sampled thread.

    def parse(self, raw):
        check(len(raw) <= MAX_TRACE, "oversized recording")
        stream = Cursor(raw)
        check(stream.take(len(PREFIX)) == PREFIX and object_type(stream) == b"Trace", "unsupported trace")
        stream.take(16)  # UTC sync fields are not used to join clocks.
        self.start, self.frequency, width, self.pid, cpus, _ = stream.values("QQIIII")
        check(width == 8 and cpus > 0 and stream.take(1) == b"\6", "unexpected trace header")
        while stream.remaining() > 1:
            check(not self.end, "records after final sequence point")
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
                        register(self.metadata, item[-1])
                    else:
                        self.event(item)
            else:
                raise ValueError("unsupported trace block")
            check(not block.remaining() and stream.take(1) == b"\6", "invalid end of block")
        check(self.end > self.start and stream.take(1) == b"\1", "missing final sequence point")
        return self


def positive(value, maximum=(1 << 63) - 1):
    check(uint(value, maximum) > 0, "missing coordinate")
    return value


def verify_controller(control, recorded):
    fields(control, "schema collector_pid target_pid target_tid process_created thread_created thread_exited process_exited "
           "challenge qpc_frequency launch_qpc session_start_qpc release_qpc marker_limits finished_qpc stopped_qpc "
           "exit_observed_qpc runtime traceevent nettrace_sha256", "managed controller")
    check(control["schema"] == "kn.managed_controller.v1" and isinstance(control["runtime"], str) and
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
    fields(typed, "records events_lost markers methods sample_count sample_stacks_sha256", "TraceEvent comparison")
    keys = sorted((s["tick"], s["tid"], s["sample_type"], s["leaf_pc"] or 0) for s in recorded.samples)
    check(uint(typed["records"]) == recorded.records and typed["markers"] == ticks and
          all(type(n) is int for n in typed["markers"]) and uint(typed["sample_count"]) == len(keys) and
          typed["sample_stacks_sha256"] == sha(b"".join(struct.pack("<qiiQ", *key) for key in keys)),
          "sample or marker decoder disagreement")
    methods = [method for match, flags, method in recorded.methods if match]
    check(len(methods) == 1 and typed["methods"] == methods and
          all(type(n) is int for n in typed["methods"][0].values()), "ambiguous or unmatched JIT method")
    method = methods[0]
    base, length = method["start_address"], method["size"]
    check(method["tid"] == tid and limits[1] <= method["tick"] < limits[2] and
          method["token"] >> 24 == 6 and method["instance"] and method["rejit_id"] == 0 and
          all(flags & 8 for match, flags, _ in recorded.methods if match), "unexpected JIT load")
    for match, _, other in recorded.methods:
        if match:
            continue
        addr = other["start_address"]
        if other["method_id"] == method["method_id"] or (addr < base + length and base < addr + other["size"]):
            recorded.other_transition = True
    return method, uint(typed["events_lost"], 0x7fffffff)


def analyze(raw, control):
    check(type(control) is dict and control.get("nettrace_sha256") == sha(raw), "recording mismatch")
    data = Recording().parse(raw)
    method, lost = verify_controller(control, data)
    limits = control["marker_limits"]
    rows = []
    for sample in data.samples:
        pc = sample["leaf_pc"]
        tick = sample["tick"]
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
        elif tick <= method["tick"]:
            reason = "before_load"
        elif not method["start_address"] <= pc < method["start_address"] + method["size"]:
            reason = "outside_method"
        else:
            reason = "reported_jit_range"
        rows.append(dict(**sample, relation=reason, method_offset=pc - method["start_address"]
                         if reason == "reported_jit_range" else None))
    counts = Counter(row["relation"] for row in rows)
    return dict(status="matched" if counts["reported_jit_range"] else "partial",
                profile_kind="eventpipe_thread_time", nettrace_records=data.records,
                nettrace_begin_qpc=data.start, nettrace_end_qpc=data.end, sequence_gaps=data.gaps, events_lost=lost,
                transitions_unresolved=data.other_transition, sample_count=len(rows), sample_relations=dict(counts),
                observed_method=method, samples=rows, execution_observed=False, collector_authenticated=False,
                cpu_sample=False, runtime_mapping_verified=False, verified_level="unqualified")
