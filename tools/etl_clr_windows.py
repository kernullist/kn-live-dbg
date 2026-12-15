"""Decode the six named arithmetic windows and scheduler evidence from one Windows ETL."""
from bisect import bisect_left
from collections import Counter, defaultdict
from dataclasses import dataclass
import re
import struct
import uuid
import xml.etree.ElementTree as ET

from etl_clr_window_code import CODE_PAYLOAD, CodeRead, code_window, compare_code
from owned_module_benchmark import check


MARKER = "53d248c5-3208-41d6-8a54-337d4d361f52"
CLR = "e13c0d23-ccbc-4e12-931b-d9cc2eee27e4"
PROFILE = "ce1dbfb4-137e-4da6-87b0-3f59aa102cbc"
PROCESS = "3d6fa8d0-fe05-11d0-9dda-00c04fd7ba7c"
THREAD = "3d6fa8d1-fe05-11d0-9dda-00c04fd7ba7c"
NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"
TRACE = "{http://schemas.microsoft.com/win/2004/08/events/trace}"
PAYLOAD = struct.Struct("<4s16sIIIqqqqq")
SERIALS = range(1, 7)


@dataclass(frozen=True, slots=True)
class Window:
    record: int
    tick: int
    serial: int
    pid: int
    tid: int
    begin: int
    end: int
    frequency: int
    calls: int
    result: int


@dataclass(frozen=True, slots=True)
class Method:
    record: int
    tick: int
    pid: int
    tid: int
    event_id: int
    method: int
    module: int
    instance: int
    token: int
    start: int = 0
    size: int = 0
    flags: int = 0
    rejit: int | None = None
    properties: tuple = ()

    def identity(self):
        return self.pid, self.method, self.module, self.instance, self.token

    def extent(self):
        return self.start, self.size, self.flags, self.rejit


@dataclass(frozen=True, slots=True)
class Lifetime:
    window: Window
    jit: Method
    load: Method
    unload: Method


@dataclass(frozen=True, slots=True)
class Sample:
    ordinal: int
    record: int
    tick: int
    cpu: int
    ip: int
    tid: int


@dataclass(frozen=True, slots=True)
class Switch:
    ordinal: int
    record: int
    tick: int
    cpu: int
    incoming: int
    outgoing: int
    version: int


def binary(event):
    payload = event.findtext(NS+"BinaryEventData") or event.findtext(NS+"ProcessingErrorData/"+NS+"EventPayload")
    check(payload and len(payload) <= 131072, "missing or oversized event payload")
    return bytes.fromhex(payload)


def fields(event, section):
    values = {}
    for node in event.findall(NS+section):
        name = node.get("Name") or node.tag.rsplit("}", 1)[-1]
        check(name not in values, "duplicate ETW property")
        values[name] = node.text
    return values


def clock(system):
    return int(system.find(NS+"TimeCreated").attrib["RawTime"])


def actor(system):
    user = system.find(NS+"Execution").attrib
    return int(user["ProcessID"], 0), int(user["ThreadID"], 0)


class Events:
    def __init__(self, run_id):
        check(re.fullmatch("[0-9a-f]{32}", run_id) and int(run_id, 16), "expected a nonzero run ID")
        self.run = uuid.UUID(hex=run_id)
        self.prefix = "KnArithmetic_"+run_id+"_"
        self.windows = []
        self.window_version = None
        self.code_reads = {}
        self.methods = defaultdict(list)
        self.threads = defaultdict(list)
        self.processes = defaultdict(list)
        self.switches = defaultdict(list)
        self.samples = []
        self.records = self.switch_count = self.thread_count = self.process_count = 0

    def marker(self, event, system):
        descriptor = tuple(int(system.findtext(NS+k), 0) for k in ("EventID", "Version", "Level", "Task", "Opcode", "Keywords"))
        if descriptor == (2, 1, 4, 0, 0, 0):
            magic, run, *data = CODE_PAYLOAD.unpack(binary(event))
            check(magic == b"KAC1", "unknown code marker")
            if run != self.run.bytes_le:
                return
            read = CodeRead(self.records, clock(system), *data)
            key = read.serial, read.phase
            check((read.pid, read.tid) == actor(system) and read.serial in SERIALS and read.phase in (1, 2)
                  and key not in self.code_reads and self.window_version != 1, "unexpected code observation")
            self.code_reads[key] = read
            return
        check(descriptor in ((1, 1, 4, 0, 0, 0), (1, 2, 4, 0, 0, 0)), "unexpected arithmetic marker descriptor")
        magic, run, *data = PAYLOAD.unpack(binary(event))
        version = descriptor[1]
        check(magic == (b"KAW1" if version == 1 else b"KAW2"), "unknown arithmetic marker")
        if run != self.run.bytes_le:
            return
        check(self.window_version in (None, version) and (version == 2 or not self.code_reads),
              "mixed arithmetic marker versions")
        self.window_version = version
        w = Window(self.records, clock(system), *data)
        check((w.pid, w.tid) == actor(system) and 0 < w.pid < 0xffffffff and 0 < w.tid < 0xffffffff,
              "marker and event actor disagree")
        check(w.serial == len(self.windows)+1 and w.serial in SERIALS and w.frequency >= 4 and
              0 < w.begin < w.end < w.tick and w.end-w.begin >= w.frequency//4 and
              0 < w.calls <= 0x7fffffff and w.result == (7*w.serial+9)*1_000_000, "invalid arithmetic window")
        self.windows.append(w)

    def method(self, event, system):
        ident = int(system.findtext(NS+"EventID"))
        if ident not in (143, 144, 145):
            return
        data = fields(event, "UserData/*/*")
        name = data.get("MethodName") or ""
        if not name.startswith(self.prefix):
            return
        suffix = name[len(self.prefix):]
        check(suffix in "123456" and len(suffix) == 1, "unknown arithmetic method")
        version = int(system.findtext(NS+"Version"))
        check(int(system.findtext(NS+"Opcode")) == {145: 42, 143: 37, 144: 38}[ident] and
              int(system.findtext(NS+"Task")) == 9 and version in ((1,) if ident == 145 else (1, 2)),
              "unexpected CLR method descriptor")
        details = []
        if ident != 145:
            details = [int(data[k], 0) for k in ("MethodStartAddress", "MethodSize", "MethodFlags")]
            details.append(int(data["ReJITID"], 0) if version == 2 else None)
        # Keep the named CLR payload for comparisons between two ETL files. In
        # particular, identity and extent alone omit the signature and IL size.
        m = Method(self.records, clock(system), *actor(system), ident, int(data["MethodID"], 0),
                   int(data["ModuleID"], 0), int(data["ClrInstanceID"], 0), int(data["MethodToken"], 0),
                   *details, properties=(version, tuple(sorted(data.items()))))
        group = self.methods[int(suffix)]
        check(len(group) < 3, "duplicate named method declaration")
        group.append(m)

    def kernel(self, guid, event, system):
        if system.findtext(NS+"EventID") != "0":
            return
        op, ver = (int(system.findtext(NS+key)) for key in ("Opcode", "Version"))
        record = self.records
        values = fields(event, "EventData/"+NS+"Data")
        if guid == PROFILE and op == 46 and ver == 2:
            if values:
                ip, tid = (int(values[k], 0) for k in ("InstructionPointer", "ThreadId"))
            else:
                raw = binary(event)
                check(len(raw) in (12, 16), "unexpected sampled profile layout")
                ip = int.from_bytes(raw[:-8], "little")
                tid, = struct.unpack_from("<I", raw, len(raw)-8)
            cpu = int(system.find(NS+"Execution").attrib["ProcessorID"], 0)
            self.samples.append(Sample(len(self.samples)+1, record, clock(system), cpu, ip, tid))
        elif guid == THREAD and op == 36 and ver in (2, 3, 4, 5):
            if values:
                new, old = (int(values[k], 0) for k in ("NewThreadId", "OldThreadId"))
            else:
                new, old = struct.unpack_from("<II", binary(event))
            cpu = int(system.find(NS+"Execution").attrib["ProcessorID"], 0)
            self.switch_count += 1
            self.switches[cpu].append(Switch(self.switch_count, record, clock(system), cpu, new, old, ver))
        elif guid == THREAD and op in (1, 2, 3, 4) and ver == 3:
            if values:
                pid, tid = (int(values[k], 0) for k in ("ProcessId", "TThreadId"))
            else:
                pid, tid = struct.unpack_from("<II", binary(event))
            self.threads[tid].append((record, clock(system), op, pid))
            self.thread_count += 1
        elif guid == PROCESS and op in (1, 2, 3, 4, 39) and (ver in (2, 3, 4) or op == 39 and ver == 5):
            if values:
                pid = int(values["ProcessId"], 0)
            else:
                pid, = struct.unpack_from("<I", binary(event), self.width)
            self.processes[pid].append((record, clock(system), op, pid))
            self.process_count += 1

    def decode(self, stream, width):
        # Only numeric fields, GUIDs and our ASCII method names are used.
        # Some tracerpt versions mix local text into otherwise UTF-8 XML.
        head = stream.read(4)
        stream.seek(0)
        parser = None if b"\0" in head or head[:2] in (b"\xff\xfe", b"\xfe\xff") else ET.XMLParser(encoding="iso-8859-1")
        events = ET.iterparse(stream, events=("start", "end"), parser=parser)
        _, root = next(events)
        check(width in (4, 8), "unsupported kernel pointer size")
        self.width = width
        for phase, e in events:
            if phase != "end" or e.tag != NS+"Event":
                continue
            self.records += 1
            check(self.records <= 2_000_000, "event budget exceeded")
            system = e.find(NS+"System")
            provider = system.find(NS+"Provider").get("Guid", "").strip("{}").lower()
            if provider == MARKER:
                self.marker(e, system)
            elif provider == CLR:
                self.method(e, system)
            else:
                guid = (e.findtext(TRACE+"ExtendedTracingInfo/"+TRACE+"EventGuid") or "").strip("{}").lower()
                if guid in (PROFILE, PROCESS, THREAD):
                    self.kernel(guid, e, system)
            e.clear()
            root.clear()
        return self

    def lifetimes(self, hz):
        check(len(self.windows) == 6 and set(self.methods) == set(SERIALS), "arithmetic sequence incomplete")
        result = []
        for w in self.windows:
            check(w.frequency == hz and (w.pid, w.tid) == (self.windows[0].pid, self.windows[0].tid),
                  "arithmetic clock or owner changed")
            group = self.methods[w.serial]
            check([m.event_id for m in group] == [145, 143, 144], "missing or reordered method event")
            jit, load, unload = group
            check(jit.identity() == load.identity() == unload.identity() and load.extent() == unload.extent() and
                  jit.pid == w.pid and jit.tid == load.tid == w.tid and load.method and load.module and load.instance and
                  not load.token and load.flags & 9 == 9 and 65536 <= load.start < 1 << 47 and
                  0 < load.size <= (1 << 47)-load.start, "method identity or range conflict")
            prior = result[-1].unload if result else None
            check((not prior or prior.record < jit.record and prior.tick < jit.tick) and
                  jit.record < load.record < w.record < unload.record and
                  0 < jit.tick < load.tick < w.begin < w.end < w.tick < unload.tick,
                  "method and window order conflict")
            result.append(Lifetime(w, jit, load, unload))
        return result


def bracket(points, first, last, pid):
    """Require one explicit lifetime naming both endpoints in record and QPC order."""
    i = bisect_left(points, (first.record,))
    if i == 0 or i == len(points):
        return None
    a, b = points[i-1:i+1]
    if (a[2:] == (1, pid) and b[2:] == (2, pid) and a[0] < first.record <= last.record < b[0]
            and a[1] < first.tick <= last.tick < b[1]):
        return a, b
    return None


@dataclass(frozen=True, slots=True)
class Run:
    sample: Sample
    departure: Switch
    arrival: Switch
    leave: Switch


class Scheduler:
    """Inspect all switches for the target TID, including CPUs without selected samples."""

    def __init__(self, events, tid):
        self.cpus = events.switches
        self.thread = sorted((edge for cpu in self.cpus.values() for edge in cpu
                              if tid in (edge.incoming, edge.outgoing)), key=lambda edge: edge.record)
        self.samples = [s for s in events.samples if s.tid == tid]

    def run(self, sample, thread):
        edges = self.cpus.get(sample.cpu, [])
        i = bisect_left(edges, sample.record, key=lambda edge: edge.record)
        if i == 0 or i == len(edges):
            return None
        arrival, leave = edges[i-1:i+1]
        j = bisect_left(self.thread, arrival.record, key=lambda edge: edge.record)
        if not j or self.thread[j:j+2] != [arrival, leave]:
            return None
        previous = self.thread[j-1]
        if not (previous.outgoing == arrival.incoming == leave.outgoing == sample.tid and
                thread[0][0] < previous.record < arrival.record < sample.record < leave.record < thread[1][0] and
                thread[0][1] < previous.tick < arrival.tick < sample.tick < leave.tick < thread[1][1]):
            return None
        return Run(sample, previous, arrival, leave)


def verify_run(row, run, process, thread):
    """Cross-check the reported run against the separately decoded sample, thread and three switches."""
    sample, previous, incoming, outgoing = run.sample, run.departure, run.arrival, run.leave
    pid = process[0][3]
    check((row["sample_ordinal"], row["record_ordinal"], int(row["raw_timestamp"]), row["cpu"],
           int(row["instruction_pointer"], 0), row["sampled_thread_id"]) ==
          (sample.ordinal, sample.record, sample.tick, sample.cpu, sample.ip, sample.tid), "sample disagreement")
    proc, lifetime = row["process_evidence"], row["thread_evidence"]
    check(proc["recorded_generation"] == dict(payload_pid=pid, start_record=process[0][0]) and
          proc["before_record"] == process[0][0] and proc["after_record"] == process[1][0] and
          lifetime["paired_record_pid"] == pid, "process disagreement")
    for key, boundary in zip(("before", "after"), thread):
        e = lifetime[key]
        check((e["record_ordinal"], int(e["raw_timestamp"]), e["opcode"], e["payload_pid"]) == boundary
              and e["payload_tid"] == sample.tid, "thread disagreement")
    sched, migration = row["sample_schedule"], row["sample_migration"]
    check(sched["relation"] == "running_on_cpu" and sched["conflicting_sample_record"] is None and
          migration["conflicting_sample_record"] is None and migration["process_start_record"] == process[0][0] and
          migration["relation"] == ("same_cpu" if previous.cpu == incoming.cpu else "different_cpu") and
          migration["off_cpu_ticks"] == str(incoming.tick-previous.tick), "schedule disagreement")
    for ref, edge, owner in ((migration["previous_switch_out"], previous, previous.outgoing),
                             (sched["switch_in"], incoming, incoming.incoming), (sched["switch_out"], outgoing, outgoing.outgoing)):
        check((ref["record_ordinal"], ref["switch_ordinal"], int(ref["raw_timestamp"]), ref["cpu"],
               ref["version"], ref["payload_tid"]) == (edge.record, edge.ordinal, edge.tick, edge.cpu, edge.version, owner),
              "switch disagreement")


def verify_pair(page, left, right, a, b, process, thread):
    check(page["status"] == "read" and len(page["samples"]) == 2, "incomplete native pair")
    verify_process(page, process)
    points = {p["record_ordinal"]: p for p in page["clr_records"]}
    for life, run, row in zip((left, right), (a, b), page["samples"], strict=True):
        verify_run(row, run, process, thread)
        w, load, unload, s = life.window, life.load, life.unload, run.sample
        verify_load_phase(row, run, load.record, load.tick)
        check(w.begin < s.tick < w.end and load.record < s.record < w.record and s.tid == w.tid and
              w.pid == process[0][3], "sample outside arithmetic window")
        check(row["clr_evidence"]["witnesses"] == [dict(before_record=load.record, after_record=unload.record)]
              and row["clr_history"] is not None, "different lifetime endpoints")
        for m in (load, unload):
            p = points[m.record]
            check(p["event_id"] == m.event_id and int(p["raw_timestamp"]) == m.tick and
                  (p["header_process_id"], int(p["method_id"], 0), int(p["module_id"], 0),
                   p["clr_instance_id"], int(p["method_token"], 0)) == m.identity() and
                  (int(p["method_start"], 0), p["method_size"], int(p["method_flags"], 0),
                   None if p["rejit_id"] is None else int(p["rejit_id"], 0)) == m.extent(), "CLR declaration disagreement")
    x, y = a.sample, b.sample
    start = left.load.start
    end = start + min(left.load.size, right.load.size)
    check(start == right.load.start and start <= x.ip < end and start <= y.ip < end and
          left.unload.record < right.load.record and left.unload.tick < right.load.tick and
          x.ordinal < y.ordinal and x.tick < y.tick, "no shared sampled range")
    result = page["clr_sample_pair"]
    check(result["relation"] == "range_reused" and result["same_start"] is result["same_thread_bracket"] is True and
          result["same_method_id"] is (left.load.method == right.load.method) and result["same_scheduled_cpu"] is (x.cpu == y.cpu)
          and result["first_sample_ordinal"] == x.ordinal and result["second_sample_ordinal"] == y.ordinal and
          result["ticks_between_samples"] == str(y.tick-x.tick) and
          result["ticks_unload_to_load"] == str(right.load.tick-left.unload.tick), "native reuse disagreement")


def verify_process(page, process):
    boundaries = {p["record_ordinal"]: p for p in page["process_records"]}
    for record, tick, op, pid in process:
        item = boundaries[record]
        check((int(item["raw_timestamp"]), item["opcode"], item["payload_pid"]) == (tick, op, pid),
              "process lifetime disagreement")


def verify_load_phase(row, run, record, tick):
    out, into = run.departure, run.arrival
    phase = "clock_unqualified"
    if record < out.record and tick < out.tick:
        phase = "before_departure"
    elif out.record < record < into.record and out.tick < tick < into.tick:
        phase = "while_off_cpu"
    elif into.record < record and into.tick < tick:
        phase = "after_arrival"
    check(row["sample_migration"]["clr_load_phase"] == phase, "CLR load phase disagreement")


def analyze(events, source, read_pair, *, require_code=False):
    """Account for every named window and every consecutive use of each recorded start."""
    gaps = Counter()
    result = dict(arithmetic_windows=[], sampled_reuse_pairs=[], gaps=gaps, withheld_profile_samples=0,
                  recorded_samples=len(events.samples), recorded_switches=events.switch_count,
                  observed_reused_starts=0, checked_reused_starts=0,
                  execution_independently_verified=False, sample_time_bytes_verified=False)
    with_code = require_code or events.window_version == 2 or bool(events.code_reads)
    if with_code:
        result.update(window_code_observations=[], recorded_code_reads=len(events.code_reads),
                      code_compared_reused_starts=0, code_changed_reused_starts=0, bracketed_reuse_pairs=0)
    check((events.records, len(events.samples), events.switch_count, events.thread_count, events.process_count) ==
          (source["records_seen"], source["decoded_samples"], source["sample_switch_source"]["decoded_switches"],
           source["thread_source"]["decoded_events"], source["process_source"]["decoded_events"]),
          "Windows and native event counts differ")
    if (source["status"] != "read" or source["buffer_comparison"] != "matched" or source["loss_marker_records"]
            or source["log_header"]["events_lost"] or source["log_header"]["buffers_lost"]):
        gaps["incomplete_source"] += 1
    if (source["clock"]["kind"] != "qpc" or int(source["clock"]["header_perf_frequency"]) <= 0 or
            source["clr_source"]["clock_reversed"] or source["process_source"]["source_clock_reversed"] or
            source["sample_switch_source"]["scheduler_clock_reversed"]):
        gaps["clock_unqualified"] += 1
    if (source["unsupported_profile_records"] or source["clr_source"]["unsupported_events"] or
            source["clr_source"]["unknown_pid_events"] or source["sample_switch_source"]["unsupported_switch_records"] or
            source["thread_source"]["unsupported_events"] or source["process_source"]["unsupported_events"]):
        gaps["unsupported_records"] += 1
    if len(events.windows) != 6 or any(len(events.methods[i]) != 3 for i in SERIALS):
        gaps["incomplete_arithmetic_run"] += 1
    if gaps:
        result["withheld_profile_samples"] = len(events.samples)
        return result
    lifetimes = events.lifetimes(int(source["clock"]["header_perf_frequency"]))
    first, last = lifetimes[0], lifetimes[-1]
    pid, tid = first.window.pid, first.window.tid
    process = bracket(events.processes.get(pid, []), first.jit, last.unload, pid)
    final_marker = events.code_reads.get((last.window.serial, 2), last.window)
    thread = bracket(events.threads.get(tid, []), first.jit, final_marker, pid)
    if not process:
        gaps["process_lifetime_unavailable"] += 1
    if not thread:
        gaps["thread_lifetime_unavailable"] += 1
    if not events.samples:
        gaps["no_cpu_samples"] += 1
    if not events.switch_count:
        gaps["no_context_switches"] += 1
    scheduler = Scheduler(events, tid)
    previous, runs, stable = {}, {}, {}
    for life in lifetimes:
        w, load = life.window, life.load
        matching = [s for s in scheduler.samples if w.begin < s.tick < w.end and load.record < s.record < w.record]
        if with_code:
            row, stable[w.serial] = code_window(life, events.code_reads, gaps)
            result["window_code_observations"].append(row)
            pre = events.code_reads.get((w.serial, 1))
            check(not pre or all(pre.record < s.record for s in matching), "sample precedes code marker")
        candidates = [s for s in matching if load.start <= s.ip < load.start+load.size]
        qualified = []
        if thread and process:
            for s in candidates:
                run = scheduler.run(s, thread)
                if run:
                    qualified.append(run)
        runs[w.serial] = qualified
        result["arithmetic_windows"].append(dict(serial=w.serial, window_marker_record=w.record,
            jit_start_record=life.jit.record, load_record=load.record, unload_record=life.unload.record,
            elapsed_qpc=str(w.end-w.begin), thread_samples_in_window=len(matching), in_range=len(candidates),
            scheduled_candidates=len(qualified), schedule_unavailable=len(candidates)-len(qualified)))
        prior = previous.get(load.start)
        previous[load.start] = life
        if prior is None:
            continue
        result["observed_reused_starts"] += 1
        common_end = load.start+min(load.size, prior.load.size)
        before = next((r for r in reversed(runs[prior.window.serial]) if r.sample.ip < common_end), None)
        after = next((r for r in qualified if r.sample.ip < common_end), None)
        item = dict(previous_window=prior.window.serial, next_window=w.serial,
                    first_sample_ordinal=before.sample.ordinal if before else None,
                    second_sample_ordinal=after.sample.ordinal if after else None,
                    status="missing_scheduled_sample", pair_page_sha256=None)
        result["sampled_reuse_pairs"].append(item)
        if with_code:
            compare_code(prior, life, stable, item, result)
        if not before or not after:
            gaps[item["status"]] += 1
            continue
        page, pin = read_pair(before.sample.ordinal, after.sample.ordinal)
        item["pair_page_sha256"] = pin
        if page["clr_sample_pair"]["relation"] != "range_reused" or any(
                r["sample_migration"]["relation"] not in ("same_cpu", "different_cpu") for r in page["samples"]):
            item["status"] = "native_pair_unqualified"
            gaps[item["status"]] += 1
            continue
        verify_pair(page, prior, life, before, after, process, thread)
        if any(row["sample_migration"]["clr_load_phase"] == "clock_unqualified" for row in page["samples"]):
            item["status"] = "load_clock_unqualified"
            gaps[item["status"]] += 1
            continue
        item.update(status="matched", first_migration=page["samples"][0]["sample_migration"]["relation"],
                    second_migration=page["samples"][1]["sample_migration"]["relation"],
                    first_load_phase=page["samples"][0]["sample_migration"]["clr_load_phase"],
                    second_load_phase=page["samples"][1]["sample_migration"]["clr_load_phase"])
        result["checked_reused_starts"] += 1
        if with_code and item["reuse_hashes_equal"] is not None:
            item["samples_between_reads"] = True
            result["bracketed_reuse_pairs"] += 1
    if not result["observed_reused_starts"]:
        gaps["no_start_reuse"] += 1
    return result
