"""Replay a pinned Windows directory I/O journal into per-request lifecycle evidence."""
import argparse
from functools import lru_cache
import hashlib
import json
import os
from pathlib import Path
import re
import runpy
import stat
import sys


DWORD = (1 << 32) - 1
U64 = (1 << 64) - 1
ABORTED, INCOMPLETE, ENUM_DIR, TIMEOUT, FAILED = 995, 996, 1022, 258, DWORD
SCHEMA = "kn.io_lifetime.v1"
ALL_SCHEMA = "kn.io_lifetime_wait_all.v1"
PORT_SCHEMA = "kn.io_lifetime_port.v1"
EVENT_ANY = "kn.io_event_wait_any.v1"
EVENT_ALL = "kn.io_event_wait_all.v1"
CHANGE_ANY = "kn.io_change_wait_any.v1"
CHANGE_ALL = "kn.io_change_wait_all.v1"
BASIC_ANY = "kn.io_basic_change_wait_any.v1"
BASIC_ALL = "kn.io_basic_change_wait_all.v1"
BASIC_RESULT = "kn.io_basic_result_wait_any.v1"
EXTENDED_RESULT = "kn.io_extended_result_wait_any.v1"
RESULT_SCHEMAS = (BASIC_RESULT, EXTENDED_RESULT)
BASIC_SCHEMAS = (BASIC_ANY, BASIC_ALL, BASIC_RESULT)
TIMED_ANY = "kn.io_timed_change_wait_any.v1"
TIMED_SCHEMAS = (TIMED_ANY, EXTENDED_RESULT)
CHANGE_SCHEMAS = (CHANGE_ANY, CHANGE_ALL, *TIMED_SCHEMAS, *BASIC_SCHEMAS)
EVENT_SCHEMAS = (EVENT_ANY, EVENT_ALL, *CHANGE_SCHEMAS)
WAIT_ALL_SCHEMAS = (ALL_SCHEMA, EVENT_ALL, CHANGE_ALL, BASIC_ALL)
CHANGE_JOURNAL_LIMIT = 256 * 1024
COMMON = set("schema run seq tick kind generation".split())
EXTRA = {
    "plan": "source clock pid process_created tid thread_created requests wait_ms buffer_bytes notify_filter subtree",
    "admit": "stage error rejected_close_error volume file_id", "issue": "", "submit": "start ok error",
    "probe": "start ok error bytes event_result event_error", "monitor": "",
    "wait": "start timeout_ms generations result error", "cancel": "start ok error",
    "result": "start ok error bytes event_result event_error", "release": "quiesce_result quiesce_error close_attempted directory_error event_error", "end": "",
}
PORT_EXTRA = {k: v for k, v in EXTRA.items() if k != "wait"}
ALL_EXTRA = dict(EXTRA, wait=EXTRA["wait"] + " wait_all", wait_probe=EXTRA["probe"])
PORT_EXTRA.update(port_open="start ok error port_handle", associate="start ok error port_handle returned_port directory_handle completion_key",
                  dequeue="start timeout_ms ok error port_handle bytes completion_key overlapped selected_generation",
                  drain="", port_close="start ok error port_handle")
for kind in ("submit", "probe", "result", "cancel"):
    PORT_EXTRA[kind] += " directory_handle overlapped"

EVENT_EXTRA = dict(plan="event_qpc_frequency", admit="created_event", wait="event_witness",
                   release="directory_handle overlapped checked_event")
for kind in ("submit", "probe", "wait_probe", "result", "cancel"):
    EVENT_EXTRA[kind] = "directory_handle overlapped operation_event"
for kind in ("probe", "wait_probe", "result"):
    EVENT_EXTRA[kind] += " checked_event"


@lru_cache(maxsize=1)
def event_reader():
    return runpy.run_path(str(Path(__file__).with_name("io_event_witness.py")))


@lru_cache(maxsize=1)
def change_reader():
    return runpy.run_path(str(Path(__file__).with_name("io_directory_changes.py")))


@lru_cache(maxsize=1)
def result_reader():
    return runpy.run_path(str(Path(__file__).with_name("io_directory_results.py")))


def check(test, reason):
    if not test:
        raise ValueError(reason)


def uint(v, maximum=DWORD):
    check(type(v) is int and 0 <= v <= maximum, "invalid unsigned integer")
    return v


def decimal(v):
    check(type(v) is str and re.fullmatch(r"0|[1-9][0-9]{0,19}", v), "invalid decimal identity")
    return uint(int(v), U64)


def hexadecimal(v):
    return type(v) is str and re.fullmatch(r"[a-f0-9]{32}", v)


def unique(pairs):
    row = dict(pairs)
    check(len(row) == len(pairs), "duplicate JSON key")
    return row


def native_error(ok, error):
    check(type(ok) is bool, "invalid success flag")
    if ok:
        check(error is None, "error on a successful call")
    else:
        uint(error)


def validate_rename_reference(r):
    if r is None:
        return
    check(type(r) is dict and r.keys() == set("thread_handle file_handle begin_qpc end_qpc win32 identity".split()),
          "invalid inherited rename references")
    check(decimal(r["thread_handle"]) and decimal(r["file_handle"]) and r["thread_handle"] != r["file_handle"], "invalid reference handles")
    for name in ("begin_qpc", "end_qpc"):
        if r[name] is not None:
            decimal(r[name])
    ident = r["identity"]
    if uint(r["win32"]):
        check(ident is None, "unavailable reference has an identity")
        return
    check(type(ident) is dict and ident.keys() == set("pid tid process_created thread_created thread_wait file_id_info_hex normalized_name_sha256".split()),
          "invalid observed actor identity")
    check(uint(ident["pid"]) and uint(ident["tid"]) and decimal(ident["process_created"]) and
          decimal(ident["thread_created"]) and uint(ident["thread_wait"]) in (0,TIMEOUT), "invalid actor generation")
    check(type(ident["file_id_info_hex"]) is str and re.fullmatch(r"[0-9a-f]{48}", ident["file_id_info_hex"]) and
          type(ident["normalized_name_sha256"]) is str and re.fullmatch(r"[0-9a-f]{64}", ident["normalized_name_sha256"]),
          "invalid reference file identity")


def validate_record(r, previous_tick, port=False, *, wait_all=False, events=False, changes=False, basic=False, timed=False, results=False):
    fields = PORT_EXTRA if port else ALL_EXTRA if wait_all else EXTRA
    schema = (EVENT_ALL if wait_all else EVENT_ANY) if events else (PORT_SCHEMA if port else ALL_SCHEMA if wait_all else SCHEMA)
    if results:
        schema = BASIC_RESULT if basic else EXTENDED_RESULT
    elif basic:
        schema = BASIC_ALL if wait_all else BASIC_ANY
    elif timed:
        schema = TIMED_ANY
    elif changes:
        schema = CHANGE_ALL if wait_all else CHANGE_ANY
    check(type(r) is dict and r.get("schema") == schema and
          type(r.get("kind")) is str and r["kind"] in fields,
          "unsupported journal record")
    k = r["kind"]
    extra = set(EVENT_EXTRA.get(k, "").split()) if events else set()
    if results:
        extra.update(result_reader()["validate"](r, check, uint, decimal))
    if changes and k == "plan":
        extra.add("notify_information_class")
        if basic:
            extra.add("notification_api")
            check(r.get("notification_api") == "ReadDirectoryChangesW" and r.get("notify_information_class") is None,
                  "basic notification API required")
        else:
            check(uint(r.get("notify_information_class")) == 2, "extended notification class required")
    if (basic or timed) and k == "submit":
        extra.update(("submit_begin_qpc", "submit_return_qpc"))
        lo, hi = (decimal(r[key]) if r.get(key) is not None else None for key in ("submit_begin_qpc", "submit_return_qpc"))
        check(lo != 0 and hi != 0 and (lo is None or hi is None or lo <= hi), "invalid submission timestamps")
    if changes and k in ("plan", "end"):
        extra.add("rename_reference")
        validate_rename_reference(r.get("rename_reference"))
    if changes and k == "result":
        extra.add("notification_buffer_hex")
        value = r.get("notification_buffer_hex")
        if r.get("ok") is True:
            size = uint(r.get("bytes"), 4096)
            check(type(value) is str and len(value) == 2*size and re.fullmatch(r"[0-9a-f]*", value) is not None,
                  "notification extent differs from completed bytes")
        else:
            check(value is None, "buffer on unsuccessful completion")
    check(r.keys() == COMMON | set(fields[k].split()) | extra, "unexpected record fields")
    check(hexadecimal(r["run"]) and int(r["run"], 16) != 0, "invalid provider run")
    uint(r["seq"], 127)
    t = uint(r["tick"], U64)
    check(t >= previous_tick, "observer clock regressed")
    g = uint(r["generation"], 8)
    check((g == 0) == (k in ("plan", "monitor", "wait", "end", "port_open", "port_close", "drain", "dequeue")),
          "incorrect generation scope")
    if "start" in r:
        check(previous_tick <= uint(r["start"], U64) <= t, "call outside observer order")
    if "directory_handle" in r:
        check(decimal(r["directory_handle"]) != 0, "invalid directory handle")
    if "overlapped" in extra or (port and k in ("submit", "probe", "result", "cancel")):
        check(decimal(r["overlapped"]) != 0, "missing operation argument")
    if events:
        for name in ("operation_event", "checked_event"):
            if name in extra:
                check(decimal(r[name]) > 0, "missing request event handle")
        if k == "admit":
            check(decimal(r["created_event"]) > 0 if r["stage"] == "ready" else r["created_event"] is None,
                  "event conflicts with admission")
        if k == "plan" and r["event_qpc_frequency"] is not None:
            check(decimal(r["event_qpc_frequency"]) > 0, "invalid QPC frequency")
    if k == "plan":
        check(r["source"] == "win32_directory_changes" and r["clock"] == "GetTickCount64_ms" and
              uint(r["pid"]) and decimal(r["process_created"]) and uint(r["tid"]) and decimal(r["thread_created"]),
              "unbound provider")
        check(uint(r["requests"], 8) and uint(r["wait_ms"], 30000) and uint(r["buffer_bytes"]) == 4096 and
              uint(r["notify_filter"]) == 3 and r["subtree"] is False, "invalid collection plan")
    elif k == "admit":
        stage = r["stage"]
        check(stage in ("ready", "path_policy", "parent_unavailable", "open", "attributes", "directory_policy",
                        "volume", "volume_policy", "file_id", "create_event"), "unknown admission stage")
        native_error(stage in ("ready", "path_policy", "parent_unavailable", "directory_policy", "volume_policy"), r["error"])
        if r["rejected_close_error"] is not None:
            check(stage in ("attributes", "directory_policy", "volume", "volume_policy", "file_id", "create_event"),
                  "unexpected declined handle close result")
            uint(r["rejected_close_error"])
        if stage == "ready":
            decimal(r["volume"])
            check(hexadecimal(r["file_id"]), "missing directory identity")
        else:
            check(r["volume"] is None and r["file_id"] is None, "identity on failed admission")
    elif k in ("port_open", "port_close", "associate", "dequeue"):
        native_error(r["ok"], r["error"])
        if k == "port_open" and not r["ok"]:
            check(r["port_handle"] is None, "unexpected handle on port creation failure")
        else:
            check(decimal(r["port_handle"]) != 0, "missing port handle")
        if k == "associate":
            check(decimal(r["completion_key"]) == g and
                  ((decimal(r["returned_port"]) != 0) if r["ok"] else r["returned_port"] is None), "invalid port association")
        elif k == "dequeue":
            uint(r["timeout_ms"], 30000)
            if r["overlapped"] is not None:
                check(decimal(r["overlapped"]) != 0, "invalid packet pointer")
            if r["ok"] or r["overlapped"] is not None:
                decimal(r["completion_key"])
                uint(r["bytes"])
            else:
                check(r["completion_key"] is None and r["bytes"] is None, "indeterminate dequeue outputs")
            if r["selected_generation"] is not None:
                check(uint(r["selected_generation"], 8) > 0, "invalid collector selection")
    elif k in ("submit", "cancel", "probe", "wait_probe", "result"):
        native_error(r["ok"], r["error"])
        if k in ("probe", "wait_probe", "result"):
            if r["ok"]:
                uint(r["bytes"], 4096)
            else:
                check(r["bytes"] is None, "byte count on unsuccessful result")
            sig = uint(r["event_result"])
            check(sig in (0, TIMEOUT, FAILED), "invalid manual-reset event result")
            native_error(sig != FAILED, r["event_error"])
    elif k == "wait":
        if wait_all:
            check(r["wait_all"] is True, "wait arguments differ from the wait-all plan")
        status = uint(r["result"])
        native_error(status != FAILED, r["error"])
        uint(r["timeout_ms"], 30000)
        gens = r["generations"]
        check(type(gens) is list and 1 <= len(gens) <= 8 and all(uint(i, 8) for i in gens) and
              gens == sorted(set(gens)), "invalid active operation list")
        check(status < len(gens) or status in (TIMEOUT, FAILED), "invalid event selection")
        if events:
            event_reader()["validate"](r["event_witness"], len(gens))
    elif k == "release":
        quiesce = r["quiesce_result"]
        if quiesce is not None:
            check(uint(quiesce) in ((0, TIMEOUT, FAILED) if port else (0, FAILED)), "invalid final event wait")
        native_error(quiesce != FAILED, r["quiesce_error"])
        check(r["close_attempted"] is (quiesce in (None, 0)), "release differs from event ownership")
        check(r["close_attempted"] or (r["directory_error"] is None and r["event_error"] is None), "close result without release")
        for error in (r["directory_error"], r["event_error"]):
            if error is not None:
                uint(error)


def read_journal_stream(stream, pin, *, port=False, event_lines=None, cite_all=False):
    check(type(pin) is str and re.fullmatch(r"[a-f0-9]{64}", pin), "invalid SHA-256")
    raw = stream.read(CHANGE_JOURNAL_LIMIT + 1)
    check(len(raw) <= CHANGE_JOURNAL_LIMIT and hashlib.sha256(raw).hexdigest() == pin, "capture size or SHA-256 mismatch")
    *lines, tail = raw.split(b"\n")
    check(1 <= len(lines) <= 128, "missing plan or oversized journal")
    rows, gaps, seen = [], [], set()
    order = {name: i for i, name in enumerate(("admit", "associate", "issue", "submit", "probe", "wait_probe", "cancel", "result", "release"))}
    phases, unavailable, rejected, selected = {}, set(), set(), set()
    draining = False
    previous_seq, previous_tick = -1, 0
    events, offset = False, 0
    for index, line in enumerate(lines):
        check(0 < len(line) <= (16384 if events else 4096), "empty or oversized record")
        r = json.loads(line.decode("utf-8-sig" if index == 0 else "utf-8"), object_pairs_hook=unique)
        if index == 0:
            schema = r.get("schema") if type(r) is dict else None
            wait_all = not port and schema in WAIT_ALL_SCHEMAS
            events = not port and schema in EVENT_SCHEMAS
            changes = not port and schema in CHANGE_SCHEMAS
            check(changes or len(raw) <= 128 * 1024, "capture size exceeds schema limit")
        validate_record(r, previous_tick, port, wait_all=wait_all, events=events, changes=changes, basic=schema in BASIC_SCHEMAS,
                        timed=schema in TIMED_SCHEMAS, results=schema in RESULT_SCHEMAS)
        if (events or cite_all) and event_lines is not None:
            event_lines.append(dict(line=index+1, kind=r["kind"], generation=r["generation"],
                                    byte_offset=offset, byte_length=len(line)+1, line_sha256=hashlib.sha256(line+b"\n").hexdigest()))
        offset += len(line)+1
        if not rows:
            check(r["kind"] == "plan" and r["seq"] == 0, "first complete record must be the plan")
        else:
            plan = rows[0]
            check(r["run"] == plan["run"] and r["generation"] <= plan["requests"] and r["kind"] != "plan",
                  "provider run or generation conflict")
            check(rows[-1]["kind"] != "end" and r["seq"] > previous_seq, "duplicate, late or reordered record")
            if r["seq"] > previous_seq + 1:
                gaps.append(dict(first_missing=previous_seq + 1, last_missing=r["seq"] - 1, next_line=index + 1))
        k, g = r["kind"], r["generation"]
        if g:
            check(order[k] > phases.get(g, -1) and g not in unavailable and (g not in rejected or k == "release"),
                  "retained generation reused or observed after failure")
            phases[g] = order[k]
            if k == "admit" and r["stage"] != "ready":
                unavailable.add(g)
            if (k == "submit" and not r["ok"]) or (k == "associate" and r["returned_port"] != r["port_handle"]):
                rejected.add(g)
            if k == "cancel":
                check(g not in selected, "cancel after a selected completion")
                draining = True
        elif k == "wait":
            gens = r["generations"]
            check(not draining and all(i <= rows[0]["requests"] and phases.get(i, -1) < order["result"] and
                                      i not in unavailable | rejected | selected for i in gens), "invalid or retired wait member")
            if r["result"] < len(gens):
                selected.update(gens if wait_all else [gens[r["result"]]])
            else:
                draining = True
        if k != "dequeue" and (k != "wait" or wait_all):
            key = (r["generation"], r["kind"])
            check(key not in seen, "duplicate phase for a retained generation")
            seen.add(key)
        previous_seq, previous_tick = r["seq"], r["tick"]
        rows.append(r)
    check(len(tail) <= (16384 if events else 4096), "oversized trailing record")
    check(not tail or rows[-1]["kind"] != "end", "data after committed end")
    return rows, gaps, len(tail)


def read_journal(path, pin):
    with path.open("rb") as stream:
        return read_journal_stream(stream, pin)


class PrefixEnded(Exception):
    pass


class Transcript:
    def __init__(self, rows, limit):
        self.rows = rows
        self.limit = limit
        self.pos = 1

    def take(self, kind, generation=0):
        if self.pos == self.limit:
            raise PrefixEnded
        row = self.rows[self.pos]
        check((row["kind"], row["generation"]) == (kind, generation), "operation differs from retained ownership or sequence")
        self.pos += 1
        return row, self.pos  # Physical line number, including the plan.


class Operation:
    def __init__(self, generation, *, wait_all=False):
        self.gen = generation
        self.lines = {}
        self.states = []
        self.known = None
        self.probe = None
        self.wait_all = wait_all
        self.wait_probe = None
        self.selected = None
        self.conflict = False
        self.admitted = False
        self.queued = False
        self.retired = False
        self.native_result = None
        self.admission = None
        self.port_submission = None
        self.port_cancel = None

    def same_operation(self, row):
        return all(self.port_submission[k] == row[k] for k in ("directory_handle", "overlapped"))

    def take(self, source, kind):
        row, line = source.take(kind, self.gen)
        self.lines[kind] = line
        if "operation_event" in row or "checked_event" in row:
            conflicts = event_reader()["argument_conflicts"](row, line, source.rows, self.lines)
            if conflicts:
                self.invalidate(*conflicts)
        return row

    def state(self, name, *lines):
        self.states.append(dict(state=name, evidence_lines=list(lines)))

    def invalidate(self, *lines):
        self.conflict = True
        self.known = None
        self.state("IdentityConflict", *lines)

    def release(self, source):
        r = self.take(source, "release")
        check((r["quiesce_result"] is not None) == self.queued, "final event wait differs from admitted I/O")
        self.retired = r["close_attempted"] and r["directory_error"] is None and r["event_error"] is None
        if "checked_event" in r and self.conflict:
            self.retired = False
        if self.retired and self.known and not self.conflict and "result" in self.lines:
            self.state("RetiredWithKnownOutcome", self.lines["result"], self.lines["release"])
        elif not self.retired:
            self.state("ReleaseUnconfirmed", self.lines["release"])

    def observe_result(self, row, kind):
        line = self.lines[kind]
        value = (row["ok"], row["error"], row["bytes"])
        if kind == "probe":
            self.probe = row
            if self.port_submission and not self.same_operation(row):
                self.invalidate(self.lines["submit"], line)
                return
            if row["error"] == INCOMPLETE:
                self.state("PendingObserved", line)
        else:
            if kind == "result":
                self.native_result = dict(ok=row["ok"], win32_error=row["error"], bytes=row["bytes"], evidence_line=line)
            if self.port_submission:
                self.native_result.update(directory_handle=row["directory_handle"], overlapped=row["overlapped"])
                if not self.same_operation(row):
                    self.invalidate(self.lines["submit"], line)
                    return
            clear = row["event_result"] == TIMEOUT or (self.wait_all and row["error"] == INCOMPLETE)
            conflicts = []
            for name, prior in (("probe", self.probe), ("wait_probe", self.wait_probe)):
                if prior is None:
                    continue
                terminal = prior["ok"] or prior["error"] in (ABORTED, ENUM_DIR)
                if (terminal and value != (prior["ok"], prior["error"], prior["bytes"])) or (clear and prior["event_result"] == 0):
                    conflicts.append(self.lines[name])
            if clear and self.selected:
                conflicts.append(self.selected)
            if conflicts:
                self.invalidate(*sorted(conflicts), line)
                return
        if self.conflict:
            return
        if kind == "wait_probe" and row["error"] == INCOMPLETE:
            self.state("PendingObserved", line)
        if row["event_result"] == 0 and (row["ok"] or row["error"] in (ABORTED, ENUM_DIR)):
            if row["ok"]:
                outcome = "completed_without_change_details" if row["bytes"] == 0 else "completed"
            else:
                outcome = "operation_aborted" if row["error"] == ABORTED else "changes_require_enumeration"
            self.known = dict(outcome=outcome, bytes=row["bytes"], win32_error=row["error"], evidence_line=line)
            self.state("CompletionObserved", self.lines["issue"], self.lines["submit"], line)
        elif kind == "result":
            self.known = None
            self.state("ObservationGap", line)

    def admit(self, source, associations=None):
        r = self.take(source, "admit")
        self.admission = dict(stage=r["stage"], win32_error=r["error"], rejected_close_error=r["rejected_close_error"],
                              evidence_line=self.lines["admit"])
        self.admitted = r["stage"] == "ready"
        if not self.admitted:
            self.state("AdmissionUnavailable", self.lines["admit"])
            return
        if associations is not None:
            self.admission.update(volume=r["volume"], file_id=r["file_id"])
            binding = self.take(source, "associate")
            associations[self.gen] = binding
            if binding["returned_port"] != binding["port_handle"]:
                self.state("PortAssociationUnavailable", self.lines["associate"])
                self.release(source)
                return
        self.take(source, "issue")
        self.state("RequestObserved", self.lines["admit"], self.lines["issue"])
        r = self.take(source, "submit")
        if associations is not None:
            self.port_submission = r
        if not r["ok"]:
            self.state("SubmissionFailed", self.lines["submit"])
            self.release(source)
            return
        self.queued = True
        self.state("SubmissionObserved", self.lines["submit"])
        self.observe_result(self.take(source, "probe"), "probe")

    def finish(self, source):
        self.observe_result(self.take(source, "result"), "result")
        self.release(source)

    def report(self):
        data = dict(generation=self.gen, admission=self.admission, observation_lines=self.lines, states=self.states,
                    observed_completion=self.known, native_final_result=self.native_result, resources_released=self.retired if "release" in self.lines else None,
                    outcome=self.known["outcome"] if self.known else "UnknownOutcome")
        if self.wait_all:
            row = self.wait_probe
            data["post_wait_probe"] = (dict(**call_window(row, self.lines["wait_probe"]), ok=row["ok"],
                                            win32_error=row["error"], bytes=row["bytes"], event_result=row["event_result"],
                                            event_error=row["event_error"]) if row is not None else None)
        return data


def call_window(row, line):
    return dict(evidence_line=line, start_tick_ms=str(row["start"]), end_tick_ms=str(row["tick"]),
                elapsed_ms=str(row["tick"] - row["start"]))


def monitor_timing(rows, disputed, wait_all):
    monitor_line = next((n for n, r in enumerate(rows, 1) if r["kind"] == "monitor"), None)
    waits = []
    wait_ticks = 0
    for n, row in enumerate(rows, 1):
        if row["kind"] != "wait":
            continue
        generations = row["generations"]
        result = row["result"]
        observation = dict(**call_window(row, n), generations=generations, requested_ms=row["timeout_ms"],
                           wait_result=result, win32_error=row["error"])
        if wait_all is None:
            observation.update(disputed_by_probe_lines=disputed.get(n, []),
                               selected_generation=generations[result] if result < len(generations) else None)
        else:
            observation.update(selected_generation=None, **wait_all)
        waits.append(observation)
        wait_ticks += row["tick"] - row["start"]
    total = rows[-1]["tick"] - rows[monitor_line - 1]["tick"] if monitor_line else None
    return dict(monitor_line=monitor_line, through_line=len(rows) if monitor_line else None,
                elapsed_ms=str(total) if monitor_line else None, wait_call_ms=str(wait_ticks) if monitor_line else None,
                outside_wait_calls_ms=str(total - wait_ticks) if monitor_line else None, waits=waits)


def endpoint(row, line, field, observation):
    return dict(evidence_line=line, tick_field=field, tick_ms=str(row[field]), observation=observation)


def request_timing(rows, request, disputed, wait_all):
    lines, generation = request["observation_lines"], request["generation"]
    submit_line = lines.get("submit")
    submit = rows[submit_line - 1] if submit_line else None
    submission = dict(**call_window(submit, submit_line), ok=submit["ok"], win32_error=submit["error"]) if submit else None
    cancel_line = lines.get("cancel")
    cancel = rows[cancel_line - 1] if cancel_line else None
    cancellation = dict(**call_window(cancel, cancel_line), ok=cancel["ok"], win32_error=cancel["error"]) if cancel else None
    conflicts = [s["evidence_lines"] for s in request["states"] if s["state"] == "IdentityConflict"]
    report = dict(generation=generation, admission=request["admission"], submission=submission, cancellation=cancellation,
                  outcome=request["outcome"], native_final_result=request["native_final_result"],
                  resources_released=request["resources_released"], conflict_evidence_lines=conflicts,
                  signal_window=None, submission_to_signal_ms=None)
    if "post_wait_probe" in request:
        report["post_wait_probe"] = request["post_wait_probe"]
    if not submit:
        admission = request["admission"]
        status = ("admission_unobserved" if admission is None else
                  "submission_unobserved" if admission["stage"] == "ready" else "admission_unavailable")
        return dict(report, status=status)
    if not submit["ok"] or conflicts:
        return dict(report, status="submission_failed" if not submit["ok"] else "identity_conflict")

    # The event starts clear. Each check occurs somewhere inside the recorded
    # call window. A timeout supplies its start as a lower bound, never its end.
    lower = endpoint(submit, submit_line, "start", "submission_started")
    upper = None
    for n in range(submit_line + 1, len(rows) + 1):
        row = rows[n - 1]
        kind = row["kind"]
        if kind == "wait" and generation in row["generations"] and n not in disputed:
            if wait_all is not None:
                if generation in wait_all["qualified_signaled_generations"] and upper is None:
                    upper = endpoint(row, n, "tick", "wait_all_satisfied")
                elif wait_all["possible_unsignaled_generations"] == [generation]:
                    lower = endpoint(row, n, "start", "wait_all_only_possible_unsignaled")
            elif row["result"] == TIMEOUT:
                lower = endpoint(row, n, "start", "wait_any_timeout")
            elif row["result"] < len(row["generations"]) and row["generations"][row["result"]] == generation and upper is None:
                upper = endpoint(row, n, "tick", "wait_any_selected")
        elif row["generation"] == generation:
            if kind in ("probe", "wait_probe", "result"):
                if row["event_result"] == TIMEOUT:
                    lower = endpoint(row, n, "start", "private_event_clear")
                elif row["event_result"] == 0 and upper is None:
                    upper = endpoint(row, n, "tick", "private_event_signaled")
            elif kind == "release" and row["quiesce_result"] == 0 and upper is None:
                upper = endpoint(row, n, "tick", "quiescence_observed")
    minimum = max(0, int(lower["tick_ms"]) - submit["tick"])
    maximum = int(upper["tick_ms"]) - submit["start"] if upper else None
    report["signal_window"] = dict(not_before=lower, not_after=upper)
    report["submission_to_signal_ms"] = dict(minimum=str(minimum), maximum=str(maximum) if upper else None)
    return dict(report, status="signal_bounded" if upper else "right_censored")


def signal_order(requests, complete):
    bounded = [r for r in requests if r["status"] == "signal_bounded"]
    candidates = {r["generation"] for r in bounded}
    precedences = []
    for earlier in bounded:
        upper = earlier["signal_window"]["not_after"]["evidence_line"]
        for later in bounded:
            lower = later["signal_window"]["not_before"]["evidence_line"]
            # One issuing thread writes these records in order. Distinct
            # observations can establish order even within a single clock tick.
            if earlier is not later and upper < lower:
                candidates.discard(earlier["generation"])
                precedences.append(dict(earlier_generation=earlier["generation"], later_generation=later["generation"],
                                        signal_by_line=upper, clear_or_submission_from_line=lower))
    full = complete and all(r["status"] in ("signal_bounded", "admission_unavailable", "submission_failed") for r in requests)
    if not full:
        status = "incomplete"
    elif len(candidates) == 1:
        status = "unique_latest_signal"
    else:
        status = "order_unresolved" if candidates else "no_accepted_requests"
    return dict(status=status, possible_latest_generations=sorted(candidates) if full else None, proven_precedences=precedences)


def timing_report(rows, assessment, disputed):
    wait_all = assessment.get("wait_all")
    requests = [request_timing(rows, r, disputed, wait_all) for r in assessment["requests"]]
    coverage = assessment["coverage"]
    return dict(schema="kn.io_lifetime_wait_all_timing.v1" if "wait_all" in assessment else "kn.io_lifetime_timing.v1",
                receipt_sha256=assessment["receipt_sha256"], source=assessment["source"],
                provider=assessment["provider"], clock=assessment["clock"], measured_event="private_manual_reset_completion_event",
                journal_complete=assessment["journal_complete"], committed_lines=assessment["committed_lines"],
                qualified_prefix_lines=len(rows), trailing_bytes=assessment["trailing_bytes"], missing_sequences=assessment["missing_sequences"],
                unjoined_records=assessment["unjoined_records"], coverage=dict(planned=coverage["planned"], accepted=coverage["queued"],
                    known_outcomes=coverage["known_outcomes"], bounded_signals=sum(r["status"] == "signal_bounded" for r in requests),
                    right_censored=sum(r["status"] == "right_censored" for r in requests), conflicts=sum(bool(r["conflict_evidence_lines"]) for r in requests)),
                monitor=monitor_timing(rows, disputed, wait_all), requests=requests,
                signal_order=signal_order(requests, assessment["journal_complete"] and not (wait_all and wait_all["conflict_evidence_lines"])),
                kernel_service_time_observed=False, cross_capture_joins=False, provider_authenticated=False)


def observe_wait_all(wait, line, active):
    roster = wait["generations"]
    success = wait["result"] < len(roster)
    clear_candidates = [op.gen for op in active if op.probe["event_result"] != 0]
    prior_signals = [op.lines["probe"] for op in active if op.probe["event_result"] == 0]
    timed_out = wait["result"] == TIMEOUT
    conflicts = sorted([*prior_signals, line]) if timed_out and not clear_candidates else []
    return dict(evidence_line=line, semantics="wait_all", generations=roster, wait_result=wait["result"],
                win32_error=wait["error"], relation="all_signaled" if success else "set_timed_out" if timed_out else "wait_failed",
                native_signaled_generations=roster if success else [], qualified_signaled_generations=roster if success else [],
                prior_signaled_probe_lines=prior_signals, possible_unsignaled_generations=clear_candidates if timed_out and not conflicts else None,
                conflict_evidence_lines=conflicts)


def assess(rows, gaps, tail, pin, timing, *, event_lines=None, wait_disputes=None):
    p = rows[0]
    wait_all = p["schema"] in WAIT_ALL_SCHEMAS
    limit = gaps[0]["next_line"] - 1 if gaps else len(rows)
    source = Transcript(rows, limit)
    slots = [Operation(i, wait_all=wait_all) for i in range(1, p["requests"] + 1)]
    group = None
    disputed = {}
    complete = False
    try:
        for op in slots:
            op.admit(source)
        monitor, _ = source.take("monitor")
        active = [op for op in slots if op.queued]
        while active:
            wait, wait_line = source.take("wait")
            check(wait["generations"] == [op.gen for op in active], "wait roster differs from outstanding generations")
            check(wait["timeout_ms"] == max(0, p["wait_ms"] - (wait["start"] - monitor["tick"])), "wait budget differs from plan")
            if wait_all:
                group = observe_wait_all(wait, wait_line, active)
                if group["native_signaled_generations"]:
                    for op in active:
                        op.selected = wait_line
                        op.state("WaitAllReturnedSignaled", wait_line)
                for op in active:
                    probe = op.take(source, "wait_probe")
                    op.observe_result(probe, "wait_probe")
                    op.wait_probe = probe
                if group["native_signaled_generations"]:
                    for op in active:
                        op.finish(source)
                    break
            elif wait["result"] != FAILED:
                # Wait-any cannot skip a lower-index event already observed signaled.
                for earlier in active[:wait["result"]]:
                    if earlier.probe["event_result"] == 0:
                        earlier.invalidate(earlier.lines["probe"], wait_line)
                        disputed.setdefault(wait_line, []).append(earlier.lines["probe"])
            if wait["result"] in (TIMEOUT, FAILED):
                for op in active:
                    op.take(source, "cancel")
                    op.state("CancellationAttempted", wait_line, op.lines["cancel"])
                for op in active:
                    op.finish(source)
                break
            op = active.pop(wait["result"])
            if wait_line in disputed or (p["schema"] in EVENT_SCHEMAS and op.conflict):
                op.state("ObservationGap", wait_line)
            else:
                op.selected = wait_line
                op.state("CompletionEventSignaled", wait_line)
            op.finish(source)
        source.take("end")
        check(source.pos == limit, "unexpected record after end")
        complete = True
    except PrefixEnded:
        pass

    if not complete:
        for op in slots:
            if not op.retired and not (op.lines.get("admit") and not op.admitted):
                op.state("ObservationGap", 1, *([max(op.lines.values())] if op.lines else []))
    events = p["schema"] in EVENT_SCHEMAS
    if group:
        # Keep the native return even when the member observations dispute the set.
        conflicts = set(group["conflict_evidence_lines"])
        for op in slots:
            for state in op.states:
                if state["state"] == "IdentityConflict" and op.gen in group["generations"]:
                    conflicts.update(state["evidence_lines"])
        if conflicts:
            line = group["evidence_line"]
            group.update(conflict_evidence_lines=sorted(conflicts | {line}), qualified_signaled_generations=[],
                         possible_unsignaled_generations=None)
            disputed[line] = sorted(conflicts - {line})
    assessment = dict(schema="kn.io_lifetime_wait_all_assessment.v1" if wait_all else "kn.io_lifetime_assessment.v1",
                receipt_sha256=pin, source=p["source"],
                provider=dict(run=p["run"], pid=p["pid"], process_created=p["process_created"], tid=p["tid"],
                              thread_created=p["thread_created"]), clock=p["clock"],
                journal_complete=complete, committed_lines=len(rows), qualified_prefix_lines=limit, trailing_bytes=tail,
                missing_sequences=gaps, unjoined_records=[dict(line=i+1, seq=r["seq"], generation=r["generation"], kind=r["kind"])
                                                          for i, r in enumerate(rows) if i >= limit],
                coverage=dict(planned=len(slots), admitted=sum(op.admitted for op in slots),
                              submit_intents=sum("issue" in op.lines for op in slots),
                              returned_submissions=sum("submit" in op.lines for op in slots), queued=sum(op.queued for op in slots),
                              pending_observed=sum(bool(op.probe and op.probe["error"] == INCOMPLETE) for op in slots),
                              cancellation_attempts=sum("cancel" in op.lines for op in slots),
                              known_outcomes=sum(op.known is not None for op in slots),
                              retired_with_known_outcome=sum(bool(op.retired and op.known) for op in slots),
                              unknown_outcomes=sum(op.known is None for op in slots)),
                requests=[op.report() for op in slots], kernel_dispatch_observed=False, kernel_irp_generation_bound=False,
                cross_capture_joins=False, provider_authenticated=False)
    if wait_all:
        assessment["wait_all"] = group
    if events:
        proofs = event_reader()["relate"](rows[:limit], assessment, disputed, wait_all)
        for proof in proofs:
            if not proof["issues"]:
                continue
            line = proof["wait_line"]
            # Omit this return from signal timing. Keep the native probe lines truthful.
            disputed.setdefault(line, [])
            if group:
                group.update(qualified_signaled_generations=[], possible_unsignaled_generations=None)
    if wait_disputes is not None:
        wait_disputes.update(disputed)
    result = timing_report(rows[:limit], assessment, disputed) if timing else assessment
    if events:
        result["event_waits"] = proofs
        result["event_lines"] = (event_lines or [])[:limit]
        result["event_qpc_frequency"] = p["event_qpc_frequency"]
        result["schema"] = "kn.io_event_wait_timing.v1" if timing else "kn.io_event_wait_assessment.v1"
        if p["schema"] in CHANGE_SCHEMAS:
            basic = p["schema"] in BASIC_SCHEMAS
            result["notification_results"] = change_reader()["results"](rows[:limit], proofs, basic=basic)
            if basic:
                result["schema"] = "kn.io_basic_change_wait_timing.v1" if timing else "kn.io_basic_change_wait_assessment.v1"
            else:
                result["schema"] = "kn.io_change_wait_timing.v1" if timing else "kn.io_change_wait_assessment.v1"
    return result


def dequeue_observation(row, line, phase, phase_line, active, associations, opened, open_line):
    by_key = by_storage = None
    for op in active:
        binding = associations[op.gen]
        if binding["completion_key"] == row["completion_key"]:
            by_key = op.gen
        if op.port_submission["overlapped"] == row["overlapped"]:
            by_storage = op.gen
    joined = by_key if by_key == by_storage else None
    reported = row["selected_generation"]
    packet = row["ok"] or row["overlapped"] is not None
    if row["port_handle"] != opened["port_handle"]:
        relation = "port_identity_conflict"
    elif reported != joined or (by_key and by_storage and by_key != by_storage):
        relation = "selection_conflict"
    elif joined is not None:
        member = next(op for op in active if op.gen == joined)
        binding = associations[joined]
        if (binding["port_handle"] != opened["port_handle"] or binding["directory_handle"] == opened["port_handle"] or
                member.port_submission["directory_handle"] != binding["directory_handle"]):
            relation = "association_conflict"
        else:
            relation = "successful_io_packet" if row["ok"] else "failed_io_packet"
    elif packet:
        relation = "unmatched_packet"
    else:
        relation = "timeout_without_packet" if row["error"] == TIMEOUT else "dequeue_failed_without_packet"
    return dict(evidence_line=line, port_open_line=open_line, phase=phase, phase_line=phase_line,
                start_tick=row["start"], end_tick=row["tick"], timeout_ms=row["timeout_ms"],
                outstanding_generations=[op.gen for op in active], relation=relation,
                port_handle=row["port_handle"], native_return={k: row[k] for k in ("ok", "error", "bytes", "completion_key", "overlapped")},
                reported_generation=reported, key_candidate=by_key, storage_candidate=by_storage,
                joined_generation=joined if relation in ("successful_io_packet", "failed_io_packet") else None)


def port_request(op, association, packet, disputed):
    status, outcome = "no_joined_packet", None
    if packet:
        raw = packet["native_return"]
        status = "packet_observed"
        if raw["ok"]:
            outcome = "completed" if raw["bytes"] else "completed_without_change_details"
        else:
            outcome = {ABORTED: "operation_aborted", ENUM_DIR: "changes_require_enumeration"}.get(raw["error"], "failed_io")
        prior = op.probe
        conflicting = (raw["bytes"] > 4096 or op.conflict or
                       ((prior["ok"] or prior["error"] in (ABORTED, ENUM_DIR)) and
                        (prior["ok"] != raw["ok"] or prior["error"] != raw["error"] or
                         (prior["ok"] and prior["bytes"] != raw["bytes"]))))
        final = op.native_result
        if final:
            agrees = (final["ok"] == raw["ok"] and final["win32_error"] == raw["error"] and
                      (not final["ok"] or final["bytes"] == raw["bytes"]))
            if final["win32_error"] == INCOMPLETE:
                conflicting = True
            elif final["ok"] or final["win32_error"] in (ABORTED, ENUM_DIR):
                status = "packet_and_result_agree"
                conflicting |= not agrees
            else:
                # An error querying the handle cannot corroborate a failed I/O packet by number alone.
                status = "packet_with_unconfirmed_result"
        if conflicting:
            status, outcome = "conflicting_observations", None
    if disputed:
        status, outcome = "conflicting_observations", None
    return dict(generation=op.gen, handle_observations=op.report(), association=association,
                submission=op.port_submission, cancellation=op.port_cancel,
                cancellation_bound=op.same_operation(op.port_cancel) if op.port_cancel else None,
                dequeue_line=packet["evidence_line"] if packet else None, correspondence=status,
                packet_outcome=outcome, disputed_dequeue_lines=disputed)


def assess_port(rows, gaps, tail, pin):
    plan = rows[0]
    limit = gaps[0]["next_line"] - 1 if gaps else len(rows)
    source = Transcript(rows, limit)
    slots = [Operation(i) for i in range(1, plan["requests"] + 1)]
    associations, packets, disputes = {}, {}, {}
    waits = []
    opened = closed = None
    ended = False
    try:
        opened, open_line = source.take("port_open")
        if opened["ok"]:
            for op in slots:
                op.admit(source, associations)
            active = [op for op in slots if op.queued]
            for field in ("directory_handle", "overlapped"):
                check(len({op.port_submission[field] for op in active}) == len(active), "simultaneous requests share a handle or storage")
            for phase, budget in (("monitor", plan["wait_ms"]), ("drain", 1000)):
                if phase == "drain":
                    for op in active:
                        op.port_cancel = op.take(source, "cancel")
                        op.state("CancellationAttempted" if op.same_operation(op.port_cancel) else "CancellationIdentityConflict",
                                 op.lines["submit"], op.lines["cancel"])
                epoch, phase_line = source.take(phase)
                while active:
                    row, line = source.take("dequeue")
                    check(row["timeout_ms"] == max(0, budget - (row["start"] - epoch["tick"])),
                          "dequeue timeout differs from the phase budget")
                    wait = dequeue_observation(row, line, phase, phase_line, active, associations, opened, open_line)
                    waits.append(wait)
                    if wait["relation"] in ("selection_conflict", "port_identity_conflict", "association_conflict"):
                        for gen in {wait["reported_generation"], wait["key_candidate"], wait["storage_candidate"]} - {None}:
                            disputes.setdefault(gen, []).append(line)
                    if wait["joined_generation"] is not None:
                        packets[wait["joined_generation"]] = wait
                    reported = wait["reported_generation"]
                    if reported is None:
                        break
                    selected = slots[reported - 1] if reported <= len(slots) else None
                    check(selected in active, "collector selected an inactive request")
                    active.remove(selected)
                    selected.finish(source)
            for op in active:
                op.finish(source)
            closed, _ = source.take("port_close")
        source.take("end")
        check(source.pos == limit, "unexpected record after port close")
        ended = True
    except PrefixEnded:
        pass
    requests = [port_request(op, associations.get(op.gen), packets.get(op.gen), disputes.get(op.gen, [])) for op in slots]
    confirmed = sum(r["correspondence"] == "packet_and_result_agree" for r in requests)
    released = sum(op.retired for op in slots)
    close_matches = closed["port_handle"] == opened["port_handle"] if closed else None
    issues = any(w["relation"] not in ("successful_io_packet", "failed_io_packet", "timeout_without_packet") for w in waits)
    complete = (ended and closed and closed["ok"] and close_matches and confirmed == released == len(slots) and
                not issues and all(r["cancellation_bound"] is not False for r in requests))
    return dict(schema="kn.io_lifetime_port_assessment.v1", receipt_sha256=pin, status="complete" if complete else "partial",
                provider={k: plan[k] for k in ("source", "run", "pid", "process_created", "tid", "thread_created", "clock")},
                journal_complete=ended, committed_lines=len(rows), qualified_prefix_lines=limit, trailing_bytes=tail,
                missing_sequences=gaps, unjoined_records=[dict(line=i, seq=r["seq"], kind=r["kind"], generation=r["generation"])
                                                          for i, r in enumerate(rows[limit:], limit + 1)],
                port_open=opened, port_close=closed, port_close_matches_open=close_matches, waits=waits, requests=requests,
                coverage=dict(planned=len(slots), admitted=sum(op.admitted for op in slots),
                              associated=sum(a["returned_port"] == a["port_handle"] == opened["port_handle"] for a in associations.values()),
                              submitted=sum(op.queued for op in slots),
                              pending_observed=sum(bool(op.probe and op.same_operation(op.probe) and op.probe["error"] == INCOMPLETE)
                                                   for op in slots),
                              dequeue_calls=len(waits), joined_packets=len(packets), corroborated_results=confirmed,
                              cancellation_attempts=sum("cancel" in op.lines for op in slots), released=released),
                kernel_irp_generation_bound=False, cross_capture_joins=False, provider_authenticated=False)


def replay(path, pin, *, timing=False):
    with path.open("rb") as stream:
        lines = []
        return assess(*read_journal_stream(stream, pin, event_lines=lines), pin, timing, event_lines=lines)


def outputs_distinct(arguments, opened=None):
    if sys.stdout is None:
        return False
    try:
        sinks = [os.fstat(s.fileno()) for s in (sys.stdout, sys.stderr) if s is not None]
        sinks = [s for s in sinks if stat.S_ISREG(s.st_mode)]
        if not sinks:
            return True
        if opened is not None and any(os.path.samestat(os.fstat(opened.fileno()), s) for s in sinks):
            return False
    except (OSError, ValueError):
        return False
    # Invalid grammar can reach argparse's help/error output before there is a
    # parsed journal. Cover literal positional names and --option=value syntax.
    operands = [*arguments, *(arg.split("=", 1)[1] for arg in arguments if arg.startswith("--") and "=" in arg)]
    for operand in operands:
        try:
            info = os.stat(operand)
        except (FileNotFoundError, NotADirectoryError):
            continue
        except (OSError, ValueError):
            return False
        if any(os.path.samestat(info, s) for s in sinks):
            return False
    return True


def investigate(records, lines, pin, generation, budget, proposal_stream=None, *, port=False):
    policy = runpy.run_path(str(Path(__file__).with_name("io_lifecycle_claims.py")))
    followup = runpy.run_path(str(Path(__file__).with_name("journal_followup.py")))
    rows = records[0]
    plan = rows[0]
    mode = "port" if port else "wait_all" if plan["schema"] in WAIT_ALL_SCHEMAS else "wait_any"
    limit_bytes = CHANGE_JOURNAL_LIMIT if plan["schema"] in CHANGE_SCHEMAS else 128 * 1024
    check(1 <= generation <= plan["requests"], "generation outside the original plan")
    uint(budget, 128)
    proposal = proposal_hash = None
    if proposal_stream is not None:
        limit = policy["MAX_PROPOSAL"]
        data = proposal_stream.read(limit + 1)
        check(0 < len(data) <= limit, "invalid proposal size")
        proposal = json.loads(data.decode("utf-8-sig"), object_pairs_hook=unique)
        proposal_hash = hashlib.sha256(data).hexdigest()
    report, claims = policy["prepare"](plan, pin, generation, mode, len(rows), budget, proposal, proposal_hash)
    if len(rows) > budget:
        return followup["plan_followup"](report, (), 128, limit_bytes)
    disputes = {}
    view = (assess_port(*records, pin) if port else assess(*records, pin, False, event_lines=lines, wait_disputes=disputes))
    prefix = view["qualified_prefix_lines"]
    policy["evaluate"](report, claims, view, rows[:prefix], lines[:prefix], disputes)
    candidates = followup["io_candidates"](view, rows[:prefix], generation, mode, report["coverage"]["conflicting_generations"])
    return followup["plan_followup"](report, candidates, 128, limit_bytes)


def graph_output(records, lines, args):
    graph = runpy.run_path(str(Path(__file__).with_name("io_wait_graph.py")))
    view = (assess_port(*records, args.sha256) if args.completion_port else
            assess(*records, args.sha256, False, event_lines=lines))
    n = view["qualified_prefix_lines"]
    rows = records[0][:n]
    terminal = result_reader()["wait_results"](rows) if rows[0]["schema"] in RESULT_SCHEMAS else None
    return graph["render"](rows, lines[:n], view, terminal, (args.generation or [None])[0],
                           (args.check_graph or [None])[0])


def main():
    # Protect proposal bytes even when argparse prints usage or rejects the command.
    options = [arg.split("=", 1)[0] for arg in sys.argv[1:]]
    proposal_input = sys.stdin if "--check-claims" in options else None
    if not outputs_distinct(sys.argv[1:], proposal_input):
        return 2
    # Preserve legacy option abbreviations (including --c for --completion-port).
    # Investigation commands require exact names before reading standard input.
    extended = any(s in options for s in ("--investigate", "--check-claims", "--generation", "--max-lines",
                                         "--graph", "--check-graph", "--help", "-h"))
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=not extended)
    parser.add_argument("journal", type=Path)
    parser.add_argument("--sha256", action="append", required=True)
    view = parser.add_mutually_exclusive_group()
    view.add_argument("--timing", action="store_true", help="bound private event signals and account for shared wait calls")
    view.add_argument("--completion-port", action="store_true", help="compare dequeued I/O packets with the original per-handle results")
    if extended:
        action = parser.add_mutually_exclusive_group()
        action.add_argument("--investigate", action="store_true", help="evaluate recorded directory request claims")
        action.add_argument("--check-claims", action="store_true", help="check a UTF-8 proposal from standard input")
        action.add_argument("--graph", action="store_true", help="link event wait conditions or port returns to directory requests")
        parser.add_argument("--check-graph", action="append", help="check the exact graph bytes against a prior SHA-256")
        parser.add_argument("--generation", type=int, action="append", help="one-based request in the original plan")
        parser.add_argument("--max-lines", type=int, action="append", help="investigation budget in committed lines (0 to 128)")
    args = parser.parse_args()
    try:
        checking = extended and (args.investigate or args.check_claims)
        graphing = extended and args.graph
        if graphing:
            check(not args.timing and not args.max_lines and len(args.generation or []) <= 1 and
                  options.count("--graph") == len(args.sha256) == 1 and options.count("--completion-port") <= 1 and
                  len(args.check_graph or []) <= 1, "expected one graph, one digest and optional request or graph pin")
        elif extended and args.check_graph:
            raise ValueError("expected --graph with --check-graph")
        elif checking:
            check(not args.timing and args.generation and len(args.generation) == len(args.sha256) == 1 and
                  len(args.max_lines or []) <= 1 and options.count("--investigate") + options.count("--check-claims") == 1,
                  "expected one action, one generation and one digest without timing")
        elif extended:
            check(not (args.generation or args.max_lines), "expected --investigate or --check-claims")
        args.sha256 = args.sha256[-1]
        check(stat.S_ISREG(args.journal.stat().st_mode), "a regular I/O journal is required")
        flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NONBLOCK", 0)
        with os.fdopen(os.open(args.journal, flags), "rb") as stream:
            check(stat.S_ISREG(os.fstat(stream.fileno()).st_mode), "a regular I/O journal is required")
            if not outputs_distinct(sys.argv[1:], stream):
                return 2
            lines = []
            records = read_journal_stream(stream, args.sha256, port=args.completion_port, event_lines=lines,
                                          cite_all=checking or graphing)
            if graphing:
                data, status = graph_output(records, lines, args)
                if not outputs_distinct(sys.argv[1:], stream):
                    return 2
                data = memoryview(data)
                while data:
                    written = os.write(sys.stdout.fileno(), data)
                    check(written > 0, "short graph write")
                    data = data[written:]
                return status
            if checking:
                check(not args.check_claims or sys.stdin is not None, "expected a proposal on standard input")
                report = investigate(records, lines, args.sha256, args.generation[0], args.max_lines[0] if args.max_lines else 128,
                                     sys.stdin.buffer if args.check_claims else None, port=args.completion_port)
                if not outputs_distinct(sys.argv[1:], stream) or not outputs_distinct(sys.argv[1:], proposal_input):
                    return 2
                data = memoryview((json.dumps(report, separators=(",", ":"), allow_nan=False) + "\n").encode("ascii"))
                while data:
                    written = os.write(sys.stdout.fileno(), data)
                    check(written > 0, "short investigation write")
                    data = data[written:]
                return int(report["status"] != "evaluated" or report["replay_status"] != "complete")
            report = (assess_port(*records, args.sha256) if args.completion_port else
                      assess(*records, args.sha256, args.timing, event_lines=lines))
            if not outputs_distinct(sys.argv[1:], stream):
                return 2
            print(json.dumps(report, separators=(",", ":"), allow_nan=False), flush=True)
    except (OSError, ValueError, RecursionError) as exc:
        if outputs_distinct(sys.argv[1:], proposal_input):
            print(f"I/O lifecycle replay failed: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
