"""Reconcile the closed two-batch READ fixture with its pinned scheduler recording."""
from collections import Counter
import ctypes
import struct

from mutex_wait_evidence import decode
from owned_module_benchmark import check, fields, sha
from pending_io_status import Status, fields as status_fields, unregistered
from saved_etl_comparison import digest


LIMIT = 128 << 10
PAGES = struct.Struct("<4I4Q")
FLAGS = ("passed", "trace_run_empty_ledgers", "trace_run_filter_absent", "trace_run_service_absent",
         "trace_run_children_exited")


def binary(value, size):
    if value is None:
        return None
    check(type(value) is str and len(value) == 2 * size, "invalid final ledger size")
    raw = bytes.fromhex(value)
    check(raw.hex() == value, "invalid final ledger encoding")
    return raw


def read_result(raw, pin, *, traced):
    check(0 < len(raw) <= LIMIT and sha(raw) == digest(pin), "invalid pending READ run")
    note = decode(raw)
    check(type(note) is dict, "invalid pending READ result")
    family = "kn.pending_read_run" if traced else "kn.pending_read_control"
    detailed = note.get("schema") == family + ".v2"
    fields(note, "schema fixture_sha256 cleanup_errors trace_launch_sha256 trace_read_clock_sha256 etl_sha256 "
           "trace_run_status_hex trace_run_pages_hex " + " ".join(FLAGS) +
           (" trace_page_audit_hex trace_page_peer_epoch" if detailed else ""), "pending READ run")
    check(detailed or note["schema"] == family + ".v1", "different pending READ recording mode")
    digest(note["fixture_sha256"])
    if not traced:
        check(note["etl_sha256"] is None and note["trace_read_clock_sha256"] is None,
              "unexpected control scheduler recording")
    errors = note["cleanup_errors"]
    check(all(type(note[key]) is bool for key in FLAGS) and type(errors) is list
          and all(type(line) is str for line in errors), "invalid fixture checks")
    return note


def load(raw, pin, etl_pin):
    note = read_result(raw, pin, traced=True)
    check(note["etl_sha256"] == digest(etl_pin), "different pending READ run or ETL")
    digest(note["trace_launch_sha256"])
    digest(note["trace_read_clock_sha256"])
    return note


def activity(reads):
    # The second batch includes the first batch's entire history. Count each
    # event once, but count every actual page read even for repeated prefixes.
    requests = reads["batches"][-1]["requests"]
    events = [e for request in requests for e in request["events"]]
    counts = Counter(e["kind"] for e in events)
    expected = dict(Created=counts["dispatch_observed"], Freed=counts["retired"],
                    LogicalCompleted=counts["retired"], PreQueued=counts["pre_pending"],
                    PostCalled=counts["post_observed"] + counts["draining"], PostQueued=counts["post_pending"],
                    PreCancelled=sum(e["kind"] == "pre_complete_selected" and e["status"] == 0xc0000120 for e in events),
                    PostDrained=counts["draining"], BufferLocks=counts["pre_pending"], BatchArms=len(reads["batches"]))
    # Two discovery calls, an idle check, two denied probes, one rejected
    # foreign epoch and one downgrade probe per earlier wire version.
    return expected, reads["page_count"] + 6 + (reads["wire_version"] - 1)


def assess(note, pin, reads, clock, etl_pin):
    check(note["trace_launch_sha256"] == reads["launch_sha256"] and note["trace_read_clock_sha256"] == clock[1]
          and note["etl_sha256"] == etl_pin, "unrelated run evidence")
    gaps = []
    for name in FLAGS:
        if not note[name]:
            gaps.append("fixture_failed" if name == "passed" else name + "_unconfirmed")
    if note["cleanup_errors"]:
        gaps.append("fixture_cleanup_errors")
    expected, messages = activity(reads)
    summary = pages = None
    raw = binary(note["trace_run_status_hex"], ctypes.sizeof(Status))
    if raw is None:
        gaps.append("pending_ledger_missing")
    else:
        state = Status.from_buffer_copy(raw)
        summary = status_fields(state)
        if not unregistered(state):
            gaps.append("pending_ledger_not_balanced")
        if (not state.QueryStarted or state.QueryReplyFailures or state.AllocFailed or state.QueueFailed
                or state.BufferLockFailures or not state.ManualTeardowns or state.InstanceStarts < 2
                or any(summary[k] != v for k, v in expected.items())):
            gaps.append("pending_activity_mismatch")
    raw = binary(note["trace_run_pages_hex"], PAGES.size)
    if raw is None:
        gaps.append("trace_ledger_missing")
    else:
        magic, version, size, slots, allocated, freed, started, completed = PAGES.unpack(raw)
        pages = dict(magic=magic, version=version, size=size, slots=slots, allocated=allocated,
                     freed=freed, started=started, completed=completed)
        if ((magic, version, size, slots) != (0x54494e4b, 1, PAGES.size, 16)
                or allocated != 3 or freed != allocated or started != completed):
            gaps.append("trace_ledger_not_balanced")
        if started != messages:
            gaps.append("trace_message_count_mismatch")
    detail = {}
    if "trace_page_audit_hex" in note:
        import pending_page_audit
        audit = pending_page_audit.assess(binary(note["trace_page_audit_hex"], pending_page_audit.SIZE),
                                          binary(note["trace_page_peer_epoch"], 16), reads["page_headers"], pages)
        gaps.extend(audit["gaps"])
        detail["trace_page_audit"] = audit
    return dict(status="partial" if gaps else "evaluated", gaps=gaps, trace_run_sha256=pin,
                fixture_sha256=note["fixture_sha256"], trace_launch_sha256=reads["launch_sha256"],
                trace_read_clock_sha256=clock[1], etl_sha256=etl_pin, capture_epoch=reads["capture_epoch"],
                trace_run_checks={name: note[name] for name in FLAGS}, trace_run_cleanup_errors=len(note["cleanup_errors"]),
                trace_run_pending=summary, trace_run_pages=pages, trace_run_expected=expected,
                trace_run_messages=messages, trace_run_saved_pages=reads["page_count"],
                trace_wire_version=reads["wire_version"], **detail)
