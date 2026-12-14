"""Bound the issuer clock using original activity records from the same scheduler ETL."""

from uuid import UUID

from etl_reader_process import reader_receipt, run_reader
from mutex_wait_evidence import decode, tick
from owned_module_benchmark import check, encoded, fields, sha, uint
from saved_etl_comparison import MIB, digest, original

PREFIX = "kn.pipe_scheduler"
PAIRS = 8
LIMIT = 16 << 10
PAGE = 128


def clean_stop(cleanup):
    fields(cleanup, "stop_win32 retry_stop_win32 final_query_win32 events_lost file_buffers_lost buffers_written",
           "scheduler cleanup")
    return (uint(cleanup["stop_win32"]) == 0 and cleanup["retry_stop_win32"] is None
            and uint(cleanup["final_query_win32"]) == 4201 and uint(cleanup["buffers_written"]) > 0
            and uint(cleanup["events_lost"]) == uint(cleanup["file_buffers_lost"]) == 0)


def identifier(value):
    check(type(value) is str and len(value) == 36, "invalid activity identifier")
    key = UUID(value)
    check(key.int and str(key) == value, "invalid activity identity")
    return value


def validate_marks(note, launch):
    marks = note["trace_pipe_marks"]
    check(type(marks) is list and len(marks) == 2*PAIRS, "incomplete activity brackets")
    provider = identifier(note["trace_pipe_provider"])
    pid, tid = [uint(note["trace_pipe_writer_" + name], 0xfffffffe) for name in ("pid", "tid")]
    child = launch["trace_launch_child"]
    check(pid and tid and pid != child["pid"] and tid not in child["tids"], "invalid marker writer")
    keys, previous = [], 0
    for index, row in enumerate(marks):
        fields(row, "activity_id task opcode before_qpc after_qpc win32", "activity bracket")
        key = identifier(row["activity_id"])
        check(uint(row["win32"]) == 0 and uint(row["task"]) == index % PAIRS + 1
              and uint(row["opcode"]) == index // PAIRS + 1, "activity write status or order")
        begin, end = tick(row["before_qpc"]), tick(row["after_qpc"])
        check(previous <= begin <= end, "reordered activity writes")
        previous = end
        keys.append(key)
    check(keys[:PAIRS] == keys[PAIRS:] and len(set(keys + [provider])) == PAIRS + 1, "activity identity conflict")
    check(tick(marks[PAIRS-1]["after_qpc"]) < tick(launch["before_qpc"])
          and tick(launch["retired_by_qpc"]) < tick(marks[PAIRS]["before_qpc"]), "markers do not cover the launch")


# Both workloads use the same activity writer. Keep their on-disk identities disjoint.
READ_PREFIX = "kn.pending_read_scheduler"
MARK_FIELDS = ("provider", "writer_pid", "writer_tid", "marks", "register", "enable", "unregister")


def read_session(note):
    result = note.copy()
    for field in MARK_FIELDS:
        result["trace_read_" + field] = result.pop("trace_pipe_" + field)
    return result


def load(raw, pin, control, etl_pin):
    check(control["report"]["status"] == "evaluated", "incomplete pipe recording")
    return _load(raw, pin, control["launch"], etl_pin, PREFIX, "trace_pipe_sha256",
                 control["report"]["trace_pipe_sha256"])


def load_reads(raw, pin, reads, etl_pin):
    return _load(raw, pin, reads["launch"], etl_pin, READ_PREFIX, "trace_launch_sha256", reads["launch_sha256"])


def _load(raw, pin, launch, etl_pin, prefix, link, recording):
    check(0 < len(raw) <= LIMIT and sha(raw) == digest(pin), "invalid scheduler receipt")
    note = decode(raw)
    family = "trace_read_" if prefix == READ_PREFIX else "trace_pipe_"
    markers = " ".join(family + name for name in MARK_FIELDS)
    fields(note, "schema status owner_sha256 start_win32 cleanup etl_file etl_sha256 " + link + " " + markers,
           "scheduler session")
    check(note["schema"] == prefix + ".v1" and note["status"] == "captured"
          and note[link] == recording and note["etl_sha256"] == digest(etl_pin),
          "different READ recording or ETL" if prefix == READ_PREFIX else "different pipe recording or ETL")
    if prefix == READ_PREFIX:
        for field in MARK_FIELDS:
            note["trace_pipe_" + field] = note.pop(family + field)
    filename = note["etl_file"]
    check(type(filename) is str and len(filename) == 46, "unexpected ETL name")
    identity = UUID(hex=filename[10:-4])
    owner = encoded(dict(schema=prefix + "_owner.v1", session_id=identity.hex))
    check(identity.int and filename == "scheduler-" + identity.hex + ".etl" and sha(owner) == note["owner_sha256"],
          "different scheduler session owner")
    check(all(uint(note[key]) == 0 for key in ("start_win32", "trace_pipe_register", "trace_pipe_enable",
                                              "trace_pipe_unregister")) and clean_stop(note["cleanup"]),
          "unqualified scheduler cleanup")
    validate_marks(note, launch)
    return note, pin


def query(source, note, reader):
    exe, image, etl, folder, files = reader
    args = ["--etl-hard-faults", str(etl), "--sha256", source["source_sha256"], "--activity-markers",
            "--thread-id", str(note["trace_pipe_writer_tid"]), "--limit", str(PAGE)]
    attempt = run_reader(exe, args, folder, 30000, 2*MIB, files, image)
    receipt = reader_receipt(attempt)
    data, intact = original(attempt["stdout"], 2*MIB)
    result = dict(reader=receipt, page=None)
    if (not intact or not data or receipt["state"] != "exited" or receipt["exit_code"] not in (0, 1)
            or receipt["stderr_bytes"] or receipt["image_binding"] != dict(status="matched", win32_status=0)):
        return result
    page = decode(data)
    if page.get("schema") != "kn.etl_activity_markers.v1" or page.get("status") not in ("read", "partial"):
        return result
    check(receipt["exit_code"] == int(page["status"] == "partial")
          and all(page[key] == source[key] for key in ("source_sha256", "source_bytes", "clock", "log_header",
                   "records_seen", "buffers_processed", "buffer_comparison", "loss_marker_records"))
          and uint(page["thread_filter"]) == note["trace_pipe_writer_tid"] and uint(page["after"]) == 0,
          "activity source changed")
    result["page"] = page
    return result


def align(result, bounds, note, source, reader):
    """Intersect, never replace, the two launch bounds. A partial query grants no matches."""
    audit = query(source, note, reader)
    family = "read" if note.get("schema") == READ_PREFIX + ".v1" else "pipe"
    key = "trace_" + family + "_"
    audit[key + "launch_bounds"] = list(map(str, bounds))
    audit[key + "mark_records"] = []
    audit[key + "mark_bounds"] = None
    result[key + "clock"] = audit
    result["offset_ticks"] = None
    page = audit["page"]
    if page is None or page["status"] != "read" or page["next_after"] is not None:
        result["gaps"].append(family + "_marker_coverage_unconfirmed")
        return None
    rows = page["markers"]
    check(len(rows) == uint(page["matched_markers"], PAGE), "activity page length")
    events = [r["event"] for r in rows if r["event"]["provider_guid"] == note["trace_pipe_provider"]]
    marks = note["trace_pipe_marks"]
    if len(events) != len(marks):
        result["gaps"].append(family + "_marker_count_mismatch")
        return None
    binding = result["process_bindings"][0]
    start, stop = binding["process_records"]
    last_record = last_tick = 0
    limits = []
    for event, marker in zip(events, marks, strict=True):
        ordinal, stamp = uint(event["record_ordinal"], page["records_seen"]), tick(event["raw_timestamp"])
        expected = dict(task=marker["task"], opcode=marker["opcode"], event_id=marker["opcode"], version=1,
                        channel=0, header_process_id=note["trace_pipe_writer_pid"],
                        header_thread_id=note["trace_pipe_writer_tid"], logger_id=binding["logger"])
        if (event["activity_id"] != marker["activity_id"] or any(uint(event[k]) != v for k, v in expected.items())
                or not (last_record < ordinal and last_tick <= stamp)
                or not (ordinal < start if marker["opcode"] == 1 else ordinal > stop)):
            result["gaps"].append(family + "_marker_identity_or_order")
            return None
        last_record, last_tick = ordinal, stamp
        # QPC measurements around EventWriteTransfer, with one tick of
        # endpoint uncertainty. Never select a favorable subset of marks.
        limits.append((tick(marker["before_qpc"]) - stamp - 1, tick(marker["after_qpc"]) - stamp + 1))
        audit[key + "mark_records"].append(ordinal)
    low = max(a for a, _ in limits)
    high = min(b for _, b in limits)
    if low > high or max(low, bounds[0]) > min(high, bounds[1]):
        result["gaps"].append(family + "_marker_clock_conflict")
        return None
    audit[key + "mark_bounds"] = list(map(str, (low, high)))
    delta = max(low, bounds[0]), min(high, bounds[1])
    result["offset_ticks"] = list(map(str, delta))
    return delta
