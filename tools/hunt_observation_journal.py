"""Immutable checkpoints for a registered hunt study. A separately retained digest selects the prefix."""
from contextlib import ExitStack, contextmanager
import os
import re
import stat
import sys
import uuid

from etl_reader_process import WindowsFiles, file_hash
from owned_module_benchmark import check, decimal, encoded, fields, publish_new, sha, uint
from retained_corpus import OutputCollision, regular_file
from saved_etl_comparison import digest, local_path, outputs_safe


MAX_ATTEMPTS = 8
MAX_EVENTS = 1 + 3 * MAX_ATTEMPTS
EVENT_LIMIT = 12 << 20  # A completed slot can contain an 8 MiB source in Base64.
EVENT_SCHEMA = "kn.hunt_observation_checkpoint.v1"
NATIVE_EVENT_SCHEMA = "kn.hunt_observation_checkpoint.v2"
NATIVE_PUBLICATION = "kn.hunt_native_publication.v1"


def event_path(directory, sequence):
    return directory / f"checkpoint-{sequence:02d}.json"


def native_paths(directory, attempt):
    source = directory / f"native-{attempt:02d}.json"
    return source, source.with_name(source.name + ".publication.json")


def safe_outputs(arguments):
    # Check every possible record, even for help, malformed commands or an older prefix.
    # A redirected diagnostic can name a hard link outside the journal.
    paths = list(arguments)
    witness_dirs = []
    for i, token in enumerate(arguments):
        if token == "--native-witness-dir" and i + 1 < len(arguments):
            witness_dirs.append(arguments[i + 1])
        elif token.startswith("--native-witness-dir="):
            witness_dirs.append(token.partition("=")[2])
        if token == "--journal" and i + 1 < len(arguments):
            name = arguments[i + 1]
        elif token.startswith("--journal="):
            name = token.partition("=")[2]
        else:
            continue
        try:
            directory = local_path(name)
        except ValueError:
            return False
        paths.extend(str(event_path(directory, n)) for n in range(MAX_EVENTS))
        paths.extend(str(path) for n in range(1, MAX_ATTEMPTS + 1) for path in native_paths(directory, n))
    if witness_dirs and any(s is not None and stat.S_ISREG(os.fstat(s.fileno()).st_mode) for s in (sys.stdout, sys.stderr)):
        for name in witness_dirs:
            try:
                root = local_path(name)
                if root.is_dir():
                    with directory_reader(root):
                        if any(not outputs_safe((str(p),)) for p in root.glob("*.hunt-witness")):
                            return False
            except (OSError, ValueError):
                return False
    return outputs_safe(paths)


class JournalWriter:
    def __init__(self, directory, plan_record, stack, files, *, native_publications=False):
        self.directory = directory
        self.stack = stack
        self.files = files
        self.sequence = 0
        self.head = None
        self.schema = NATIVE_EVENT_SCHEMA if native_publications else EVENT_SCHEMA
        header = dict(capture_id=uuid.uuid4().hex, plan=plan_record)
        if native_publications:
            header["native_publication_schema"] = NATIVE_PUBLICATION
        self.append("registered", 0, header)

    def append(self, kind, attempt, payload):
        event = dict(schema=self.schema, sequence=self.sequence, previous_sha256=self.head,
                     kind=kind, attempt=attempt, payload=payload)
        raw = encoded(event)
        check(len(raw) <= EVENT_LIMIT and self.sequence < MAX_EVENTS, "checkpoint exceeds journal bounds")
        path = event_path(self.directory, self.sequence)
        self.head = publish_new(path, lambda out: out.write(raw))
        held = self.stack.enter_context(self.files.hold(path))
        check(file_hash(held) == self.head, "published checkpoint changed before acknowledgement")
        print("hunt-journal", self.sequence, kind, attempt, self.head, file=sys.stderr, flush=True)
        self.sequence += 1

    def admit(self, attempt, timeout_ms, clock):
        self.append("admitted", attempt, dict(timeout_ms=timeout_ms, admitted_at=clock()))

        def started(pid, generation, binding):
            self.append("started", attempt, dict(pid=pid, creation_filetime=generation["process_created"] if generation else None,
                                                 image_binding=binding, observed_at=clock()))
        return started


@contextmanager
def directory_reader(directory):
    with ExitStack() as stack:
        if os.name == "nt":
            files = WindowsFiles()
            files.parents(stack, directory, set())
            yield files.hold
        else:
            check(directory.is_dir() and not any(p.is_symlink() for p in (directory, *directory.parents)),
                  "expected a local journal directory")
            yield regular_file


def read_bytes(open_file, path, limit, kind="checkpoint"):
    check(not path.is_symlink(), "unexpected " + kind + " link")
    with open_file(path) as stream:
        if not outputs_safe((), stream):
            raise OutputCollision("an output aliases journal evidence")
        raw = stream.read(limit + 1)
    check(0 < len(raw) <= limit, "invalid " + kind + " extent")
    return raw


def native_record(raw, pin, admission, decode, receipt_limit):
    check(sha(raw) == digest(pin), "native publication digest mismatch")
    record = decode(raw)
    fields(record, "schema admission_sha256 reader_pid reader_creation_filetime receipt_utf8", "native publication")
    check(record["schema"] == NATIVE_PUBLICATION and record["admission_sha256"] == admission,
          "native publication belongs to another admission")
    check(uint(record["reader_pid"], 0xffffffff) > 0 and decimal(record["reader_creation_filetime"]) > 0,
          "missing native publisher generation")
    text = record["receipt_utf8"]
    check(type(text) is str and text.isascii() and text.endswith("\r\n") and 2 < len(text) <= receipt_limit,
          "invalid original native receipt")
    return record, text.encode("ascii")


def events(directory, head, decode):
    digest(head)
    previous = None
    schema = None
    with directory_reader(directory) as open_file:
        for sequence in range(MAX_EVENTS):
            raw = read_bytes(open_file, event_path(directory, sequence), EVENT_LIMIT)
            current = sha(raw)
            event = decode(raw)
            fields(event, "schema sequence previous_sha256 kind attempt payload", "hunt checkpoint")
            if sequence == 0:
                schema = event["schema"]
                check(schema in (EVENT_SCHEMA, NATIVE_EVENT_SCHEMA), "unrecognized checkpoint contract")
            check(event["schema"] == schema and uint(event["sequence"]) == sequence and
                  event["previous_sha256"] == previous, "broken checkpoint chain")
            uint(event["attempt"], MAX_ATTEMPTS)
            yield event, current
            if current == head:
                return
            previous = current
    raise ValueError("requested checkpoint is outside the registered study")


def validate_start(start):
    fields(start, "pid creation_filetime image_binding observed_at", "reader start")
    check(uint(start["pid"], 0xffffffff) > 0, "invalid started reader PID")
    if start["creation_filetime"] is not None:
        check(decimal(start["creation_filetime"]) > 0, "invalid started reader generation")
    binding = start["image_binding"]
    fields(binding, "status win32_status", "reader start image")
    check(binding["status"] in ("matched", "different_path", "unavailable") and
          bool(uint(binding["win32_status"], 0xffffffff)) == (binding["status"] == "unavailable"),
          "invalid started reader image")


def ordered(left, right):
    check(all(a <= b for a, b in zip(left, right)), "checkpoint clocks out of order")


def remember_reader(readers, pid, creation, attempt):
    key = (pid, creation)
    check(key not in readers, "reader generation reused in journal")
    readers[key] = attempt


def read_study(directory, head, decode, registered_plan, clock_pair, publication_attempt=None):
    stream = events(directory, head, decode)
    try:
        first, _ = next(stream)
        check(first["kind"] == "registered" and first["attempt"] == 0, "missing study registration")
        header = first["payload"]
        native = first["schema"] == NATIVE_EVENT_SCHEMA
        fields(header, "capture_id plan native_publication_schema" if native else "capture_id plan", "journal registration")
        if native:
            check(header["native_publication_schema"] == NATIVE_PUBLICATION, "unknown registered native publication")
        check(publication_attempt is None or native, "native publication was not registered for this journal")
        check(type(header["capture_id"]) is str and re.fullmatch(r"[0-9a-f]{32}", header["capture_id"]),
              "invalid capture identity")
        cfg = registered_plan(header["plan"])
        rows = [dict(attempt=n, timeout_ms=ms, checkpoint_state="no_admission_at_checkpoint", reader_start=None)
                for n, ms in enumerate(cfg["attempt_timeouts_ms"], 1)]
        slots, readers = [], {}
        last = (0, 0)
        admitted = None
        for event, pin in stream:
            number = len(slots) + 1
            check(number <= len(rows) and event["attempt"] == number, "checkpoint outside the next registered attempt")
            row, kind, data = rows[number - 1], event["kind"], event["payload"]
            if kind == "admitted":
                check(admitted is None, "repeated admission")
                fields(data, "timeout_ms admitted_at", "attempt admission")
                check(uint(data["timeout_ms"]) == row["timeout_ms"], "different admitted deadline")
                admitted = clock_pair(data["admitted_at"])
                ordered(last, admitted)
                if number == publication_attempt:
                    row.update(admission_sha256=pin, admitted_at=data["admitted_at"])
                row["checkpoint_state"] = "admitted_outcome_unknown"
            elif kind == "started":
                check(admitted is not None and row["reader_start"] is None, "reader start without a fresh admission")
                validate_start(data)
                ordered(admitted, clock_pair(data["observed_at"]))
                row["reader_start"] = data
                row["checkpoint_state"] = "reader_started_outcome_unknown"
                if data["creation_filetime"] is not None:
                    remember_reader(readers, data["pid"], data["creation_filetime"], number)
            else:
                check(kind == "completed" and admitted is not None, "unexpected checkpoint transition")
                before, after = clock_pair(data["before"]), clock_pair(data["after"])
                ordered(admitted, before)
                proc, start = data["process"], row["reader_start"]
                fields(proc, "state exit_code os_error image_binding started_ns ended_ns stdout stderr process_times", "checkpoint reader outcome")
                check((proc["state"] == "launch_error") == (start is None), "completion disagrees with reader start")
                if start is not None:
                    seen = clock_pair(start["observed_at"])
                    ordered(before, seen)
                    ordered(seen, after)
                    times = proc["process_times"]
                    check(uint(times["pid"], 0xffffffff) == start["pid"] and proc["image_binding"] == start["image_binding"],
                          "completed reader differs from observed start")
                    if not times["win32"]:
                        if start["creation_filetime"] is None:
                            remember_reader(readers, times["pid"], times["created_100ns"], number)
                        else:
                            check(times["created_100ns"] == start["creation_filetime"], "completed reader generation changed")
                last = clock_pair(data["reopened_at"]) if data["reopened_at"] is not None else after
                row["checkpoint_state"] = "completed"
                slots.append(data)
                admitted = None
        return header, cfg, rows, slots, readers
    finally:
        stream.close()
