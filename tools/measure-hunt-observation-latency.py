"""Register and time successive KnLiveDbg acquisitions against the same Windows process generations."""
import argparse
from contextlib import ExitStack
import io
import os
from pathlib import Path
import runpy
import sys
import tempfile

HERE = Path(__file__).resolve().parent
if getattr(sys.flags, "safe_path", sys.flags.isolated):
    sys.path.insert(0, str(HERE))
from etl_reader_process import WindowsFiles, file_hash, run_reader
import hunt_observation_journal as journal
from hunt_observation_latency import observations
from owned_module_benchmark import check, decimal, encoded, fields, identity, publish_new, sha, uint
import retained_corpus as archive
from saved_etl_comparison import DIAGNOSTIC, digest, local_path, original, process_state, record_bytes, write_result

BURDEN = runpy.run_path(str(HERE / "replay-hunt-process-burden.py"))
DECODE = BURDEN["decode"]
PLAN_LIMIT, RECEIPT_LIMIT, SOURCE_LIMIT, PACKAGE_LIMIT = 16 << 10, 16 << 10, 8 << 20, 96 << 20


def plan(value):
    fields(value, "schema reader_sha256 targets rounds pause_ms attempt_timeouts_ms", "latency registration")
    check(value["schema"] == "kn.hunt_observation_plan.v1", "unknown registration")
    digest(value["reader_sha256"])
    targets, limits = value["targets"], value["attempt_timeouts_ms"]
    check(type(targets) is list and 1 <= len(targets) <= 32 and len({identity(t)[0] for t in targets}) == len(targets),
          "register distinct process generations")
    check(1 <= uint(value["rounds"], 64), "invalid round count")
    uint(value["pause_ms"], 60000)
    check(type(limits) is list and 1 <= len(limits) <= journal.MAX_ATTEMPTS and all(1 <= uint(n, 120000) for n in limits), "invalid attempt deadlines")
    return value


def active_clock():
    import ctypes as c
    clock = c.WinDLL("api-ms-win-core-realtime-l1-1-1").QueryUnbiasedInterruptTimePrecise
    clock.argtypes, clock.restype = [c.POINTER(c.c_ulonglong)], None
    coarse = c.WinDLL("kernel32").QueryUnbiasedInterruptTime
    coarse.argtypes, coarse.restype = clock.argtypes, c.c_int

    def read():
        fine, tick = c.c_ulonglong(), c.c_ulonglong()
        clock(c.byref(fine))
        check(coarse(c.byref(tick)) and fine.value and tick.value, "Windows awake clocks unavailable")
        return [str(fine.value), str(tick.value)]
    return read


def own_reader_lifetime():
    """Make this capture CLI and its future reader children members of one kill-on-close job."""
    import ctypes as c
    from ctypes import wintypes as w
    k = c.WinDLL("kernel32", use_last_error=True)
    create, set_info, assign, current, close = (k.CreateJobObjectW, k.SetInformationJobObject, k.AssignProcessToJobObject,
                                                k.GetCurrentProcess, k.CloseHandle)
    create.argtypes, create.restype = [w.LPVOID, w.LPCWSTR], w.HANDLE
    set_info.argtypes, set_info.restype = [w.HANDLE, c.c_int, w.LPVOID, w.DWORD], w.BOOL
    assign.argtypes, assign.restype = [w.HANDLE, w.HANDLE], w.BOOL
    current.argtypes, current.restype = [], w.HANDLE
    close.argtypes = [w.HANDLE]

    class BasicLimits(c.Structure):
        _fields_ = [("process_time", c.c_longlong), ("job_time", c.c_longlong), ("flags", w.DWORD),
                    ("min_ws", c.c_size_t), ("max_ws", c.c_size_t), ("active", w.DWORD), ("affinity", c.c_size_t),
                    ("priority", w.DWORD), ("schedule", w.DWORD)]
    class Limits(c.Structure):
        _fields_ = [("basic", BasicLimits), ("io", c.c_ulonglong * 6), ("memory", c.c_size_t * 4)]
    limits = Limits()
    limits.basic.flags = 0x2000  # JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
    job = create(None, None)
    if not job:
        raise c.WinError(c.get_last_error())
    if not set_info(job, 9, c.byref(limits), c.sizeof(limits)) or not assign(job, current()):
        error = c.get_last_error()
        close(job)
        raise c.WinError(error)
    # This non-inheritable handle belongs to the CLI process until it exits. Closing
    # it here would kill the CLI itself. The enrolled targets are outside this job.


def capture(args, cfg, raw_plan, output):
    files, clock = WindowsFiles(), active_clock()
    program = local_path(args.exe)
    check(program.suffix.lower() == ".exe", "expected the registered product executable")
    with ExitStack() as stack:
        parents = set()
        files.parents(stack, program.parent, parents)
        pinned = stack.enter_context(files.hold(program))
        check(file_hash(pinned) == cfg["reader_sha256"], "registered product SHA-256 mismatch")
        files.parents(stack, output.parent, parents)
        check(not output.exists(), "output exists")
        own_reader_lifetime()
        plan_record = record_bytes(io.BytesIO(raw_plan), PLAN_LIMIT)
        directory = local_path(args.journal) if args.journal is not None else None
        witness_dir = local_path(args.native_witness_dir) if args.native_witness_dir is not None else None
        if witness_dir is not None:
            check(directory is not None and not witness_dir.is_relative_to(directory), "use a witness directory outside the new journal")
            files.parents(stack, witness_dir, parents)
        writer = None
        if directory is not None:
            files.parents(stack, directory.parent, parents)
            check(directory != output, "journal and package need distinct destinations")
            directory.mkdir()
            files.parents(stack, directory, parents)
            writer = journal.JournalWriter(directory, plan_record, stack, files, native_publications=witness_dir is not None)
        targets = [str(part) for pair in cfg["targets"] for part in pair]
        records, native_pins = [], []
        previous = (0, 0)
        with tempfile.TemporaryDirectory(prefix="kn-hunt-latency-", dir=directory) as temp:
            private = Path(temp)
            for index, deadline in enumerate(cfg["attempt_timeouts_ms"], 1):
                on_started = writer.admit(index, deadline, clock) if writer is not None else None
                source = journal.native_paths(directory, index)[0] if witness_dir is not None else private / f"hunt-{index}.json"
                arguments = ["--hunt-process-burden", str(cfg["rounds"]), str(cfg["pause_ms"]), *targets,
                             "--latency", "--notify-round", "--output", str(source)]
                if witness_dir is not None:
                    admission = writer.head
                    arguments.extend(["--witness-publication", admission, str(witness_dir)])
                before = clock()
                proc = run_reader(program, arguments, private, deadline, RECEIPT_LIMIT, files, pinned,
                                  measure_process=True, on_started=on_started)
                after = clock()
                report = reopened_at = None
                if source.exists():
                    with files.hold(source) as reopened:
                        report = record_bytes(reopened, SOURCE_LIMIT)
                        reopened_at = clock()
                slot = dict(attempt=index, timeout_ms=deadline, before=before, after=after, reopened_at=reopened_at, process=proc, source=report)
                if writer is not None:
                    _, _, _, previous = assess_attempt(slot, cfg, index, deadline, previous)
                    if witness_dir is not None and proc["state"] == "exited" and proc["exit_code"] in (0, 1):
                        native_pins.append(confirm_native_publication(files, directory, witness_dir, admission, slot))
                    writer.append("completed", index, slot)
                records.append(slot)
                if args.notify_attempt:
                    print("hunt-latency-attempt", index, file=sys.stderr, flush=True)
            # Keep native originals until the finished package reaches its destination.
            check(file_hash(pinned) == cfg["reader_sha256"], "product changed during acquisition")
            package = dict(schema="kn.hunt_observation_study.v1", plan=plan_record, attempts=records)
            result = evaluate(package, args.plan_sha256)
            data = encoded(package)
            check(len(data) <= PACKAGE_LIMIT, "recorded study exceeds package limit")
            pin = publish_new(output, lambda out: out.write(data))
        receipt = dict(schema="kn.hunt_observation_study_capture.v1", package_sha256=pin, plan_sha256=args.plan_sha256,
                       attempts=len(records), complete=result["complete"])
        if writer is not None:
            receipt["journal_head_sha256"] = writer.head
        if witness_dir is not None:
            receipt["confirmed_native_publications"] = native_pins
        return receipt, int(not result["complete"])


def confirm_native_publication(files, directory, witness_dir, admission, slot):
    number = slot["attempt"]
    notice = journal.read_bytes(files.hold, witness_dir / (admission + ".hunt-witness"), 256, "native witness")
    _, descriptor = journal.native_paths(directory, number)
    raw = journal.read_bytes(files.hold, descriptor, 2 * RECEIPT_LIMIT, "native publication")
    pin = sha(raw)
    check(notice == f"hunt-native-publication {admission} {pin}\n".encode("ascii"), "different independent native witness")
    record, receipt = journal.native_record(raw, pin, admission, DECODE, RECEIPT_LIMIT)
    proc = slot["process"]
    times = proc["process_times"]
    check(slot["source"] is not None and DECODE(receipt)["source_sha256"] == slot["source"]["original_sha256"] and
          original(proc["stdout"], RECEIPT_LIMIT) == (receipt, True) and times["pid"] == record["reader_pid"] and
          (times["win32"] or times["created_100ns"] == record["reader_creation_filetime"]), "native witness differs from the collected reader")
    return dict(attempt=number, admission_sha256=admission, native_publication_sha256=pin)


def clock_pair(value):
    check(type(value) is list and len(value) == 2, "missing supervisor clock pair")
    fine, tick = map(decimal, value)
    check(fine and tick, "unavailable supervisor clock")
    return fine, tick


def deadline_relation(lower, upper, deadline):
    if upper <= deadline:
        return "within_deadline"
    if lower > deadline:
        return "after_deadline"
    return "deadline_inside_window"


def registered_source(raw, cfg):
    doc = DECODE(raw)
    verified = BURDEN["replay"](doc)
    check(doc["scope"] == "hunt_image_path" and doc["planned_rounds"] == cfg["rounds"] and doc["pause_ms"] == cfg["pause_ms"] and
          [[t["pid"], t["creation_filetime"]] for t in doc["targets"]] == cfg["targets"], "original differs from registered scan")
    return doc, verified


def assess_attempt(slot, cfg, index, deadline, previous):
    fields(slot, "attempt timeout_ms before after reopened_at process source", "acquisition attempt")
    check(uint(slot["attempt"]) == index and uint(slot["timeout_ms"]) == deadline, "attempt differs from registration")
    before, after = clock_pair(slot["before"]), clock_pair(slot["after"])
    check(all(p <= b <= a for p, b, a in zip(previous, before, after)), "reversed supervisor clocks")
    proc = slot["process"]
    started, ended, state, binding = process_state(proc)
    output, out_complete = original(proc["stdout"], RECEIPT_LIMIT)
    error, err_complete = original(proc["stderr"], DIAGNOSTIC)
    check(err_complete, "truncated round notifications")
    markers = error.splitlines()
    expected = [f"hunt-burden-round {n}".encode() for n in range(1, cfg["rounds"] + 1)]
    match_count = 0
    for actual, wanted in zip(markers, expected):
        if actual != wanted:
            break
        match_count += 1
    times = proc["process_times"]
    if state == "launch_error":
        check(times is None and slot["source"] is None, "unexpected launched process or capture")
    else:
        fields(times, "pid win32 created_100ns exited_100ns kernel_100ns user_100ns", "reader process times")
        check(uint(times["pid"], 0xffffffff) > 0, "invalid reader PID")
        values = [times[k] for k in ("created_100ns", "exited_100ns", "kernel_100ns", "user_100ns")]
        if uint(times["win32"], 0xffffffff):
            check(values == [None] * 4, "unexpected failed process times")
        else:
            created, exited, _, _ = map(decimal, values)
            check(created and exited, "missing reader process lifetime")
    raw, whole = original(slot["source"], SOURCE_LIMIT) if slot["source"] is not None else (None, False)
    check((slot["reopened_at"] is None) == (raw is None), "missing file reopen evidence")
    reopened = clock_pair(slot["reopened_at"]) if raw is not None else after
    check(all(a <= r for a, r in zip(after, reopened)), "file reopen precedes process completion")
    cutoff = before[0] + deadline * 10000
    entry = dict(attempt=index, timeout_ms=deadline, reader_state=state, reader_exit_code=proc["exit_code"], capture_deadline=None,
                 reported_rounds=match_count, retained_source_sha256=slot["source"]["original_sha256"] if raw is not None else None)
    doc = summary = None
    if state == "timed_out":
        # The Win32 wait used by subprocess rounds down to whole milliseconds.
        check(ended - started + 1_000_000 >= deadline * 1_000_000, "timeout before the registered deadline")
    bound = binding is not None and binding["status"] == "matched" and not times["win32"]
    successful_exit = state == "exited" and proc["exit_code"] in (0, 1)
    if successful_exit and bound:
        check(markers == expected and raw is not None, "acknowledged scan lacks its rounds or source")
    status = state
    if state == "exited":
        status = "reader_error" if bound else "reader_unconfirmed"
    if raw is not None and not whole:
        status = "evidence_truncated"
    if bound and whole:
        check(markers == expected, "published source lacks its round notifications")
        receipt = None
        if output and out_complete:
            try:
                receipt = DECODE(output)
            except ValueError:
                if successful_exit:
                    raise
        if successful_exit:
            check(receipt is not None and out_complete, "missing completed publication receipt")
        doc, verified = registered_source(raw, cfg)
        if successful_exit:
            check(proc["exit_code"] == int(not verified["complete"]), "exit disagrees with original source")
        summary = observations(doc, verified, sha(raw), receipt)
        first = decimal(doc["begin_100ns"])
        last = decimal(doc["end_100ns"])
        check(before[0] <= first <= last <= after[0], "native clocks outside the reader lifetime")
        for batch in doc["rounds"]:
            w = batch["observation_window"]
            check(before[1] <= decimal(w["begin_tick_100ns"]) <= decimal(w["end_tick_100ns"]) <= after[1], "native ticks outside the reader lifetime")
        lower, upper = last, reopened[0]
        if receipt is not None:
            published = receipt["publication"]
            pub_start, pub_end = decimal(published["begin_100ns"]), decimal(published["end_100ns"])
            pub_lo, pub_hi = decimal(published["begin_tick_100ns"]), decimal(published["end_tick_100ns"])
            if pub_start and pub_end:
                check(before[0] <= pub_start <= pub_end <= after[0], "publication outside the reader lifetime")
                lower, upper = pub_start, pub_end
            if pub_lo and pub_hi:
                check(before[1] <= pub_lo <= pub_hi <= after[1], "publication ticks outside the reader lifetime")
        entry["capture_deadline"] = deadline_relation(lower, upper, cutoff)
        if successful_exit:
            status = "recorded" if summary["complete"] else "partial_source"
            if status == "recorded" and entry["capture_deadline"] != "within_deadline":
                status = "late_publication" if entry["capture_deadline"] == "after_deadline" else "publication_deadline_unresolved"
    entry["status"] = status
    return entry, doc, summary, reopened


def from_study(window, offset):
    return {key: str(offset + decimal(value)) for key, value in window.items()} if window else None


def registered_plan(record, plan_pin):
    raw, whole = original(record, PLAN_LIMIT)
    check(whole and sha(raw) == digest(plan_pin), "registered plan SHA-256 mismatch")
    return plan(DECODE(raw))


def evaluate(package, plan_pin):
    fields(package, "schema plan attempts", "latency study")
    check(package["schema"] == "kn.hunt_observation_study.v1", "unrecognized latency study")
    cfg = registered_plan(package["plan"], plan_pin)
    slots = package["attempts"]
    check(type(slots) is list and len(slots) == len(cfg["attempt_timeouts_ms"]), "missing registered attempts")
    return summarize(cfg, slots, plan_pin)


def check_origins(origins, doc, summary):
    if doc is None:
        return
    if doc["boot_id"]:
        check(origins.setdefault("boot_id", doc["boot_id"]) == doc["boot_id"], "different Windows boots in one study")
    births = origins.setdefault("births", {})
    for target, row in zip(doc["targets"], summary["targets"]):
        if row["origin_status"] == "matched":
            born = target["process_birth"]["creation_tick_100ns"]
            generation = (target["pid"], target["creation_filetime"])
            check(births.setdefault(generation, born) == born, "generation creation clock changed across attempts")


def summarize(cfg, slots, plan_pin, checkpoints=None, origins=None):
    deadlines = cfg["attempt_timeouts_ms"]
    totals = [dict(pid=pid, creation_filetime=ft, attempts=[], first_finding=None, first_reopened_capture=None,
                   first_timed_publication=None, unresolved_attempts=[]) for pid, ft in cfg["targets"]]
    if origins is None:
        origins = {}
    entries, previous = [], (0, 0)
    readers = set()
    complete = len(slots) == len(deadlines)
    study_start = clock_pair(slots[0]["before"])[0] if slots else None
    for i, (slot, timeout) in enumerate(zip(slots, deadlines), 1):
        entry, doc, result, previous = assess_attempt(slot, cfg, i, timeout, previous)
        if checkpoints is not None:
            entry.update(checkpoints[i - 1])
            entry["replayable_source_sha256"] = entry["retained_source_sha256"] if result else None
            witnessed = result and result["report_publication_witnessed"]
            entry["publication_receipt_sha256"] = slot["process"]["stdout"]["original_sha256"] if witnessed else None
        entries.append(entry)
        complete &= entry["status"] == "recorded"
        times = slot["process"]["process_times"]
        if times and not times["win32"]:
            reader = (times["pid"], times["created_100ns"])
            check(reader not in readers, "reader process reused across attempts")
            readers.add(reader)
        check_origins(origins, doc, result)
        for j, target in enumerate(totals):
            row = result["targets"][j] if result is not None else None
            outcome = row["state"] if row else entry["status"]
            target["attempts"].append(outcome)
            if row and row["first_finding"]:
                first = row["first_finding"]
                capture = row["finding_report_publication"]
                offset = decimal(doc["begin_100ns"]) - study_start
                if target["first_finding"] is None:
                    bounds = first["since_enrollment"]
                    deadline = clock_pair(slot["before"])[0] + timeout * 10000
                    enrolled = decimal(doc["begin_100ns"])
                    relation = deadline_relation(enrolled + decimal(bounds["lower_100ns"]), enrolled + decimal(bounds["upper_100ns"]), deadline) if bounds else None
                    target["first_finding"] = dict(attempt=i, source_sha256=entry["retained_source_sha256"], **first,
                        deadline_relation=relation, earlier_unresolved_attempts=target["unresolved_attempts"].copy(), since_study_start=from_study(bounds, offset))
                if target["first_reopened_capture"] is None:
                    target["first_reopened_capture"] = dict(attempt=i, source_sha256=entry["retained_source_sha256"],
                        since_study_start=dict(lower_100ns=str(decimal(doc["end_100ns"]) - study_start),
                                               upper_100ns=str(previous[0] - study_start)))
                if capture is not None and any(capture.values()) and target["first_timed_publication"] is None:
                    target["first_timed_publication"] = dict(attempt=i, source_sha256=entry["retained_source_sha256"],
                        **capture, deadline_relation=entry["capture_deadline"], since_study_start=from_study(capture["since_enrollment"], offset))
            if outcome not in ("finding_recorded", "no_finding_in_sampled_rounds"):
                target["unresolved_attempts"].append(i)
    for row in (checkpoints or [])[len(slots):]:
        entries.append(row)
        for target in totals:
            target["attempts"].append(row["checkpoint_state"])
            target["unresolved_attempts"].append(row["attempt"])
    for target in totals:
        target["state"] = ("finding_recorded" if target["first_finding"] else "incomplete_observation" if target["unresolved_attempts"]
                           else "no_finding_in_sampled_rounds")
    return dict(schema="kn.hunt_observation_study_replay.v1", plan_sha256=plan_pin, reader_sha256=cfg["reader_sha256"],
                planned_attempts=len(deadlines), attempts=entries, enrolled_targets=len(totals),
                targets_with_finding=sum(t["first_finding"] is not None for t in totals), targets=totals, complete=bool(complete))


def recover_native(directory, cfg, row, slot, pin, origins, readers):
    check("admission_sha256" in row, "attempt was not admitted at this checkpoint")
    source_path, descriptor = journal.native_paths(directory, row["attempt"])
    with journal.directory_reader(directory) as open_file:
        raw = journal.read_bytes(open_file, descriptor, 2 * RECEIPT_LIMIT, "native publication")
        record, receipt = journal.native_record(raw, pin, row["admission_sha256"], DECODE, RECEIPT_LIMIT)
        source = journal.read_bytes(open_file, source_path, SOURCE_LIMIT, "native source")
    start = row["reader_start"]
    reader_pid, creation = record["reader_pid"], record["reader_creation_filetime"]
    check(readers.get((reader_pid, creation), row["attempt"]) == row["attempt"], "native publisher belongs to a different attempt")
    confirmed = False
    if start is not None:
        check(start["pid"] == reader_pid and start["creation_filetime"] in (None, creation) and
              start["image_binding"]["status"] != "different_path", "native publisher differs from the observed start")
        confirmed = start["creation_filetime"] == creation and start["image_binding"]["status"] == "matched"
    source_pin = sha(source)
    doc, verified = registered_source(source, cfg)
    ack = DECODE(receipt)
    check(ack["schema"] == "kn.hunt_process_burden_capture.v1" and len(doc["rounds"]) == cfg["rounds"],
          "missing native capture receipt or registered rounds")
    summary = observations(doc, verified, source_pin, ack)
    check_origins(origins, doc, summary)
    lower, upper = clock_pair(row["admitted_at"]), None
    if slot is not None:
        proc = slot["process"]
        check(proc["state"] != "launch_error" and (slot["source"] is None or slot["source"]["original_sha256"] == source_pin),
              "native publication conflicts with the completed checkpoint")
        times = proc["process_times"]
        check(times["pid"] == reader_pid and (times["win32"] or times["created_100ns"] == creation),
              "native publisher differs from the completed reader")
        output, whole = original(proc["stdout"], RECEIPT_LIMIT)
        check(whole and receipt.startswith(output), "native publication conflicts with the reader's retained stdout")
        if proc["state"] == "exited" and proc["exit_code"] in (0, 1):
            check(output == receipt, "native publication differs from acknowledged stdout")
        confirmed |= not times["win32"] and proc["image_binding"]["status"] == "matched"
        lower, upper = clock_pair(slot["before"]), clock_pair(slot["after"])
    timing = ack["publication"]
    precise = [doc["begin_100ns"], doc["end_100ns"], timing["begin_100ns"], timing["end_100ns"]]
    ticks = [v for batch in doc["rounds"] for v in (batch["observation_window"]["begin_tick_100ns"], batch["observation_window"]["end_tick_100ns"])]
    ticks.extend((timing["begin_tick_100ns"], timing["end_tick_100ns"]))
    for i, values in enumerate((precise, ticks)):
        for n in map(decimal, values):
            check(not n or (lower[i] <= n and (upper is None or n <= upper[i])), "native evidence outside the admitted interval")
    result = dict(attempt=row["attempt"], admission_sha256=row["admission_sha256"], native_publication_sha256=pin,
                  reader_pid=reader_pid, reader_creation_filetime=creation, publisher_generation_confirmed=bool(confirmed),
                  publication_receipt_sha256=sha(receipt), observations=summary)
    return result, source, receipt


def recover(args):
    directory = local_path(args.journal)
    number = decimal(args.native_publication[0]) if args.native_publication is not None else None
    header, cfg, rows, slots, readers = journal.read_study(directory, args.head_sha256, DECODE,
        lambda record: registered_plan(record, args.plan_sha256), clock_pair, number)
    origins = {}
    report = summarize(cfg, slots, args.plan_sha256, rows, origins)
    report.update(schema="kn.hunt_observation_journal_replay.v1", capture_id=header["capture_id"],
                  journal_head_sha256=args.head_sha256, completed_attempts=len(slots))
    report["replayable_sources"] = sum(bool(row.get("replayable_source_sha256")) for row in report["attempts"])
    report["verified_publication_receipts"] = sum(bool(row.get("publication_receipt_sha256")) for row in report["attempts"])
    originals = sum(slot["source"] is not None for slot in slots)
    pairs = report["verified_publication_receipts"]
    report["checkpointed_pair_recovery"] = dict(numerator=pairs, denominator=originals, value=pairs / originals if originals else None)
    if number is not None:
        check(1 <= number <= len(rows), "unknown native publication attempt")
        native, native_source, native_receipt = recover_native(directory, cfg, rows[number - 1],
            slots[number - 1] if number <= len(slots) else None, digest(args.native_publication[1]), origins, readers)
        report["native_publication"] = native
    raw_package = None
    if len(slots) == len(rows):
        package = dict(schema="kn.hunt_observation_study.v1", plan=header["plan"], attempts=slots)
        raw_package = encoded(package)
        check(len(raw_package) <= PACKAGE_LIMIT, "reconstructed study exceeds package limit")
        report["reconstructed_package_sha256"] = sha(raw_package)
    extract = args.get_source if args.get_source is not None else args.get_publication
    requested = args.get_package or extract is not None
    check(requested == (args.destination is not None), "select an artifact and its new destination together")
    if not requested:
        return report, int(not report["complete"])
    if args.get_package:
        check(raw_package is not None, "package requires every registered outcome")
        artifact, raw = "package", raw_package
    elif number is not None and extract == number:
        artifact, raw = ("source", native_source) if args.get_source is not None else ("publication", native_receipt)
    else:
        check(1 <= extract <= len(slots), "attempt has no completed checkpoint")
        row, slot = report["attempts"][extract - 1], slots[extract - 1]
        if args.get_source is not None:
            check(slot["source"] is not None, "attempt has no retained source")
            artifact = "source"
            raw, whole = original(slot["source"], SOURCE_LIMIT)
        else:
            check(row["publication_receipt_sha256"] is not None, "attempt has no verified publication receipt")
            artifact = "publication"
            raw, whole = original(slot["process"]["stdout"], RECEIPT_LIMIT)
        check(whole, "original bytes were truncated")
    destination = local_path(args.destination)
    with ExitStack() as stack:
        if os.name == "nt":
            WindowsFiles().parents(stack, destination.parent, set())
        check(not destination.parent.resolve(strict=True).is_relative_to(directory.resolve(strict=True)), "extract outside the journal")
        pin = publish_new(destination, lambda out: out.write(raw))
    result = dict(schema="kn.hunt_observation_journal_extract.v1", journal_head_sha256=args.head_sha256, attempt=extract,
                  artifact=artifact, original_sha256=pin)
    if number is not None and extract == number:
        result["native_publication_sha256"] = native["native_publication_sha256"]
    return result, 0


def main():
    if not journal.safe_outputs(sys.argv[1:]):
        return 2
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    modes = parser.add_subparsers(dest="mode", required=True)
    reg = modes.add_parser("register", allow_abbrev=False)
    reg.add_argument("--reader-sha256", required=True)
    reg.add_argument("--target", nargs=2, action="append", required=True, metavar=("PID", "CREATION_FILETIME"))
    reg.add_argument("--rounds", required=True, type=int)
    reg.add_argument("--pause-ms", required=True, type=int)
    reg.add_argument("--attempt-timeout-ms", action="append", required=True, type=int)
    reg.add_argument("--output", required=True)
    live = modes.add_parser("capture", allow_abbrev=False)
    for name in ("plan", "plan-sha256", "exe", "output"):
        live.add_argument("--" + name, required=True)
    live.add_argument("--notify-attempt", action="store_true")
    live.add_argument("--journal", metavar="NEW_DIRECTORY", help="publish checkpoints and print their digests to stderr")
    live.add_argument("--native-witness-dir", metavar="DIRECTORY", help="have each publishing reader deposit its digest outside the journal")
    read = modes.add_parser("replay", allow_abbrev=False)
    for name in ("package", "sha256", "plan-sha256"):
        read.add_argument("--" + name, required=True)
    read.add_argument("--get-source", type=int, metavar="ATTEMPT")
    read.add_argument("--destination")
    restore = modes.add_parser("recover", allow_abbrev=False, help="replay a journal through a previously witnessed checkpoint")
    for name in ("journal", "head-sha256", "plan-sha256"):
        restore.add_argument("--" + name, required=True)
    restore.add_argument("--native-publication", nargs=2, metavar=("ATTEMPT", "SHA256"),
                         help="verify an independent native publication alongside the selected checkpoint")
    extract = restore.add_mutually_exclusive_group()
    extract.add_argument("--get-source", type=int, metavar="ATTEMPT")
    extract.add_argument("--get-publication", type=int, metavar="ATTEMPT")
    extract.add_argument("--get-package", action="store_true", help="reconstruct a v1 package when all registered attempts have outcomes")
    restore.add_argument("--destination")
    args = parser.parse_args()
    try:
        if args.mode == "register":
            value = plan(dict(schema="kn.hunt_observation_plan.v1", reader_sha256=args.reader_sha256,
                              targets=[[decimal(p), f] for p, f in args.target], rounds=args.rounds,
                              pause_ms=args.pause_ms, attempt_timeouts_ms=args.attempt_timeout_ms))
            pin = publish_new(local_path(args.output), lambda stream: stream.write(encoded(value)))
            result, status = dict(schema="kn.hunt_observation_registration.v1", plan_sha256=pin), 0
        elif args.mode == "capture":
            check(os.name == "nt", "live acquisition requires Windows")
            raw = archive.document_bytes(args.plan)
            check(len(raw) <= PLAN_LIMIT and sha(raw) == digest(args.plan_sha256), "registered plan SHA-256 mismatch")
            result, status = capture(args, plan(DECODE(raw)), raw, local_path(args.output))
        elif args.mode == "recover":
            result, status = recover(args)
        else:
            check((args.get_source is None) == (args.destination is None), "source number and destination belong together")
            with archive.regular_file(args.package) as stream:
                raw = stream.read(PACKAGE_LIMIT + 1)
                check(len(raw) <= PACKAGE_LIMIT and sha(raw) == digest(args.sha256), "invalid study size or SHA-256")
                package = DECODE(raw)
                result = evaluate(package, args.plan_sha256)
                result["package_sha256"] = args.sha256
                status = int(not result["complete"])
                if args.get_source is not None:
                    check(1 <= args.get_source <= len(package["attempts"]), "unknown attempt")
                    entry = package["attempts"][args.get_source - 1]["source"]
                    check(entry is not None, "attempt has no recorded source")
                    source, whole = original(entry, SOURCE_LIMIT)
                    check(whole, "source bytes were truncated")
                    pin = publish_new(local_path(args.destination), lambda out: out.write(source))
                    result, status = dict(schema="kn.hunt_observation_recovery.v1", attempt=args.get_source, source_sha256=pin), 0
        return write_result(encoded(result)) or status
    except archive.OutputCollision:
        return 2
    except (ValueError, KeyError, IndexError, TypeError, AttributeError, OSError, OverflowError, RecursionError) as e:
        if journal.safe_outputs(sys.argv[1:]):
            print("hunt latency study failed: " + str(e), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
