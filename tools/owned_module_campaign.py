"""Pre-register owned workload attempts and freeze their acquisition receipts."""
import argparse
from contextlib import closing, contextmanager
import json
from pathlib import Path
import re
import sqlite3
import sys
import uuid

from owned_module_benchmark import LIMITS, check, decimal, encoded, fields, identity, publish_new, safe_outputs, sha, uint
from owned_module_benchmark import entry_schedule, recovery_schedule, steady_schedule, validate_entry, validate_recovery, validate_steady
from owned_module_benchmark import burst_schedule, image_schedule, validate_burst, validate_image
from owned_module_benchmark import removal_schedule, validate_removal
from owned_module_benchmark import admission_schedule, pipeline_schedule, validate_admission, validate_pipeline


DATABASE = "attempts.kncampaign"
APPLICATION_ID = 0x4B4E4D43
MAX_SLOTS = 32
MAX_SNAPSHOT = 256 * 1024
IMAGES = ("collector.bin", "target.bin", "controller.py")
INPUT_LIMITS = {**{k: LIMITS[k] for k in IMAGES}, "campaign.py": LIMITS["controller.py"], "format.py": LIMITS["controller.py"]}
RECEIPT = "kn.owned_module_attempt_receipt.v1"
COUNTERS = ("user_100ns", "kernel_100ns", "read_bytes", "written_bytes", "other_bytes",
            "read_operations", "write_operations", "other_operations")
OUTCOMES = ("published", "input_unavailable", "input_mismatch", "startup_error", "worker_error", "protocol_error",
            "timed_out", "invalid_package", "interrupted", "supervisor_error")


def digest(value):
    check(type(value) is str and re.fullmatch(r"[0-9a-f]{64}", value), "invalid SHA-256")
    return value


def content_pin(value):
    raw = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)
    return sha((raw + "\n").encode("ascii"))


def startup_schedule(count):
    check(count % 4 == 0, "startup study requires complete four-slot blocks")
    block = [("serial", 25), ("batch", 100), ("batch", 25), ("serial", 100)]
    cycle = block + block[::-1]
    return [dict(startup=mode, cadence_ms=ms) for mode, ms in (cycle * ((count+7)//8))[:count]]


def recovery_block(count, rounds, cadence):
    check(1 <= uint(count, MAX_SLOTS) and count % 4 == 0, "recovery study requires complete four-slot blocks")
    cells = [(6, 16), (12, 8), (6, 8), (12, 16)]
    result = []
    for i in range(count):
        reverse = i % 8 >= 4
        burst, every = cells[3-i%4 if reverse else i%4]
        first = "changing" if (burst == 12) ^ (every == 8) ^ reverse else "fixed"
        result.append(recovery_schedule(rounds, cadence, burst, every, first))
    return result


def entry_block(count, rounds, cadence):
    check(1 <= uint(count, MAX_SLOTS) and count % 4 == 0, "entry study requires complete four-slot blocks")
    cells = [(6, "serial"), (12, "prepared"), (6, "prepared"), (12, "serial")]
    result = []
    for i in range(count):
        reverse = i % 8 >= 4
        index = 3-i%4 if reverse else i%4
        burst, first = cells[index]
        workload = "changing" if (index >= 2) ^ reverse else "fixed"
        result.append(entry_schedule(rounds, cadence, burst, first, workload))
    return result


def image_block(count, rounds, cadence):
    check(1 <= uint(count, MAX_SLOTS) and count % 4 == 0, "image study requires complete four-slot blocks")
    cells = [(4, "early"), (32, "late"), (4, "late"), (32, "early")]
    result = []
    for i in range(count):
        reverse = i % 8 >= 4
        index = 3-i%4 if reverse else i%4
        mib, position = cells[index]
        workload = "changing" if (index >= 2) ^ reverse else "fixed"
        result.append(image_schedule(rounds, cadence, mib, position, workload))
    return result


def burst_block(count, rounds, cadence):
    check(1 <= uint(count, MAX_SLOTS) and count % 8 == 0, "burst study requires complete eight-slot blocks")
    # Cross both sizes with both populations. Reverse pressure and job
    # order on the second visit to each cell, then swap the job pairing.
    cells = [(12, 4), (24, 32), (12, 32), (24, 4)]
    result = []
    for i in range(count):
        reverse = i % 8 >= 4
        index = 3-i%4 if reverse else i%4
        burst, mib = cells[index]
        mode = "with_image" if (index % 2 == 0) ^ reverse else "without_image"
        first = "changing" if (index >= 2) ^ reverse ^ (i % 16 >= 8) else "fixed"
        result.append(burst_schedule(rounds, cadence, burst, mib, mode, first))
    return result


def pipeline_block(count, rounds, cadence):
    # Keep the same block balance as the burst study. The two arms now
    # vary how the controller waits, under a continuous image sweep.
    cells = burst_block(count, rounds, cadence)
    return [pipeline_schedule(rounds, cadence, c["burst"], c["image_mib"],
                              "concurrent" if c["entry_order"][0] == "with_image" else "blocking",
                              c["first_workload"]) for c in cells]


def admission_block(count, rounds, cadence):
    cells = burst_block(count, rounds, cadence)
    return [admission_schedule(rounds, cadence, c["burst"], c["image_mib"],
                               "incremental" if c["entry_order"][0] == "with_image" else "whole",
                               c["first_workload"]) for c in cells]


def removal_block(count, rounds, cadence):
    cells = burst_block(count, rounds, cadence)
    return [removal_schedule(rounds, cadence, c["burst"], c["image_mib"],
                             "batch_exit" if c["entry_order"][0] == "with_image" else "serial_exit",
                             c["first_workload"]) for c in cells]


def condition(plan, slot):
    if "removal_schedule" in plan:
        return plan["removal_schedule"][slot-1]
    if "admission_schedule" in plan:
        return plan["admission_schedule"][slot-1]
    if "pipeline_schedule" in plan:
        return plan["pipeline_schedule"][slot-1]
    if "burst_schedule" in plan:
        return plan["burst_schedule"][slot-1]
    if "image_schedule" in plan:
        return plan["image_schedule"][slot-1]
    if "entry_schedule" in plan:
        return plan["entry_schedule"][slot-1]
    if "recovery_schedule" in plan:
        return plan["recovery_schedule"][slot-1]
    return plan["startup_schedule"][slot-1] if "startup_schedule" in plan else plan.get("steady_schedule")


def validate_plan(plan, pin):
    paired = type(plan) is dict and plan.get("schema") == "kn.owned_module_plan.v2"
    budget = type(plan) is dict and plan.get("schema") == "kn.owned_module_plan.v3"
    study = type(plan) is dict and plan.get("schema") == "kn.owned_module_plan.v4"
    steady = type(plan) is dict and plan.get("schema") == "kn.owned_module_plan.v5"
    recovery = type(plan) is dict and plan.get("schema") == "kn.owned_module_plan.v6"
    entry = type(plan) is dict and plan.get("schema") == "kn.owned_module_plan.v7"
    image = type(plan) is dict and plan.get("schema") == "kn.owned_module_plan.v8"
    burst = type(plan) is dict and plan.get("schema") == "kn.owned_module_plan.v9"
    admission = type(plan) is dict and plan.get("schema") == "kn.owned_module_plan.v11"
    removal = type(plan) is dict and plan.get("schema") == "kn.owned_module_plan.v12"
    pipeline = removal or admission or (type(plan) is dict and plan.get("schema") == "kn.owned_module_plan.v10")
    extra = " paired_costs max_gap_ms" if budget or study else " paired_costs" if paired else ""
    if study:
        extra += " startup_schedule"
    if steady:
        extra = " steady_schedule max_gap_ms"
    if recovery:
        extra = " recovery_schedule max_gap_ms"
    if entry:
        extra = " entry_schedule max_gap_ms"
    if image:
        extra = " image_schedule max_gap_ms"
    if burst:
        extra = " burst_schedule max_gap_ms"
    if removal:
        extra = " removal_schedule max_gap_ms"
    elif pipeline:
        extra = " admission_schedule max_gap_ms" if admission else " pipeline_schedule max_gap_ms"
    fields(plan, "schema campaign_id tickets timeout_ms inputs" + extra, "campaign plan")
    check(content_pin(plan) == digest(pin), "campaign plan pin mismatch")
    if steady or recovery or entry or image or burst or pipeline:
        if steady:
            validate_steady(plan["steady_schedule"])
        check(plan["max_gap_ms"] is None or uint(plan["max_gap_ms"]) > 0, "invalid steady observation limit")
    elif budget or study:
        check(type(plan["paired_costs"]) is bool and
              ((study and plan["max_gap_ms"] is None) or uint(plan["max_gap_ms"]) > 0), "invalid observation gap plan")
    elif paired:
        check(plan["paired_costs"] is True, "paired campaign requires paired costs")
    else:
        check(plan["schema"] == "kn.owned_module_plan.v1", "unknown campaign design")
    tickets = plan["tickets"]
    check(type(tickets) is list and 1 <= len(tickets) <= MAX_SLOTS, "invalid planned denominator")
    if image or burst or pipeline:
        if removal:
            kind, validate, block = "removal", validate_removal, removal_block
        elif admission:
            kind, validate, block = "admission", validate_admission, admission_block
        elif pipeline:
            kind, validate, block = "pipeline", validate_pipeline, pipeline_block
        elif burst:
            kind, validate, block = "burst", validate_burst, burst_block
        else:
            kind, validate, block = "image", validate_image, image_block
        settings = plan[kind+"_schedule"]
        check(type(settings) is list and len(settings) == len(tickets), "incomplete image assignment")
        validate(settings[0])
        expected = block(len(tickets), settings[0][kind+"_rounds"], settings[0]["cadence_ms"])
        check(content_pin(settings) == content_pin(expected), "image conditions differ from registered design")
    if recovery or entry:
        settings = plan["entry_schedule" if entry else "recovery_schedule"]
        check(type(settings) is list and len(settings) == len(tickets), "incomplete phase assignment")
        validate, block, width = ((validate_entry, entry_block, "entry_rounds") if entry else
                                  (validate_recovery, recovery_block, "phase_rounds"))
        validate(settings[0])
        expected = block(len(tickets), settings[0][width], settings[0]["cadence_ms"])
        check(content_pin(settings) == content_pin(expected), "phase conditions differ from registered design")
    if study:
        check(content_pin(plan["startup_schedule"]) == content_pin(startup_schedule(len(tickets))),
              "invalid startup schedule")
    ids = [plan["campaign_id"], *tickets]
    check(all(type(x) is str and re.fullmatch(r"[0-9a-f]{32}", x) for x in ids) and len(ids) == len(set(ids)),
          "invalid or repeated campaign identity")
    check(1 <= uint(plan["timeout_ms"], 3600000), "invalid acquisition deadline")
    fields(plan["inputs"], " ".join(INPUT_LIMITS), "pinned acquisition inputs")
    for value in plan["inputs"].values():
        digest(value)
    return plan


def input_hash(stream, name):
    data = stream.read(INPUT_LIMITS[name] + 1)
    check(0 < len(data) <= INPUT_LIMITS[name], "input outside acquisition size bounds")
    return sha(data)


def input_paths(exe):
    here = Path(__file__).resolve().parent
    return {"collector.bin": exe, "target.bin": Path(sys.executable), "controller.py": here / "test-user-module-workload.py",
            "campaign.py": here / "owned_module_campaign.py", "format.py": here / "owned_module_benchmark.py"}


def package_path(directory, ticket):
    check(type(ticket) is str and re.fullmatch("[0-9a-f]{32}", ticket), "invalid package ticket")
    return directory / (ticket + ".knbench")


@contextmanager
def database(directory, mode):
    uri = (directory / DATABASE).resolve().as_uri() + "?mode=" + mode
    with closing(sqlite3.connect(uri, uri=True, timeout=10)) as db:
        db.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, MAX_SNAPSHOT)
        db.execute("PRAGMA trusted_schema=OFF")
        if mode != "ro":
            db.execute("PRAGMA synchronous=FULL")
        with db:
            yield db


def create(directory, exe, count, timeout, paired_costs=False, *, max_gap_ms=None, startup_study=False,
           steady_rounds=None, cadence_ms=None, recovery_rounds=None, entry_rounds=None, image_rounds=None, burst_rounds=None,
           pipeline_rounds=None, admission_rounds=None, removal_rounds=None):
    timed = sum(value is not None for value in (steady_rounds, recovery_rounds, entry_rounds, image_rounds,
                                                burst_rounds, pipeline_rounds, admission_rounds, removal_rounds))
    check(timed or cadence_ms is None, "cadence requires a timed workload")
    check(timed <= 1, "register one timed workload")
    removal = None
    if removal_rounds is not None:
        check(not paired_costs and not startup_study, "use removal rounds as a separate campaign")
        removal = removal_block(count, removal_rounds, 100 if cadence_ms is None else cadence_ms)
    admission = None
    if admission_rounds is not None:
        check(not paired_costs and not startup_study, "use admission rounds as a separate campaign")
        admission = admission_block(count, admission_rounds, 100 if cadence_ms is None else cadence_ms)
    pipeline = None
    if pipeline_rounds is not None:
        check(not paired_costs and not startup_study, "use pipeline rounds as a separate campaign")
        pipeline = pipeline_block(count, pipeline_rounds, 100 if cadence_ms is None else cadence_ms)
    burst = None
    if burst_rounds is not None:
        check(not paired_costs and not startup_study, "use burst rounds as a separate campaign")
        burst = burst_block(count, burst_rounds, 100 if cadence_ms is None else cadence_ms)
    image = None
    if image_rounds is not None:
        check(not paired_costs and not startup_study, "use image rounds as a separate campaign")
        image = image_block(count, image_rounds, 100 if cadence_ms is None else cadence_ms)
    entry = None
    if entry_rounds is not None:
        check(not paired_costs and not startup_study, "use entry rounds as a separate campaign")
        entry = entry_block(count, entry_rounds, 100 if cadence_ms is None else cadence_ms)
    recovery = None
    if recovery_rounds is not None:
        check(steady_rounds is None and not paired_costs and not startup_study, "use recovery rounds as a separate campaign")
        recovery = recovery_block(count, recovery_rounds, 100 if cadence_ms is None else cadence_ms)
    steady = None
    if steady_rounds is not None:
        check(not paired_costs and not startup_study, "steady workloads use one unpaired fixed and changing run")
        steady = steady_schedule(steady_rounds, 100 if cadence_ms is None else cadence_ms)
    if timeout is None:
        timeout = 180000
        if pipeline or admission or removal:
            s = (pipeline or admission or removal)[0]
            rounds = validate_removal(s) if removal else validate_admission(s) if admission else validate_pipeline(s)
            timeout += (2 * (rounds-1) + s["max_preparation_censuses"]) * s["cadence_ms"]
        if burst:
            timeout += 2 * (validate_burst(burst[0])-1) * burst[0]["cadence_ms"]
        if image:
            timeout += 2 * (validate_image(image[0])-1) * image[0]["cadence_ms"]
        if entry:
            timeout += 2 * (validate_entry(entry[0])-1) * entry[0]["cadence_ms"]
        if recovery:
            timeout += 2 * (validate_recovery(recovery[0])-1) * recovery[0]["cadence_ms"]
        if steady:
            timeout += 2 * (validate_steady(steady)-1) * steady["cadence_ms"]
    check(1 <= uint(count, MAX_SLOTS) and 1 <= uint(timeout, 3600000), "invalid campaign size or deadline")
    inputs = {}
    for name, path in input_paths(exe).items():
        with path.open("rb") as stream:
            inputs[name] = input_hash(stream, name)
    plan = dict(schema="kn.owned_module_plan.v1", campaign_id=uuid.uuid4().hex, timeout_ms=timeout,
                inputs=inputs, tickets=[uuid.uuid4().hex for _ in range(count)])
    if paired_costs:
        plan.update(schema="kn.owned_module_plan.v2", paired_costs=True)
    if removal:
        plan.update(schema="kn.owned_module_plan.v12", removal_schedule=removal, max_gap_ms=max_gap_ms)
    elif admission:
        plan.update(schema="kn.owned_module_plan.v11", admission_schedule=admission, max_gap_ms=max_gap_ms)
    elif pipeline:
        plan.update(schema="kn.owned_module_plan.v10", pipeline_schedule=pipeline, max_gap_ms=max_gap_ms)
    elif burst:
        plan.update(schema="kn.owned_module_plan.v9", burst_schedule=burst, max_gap_ms=max_gap_ms)
    elif image:
        plan.update(schema="kn.owned_module_plan.v8", image_schedule=image, max_gap_ms=max_gap_ms)
    elif entry:
        plan.update(schema="kn.owned_module_plan.v7", entry_schedule=entry, max_gap_ms=max_gap_ms)
    elif recovery:
        plan.update(schema="kn.owned_module_plan.v6", recovery_schedule=recovery, max_gap_ms=max_gap_ms)
    elif steady:
        plan.update(schema="kn.owned_module_plan.v5", steady_schedule=steady, max_gap_ms=max_gap_ms)
    elif startup_study:
        plan.update(schema="kn.owned_module_plan.v4", paired_costs=paired_costs, max_gap_ms=max_gap_ms,
                    startup_schedule=startup_schedule(count))
    elif max_gap_ms is not None:
        plan.update(schema="kn.owned_module_plan.v3", paired_costs=paired_costs, max_gap_ms=max_gap_ms)
    pin = content_pin(plan)
    validate_plan(plan, pin)
    directory.mkdir()
    (directory / DATABASE).touch(exist_ok=False)
    with database(directory, "rw") as db:
        db.execute("BEGIN IMMEDIATE")
        db.execute(f"PRAGMA application_id={APPLICATION_ID}")
        db.execute("CREATE TABLE plan (id INTEGER PRIMARY KEY CHECK(id=1), value BLOB NOT NULL)")
        db.execute("CREATE TABLE slots (slot INTEGER PRIMARY KEY, admitted BLOB, bound BLOB, ended BLOB, loss BLOB)")
        db.execute("INSERT INTO plan VALUES (1, ?)", (encoded(plan),))
        db.executemany("INSERT INTO slots(slot) VALUES (?)", [(i,) for i in range(1, count + 1)])
    return pin


def read_plan(db, pin):
    check(db.execute("PRAGMA application_id").fetchone()[0] == APPLICATION_ID, "unknown campaign database")
    row = db.execute("SELECT value FROM plan WHERE id=1").fetchone()
    check(row is not None and type(row[0]) is bytes, "missing registered plan")
    plan = json.loads(row[0])
    check(encoded(plan) == row[0], "noncanonical registered plan")
    return validate_plan(plan, pin)


def admit(directory, pin, slot, admission):
    with database(directory, "rw") as db:
        db.execute("BEGIN IMMEDIATE")
        plan = read_plan(db, pin)
        check(1 <= uint(slot, len(plan["tickets"])), "slot outside registered plan")
        claim = dict(schema=RECEIPT, **admission, slot=slot, ticket=plan["tickets"][slot - 1], plan_sha256=pin)
        inspect_attempt(dict(slot=slot, ticket=claim["ticket"], admitted=claim, bound=None, ended=None, loss=None),
                        plan["timeout_ms"], pin)
        changed = db.execute("UPDATE slots SET admitted=? WHERE slot=? AND admitted IS NULL AND bound IS NULL AND ended IS NULL AND loss IS NULL",
                             (encoded(claim), slot))
        check(changed.rowcount == 1, "slot already admitted or missing")
    return plan, claim


def record(directory, pin, slot, admission, phase, event, bound=None):
    with database(directory, "rw") as db:
        db.execute("BEGIN IMMEDIATE")
        plan = read_plan(db, pin)
        if phase == "bound":
            column = "bound"
        else:
            check(phase in ("ended", "loss"), "unknown campaign transition")
            column = phase
        check(phase != "bound" or bound is None, "duplicate job assignment")
        receipt = dict(schema=RECEIPT, **event, previous_sha256=content_pin(bound if bound is not None else admission))
        check(1 <= uint(slot, len(plan["tickets"])), "slot outside registered plan")
        row = dict(slot=slot, ticket=plan["tickets"][slot - 1], admitted=admission, bound=bound, ended=None, loss=None)
        row[column] = receipt
        inspect_attempt(row, plan["timeout_ms"], pin)
        query = f"UPDATE slots SET {column}=? WHERE slot=? AND admitted=? AND bound IS ? AND ended IS NULL AND loss IS NULL"
        changed = db.execute(query, (encoded(receipt), slot, encoded(admission), None if bound is None else encoded(bound)))
        if phase == "loss" and changed.rowcount == 0:
            return None  # The supervisor or another observer already recorded a terminal result.
        check(changed.rowcount == 1, "campaign transition conflict")
        return receipt


def check_worker_failure(failure, ticket):
    located = type(failure) is dict and failure.get("schema") == "kn.owned_module_worker_failure.v2"
    fields(failure, "schema ticket phase domain code" + (" workload_controller_line" if located else ""), "worker failure")
    if located:
        check(uint(failure["workload_controller_line"], INPUT_LIMITS["controller.py"]) > 0, "invalid failure location")
    check((located or failure["schema"] == "kn.owned_module_worker_failure.v1") and failure["ticket"] == ticket and
          failure["phase"] in ("inputs", "fixed", "changing", "interruption", "publication"), "wrong worker failure boundary")
    domain = failure["domain"]
    check(domain in ("win32", "errno", "os", "assertion", "timeout", "invalid_data", "runtime"), "unknown worker error domain")
    if domain in ("win32", "errno"):
        uint(failure["code"], 0xffffffff)
    else:
        check(failure["code"] is None, "invented worker error code")


def inspect_attempt(row, timeout, pin):
    fields(row, "slot ticket admitted bound ended loss", "attempt")
    admitted, bound, end = row["admitted"], row["bound"], row["ended"]
    if admitted is None:
        check(bound is None and end is None and row["loss"] is None, "evidence without admission")
        return "unadmitted"
    fields(admitted, "schema supervisor tick_ms slot ticket plan_sha256", "admission")
    check(admitted["schema"] == RECEIPT and uint(admitted["slot"]) == row["slot"] and
          admitted["ticket"] == row["ticket"] and admitted["plan_sha256"] == pin,
          "admission belongs to a different campaign or slot")
    supervisor = identity(admitted["supervisor"])
    last = uint(admitted["tick_ms"])
    if bound is not None:
        fields(bound, "schema worker tick_ms previous_sha256", "job assignment")
        check(bound["schema"] == RECEIPT and bound["previous_sha256"] == content_pin(admitted), "job assignment refers to another admission")
        check(identity(bound["worker"])[0] != supervisor[0] and uint(bound["tick_ms"]) >= last, "invalid job assignment")
        last = bound["tick_ms"]
    loss = row["loss"]
    if loss is not None:
        check(bound is not None and end is None, "conflicting owner-loss receipt")
        fields(loss, "schema observer before_ms after_ms supervisor worker previous_sha256", "owner-loss observation")
        check(loss["schema"] == RECEIPT and loss["previous_sha256"] == content_pin(bound) and last <= uint(loss["before_ms"]) <= uint(loss["after_ms"]),
              "owner-loss witness binding or clock mismatch")
        observer = identity(loss["observer"])
        for name, expected in (("supervisor", admitted["supervisor"]), ("worker", bound["worker"])):
            peer = loss[name]
            fields(peer, "key before after exit_code", "pinned peer")
            check(identity(peer["key"]) == identity(expected) and observer[0] != expected[0] and
                  uint(peer["before"]) == 258 and uint(peer["after"]) == 0, "owner-loss witness did not observe the pinned transition")
            uint(peer["exit_code"], 0xffffffff)
        return "owner_lost"
    if end is None:
        return "unresolved"
    fields(end, "schema outcome tick_ms worker_exit worker_failure package_sha256 error_code job accounting_error forced_cleanup previous_sha256", "terminal receipt")
    check(end["schema"] == RECEIPT and end["previous_sha256"] == content_pin(bound if bound is not None else admitted),
          "terminal receipt refers to another attempt")
    check(type(end["forced_cleanup"]) is bool and (bound is not None or not end["forced_cleanup"]), "invalid job cleanup disposition")
    check(uint(end["tick_ms"]) >= last and end["outcome"] in OUTCOMES, "invalid terminal boundary")
    for field in ("worker_exit", "error_code", "accounting_error"):
        if end[field] is not None:
            uint(end[field], 0xffffffff)
    outcome, job = end["outcome"], end["job"]
    if end["worker_failure"] is not None:
        check(bound is not None and outcome == "worker_error" and end["worker_exit"] == 3, "worker diagnostic conflicts with its exit")
        check_worker_failure(end["worker_failure"], row["ticket"])
    if bound is None:
        check(outcome in ("input_unavailable", "input_mismatch", "startup_error", "interrupted", "supervisor_error")
              and job is None and end["accounting_error"] is None and end["worker_exit"] is None, "invalid pre-dispatch outcome")
    else:
        check(outcome not in ("input_unavailable", "input_mismatch", "startup_error"), "startup result after job assignment")
        check((job is None) == (end["accounting_error"] is not None), "missing job accounting disposition")
    if job is not None:
        fields(job, "total active peak_job_bytes peak_error " + " ".join(COUNTERS), "job accounting")
        check(0 < uint(job["total"], 0xffffffff), "empty assigned job count")
        uint(job["active"], job["total"])
        for k in COUNTERS:
            decimal(job[k])
        check((job["peak_job_bytes"] is None) == (job["peak_error"] is not None), "missing peak memory disposition")
        if job["peak_error"] is None:
            decimal(job["peak_job_bytes"])
        else:
            uint(job["peak_error"], 0xffffffff)
    if outcome == "published":
        check(bound is not None and end["worker_exit"] in (0, 1), "invalid package publication")
        digest(end["package_sha256"])
    else:
        check(end["package_sha256"] is None, "unacknowledged package cannot be credited")
    if outcome == "timed_out":
        check(end["tick_ms"] - last >= timeout, "timeout precedes registered deadline")
    return outcome


def passed(end):
    return (end is not None and end["outcome"] == "published" and end["worker_exit"] == 0 and
            end["error_code"] is None and end["job"] is not None and end["job"]["active"] == 0 and not end["forced_cleanup"])


def validate_snapshot(snapshot, pin):
    fields(snapshot, "schema plan plan_sha256 attempts", "campaign snapshot")
    check(snapshot["schema"] == "kn.owned_module_campaign.v1" and snapshot["plan_sha256"] == pin, "wrong campaign snapshot")
    plan = validate_plan(snapshot["plan"], pin)
    rows = snapshot["attempts"]
    check(type(rows) is list and len(rows) == len(plan["tickets"]), "snapshot lost planned attempts")
    workers = set()
    validated = []
    for slot, (ticket, row) in enumerate(zip(plan["tickets"], rows), 1):
        check(type(row) is dict and uint(row.get("slot")) == slot and row.get("ticket") == ticket, "attempt slot or ticket mismatch")
        validated.append((row, inspect_attempt(row, plan["timeout_ms"], pin)))
        if row["bound"] is not None:
            key = identity(row["bound"]["worker"])
            check(key not in workers, "worker generation reused between attempts")
            workers.add(key)
    return plan, validated


def snapshot_transaction(directory, pin, mode):
    with database(directory, mode) as db:
        db.execute("BEGIN")
        plan = read_plan(db, pin)
        records = db.execute("SELECT slot,admitted,bound,ended,loss FROM slots ORDER BY slot LIMIT ?", (MAX_SLOTS + 1,)).fetchall()
        check(len(records) == len(plan["tickets"]), "registry lost planned attempts")
        rows = []
        for ticket, (slot, *events) in zip(plan["tickets"], records):
            row = dict(slot=slot, ticket=ticket)
            for name, raw in zip(("admitted", "bound", "ended", "loss"), events):
                row[name] = None if raw is None else json.loads(raw)
                check(raw is None or encoded(row[name]) == raw, "noncanonical attempt receipt")
            rows.append(row)
    snapshot = dict(schema="kn.owned_module_campaign.v1", plan=plan, plan_sha256=pin, attempts=rows)
    validate_snapshot(snapshot, pin)
    return snapshot


def current_snapshot(directory, pin):
    try:
        return snapshot_transaction(directory, pin, "ro")
    except sqlite3.OperationalError as exc:
        if getattr(exc, "sqlite_errorcode", 0) & 0xff != sqlite3.SQLITE_READONLY:
            raise
        # SQLite needs write access to roll back a hot journal left by a dead writer.
        return snapshot_transaction(directory, pin, "rw")


def freeze(directory, pin, output):
    check(output.parent.resolve() == directory.resolve() and output.suffix.lower() == ".knruns",
          "place a new .knruns snapshot beside its packages")
    data = encoded(current_snapshot(directory, pin))
    check(len(data) <= MAX_SNAPSHOT, "campaign snapshot exceeds size bound")
    return publish_new(output, lambda out: out.write(data))


def main():
    if not safe_outputs(sys.argv[1:], directories=("--directory",)):
        return 2
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="op", required=True)
    init = sub.add_parser("create")
    init.add_argument("--directory", required=True, type=Path)
    init.add_argument("--core-exe", required=True, type=Path)
    init.add_argument("--attempts", required=True, type=int)
    init.add_argument("--paired-costs", action="store_true", help="require a paired fixed-job measurement in each package")
    init.add_argument("--startup-study", action="store_true", help="register serial/batch starts at 25/100 ms in four-slot blocks")
    init.add_argument("--steady-rounds", type=int, help="register 32..640 post-warmup censuses in multiples of 16")
    init.add_argument("--recovery-rounds", type=int, help="register 32..208 censuses per phase in four-slot blocks")
    init.add_argument("--entry-rounds", type=int, help="compare serial and prepared arrivals over 16..112 censuses per phase")
    init.add_argument("--image-rounds", type=int, help="compare 4/32 MiB sweeps over 16..64 censuses per phase")
    init.add_argument("--burst-rounds", type=int, help="cross 12/24 arrivals with 4/32 MiB sweeps in eight-slot blocks, 16..64 censuses per phase")
    init.add_argument("--pipeline-rounds", type=int,
                      help="compare concurrent censuses and blocking preparation in eight-slot blocks, 16/32/48 per phase")
    init.add_argument("--admission-rounds", type=int,
                      help="compare whole and four-child admissions in eight-slot blocks, 16/32/48 censuses per phase")
    init.add_argument("--removal-rounds", type=int,
                      help="compare serial and batched exit requests in eight-slot blocks, 16/32/48 censuses per phase")
    init.add_argument("--cadence-ms", type=int, help="minimum spacing (25..125 with image studies, 25..1000 otherwise, default 100)")
    init.add_argument("--timeout-ms", type=int, help="worker deadline (default 180000 plus registered steady pacing)")
    init.add_argument("--max-gap-ms", type=int, help="Register a maximum unobserved interval per generation before acquisition")
    snapshot = sub.add_parser("snapshot")
    snapshot.add_argument("--directory", required=True, type=Path)
    snapshot.add_argument("--plan-sha256", required=True)
    snapshot.add_argument("--out", required=True, type=Path)
    args = parser.parse_args()
    try:
        if args.op == "create":
            if (args.max_gap_ms is not None or args.startup_study or args.steady_rounds is not None or
                    args.recovery_rounds is not None or args.entry_rounds is not None or
                    args.image_rounds is not None or args.burst_rounds is not None or args.pipeline_rounds is not None or
                    args.admission_rounds is not None or args.removal_rounds is not None):
                flags = [arg.partition("=")[0] for arg in sys.argv[2:] if arg.startswith("--")]
                allowed = {"--directory", "--core-exe", "--attempts", "--paired-costs", "--timeout-ms",
                           "--max-gap-ms", "--startup-study", "--steady-rounds", "--cadence-ms", "--recovery-rounds",
                           "--entry-rounds", "--image-rounds", "--burst-rounds", "--pipeline-rounds", "--admission-rounds",
                           "--removal-rounds"}
                check(len(flags) == len(set(flags)) and set(flags) <= allowed,
                      "use each full plan option once")
            result = {"plan_sha256": create(args.directory, args.core_exe, args.attempts, args.timeout_ms,
                                             args.paired_costs, max_gap_ms=args.max_gap_ms, startup_study=args.startup_study,
                                             steady_rounds=args.steady_rounds, cadence_ms=args.cadence_ms,
                                             recovery_rounds=args.recovery_rounds, entry_rounds=args.entry_rounds,
                                             image_rounds=args.image_rounds, burst_rounds=args.burst_rounds,
                                             pipeline_rounds=args.pipeline_rounds, admission_rounds=args.admission_rounds,
                                             removal_rounds=args.removal_rounds)}
        else:
            result = {"snapshot_sha256": freeze(args.directory, args.plan_sha256, args.out)}
    except (OSError, ValueError, TypeError, sqlite3.Error, RecursionError) as exc:
        print(f"campaign {args.op} failed: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(result))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
