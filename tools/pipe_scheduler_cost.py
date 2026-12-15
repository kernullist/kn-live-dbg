"""Replay paired Windows pipe measurements in acquisition order, including missing attempts."""
from collections import defaultdict

from claim_costs import snapshot
from mutex_wait_evidence import tick, token
from owned_module_benchmark import COST_COUNTERS, check, decimal, encoded, fields, identity, sha, uint
from saved_etl_comparison import digest

PREFIX = "kn.pipe_cost"
ARMS = ("baseline", "candidate")
COUNTS = (2, 4, 6, 8)
METRICS = ("capture_ticks", "issuer_ticks", "outside_issuer_ticks", "reads_ticks",
           "cancel_0_ticks", "cancel_1_ticks", "write_0_ticks", "write_1_ticks",
           "cpu_100ns", *COST_COUNTERS, "peak_job_bytes", "etl_bytes")


def schedule(plan):
    fields(plan, "schema trace_pipe_study_id pairs control environment trace_control_hz "
           "sources_sha256 python_sha256 reader_sha256", "pipe plan")
    check(plan["schema"] == PREFIX + "_plan.v1", "invalid pipe plan")
    yield from paired_order(plan, plan["trace_pipe_study_id"])


def paired_order(plan, study_id):
    """Validate the common Windows recording environment before choosing the first arm."""
    check(uint(plan["pairs"]) in COUNTS and type(plan["control"]) is bool
          and uint(plan["trace_control_hz"], (1 << 63)-1), "invalid pair count, mode or clock")
    env = plan["environment"]
    fields(env, "boot_sha256 windows_build python_version pointer_bits", "recording environment")
    digest(env["boot_sha256"])
    version = env["python_version"]
    check(uint(env["windows_build"]) and uint(env["pointer_bits"]) == 64
          and type(version) is list and len(version) == 3 and all(uint(v, 65535) >= 0 for v in version)
          and version >= [3, 11, 0], "invalid recording environment")
    digest(plan["python_sha256"])
    digest(plan["sources_sha256"])
    if plan["control"]:
        check(plan["reader_sha256"] is None, "control needs no reader")
    else:
        digest(plan["reader_sha256"])
    initial = int(token(study_id), 16) % 2
    for pair in range(plan["pairs"]):
        for position in (0, 1):
            arm = ARMS[(initial + pair + position) % 2]
            yield pair, arm, arm == "candidate" and not plan["control"]


def resource_cost(job, *, workers=1):
    before, after = job["before"], job["after"]
    a, b = snapshot(before), snapshot(after)
    peak = job["peak_job_bytes"]
    if uint(job["peak_win32"], 0xffffffff):
        check(peak is None, "unexpected failed peak")
    else:
        decimal(peak)
    if a is None or b is None:
        return None, "accounting_unavailable"
    check(all(b[key] >= a[key] for key in COST_COUNTERS), "job counter regression")
    # The controller, its known children and at most one console host per child.
    if (before["total"] != 1 or after["active"] != 1 or not 1 + workers <= after["total"] <= 1 + 2*workers):
        return None, "unexpected_job_population"
    if peak is None or not decimal(peak):
        return None, "peak_unavailable"
    values = {k: b[k] - a[k] for k in COST_COUNTERS}
    values.update(cpu_100ns=values["user_100ns"] + values["kernel_100ns"], peak_job_bytes=decimal(peak))
    return values, None


def elapsed(launch, start, stop):
    first, last = tick(launch["before_qpc"]), tick(launch["retired_by_qpc"])
    check(start <= first < last <= stop, "issuer outside the measured interval")
    values = dict(capture_ticks=stop-start, issuer_ticks=last-first,
                  outside_issuer_ticks=(first-start)+(stop-last), reads_ticks=0)
    for slot, record in enumerate(launch["trace_pipe_rounds"]):
        a, b = record["trace_pipe_cancel_qpc"]
        done = record["trace_pipe_done_qpc"]
        values["reads_ticks"] += done - record["trace_send_qpc"][0]
        values[f"cancel_{slot}_ticks"] = b - a
        values[f"write_{slot}_ticks"] = done - record["trace_pipe_write_qpc"][0]
    check(0 < values["reads_ticks"] <= last-first, "invalid combined READ span")
    return values


def summary(rows, metrics=METRICS):
    usable = [row["delta"] for row in rows if row["delta"] is not None]
    medians = None
    if usable:
        medians = {}
        for key in metrics:
            values = sorted(int(item[key]) for item in usable)
            n = len(values)
            medians[key] = dict(median_twice=str(values[(n-1)//2] + values[n//2]),
                                lower=sum(v < 0 for v in values), equal=values.count(0),
                                higher=sum(v > 0 for v in values))
    return dict(planned=len(rows), compared=len(usable), candidate_minus_baseline=medians)


def evaluate(plan, entries, source):
    """source(index, record) reopens the control and any clock evidence using their original pins."""
    order = list(schedule(plan))
    check(type(entries) is list and len(entries) == len(order), "missing planned attempts")
    plan_pin = sha(encoded(plan))
    hz = plan["trace_control_hz"]
    rows = []
    identities = defaultdict(list)
    last = 0
    ended = False
    for index, ((pair, arm, traced), attempt) in enumerate(zip(order, entries, strict=True)):
        if index % 2 == 0:
            rows.append(dict(pair=pair, first=arm, attempts={}, delta=None))
        slot = dict(index=index, traced=traced, gaps=[], metrics=None, trace_pipe_sha256=None, scheduler=None)
        rows[pair]["attempts"][arm] = slot
        gaps = slot["gaps"]
        if attempt is None:
            ended = True
            gaps.append("not_run")
            continue
        check(not ended, "attempt after interrupted series")
        fields(attempt, "begin_qpc end_qpc controller result", "pipe attempt")
        before, last_tick = tick(attempt["begin_qpc"]), tick(attempt["end_qpc"])
        check(last <= before < last_tick, "overlapping or reordered attempts")
        last = last_tick
        record = attempt["result"]
        if record is None:
            ended = True
            gaps.append("acquisition_failed")
            continue
        fields(record, "index traced trace_pipe_plan_sha256 trace_pipe_cost_qpc trace_pipe_job "
               "trace_pipe_sha256 trace_pipe_clock_sha256 etl_sha256", "pipe acquisition")
        check(uint(record["index"]) == index and record["traced"] is traced
              and record["trace_pipe_plan_sha256"] == plan_pin, "different plan or slot")
        job = record["trace_pipe_job"]
        fields(job, "controller begin_ns end_ns before after peak_win32 peak_job_bytes", "pipe job")
        controller = identity(job["controller"])
        check(controller == identity(attempt["controller"]), "unconfirmed controller generation")
        span = record["trace_pipe_cost_qpc"]
        check(type(span) is list and len(span) == 2, "invalid recording bracket")
        start, stop = map(tick, span)
        begin_ns, end_ns = decimal(job["begin_ns"]), decimal(job["end_ns"])
        check(before <= start < stop <= last_tick and 0 < begin_ns < end_ns
              and (stop-start)*10**9 <= (end_ns-begin_ns+1)*hz <= (last_tick-before)*10**9 + 2*hz,
              "unconfirmed accounting window")
        resources, gap = resource_cost(job)
        if gap:
            gaps.append(gap)
        pin = slot["trace_pipe_sha256"] = digest(record["trace_pipe_sha256"])
        if traced:
            digest(record["trace_pipe_clock_sha256"])
            digest(record["etl_sha256"])
        else:
            check(record["trace_pipe_clock_sha256"] is None and record["etl_sha256"] is None,
                  "unexpected trace for baseline")
        control, session, scheduler, size = source(index, record)
        launch = control["launch"]
        check(control["report"]["trace_pipe_sha256"] == pin and launch["trace_control_hz"] == hz,
              "different control or clock")
        check(controller[0] != launch["trace_pipe_client"], "controller aliases issuer")
        identities["process", controller].append(slot)
        identities["process", (launch["trace_pipe_client"], launch["trace_launch_created"])].append(slot)
        identities["command", launch["command_utf16le_sha256"]].append(slot)
        identities["control", pin].append(slot)
        if control["report"]["status"] != "evaluated":
            gaps.append("read_outcome_unconfirmed")
        if traced:
            marks = session["trace_pipe_marks"]
            check(session["trace_pipe_writer_pid"] == controller[0]
                  and start <= tick(marks[0]["before_qpc"]) and tick(marks[-1]["after_qpc"]) <= stop
                  and uint(size) > 0, "unconfirmed marker writer or window")
            identities["etl", record["etl_sha256"]].append(slot)
            identities["owner", session["owner_sha256"]].append(slot)
            slot["scheduler"] = scheduler
            if not scheduler["trace_pipe_clock_matched"]:
                gaps.append("clock_unconfirmed")
        durations = elapsed(launch, start, stop)
        if not gaps:
            slot["metrics"] = {k: str(v) for k, v in dict(**durations, **resources, etl_bytes=size).items()}

    # Reject every use of repeated evidence, even the first one encountered.
    for (kind, _), slots in identities.items():
        if len(slots) > 1:
            for slot in slots:
                slot["gaps"].append("repeated_" + kind)
                slot["metrics"] = None
    for row in rows:
        a, b = (row["attempts"][key] for key in ARMS)
        if a["metrics"] and b["metrics"]:
            if (entries[a["index"]]["result"]["trace_pipe_job"]["after"]["total"] !=
                    entries[b["index"]]["result"]["trace_pipe_job"]["after"]["total"]):
                row["gap"] = "different_job_population"
            else:
                row["delta"] = {k: str(int(b["metrics"][k])-int(a["metrics"][k])) for k in METRICS}
    complete = all(row["delta"] is not None for row in rows)
    return dict(schema=PREFIX + "_report.v1", status="evaluated" if complete else "partial",
                plan=plan, trace_pipe_cost_pairs=rows, overall=summary(rows),
                by_first={arm: summary([r for r in rows if r["first"] == arm]) for arm in ARMS})
