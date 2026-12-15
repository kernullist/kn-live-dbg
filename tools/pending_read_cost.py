"""One predeclared, ordered series of independent two-batch READ fixture runs."""
from collections import defaultdict
from contextlib import contextmanager
import os
from pathlib import Path
import platform
import sys
import uuid

from claim_cost_capture import environment, measure
from etl_reader_process import WindowsFiles, file_hash, own_reader_lifetime
from mutex_wait_capture import Windows
from mutex_wait_evidence import decode, tick
from owned_module_benchmark import COST_COUNTERS, check, decimal, encoded, fields, identity, publish_new, sha, uint
import pending_read_final as final
import pipe_scheduler_clock as clock
from pipe_scheduler_cost import ARMS, COUNTS, paired_order, resource_cost, summary
from saved_etl_comparison import digest, local_path

HERE = Path(__file__).resolve().parent
FIXTURE = HERE.parent / "x64/Release/KnLiveDbgMiniFilterFixture.sys"
PREFIX = "kn.pending_read_cost"
PLAN = "plan.knioschedule"
SLOT = "cost.knioschedule"
METRICS = ("capture_ticks", "issuer_ticks", "outside_issuer_ticks", "cancel_batch_ticks", "drain_batch_ticks",
           "cpu_100ns", *COST_COUNTERS, "peak_job_bytes", "etl_bytes", "trace_messages", "status_queries")
SOURCES = (
    "pending_read_cost", "run-pending-io-trace-e2e", "run-pending-io-race-e2e", "run-pending-io-e2e",
    "run-managed-callback-e2e", "replay-pending-io-trace", "pending_io_status", "pending_read_final", "pending_page_audit",
    "capture-pipe-read-scheduler", "mutex_scheduler_session", "pipe_scheduler_clock", "io_wait_sampler",
    "io_port_waits", "io_wait_study", "etl_reader_process", "mutex_wait_capture", "mutex_wait_evidence",
    "claim_cost_capture", "claim_costs", "claim_cohort", "pipe_scheduler_cost", "pipe_read_control",
    "owned_module_benchmark", "saved_etl_comparison", "wait_lab_store", "replay-wait-chain",
)


def schedule(plan):
    fields(plan, "schema trace_cost_id pairs control fixture_sha256 reader_sha256 python_sha256 "
           "sources_sha256 environment trace_control_hz", "READ cost plan")
    check(plan["schema"] in (PREFIX + "_plan.v1", PREFIX + "_plan.v2"), "invalid READ plan")
    digest(plan["fixture_sha256"])
    yield from paired_order(plan, plan["trace_cost_id"])


def fingerprint(files, stack, run):
    check(platform.machine().lower() in ("amd64", "x86_64"), "Windows x64 required")
    parents = set()

    def pin(path):
        files.parents(stack, path.parent, parents)
        return file_hash(stack.enter_context(files.hold(path)))

    hashes = {name: pin(HERE / (name + ".py")) for name in SOURCES}
    return dict(environment=environment(run), trace_control_hz=int(Windows().tick(hz=True)),
                fixture_sha256=pin(FIXTURE), python_sha256=pin(Path(sys._base_executable).resolve(strict=True)),
                sources_sha256=sha(encoded(hashes)))


def plan_series(files, stack, folder, pairs, control, reader_pin, *, page_audit=False):
    check(folder.drive.upper() == "C:", "use the attached C: fixture volume")
    files.parents(stack, folder.parent, set())
    run = uuid.uuid4().hex
    version = 2 if page_audit else 1
    plan = dict(schema=PREFIX + f"_plan.v{version}", trace_cost_id=run, pairs=pairs, control=control,
                reader_sha256=reader_pin, **fingerprint(files, stack, run))
    order = list(schedule(plan))
    folder.mkdir()
    files.parents(stack, folder, set())
    pin = publish_new(folder / PLAN, lambda out: out.write(encoded(plan)))
    return dict(schema=PREFIX + f"_order.v{version}", trace_cost_prefix_sha256=pin, fixture_sha256=plan["fixture_sha256"],
                order=[dict(index=i, pair=p, arm=a, traced=t) for i, (p, a, t) in enumerate(order)])


def session_loss(raw, note):
    check(sha(raw) == digest(note["trace_read_clock_sha256"]), "different READ loss record")
    session = decode(raw)
    check(session["schema"] == clock.READ_PREFIX + ".v1" and session["status"] in ("captured", "partial")
          and session["trace_launch_sha256"] == note["trace_launch_sha256"]
          and session["etl_sha256"] == note["etl_sha256"], "different scheduler acquisition")
    cleanup = session["cleanup"]
    # The stop buffer can be empty when the controller could not stop the session.
    # Its initial zeros do not establish that no events were lost.
    if (cleanup is None or cleanup["stop_win32"] is None or uint(cleanup["stop_win32"])
            or cleanup["retry_stop_win32"] is not None):
        return None
    return {k: uint(cleanup[k], 0xffffffff) for k in ("events_lost", "file_buffers_lost", "buffers_written")}


def chain(files, stack, folder, tail):
    """The last independently saved pin commits to the plan and every earlier attempt."""
    parents = set()
    files.parents(stack, folder, parents)

    def read(path, limit=4096):
        raw = stack.enter_context(files.hold(path)).read(limit + 1)
        check(0 < len(raw) <= limit, "invalid series record length")
        return raw

    raw = read(folder / PLAN)
    plan, prefix = decode(raw), sha(raw)
    order = list(schedule(plan))
    entries = []
    interrupted = False
    for index, (_, _, traced) in enumerate(order):
        directory = folder / str(index)
        if not os.path.lexists(directory):
            continue
        check(len(entries) == index and not interrupted and (not entries or entries[-1][1]["passed"]),
              "attempt after interruption or failure")
        files.parents(stack, directory, parents)
        if not os.path.lexists(directory / SLOT):
            interrupted = True
            continue
        raw = read(directory / SLOT)
        record = decode(raw)
        fields(record, "schema index traced trace_cost_prefix_sha256 trace_cost_qpc trace_cost_job "
               "trace_run_sha256", "READ cost attempt")
        check(record["schema"] == PREFIX + "_slot.v1" and record["trace_cost_prefix_sha256"] == prefix
              and uint(record["index"]) == index and record["traced"] is traced, "different plan, slot or mode")
        result = read(directory / "result.json", final.LIMIT)
        note = final.read_result(result, record["trace_run_sha256"], traced=traced)
        check(("trace_page_audit_hex" in note) == (plan["schema"] == PREFIX + "_plan.v2"),
              "different page audit mode")
        check(note["fixture_sha256"] == plan["fixture_sha256"], "different fixture image")
        if note["passed"]:
            check(all(note[k] for k in final.FLAGS) and not note["cleanup_errors"], "contradictory fixture success")
            digest(note["trace_launch_sha256"])
            if traced:
                digest(note["etl_sha256"])
                digest(note["trace_read_clock_sha256"])
        loss = None
        if traced and note["trace_read_clock_sha256"] is not None:
            files.parents(stack, directory / "scheduler", parents)
            loss = session_loss(read(directory / "scheduler" / "session.knioschedule", clock.LIMIT), note)
        entries.append((record, note, loss))
        prefix = sha(raw)
    check(prefix == digest(tail.lower()), "series tail SHA-256 mismatch")
    return plan, entries, interrupted


class Slot:
    """Only the already elevated fixture controller may execute a single requested slot."""

    def __init__(self, stack, directory, index, tail):
        files = WindowsFiles()
        folder = local_path(directory)
        check(folder.drive.upper() == "C:", "use the attached C: fixture volume")
        plan, entries, interrupted = chain(files, stack, folder, tail)
        order = list(schedule(plan))
        check(not interrupted and (not entries or entries[-1][1]["passed"]) and index == str(len(entries))
              and len(entries) < len(order), "not the next eligible READ slot")
        current = fingerprint(files, stack, plan["trace_cost_id"])
        check(all(plan[k] == v for k, v in current.items()), "READ environment changed")
        self.folder = folder / index
        self.fixture = plan["fixture_sha256"]
        self.traced = order[len(entries)][2]
        self.page_audit = plan["schema"] == PREFIX + "_plan.v2"
        self.record = dict(schema=PREFIX + "_slot.v1", index=len(entries), traced=self.traced,
                           trace_cost_prefix_sha256=tail.lower(), trace_cost_qpc=[], trace_cost_job={})
        self.launch = None

    @contextmanager
    def window(self):
        # Create the job after setup and attachment. Only the two workload children
        # and their possible console hosts belong in the measured population.
        job, limits = own_reader_lifetime()
        clock = Windows()
        stamps = self.record["trace_cost_qpc"]
        stamps.append(clock.tick())
        with measure(job, limits, self.record["trace_cost_job"]):
            stamps.append(clock.tick())
            try:
                yield
            finally:
                stamps.append(clock.tick())
        stamps.append(clock.tick())

    def finish(self, pin):
        raw = encoded(dict(self.record, trace_run_sha256=pin))
        return publish_new(self.folder / SLOT, lambda out: out.write(raw))


def durations(reads, start, stop):
    launch = reads["launch"]
    first, last = tick(launch["before_qpc"]), tick(launch["retired_by_qpc"])
    check(start <= first < last <= stop, "issuer outside measured capture")
    values = dict(capture_ticks=stop-start, issuer_ticks=last-first, outside_issuer_ticks=(first-start)+(stop-last))
    for name, batch in zip(("cancel_batch_ticks", "drain_batch_ticks"), reads["batches"], strict=True):
        record = batch["trace_caller_record"]
        begin = record["trace_control_clock"]["trace_send_qpc"][0]
        end = record["trace_wait_capture"]["trace_worker_samples"][-1]["trace_sample_qpc"][1]
        check(first <= begin < end <= last, "invalid batch interval")
        values[name] = end - begin
    return values


def complete_batch(batch, drained):
    record = batch["trace_caller_record"]
    check(record["schema"] == "kn.pending_io_callers.v4", "missing READ events")
    if batch["trace_event_evidence"]["status"] != "evaluated" or not batch["trace_read_timing"]["trace_pending_pair"]:
        return False
    for binding in batch["trace_caller_bindings"]:
        if (binding["trace_caller_lower"]["comparison"] != "agrees"
                or binding["trace_caller_upper"]["comparison"] != ("unknown" if drained else "agrees")):
            return False
        reply = record["trace_caller_replies"][binding["trace_caller_reply_index"]]
        if not drained and binding["trace_caller_slot"] == 0:
            if reply["ok"] or reply["error"] != 995 or reply["bytes"] != 0:
                return False
        elif not reply["ok"] or not reply["data_matches"] or reply["bytes"] != 4096:
            return False
    return True


def evaluate(plan, entries, interrupted, source):
    """Keep the whole planned denominator, even after a lost or failed controller."""
    rows = []
    identities = defaultdict(list)
    previous = 0
    hz = plan["trace_control_hz"]
    for index, (pair, arm, traced) in enumerate(schedule(plan)):
        if index % 2 == 0:
            rows.append(dict(pair=pair, first=arm, attempts={}, delta=None))
        slot = dict(index=index, traced=traced, gaps=[], metrics=None, scheduler=None, trace_cost_loss=None)
        rows[-1]["attempts"][arm] = slot
        gaps = slot["gaps"]
        if index >= len(entries):
            gaps.append("interrupted" if interrupted and index == len(entries) else "not_run")
            continue
        record, note, loss = entries[index]
        slot["trace_cost_loss"] = loss
        slot["trace_run_sha256"] = record["trace_run_sha256"]
        if not note["passed"]:
            gaps.append("acquisition_failed")
            slot["trace_run_cleanup_errors"] = len(note["cleanup_errors"])
            continue

        span, job = record["trace_cost_qpc"], record["trace_cost_job"]
        fields(job, "controller begin_ns end_ns before after peak_win32 peak_job_bytes", "READ job")
        controller = identity(job["controller"])
        check(type(span) is list and len(span) == 4, "invalid READ time bracket")
        before, start, stop, after = map(tick, span)
        begin_ns, end_ns = decimal(job["begin_ns"]), decimal(job["end_ns"])
        check(previous <= before <= start < stop <= after and 0 < begin_ns < end_ns
              and (stop-start)*10**9 <= (end_ns-begin_ns+1)*hz <= (after-before)*10**9 + 2*hz,
              "reordered READ trial or invalid accounting duration")
        previous = after
        resources, gap = resource_cost(job, workers=2)
        if gap:
            gaps.append(gap)

        reads, closure, session, receipt, size = source(index, record, note)
        launch = reads["launch"]
        issuer = identity([launch["trace_launch_child"]["pid"], launch["trace_launch_created"]])
        check(controller[0] != issuer[0] and reads["hz"] == hz and reads["wire_version"] == 4,
              "different issuer, wire version or clock")
        if not all(complete_batch(batch, bool(i)) for i, batch in enumerate(reads["batches"])):
            gaps.append("incomplete_read_evidence")
        identities["process", controller].append(slot)
        identities["process", issuer].append(slot)
        identities["command", launch["command_utf16le_sha256"]].append(slot)
        identities["launch", reads["launch_sha256"]].append(slot)
        identities["epoch", reads["capture_epoch"]].append(slot)
        gaps.extend(closure["gaps"])
        if plan["schema"] == PREFIX + "_plan.v2":
            audit = closure["trace_page_audit"]
            slot["trace_page_audit_verified"] = audit["status"] == "evaluated"
            slot["trace_page_replies_matched"] = audit["trace_page_replies_matched"]
            slot["trace_page_rejections_matched"] = audit["trace_page_rejections_matched"]
        if traced:
            marks = session["trace_pipe_marks"]
            check(session["trace_pipe_writer_pid"] == controller[0] and start <= tick(marks[0]["before_qpc"])
                  and tick(marks[-1]["after_qpc"]) <= stop and uint(size), "different marker controller or window")
            identities["etl", note["etl_sha256"]].append(slot)
            identities["owner", session["owner_sha256"]].append(slot)
            slot["scheduler"] = receipt
            if not receipt["trace_read_clock_matched"]:
                gaps.append("clock_unconfirmed")
            if receipt["status"] != "evaluated" or receipt["matched_read_episodes"] != 4:
                gaps.append("incomplete_scheduler_replay")
        elapsed = durations(reads, start, stop)
        if not gaps:
            observed = dict(**elapsed, **resources, etl_bytes=size, trace_messages=closure["trace_run_messages"],
                            status_queries=closure["trace_run_pending"]["QueryStarted"])
            slot["metrics"] = {k: str(v) for k, v in observed.items()}

    for (kind, _), slots in identities.items():
        if len(slots) > 1:
            for slot in slots:
                slot["gaps"].append("repeated_" + kind)
                slot["metrics"] = None
    for row in rows:
        a, b = (row["attempts"][key] for key in ARMS)
        if a["metrics"] and b["metrics"]:
            if (entries[a["index"]][0]["trace_cost_job"]["after"]["total"] !=
                    entries[b["index"]][0]["trace_cost_job"]["after"]["total"]):
                row["gap"] = "different_job_population"
            else:
                row["delta"] = {k: str(int(b["metrics"][k])-int(a["metrics"][k])) for k in METRICS}
    complete = all(row["delta"] is not None for row in rows)
    version = 2 if plan["schema"] == PREFIX + "_plan.v2" else 1
    return dict(schema=PREFIX + f"_report.v{version}", status="evaluated" if complete else "partial", plan=plan,
                trace_cost_pairs=rows, overall=summary(rows, METRICS),
                by_first={arm: summary([r for r in rows if r["first"] == arm], METRICS) for arm in ARMS})
