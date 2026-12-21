"""Durable controller replies and handle-based exit samples for an unsealed paired CLR arm."""
import hashlib
import os

from hunt_clr_dispatch import worker_bounds
from hunt_clr_workload import settings, terminal_cost, verified_calls
from hunt_workload_process import BURDEN
from owned_module_benchmark import check, decimal, encoded, fields, sha, uint
from saved_etl_comparison import digest


FILE = "progress.jsonl"
EVENT = "kn.hunt_clr_progress.v1"
RECEIPT = "kn.hunt_clr_progress_receipt.v1"
REPORT = "kn.hunt_clr_progress_replay.v1"
LINE_LIMIT = 2048


def append(stream, row):
    data = encoded(row)
    check(len(data) <= LINE_LIMIT and stream.write(data) == len(data), "short CLR progress write")
    stream.flush()
    os.fsync(stream.fileno())
    return data


def entry(admission, count, **event):
    return dict(schema=EVENT, clr_checkpoint_sha256=admission, clr_progress_count=count, **event)


class Writer:
    def __init__(self, stream, log):
        self.stream, self.log = stream, log
        self.count = 0
        self.prefix = hashlib.sha256()

    def record(self, admission, **event):
        self.count += 1
        key = dict(clr_checkpoint_sha256=admission, clr_progress_count=self.count)
        self.prefix.update(append(self.stream, entry(admission, self.count, **event)))
        append(self.log, dict(schema=RECEIPT, **key, clr_progress_sha256=self.prefix.hexdigest()))

    def verify(self, files, folder):
        with files.hold(folder / FILE) as stream:
            data = stream.read(self.count * LINE_LIMIT + 1)
        check(sha(data) == self.prefix.hexdigest(), "CLR progress changed before arm publication")


def prefix(files, folder, count, pin):
    with files.hold(folder, directory=True), files.hold(folder / FILE) as stream:
        lines = [stream.readline(LINE_LIMIT + 1) for _ in range(count)]
    check(all(0 < len(line) <= LINE_LIMIT and line.endswith(b"\n") for line in lines)
          and sha(b"".join(lines)) == digest(pin), "truncated or different CLR progress prefix")
    for line in lines:
        row = BURDEN["decode"](line)
        check(encoded(row) == line, "noncanonical CLR progress line")
        yield row


def verify_reply(row, timed):
    call, reply = row["clr_call"], row["clr_worker_reply"]
    expected = f'{call["serial"]} {call["sum"]}'
    if timed:
        serial, total, received, ready = reply.split(" ")
        worker_bounds(call, dict(serial=call["serial"], worker_received_qpc=received, worker_ready_qpc=ready))
        reply = serial + " " + total
    check(reply == expected, "CLR progress response mismatch")
    return call


def verify_exit(row, calls, total, ready, frequency):
    reader, bounds = row["clr_reader"], row["reader_bounds"]
    cfg = dict(pid=ready["pid"], clr_reader=reader, qpc_frequency=frequency)
    costs = terminal_cost(cfg)
    uint(reader["exit_code"], 0xffffffff)
    check(type(bounds) is list and len(bounds) == 2, "invalid CLR progress reader bounds")
    for clock, raw in (("qpc", reader["qpc"]), ("100ns", bounds)):
        lo, hi = map(decimal, raw)
        check(decimal(calls[0]["end_" + clock]) <= lo <= decimal(calls[1]["begin_" + clock])
              and decimal(calls[total - 2]["end_" + clock]) <= hi
              and (len(calls) < total or hi <= decimal(calls[-1]["begin_" + clock])),
              "CLR progress requests contradict reader lifetime")
    return dict(launch=reader["launch"], exit_code=reader["exit_code"], reader_bounds=bounds,
                qpc=reader["qpc"], clr_reader_cost=costs)


def recover(files, folder, plan, ready, admission, selected, observe, timed, prior, prior_awake):
    total = settings(plan["rounds"], plan["pause_ms"], plan["per_gap"])
    count, pin = decimal(selected[0]), digest(selected[1])
    check(1 <= count <= total + int(observe), "invalid CLR progress length")
    replies, calls, terminal = [], [], None
    for i, row in enumerate(prefix(files, folder, count, pin), 1):
        is_exit = observe and i == total
        extra = "clr_reader reader_bounds" if is_exit else "clr_call clr_worker_reply"
        fields(row, "schema clr_checkpoint_sha256 clr_progress_count " + extra, "CLR progress")
        check(row["schema"] == EVENT and row["clr_checkpoint_sha256"] == admission and uint(row["clr_progress_count"]) == i,
              "wrong CLR progress checkpoint or sequence")
        if is_exit:
            terminal = row
        else:
            calls.append(verify_reply(row, timed))
            replies.append(dict(clr_call=row["clr_call"], clr_worker_reply=row["clr_worker_reply"]))
    # Share arithmetic and dual-clock checks with sealed replay. There is no JIT declaration evidence here.
    for _, begin, _, lo, hi, _, _ in verified_calls(dict(requests=calls), {}):
        check(prior_awake < begin and prior < lo <= hi < (1 << 63), "CLR progress overlaps earlier execution")
    if terminal is not None:
        terminal = verify_exit(terminal, calls, total, ready, plan["qpc_frequency"])
    return dict(clr_checkpoint_sha256=admission, clr_progress_count=count, clr_progress_sha256=pin,
                clr_acknowledged_requests=len(calls), clr_unconfirmed_requests=total - len(calls),
                clr_replies=replies, clr_reader_exit=terminal)


def correlate(progress, publisher, receipt, source, launch):
    """Check two independently selected prefixes without adding an exit or a request to either."""
    replies = progress["clr_replies"]
    warmup = replies[0]["clr_call"]
    first = decimal(source["begin_100ns"])
    scan = source["rounds"][0]
    ticks = [*source["qpc_clock"]["begin"], *scan["qpc_window"]["begin"], *scan["qpc_window"]["end"]]
    known = [tick for tick in map(decimal, ticks) if tick]
    check(decimal(warmup["end_100ns"]) <= first and all(decimal(warmup["end_qpc"]) <= t for t in known),
          "CLR publication precedes warmup")
    # The controller starts pacing only after the reader announces its first completed scan.
    if len(replies) > 1:
        scheduled = replies[1]["clr_call"]
        latest = max(first, decimal(scan["observation_window"]["begin_100ns"]), decimal(scan["before_fence_100ns"]))
        check(latest <= decimal(scheduled["begin_100ns"]) and all(t <= decimal(scheduled["begin_qpc"]) + 1 for t in known),
              "scheduled CLR response precedes first scan")
    if launch:
        check(decimal(warmup["end_100ns"]) <= decimal(launch["clr_launch_100ns"])
              and decimal(warmup["end_qpc"]) <= decimal(launch["clr_launch_qpc"]), "CLR start precedes warmup")
    terminal = progress["clr_reader_exit"]
    if terminal is None:
        return
    check(tuple(terminal["launch"]) == publisher and terminal["exit_code"] == int(not receipt["complete"]),
          "CLR progress contradicts native publisher or exit")
    low, high = map(decimal, terminal["reader_bounds"])
    begin, end = map(decimal, terminal["qpc"])
    if launch:
        check((low, begin) == (decimal(launch["clr_launch_100ns"]), decimal(launch["clr_launch_qpc"])),
              "CLR progress contradicts launch")
    clocks = [source["qpc_clock"]["begin"]]
    clocks.extend(row["qpc_window"][k] for row in source["rounds"] for k in ("begin", "end"))
    finish = [source["end_100ns"], receipt["publication"]["begin_100ns"], receipt["publication"]["end_100ns"]]
    check(low <= first and all(not tick or first <= tick <= high for tick in map(decimal, finish))
          and all(not tick or begin <= tick <= end for pair in clocks for tick in map(decimal, pair)),
          "CLR publication outside progress bounds")
