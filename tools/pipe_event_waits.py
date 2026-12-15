"""Observe both private pipe completion events without resetting or setting either one."""
import ctypes as c
from ctypes import wintypes as w
import queue
import threading

from owned_module_benchmark import check, decimal, fields, uint


TIMEOUT = 4000
TIMEOUT_RESULT = 258
WAIT_FAILED = 0xffffffff


class Observer:
    """One short-lived witness per round in the owned issuer process."""

    def __init__(self, slots, events, tick, identity):
        self.slots, self.events, self.tick = slots, events, tick
        self.identity = identity
        self.messages = queue.Queue()
        self.thread = threading.Thread(target=self.observe, name="PipeEventWaits")
        self.wait = c.WinDLL("kernel32", use_last_error=True).WaitForMultipleObjects
        self.wait.argtypes = [w.DWORD, c.POINTER(w.HANDLE), w.BOOL, w.DWORD]
        self.wait.restype = w.DWORD
        self.command = identity()

    def receive(self, name):
        stage, value = self.messages.get(timeout=TIMEOUT/1000 + 2)
        check(stage == name, "incomplete pipe observer handshake")
        result = dict(trace_watch_stage=stage, trace_watch_value=value)
        if name == "any":
            result["trace_watch_worker"] = self.worker
        return result

    def snapshot(self):
        start = self.tick()
        samples = [self.events.sample(slot, i) for i, slot in enumerate(self.slots)]
        return dict(trace_event_cut_qpc=[start, self.tick()], trace_event_samples=samples)

    def call(self, handles, all_events, timeout):
        start = self.tick()
        code = self.wait(2, handles, all_events, timeout)
        error = c.get_last_error() if code == WAIT_FAILED else 0
        return dict(trace_watch_qpc=[start, self.tick()], wait_all=all_events, timeout_ms=timeout, result=code, win32=error)

    def observe(self):
        try:
            # The two workers have acknowledged pending submissions. The controller
            # cannot issue the next reset until this observer has been joined.
            handles = (w.HANDLE * 2)(*(s["overlap"].Event for s in self.slots))
            self.worker = self.identity()
            data = dict(trace_watch_command=self.command, trace_watch_worker=self.worker, trace_watch_steps=[])
            for name, both in (("any", False), ("all", True)):
                cut = self.snapshot()
                # Waiting on an auto-reset object could take a signal away from
                # the issuer. Only observe the manual-reset pair created here.
                for i, sample in enumerate(cut["trace_event_samples"]):
                    check(handles[i] == self.slots[i]["event"] and sample["trace_event_basic"] in
                          ("0000000000000000", "0000000001000000") and
                          all(equal == (i == j) and code in (0, 1656)
                              for j, (equal, code) in enumerate(sample["trace_event_matches"])),
                          "unqualified pipe completion event")
                probe = self.call(handles, both, 0)
                armed = self.tick()
                self.messages.put((name, armed))
                wait = self.call(handles, both, TIMEOUT)
                data["trace_watch_steps"].append(dict(trace_watch_cut=cut, trace_watch_probe=probe,
                                                      trace_watch_armed=armed, trace_watch_call=wait))
            data["trace_watch_final"] = self.snapshot()
            self.messages.put(("done", data))
        except BaseException:
            self.messages.put(("failed", None))
            raise


def dispatcher(call, both, timeout):
    from pipe_read_control import order, pair

    fields(call, "trace_watch_qpc wait_all timeout_ms result win32", "dispatcher wait")
    span = pair(call["trace_watch_qpc"])
    order(*span)
    result = uint(call["result"], WAIT_FAILED)
    error = uint(call["win32"], WAIT_FAILED)
    check(call["wait_all"] is both and uint(call["timeout_ms"]) == timeout
          and (result in (0, TIMEOUT_RESULT, WAIT_FAILED) or (not both and result == 1))
          and (result == WAIT_FAILED) == bool(error), "invalid dispatcher wait or error")
    return span


def assess(launch, record, cancelled, reads, constrain):
    import io_wait_study as study
    from pipe_read_control import TRACE, event_state, order, pair

    messages = record["trace_pipe_observer"]
    check(type(messages) is list and len(messages) == 3, "pipe observer messages")
    details = ("trace_watch_worker trace_worker_handle trace_native_sample", "trace_native_sample", "trace_watch_exit")
    for msg, name, detail in zip(messages, ("any", "all", "done"), details, strict=True):
        fields(msg, "trace_watch_stage trace_watch_exchange trace_watch_value trace_sample_qpc " + detail, "pipe observer message")
        check(msg["trace_watch_stage"] == name, "pipe observer stage")
    arm, advance, finish = (pair(m["trace_watch_exchange"]) for m in messages)
    cancel, write = record["trace_pipe_cancel_qpc"], record["trace_pipe_write_qpc"]
    ack = record["trace_caller_cancel"]
    action = pair(ack["trace_pipe_action_qpc"])
    order(record["trace_event_cut"]["trace_event_cut_qpc"][1], *arm, cancel[0], *action, cancel[1],
          record["trace_pipe_separated"]["trace_event_cut_qpc"][1], *advance, *write, record["trace_pipe_done_qpc"],
          *finish, *pair(messages[2]["trace_sample_qpc"]),
          record["trace_wait_capture"]["trace_worker_samples"][6]["trace_sample_qpc"][0])
    constrain(ack["started"], cancel[0], action[0])
    constrain(ack["finished"], action[1], cancel[1])

    data = messages[2]["trace_watch_value"]
    fields(data, "trace_watch_command trace_watch_worker trace_watch_steps trace_watch_final", "pipe observer")
    child = launch["trace_launch_child"]
    ids = set(child["tids"])
    for k in ("trace_watch_command", "trace_watch_worker"):
        actor = data[k]
        fields(actor, "pid tid process_created thread_created", "pipe observer identity")
        tid = uint(actor["tid"], 0xfffffffe)
        check(tid > 0 and tid not in ids and uint(actor["pid"]) == child["pid"]
              and actor["process_created"] == launch["trace_launch_created"] and decimal(actor["thread_created"]) > 0,
              "pipe observer generation mismatch")
        ids.add(tid)

    worker = data["trace_watch_worker"]
    binding = messages[0]["trace_worker_handle"]
    fields(binding, "status win32_error owner_pid thread_id thread_created", "pipe observer thread handle")
    check(messages[0]["trace_watch_worker"] == worker and binding["status"] == "bound"
          and uint(binding["win32_error"]) == 0 and uint(binding["owner_pid"]) == child["pid"]
          and uint(binding["thread_id"]) == worker["tid"] and binding["thread_created"] == worker["thread_created"],
          "different pipe observer handle or generation")
    exited = study.liveness(messages[2]["trace_watch_exit"]) == 0
    steps = pair(data["trace_watch_steps"])
    positions = {cancelled: 0, 1-cancelled: 1}
    cuts = [step["trace_watch_cut"] for step in steps] + [data["trace_watch_final"]]
    states = []
    for cut in cuts:
        TRACE["check_event_cut"](dict(record, trace_event_cut=cut), positions, event_round=cancelled+1)
        left, right = cut["trace_event_samples"]
        begin, end = cut["trace_event_cut_qpc"]
        order(begin, *left["trace_event_qpc"], *right["trace_event_qpc"], end)
        states.append([event_state(left), event_state(right)])

    rows, gaps = [], set()
    workers = [s["trace_native_sample"] for s in record["trace_wait_capture"]["trace_worker_samples"]]
    ended = False
    if not exited:
        gaps.add("observer_exit_unconfirmed")
    expected = [[False, False], [cancelled == 0, cancelled == 1], [True, True]]
    order(arm[0], cuts[0]["trace_event_cut_qpc"][0])
    order(cuts[-1]["trace_event_cut_qpc"][1], finish[1])
    for i, (step, exchange, operation) in enumerate(zip(steps, (arm, advance), (action, write), strict=True)):
        fields(step, "trace_watch_cut trace_watch_probe trace_watch_armed trace_watch_call", "pipe wait step")
        both = bool(i)
        probe = dispatcher(step["trace_watch_probe"], both, 0)
        waited = dispatcher(step["trace_watch_call"], both, TIMEOUT)
        armed = step["trace_watch_armed"]
        # The second probe may have finished before the controller asked for
        # its acknowledgement. Neither acknowledgement proves a blocked thread.
        check(uint(messages[i]["trace_watch_value"]) == armed, "different wait acknowledgement")
        order(cuts[i]["trace_event_cut_qpc"][1], *probe, armed, exchange[1], operation[0])
        order(armed, *waited, cuts[i+1]["trace_event_cut_qpc"][0])
        sample = messages[i]["trace_native_sample"]
        qpc = pair(messages[i]["trace_sample_qpc"])
        order(exchange[1], *qpc, write[0] if both else cancel[0])
        before, after = workers[3+2*i:5+2*i]
        previous = decimal((before["pending_after"] or before)["end_tick_ms"])
        through, status = study.sample_status(sample, i, binding, previous, False)
        check(through <= decimal((after["pending_before"] or after)["start_tick_ms"]),
              "observer sample crossed a worker observation")
        for side in ("before", "after"):
            result = sample[side]["result"]
            check(not ended or result != TIMEOUT_RESULT, "terminated observer became live")
            ended |= result == 0
        state = sample["thread_row"]["thread_state"] if status == "observed" else None
        inside = waited[0] < qpc[0] <= qpc[1] < waited[1]
        if state is None:
            gaps.add("observer_sample_unconfirmed")
        slot = 1-cancelled if both else cancelled
        reply = record["trace_caller_replies"][i]
        returned = reply["trace_read_api"]["trace_result_qpc"][1]
        order(operation[0], returned)
        code = step["trace_watch_call"]["result"]
        valid = (exited and status == "observed" and step["trace_watch_probe"]["result"] == TIMEOUT_RESULT
                 and code == (0 if both else cancelled)
                 and states[i:i+2] == expected[i:i+2] and reads[slot]["trace_event_states"] == [False, False, not both, True])
        change = None
        if valid:
            # A timed-out WaitAll only localizes the survivor when the first
            # manual-reset event is already observed set and stays set.
            initial = record["trace_pipe_separated" if both else "trace_event_cut"]
            lower = max(probe[0], cuts[i]["trace_event_samples"][slot]["trace_event_qpc"][0],
                        initial["trace_event_samples"][slot]["trace_event_qpc"][0])
            upper = min(waited[1], cuts[i+1]["trace_event_samples"][slot]["trace_event_qpc"][1],
                        reply["trace_event_return"]["trace_event_qpc"][1])
            if not both:
                upper = min(upper, record["trace_pipe_separated"]["trace_event_samples"][slot]["trace_event_qpc"][1])
            order(lower, upper)
            if upper < operation[0]:
                valid = False
            else:
                change = [lower, upper]
        if not valid:
            gaps.add("all_events_unconfirmed" if both else "first_event_unconfirmed")
        rows.append(dict(trace_watch_verified=valid, trace_watch_step=i, trace_caller_slot=slot,
                         trace_event_key=reply["trace_event_reset"]["trace_event_key"], trace_event_round=cancelled+1,
                         trace_watch_action="write" if both else "cancel", trace_pipe_action_qpc=operation,
                         trace_watch_qpc=waited, trace_watch_change_qpc=change,
                         trace_observed_state=state, trace_watch_sample_inside=inside,
                         trace_watch_before_action=None if waited[0] == operation[0] else waited[0] < operation[0],
                         trace_watch_return_delta_ticks=str(waited[1]-operation[1]) if valid else None))
    return rows, gaps


def continuity(first, second):
    a, b = (r["trace_pipe_observer"][2]["trace_watch_value"] for r in (first, second))
    check(a["trace_watch_command"] == b["trace_watch_command"]
          and a["trace_watch_worker"] != b["trace_watch_worker"], "pipe observer lifetime changed")


def align(interval, rows, offsets):
    """Compare the sample nearest each intervention with that round's observed event."""
    episodes = {m["trace_sample_index"]: m["episode"] for m in interval["trace_pipe_matches"]}
    lo, hi = offsets
    result = []
    for row in rows:
        sample = 2 + 2*row["trace_watch_step"] + row["trace_caller_slot"]
        episode = episodes.get(sample)
        item = dict(trace_sample_index=sample, trace_watch_step=row["trace_watch_step"],
                    scheduler_records=None, trace_ready_minus_action_ticks=None, trace_ready_minus_watch_ticks=None)
        if episode and row["trace_watch_verified"]:
            ready = int(episode["ready_qpc"][0])
            item["scheduler_records"] = episode["scheduler_records"]
            for key, source in (("trace_ready_minus_action_ticks", "trace_pipe_action_qpc"),
                                ("trace_ready_minus_watch_ticks", "trace_watch_change_qpc")):
                begin, end = row[source]
                item[key] = [str(ready+lo-end), str(ready+hi-begin)]
        result.append(item)
    return result
