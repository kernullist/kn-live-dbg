"""Replay registered starts and census waits for owned module workloads."""
from collections import deque

from owned_module_benchmark import WORLDS, bracket, check, fields, identity, uint
from owned_module_intervals import campaign_intervals, distribution


class Study:
    """Controller chronology is serial. The children's readiness clocks may overlap."""

    def __init__(self, events, name, mode, cadence, rounds=16, *, prepared=0):
        prefix = ["out_of_scope"]
        if name == "changing":
            prefix += ["exit_before_census", "exit"]
            prefix += ["prepared"] * prepared
        prefix += (["spawn", "initial"] * 12 if mode == "serial" else ["spawn"] * 12 + ["initial"] * 12)
        prefix += ["inventory"]
        self.first = len(prefix)
        check(all(type(e) is dict for e in events), "invalid study event")
        order = [e.get("role") if e.get("kind") == "ready" else e.get("kind") for e in events]
        check(order[:self.first] == prefix and "spawn" not in order[self.first:], "wrong initial launch sequence")
        self.pending = deque()
        self.cadence = cadence
        self.rounds = rounds
        self.initial = []
        self.pace = None
        self.steps = []

    def spawn(self, event, previous, index):
        fields(event, "kind parent launch bound", "initial spawn")
        check(index < self.first, "late initial spawn")
        bound = bracket(event, previous, "launch", "bound")
        self.pending.append((identity(event["parent"]), event["launch"], index))
        return bound

    def confirm(self, event, previous, index, key):
        check(self.pending and index < self.first, "missing initial spawn")
        parent, launch, spawn = self.pending.popleft()
        confirmed = bracket(event, previous, "confirmed")
        check(parent == key and uint(event["launch"]) == launch and launch <= uint(event["ready"]) <= confirmed,
              "initial readiness differs from launch")
        self.initial.append((spawn, index, launch, event["ready"], confirmed))
        return confirmed

    def release(self, event, previous, index, last):
        fields(event, "kind before due released", "pacing receipt")
        released = bracket(event, previous, "before", "released")
        check(last is not None and uint(event["due"]) == last+self.cadence <= released,
              "pacing differs from registered deadline")
        self.pace = (index, event)
        return released

    def census(self, event, index, last, admission, reply):
        if last is None:
            check(index == self.first and len(self.initial) == 12 and not self.pending, "incomplete initial census")
            self.first_request = event["start"]
            self.admission = admission
            self.reply = reply
        else:
            check(self.pace is not None, "missing pacing receipt")
            pace_index, pace = self.pace
            self.steps.append(dict(pace_event=pace_index, admission_reply=reply,
                                   work_ms=pace["before"]-last, pacing_ms=pace["released"]-pace["before"],
                                   release_to_admission_ms=admission-pace["released"],
                                   release_after_due_ms=pace["released"]-pace["due"], interval_ms=admission-last))
            self.pace = None

    def report(self, cases):
        check(len(self.steps) == self.rounds-1, "incomplete pacing record")
        start, end = self.initial[0][2], self.initial[-1][4]
        windows = {r["truth_event"]: r["observation_window"] for r in cases}
        waits = []
        for spawn, index, launch, ready, confirmed in self.initial:
            window = windows[index]
            check(window["admission_reply"] == self.reply and window["ready_to_admission_ms"] == self.admission-ready,
                  "initial child missed first census")
            waits.append(dict(spawn_event=spawn, truth_event=index, launch_to_ready_ms=ready-launch,
                              ready_to_confirmation_ms=confirmed-ready, ready_to_group_confirmation_ms=end-ready))
        return dict(first_launch_to_last_confirmation_ms=end-start, first_admission_reply=self.reply,
                    last_confirmation_to_request_ms=self.first_request-end,
                    request_to_first_admission_ms=self.admission-self.first_request,
                    initial=waits, later_censuses=self.steps, **summarize(waits, self.steps))


def summarize(waits, steps):
    return dict(initial_wait_ms=distribution(r["ready_to_group_confirmation_ms"] for r in waits),
                later_ms={k: distribution(r[k] for r in steps) for k in
                          ("work_ms", "pacing_ms", "release_to_admission_ms", "release_after_due_ms", "interval_ms")})


def group(rows, limit):
    counts = dict(planned=len(rows), passed=sum(r["passed"] for r in rows))
    intervals = campaign_intervals(dict(counts=counts, attempts=rows), limit)
    for i, name in enumerate(WORLDS):
        measures = [r["workloads"][i]["startup_measurement"] for r in rows if r["workloads"] is not None]
        waits = [item for m in measures for item in m["initial"]]
        steps = [item for m in measures for item in m["later_censuses"]]
        intervals["by_workload"][name]["startup"] = dict(summarize(waits, steps), **{
            k: distribution(m[k] for m in measures) for k in ("first_launch_to_last_confirmation_ms",
                "last_confirmation_to_request_ms", "request_to_first_admission_ms")})
    return dict(**rows[0]["condition"], slots=[r["slot"] for r in rows], counts=counts, observation_intervals=intervals)


def metrics(scope):
    initial = scope["observation_intervals"]["by_generation"]["initial"]
    return dict(initial_wait_max_ms=scope["startup_measurement"]["initial_wait_ms"]["maximum"],
                admission_to_first_max_ms=initial["admission_to_first_ms"]["maximum"],
                revisit_p99_ms=initial["successful_revisit_ms"]["p99"],
                longest_gap_ms=initial["longest_unobserved_ms"]["maximum"])


def uncertain_slots(rows):
    # A third acquisition can perturb either member even when the pair is disjoint.
    uncertain = set()
    for i, later in enumerate(rows):
        if later["admitted"] is None:
            continue
        for earlier in rows[:i]:
            if earlier["admitted"] is None:
                continue
            if earlier["ended"] is None or earlier["ended"]["tick_ms"] >= later["admitted"]["tick_ms"]:
                uncertain.update((earlier["slot"], later["slot"]))
    return uncertain


def contrast(left, right, label, uncertain):
    result = dict(comparison=label, minuend_slot=left["slot"], subtrahend_slot=right["slot"],
                  withheld=None, by_workload=None)
    if not (left["passed"] and right["passed"]):
        result["withheld"] = "missing_or_unsuccessful"
    elif left["environment"] != right["environment"] or left["environment"]["architecture"] == "unknown":
        result["withheld"] = "incomparable_environment"
    elif left["slot"] in uncertain or right["slot"] in uncertain:
        result["withheld"] = "order_or_overlap"
    else:
        result["by_workload"] = {}
        for a, b in zip(left["workloads"], right["workloads"]):
            x, y = metrics(a), metrics(b)
            result["by_workload"][a["workload"]] = {
                k: None if x[k] is None or y[k] is None else x[k]-y[k] for k in x}
    return result


def campaign_study(rows, limit):
    conditions = {}
    blocks = []
    uncertain = uncertain_slots(rows)
    for offset in range(0, len(rows), 4):
        block = {}
        for row in rows[offset:offset+4]:
            key = (row["condition"]["startup"], row["condition"]["cadence_ms"])
            conditions.setdefault(key, []).append(row)
            block[key] = row
        starts = [contrast(block["batch", ms], block["serial", ms], "batch_minus_serial", uncertain) for ms in (25, 100)]
        pacing = [contrast(block[mode, 100], block[mode, 25], "100ms_minus_25ms", uncertain) for mode in ("serial", "batch")]
        blocks.append(dict(block=offset//4+1, contrasts=starts+pacing))
    return dict(max_gap_ms=limit, conditions=[group(v, limit) for v in conditions.values()], blocks=blocks)
