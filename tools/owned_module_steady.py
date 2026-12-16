"""Offline checks and phase measurements for continuous owned module workloads."""
from collections import Counter

from owned_module_benchmark import bracket, check, fields
from owned_module_intervals import distribution
from owned_module_study import Study, uncertain_slots


class Sustained(Study):
    def __init__(self, events, name, schedule, *, prepared=0):
        self.warmup = schedule["warmup_rounds"]
        super().__init__(events, name, schedule["startup"], schedule["cadence_ms"],
                         self.warmup + schedule["steady_rounds"], prepared=prepared)
        self.cursors = [0, 0, 0]
        self.pacing = []
        self.events = events
        self.changes = set()
        self.births, self.departures = Counter(), Counter()
        if name == "changing":
            self.births[0, "exit_before_census"] = 1
            self.departures[0, "before_first_census"] = 1
        expected = self.schedule_events(name, schedule)
        actual = []
        for event in events[self.first:]:
            kind = event.get("kind")
            if kind == "finish":
                break
            if kind != "dispatch":
                actual.append(event.get("role") if kind == "ready" else kind)
        check(actual == expected, "workload departs from registered steady schedule")

    def schedule_events(self, name, schedule):
        expected = []
        width = schedule.get("phase_rounds", 0)
        for completed in range(1, self.rounds):
            offset = completed-self.warmup
            if offset == 0:
                expected.append("steady")
            if width and offset == width:
                expected.append("pressure")
            if width and offset == 2*width:
                expected.append("drain")
                if name == "changing":
                    expected.extend(["exit"]*schedule["burst"])
                    self.departures[completed, "pressure_removed"] = schedule["burst"]
                expected.append("recovered")
            age = offset-width
            if age == 0:
                if name == "changing":
                    self.changes.add(completed)
                    expected.extend(["growth"]*schedule["burst"])
                    self.births[completed, "growth"] = schedule["burst"]
            elif name == "changing" and 0 < age < (width or schedule["steady_rounds"]) and age % schedule["replace_every"] == 0:
                self.changes.add(completed)
                expected.extend(["exit", "replacement"]*schedule["replace_count"])
                self.births[completed, "replacement"] = schedule["replace_count"]
                self.departures[completed, "scheduled_replacement"] = schedule["replace_count"]
            expected.extend(("pace", "inventory"))
        return expected

    def expected_changes(self, births, departures):
        births.update(self.births)
        departures.update(self.departures)

    def boundary(self, event, previous, index, rounds, last_reply):
        fields(event, "kind at", "steady boundary")
        check(rounds == self.warmup, "misplaced steady boundary")
        self.cut = bracket(event, previous, "at")
        self.cut_event = index
        self.last_warmup_reply = last_reply
        return self.cut

    def retire(self, key, population, live):
        # The dictionary is in confirmation order. Equal ready ticks do not break ties.
        oldest = next((k for k, row in population.items()
                       if k in live and row["role"] in ("growth", "replacement")), None)
        check(key == oldest, "replacement retired a persistent or out-of-order generation")

    def census(self, event, index, last, admission, reply):
        if self.pace:
            _, p = self.pace
            self.pacing.append((last, p["before"], p["released"], admission))
        super().census(event, index, last, admission, reply)

    def selection(self, population, members, picked, loan, admission, number):
        # Reconstruct the native per-tier ring and the fourth-census reservation
        # from the independent job roster and prior replies.
        eligible = []
        for key in members:
            r = population[key]
            if r["last_result"] in ("unsupported", "observed"):
                r["unsupported"] = r["last_result"] == "unsupported"
            if r.get("unsupported") or (r["attempts"] and r["last_result"] != "observed" and
                                        admission-r["last_start"] < 30000):
                continue
            since = r["source_first_seen"] if r["last_success"] is None else r["last_success"]
            eligible.append((since, bool(r["attempts"]), r["last_start"] or 0, key))
        reserved = min(eligible)[-1] if number % 4 == 0 and eligible else (0, "0")
        check(loan == reserved, "steady overdue reservation mismatch")
        expected = []
        for tier, cursor in enumerate(self.cursors):
            budget = (4, 6-len(expected), 2)[tier]
            ring = sorted((k for k in members if (k[0]//4) % 3 == tier), key=lambda k: (k[0] <= cursor, k[0]))
            chosen = ring[:budget]
            displaced = loan in ring and loan not in chosen
            if displaced:
                chosen.pop()
            if chosen:
                self.cursors[tier] = chosen[-1][0]
            expected.extend(chosen)
            if displaced:
                expected.append(loan)
        check(picked == expected, "steady selection differs from tier rotation")

    def setup_timeline(self):
        # Called only after the actor, order, timing and terminal ledger checks.
        start = self.initial[0][2]
        changes = []
        for event in self.events[self.cut_event:]:
            if event["kind"] == "finish":
                break
            # Overlapping background launches are measured separately.
            if event["kind"] == "ready" and event["role"] in ("concurrent", "incremental", "whole",
                                                              "serial_exit", "batch_exit"):
                continue
            # Count each controller interval once even when multiple
            # children are responding to EOF at the same time.
            if event["kind"] == "stop_request":
                changes.append((event["request"], event["sent"]))
            elif event["kind"] == "exit" and "wait_start" in event:
                changes.append((event["wait_start"], event["confirmed"]))
            elif event["kind"] in ("ready", "exit"):
                begin = event["launch"] if event["kind"] == "ready" else event["request"]
                changes.append((begin, event["confirmed"]))
        self.spans = dict(startup_ms=[(start, self.admission)], roster_change_ms=changes,
                          pacing_ms=[(before, release) for _, before, release, _ in self.pacing],
                          release_to_admission_ms=[(release, admission) for _, _, release, admission in self.pacing])
        return start

    def phases(self, members, cutoff):
        start = self.setup_timeline()
        initial = [r for r in members if r["role"] == "initial"]
        active = [r for r in members if r["role"] != "exit_before_census"]
        warmup = self.phase(start, self.cut, self.warmup)
        warmup["initial"] = self.cohort(initial, False)
        steady = self.phase(self.cut, cutoff, self.rounds-self.warmup)
        steady["initial"] = self.cohort(initial, True)
        steady["all"] = self.cohort(active, True)
        for role in ("growth", "replacement"):
            steady[role] = self.cohort([r for r in active if r["role"] == role], True)
        # The transition into the first steady census starts at the last
        # warmup admission. Only duration accounting clips it at the marker.
        steady["admission_intervals_ms"] = {
            label: distribution(step["interval_ms"] for n, step in enumerate(self.steps, 1)
                                if n >= self.warmup and (n in self.changes) == changed)
            for label, changed in (("with_change", True), ("without_change", False))}
        return dict(boundary_event=self.cut_event, last_warmup_reply=self.last_warmup_reply,
                    before_census_controls=len(members)-len(active), warmup=warmup, steady=steady)

    def elapsed(self, start, end):
        parts = {name: sum(max(0, min(end, b)-max(start, a)) for a, b in intervals)
                 for name, intervals in self.spans.items()}
        parts["other_work_ms"] = end-start-sum(parts.values())
        check(parts["other_work_ms"] >= 0, "overlapping steady timing components")
        return parts

    def phase(self, start, end, rounds):
        return dict(censuses=rounds, duration_ms=end-start, elapsed_parts=self.elapsed(start, end))

    def cohort(self, rows, steady, *, bounds=None):
        # Reply order assigns events on the boundary tick. Never substitute a
        # synthetic success at the boundary or join two different generations.
        def included(reply):
            if bounds:
                return bounds[2] < reply <= bounds[3]
            return (reply > self.last_warmup_reply) == steady

        outcomes = Counter()
        peaks, revisits = [], []
        missing = left = right = 0
        longest = revisit = None
        for row in rows:
            outcomes.update(result for reply, result in row.get("dispatches", []) if included(reply))
            hits = [(reply, tick) for reply, tick in row.get("hits", []) if included(reply)]
            clipped = steady and row["role"] == "initial"
            start = self.cut if clipped else row["ready"]
            end = row["window_end"] if steady else self.cut
            censored = not steady or row["exit_boundary"] == "workload_cutoff"
            if bounds:
                start = max(row["ready"], bounds[0])
                end = min(row["window_end"], bounds[1])
                censored = censored or row["exit_boundary"] == "pressure_removed"
            missing += not hits
            left += clipped
            right += censored
            points = [(None, start), *hits, (None, end)]
            maximum = 0
            for (a, first), (b, last) in zip(points, points[1:]):
                gap = last-first
                check(gap >= 0, "success outside steady phase")
                maximum = max(gap, maximum)
                interior = a is not None and b is not None
                if interior:
                    revisits.append(gap)
                witness = (gap, row["truth_event"], a, b, first, last)
                if longest is None or gap > longest[0]:
                    longest = witness
                if interior and (revisit is None or gap > revisit[0]):
                    revisit = witness
            peaks.append(maximum)

        def describe(witness):
            if witness is None:
                return None
            gap, event, a, b, first, last = witness
            return dict(gap_ms=gap, truth_event=event, gap_from_reply=a, gap_to_reply=b,
                        elapsed_parts=self.elapsed(first, last))

        return dict(generations=len(rows), no_success=missing, left_censored=left, right_censored=right,
                    attempts=sum(outcomes.values()), failed_attempts=sum(outcomes.values())-outcomes["observed"],
                    source_results=dict(sorted(outcomes.items())), longest_unobserved_ms=distribution(peaks),
                    successful_revisit_ms=distribution(revisits), peak_gap=describe(longest), peak_revisit=describe(revisit))


def compact(workloads):
    # Bound the multi-slot report. Single-package replay retains every
    # success and pacing pointer, including those outside the steady phase.
    for workload in workloads:
        measurement = workload["startup_measurement"]
        measurement["later_census_count"] = len(measurement.pop("later_censuses"))
        for case in workload["cases"]:
            window = case["observation_window"]
            window["success_count"] = len(window.pop("successes"))


def steady_campaign(plan, rows, intervals):
    comparisons = []
    uncertain = uncertain_slots(rows)
    intervals["initial_max_gap_deltas"] = [d for d in intervals["initial_max_gap_deltas"] if d["slot"] not in uncertain]
    for row in rows:
        item = dict(slot=row["slot"], withheld=None, changing_minus_fixed=None)
        comparisons.append(item)
        if row["workloads"] is None:
            item["withheld"] = "no_verified_package"
            continue
        fixed, changing = [w["phase_measurements"]["steady"]["initial"] for w in row["workloads"]]
        if row["slot"] in uncertain:
            item["withheld"] = "order_or_overlap"
        else:
            # Preserve adverse observations from verified unsuccessful runs.
            x, y = changing["successful_revisit_ms"]["p99"], fixed["successful_revisit_ms"]["p99"]
            item["changing_minus_fixed"] = dict(
                no_success=changing["no_success"]-fixed["no_success"],
                failed_attempts=changing["failed_attempts"]-fixed["failed_attempts"],
                longest_gap_ms=changing["longest_unobserved_ms"]["maximum"]-fixed["longest_unobserved_ms"]["maximum"],
                revisit_p99_ms=None if x is None or y is None else x-y)
        compact(row["workloads"])
    return dict(schedule=plan["steady_schedule"], max_gap_ms=plan["max_gap_ms"], comparisons=comparisons)
