"""Replay foreground censuses while a separate launcher prepares owned children."""
from owned_module_benchmark import bracket, check, fields, uint
from owned_module_burst import Burst, difference
from owned_module_entry import Entry, entry_gap
from owned_module_image import intersect, sweep_report
from owned_module_intervals import distribution
from owned_module_recovery import phase_campaign, selection_summary


class Pipeline(Burst):
    def __init__(self, events, name, manifest, collector, ready):
        settings = manifest["pipeline_schedule"]
        self.bind_image(manifest, collector, ready)
        self.mib = settings["image_mib"]
        self.sweep, self.handoffs = {}, {}
        self.arrivals = {mode: {"ready": [], "attach": []} for mode in settings["entry_order"]}
        count = manifest["preparation_censuses"] if name == "changing" else 0
        schedule = dict(settings, entry_rounds=settings["pipeline_rounds"],
                        steady_rounds=settings["steady_rounds"]+count)
        Entry.__init__(self, events, name, schedule, preparation=count)

    def schedule_events(self, name, schedule):
        census = ["pace", "inventory"]
        period = census * self.width
        expected = census * (self.warmup-1) + ["image_begin", "steady"] + period
        for i, mode in enumerate(self.order):
            start = self.wave_start(i) + self.extra[i]
            expected += ["pressure"] + census*self.extra[i] + ["handoff"]
            expected += [mode]*self.size + ["attach"]*self.size + period
            expected += ["drain"] + ["exit"]*self.size + ["recovered"] + period
            if self.size:
                self.births[start, mode] = self.size
                self.departures[start+self.width, "pressure_removed"] = self.size
        return expected + ["image_end"]

    def marker(self, event, replies, previous, index, rounds):
        kind = event["kind"]
        check((kind == "image_begin" and rounds == self.warmup) or
              (kind == "image_end" and rounds == self.rounds), "misplaced continuous sweep")
        payload, _, previous = self.request(event, replies, previous, index)
        self.sweep[kind] = (len(self.requests)-1, (self.requests[-1][1], payload))
        if kind == "image_end":
            self.end_ms = event["start"]
        return previous

    def transition(self, event, previous, index, rounds, last_reply, population, live):
        if event["kind"] == "pressure":
            event = event.copy()
            start = uint(event.pop("begin_qpc", None))
            check(self.last_qpc <= start, "preparation precedes the last observation")
            self.last_qpc = self.launch_qpc = start
        return super().transition(event, previous, index, rounds, last_reply, population, live)

    def handoff(self, event, previous, index, rounds, last_reply):
        fields(event, "kind at mode end_qpc preparation_censuses", "launcher handoff")
        wave = len(self.handoffs)
        mode = self.current_mode()
        check(wave < 2 and mode == event["mode"] == self.order[wave] and
              uint(event["preparation_censuses"]) == self.extra[wave] and
              rounds == self.wave_start(wave)+self.extra[wave], "wrong handoff or preparation count")
        at = bracket(event, previous, "at")
        end = uint(event["end_qpc"])
        self.launch_ms = self.markers[-1][0]
        check(end >= self.last_qpc and (at-self.launch_ms-32)*self.hz <= (end-self.launch_qpc)*1000,
              "handoff precedes preparation work")
        self.last_qpc = end
        self.handoffs[mode] = (at, last_reply, index)
        return at

    def arrival(self, event):
        if event["kind"] == "attach":
            return super().arrival(event)
        # Ready receipts are buffered until join. Only the launcher's
        # clock advances here, independently of the completed censuses.
        record = event.copy()
        start = uint(record.pop("begin_qpc", None))
        end = uint(record.pop("end_qpc", None))
        mode = self.current_mode()
        check(mode in self.handoffs and mode == event["role"] and self.launch_qpc <= start <= end <= self.last_qpc,
              "launch outside its preparation window")
        check((uint(event.get("confirmed"))-uint(event.get("launch"))-32)*self.hz <= (end-start)*1000,
              "launch counter cannot cover readiness")
        self.launch_qpc = end
        self.arrivals[mode]["ready"].append((start, end))
        return record

    def check_ready(self, event):
        self.launch_ms = bracket(event, self.launch_ms, "launch", "ready", "confirmed")
        check(self.launch_ms <= self.handoffs[self.current_mode()][0], "late launcher confirmation")

    def overlap(self, members):
        low, opening = self.sweep["image_begin"]
        high, closing = self.sweep["image_end"]
        work = sweep_report(True, self.mib, self.hz, opening, closing, self.requests[low+1:high])
        slices = closing[1]["sweep_slices"]
        result = {}
        for wave, mode in enumerate(self.order):
            arrivals = self.arrivals[mode]
            check(all(len(v) == self.size for v in arrivals.values()), "incomplete preparation")
            pressure, drain = self.markers[3*wave:3*wave+2]
            handoff = self.handoffs[mode]
            staged, resident, incoming, simultaneous = [], [], [], []
            for row in members:
                for reply, _ in row.get("hits", []):
                    if not pressure[1] < reply <= drain[1]:
                        continue
                    op, limits = self.requests[reply-2]
                    check(op == "dispatch", "unbound pipeline observation")
                    if row["role"] == "initial":
                        if reply <= handoff[1]:
                            staged.append(limits)
                            # Intersect successful native dispatches with
                            # serial launch brackets before counting slices.
                            for start, end in arrivals["ready"]:
                                a, b = max(start, limits[0]), min(end, limits[1])
                                if a < b:
                                    simultaneous.append((a, b))
                        else:
                            resident.append(limits)
                    elif row["role"] == mode and reply == row["first_qualified_reply"]:
                        incoming.append(limits)
            launch = intersect(arrivals["ready"], slices)
            first = intersect(incoming, slices)
            during = intersect(simultaneous, slices)
            after = intersect(resident, slices)
            verified = bool(after["overlapping_ticks"] and (not self.size or
                (launch["slice_completions"] and launch["overlapping_ticks"] and first["overlapping_ticks"] and
                 (mode != "concurrent" or during["overlapping_ticks"]))))
            result[mode] = dict(launch=launch, assignment=intersect(arrivals["attach"], slices),
                                preparation_success=intersect(staged, slices), resident_success=after,
                                first_success=first, launch_dispatch_intersections=during, verified=verified)
        work["pipeline_overlap"] = result
        work["pipeline_verified"] = work["overlap_verified"] and all(r["verified"] for r in result.values())
        return work

    def phases(self, members, cutoff):
        result = Entry.phases(self, members, self.end_ms)
        result.update(first_qpc=self.first_qpc, last_qpc=self.last_qpc, image_work=self.overlap(members))
        self.service_windows(result, members, (self.end_ms, len(self.requests)))
        original = {r["truth_event"]: r for r in members if r["role"] == "initial"}
        for wave, mode in enumerate(self.order):
            item = result["entries"][mode]
            pressure, drain = self.markers[3*wave:3*wave+2]
            handoff = self.handoffs[mode]
            prior = self.markers[2] if wave else (self.cut, self.last_warmup_reply)
            admission = pressure[0]+item["marker_to_admission_ms"]
            check(handoff[1]+1 == item["first_census_reply"], "handoff without immediate admission")
            item.update(handoff_event=handoff[2], preparation_censuses=self.extra[wave],
                        preparation_ms=handoff[0]-pressure[0], handoff_to_admission_ms=admission-handoff[0],
                        resident_selection_by_tier=selection_summary(item["initial_crossings"], "resident", self.width))
            for pair in item["initial_crossings"]:
                pair["admission_crossing"] = entry_gap(original[pair["truth_event"]],
                    (prior[0], admission, prior[1], handoff[1]), (admission, drain[0], handoff[1], drain[1]))
            item["admission_crossing_ms"] = distribution(p["admission_crossing"]["crossing_ms"]
                for p in item["initial_crossings"] if p["admission_crossing"]["crossing_ms"] is not None)
        return result


def compare_pipeline(workload):
    result = difference(workload, "concurrent", "blocking")
    entries = workload["phase_measurements"]["entries"]
    crossings = {mode: {p["truth_event"]: p["admission_crossing"]["crossing_ms"]
                        for p in entry["initial_crossings"]} for mode, entry in entries.items()}
    for delta in result["original_deltas"]:
        a, b = (crossings[m][delta["truth_event"]] for m in ("concurrent", "blocking"))
        delta["admission_crossing_ms"] = None if a is None or b is None else a-b
    result["admission_crossing_ms"] = distribution(d["admission_crossing_ms"] for d in result["original_deltas"]
                                                   if d["admission_crossing_ms"] is not None)
    return result


def pipeline_campaign(plan, rows):
    def withheld(row):
        if not row["passed"]:
            return "workload_failed"
        if not all(job["phase_measurements"]["image_work"]["pipeline_verified"] for job in row["workloads"]):
            return "no_verified_overlap"
        return None

    result = phase_campaign(plan, rows, compare_pipeline, "image_mib", lambda s: s["image_mib"], withheld=withheld)
    return dict(result, direction="concurrent_minus_blocking")
