"""Replay foreground censuses while a separate launcher prepares owned children."""
from owned_module_benchmark import bracket, check, fields, study_condition, uint
from owned_module_burst import Burst, difference
from owned_module_entry import Entry, entry_gap
from owned_module_image import intersect, sweep_report
from owned_module_intervals import distribution
from owned_module_recovery import phase_campaign, selection_summary


class Pipeline(Burst):
    def __init__(self, events, name, manifest, collector, ready):
        self.batched = "batch_censuses" in manifest
        settings = study_condition(manifest)
        self.bind_image(manifest, collector, ready)
        self.mib = settings["image_mib"]
        order = settings["entry_order"]
        self.sweep, self.handoffs = {}, {}
        self.transfers = {mode: [] for mode in order}
        self.arrivals = {mode: {"ready": [], "attach": []} for mode in order}
        if name == "fixed":
            self.offsets = {mode: [0] for mode in order}
        elif self.batched:
            self.offsets = manifest["batch_censuses"]
        else:
            self.offsets = {"concurrent": [manifest["preparation_censuses"]], "blocking": [0]}
        extra = [self.offsets[mode][-1] for mode in order]
        width = settings.get("removal_rounds") or settings.get("admission_rounds") or settings["pipeline_rounds"]
        schedule = dict(settings, entry_rounds=width, steady_rounds=settings["steady_rounds"]+sum(extra))
        Entry.__init__(self, events, name, schedule, preparation=extra)

    def removal_events(self, mode):
        return ["exit"]*self.size

    def schedule_events(self, name, schedule):
        census = ["pace", "inventory"]
        period = census * self.width
        expected = census * (self.warmup-1) + ["image_begin", "steady"] + period
        for i, mode in enumerate(self.order):
            expected.append("pressure")
            slots = self.admission_slots[mode] = []
            size = self.size // len(self.offsets[mode])
            prior = 0
            for offset in self.offsets[mode]:
                start = self.wave_start(i) + offset
                expected += census*(offset-prior) + ["handoff"] + [mode]*size + ["attach"]*size
                prior = offset
                if size:
                    self.births[start, mode] = size
                    slots.extend([start]*size)
            expected += period + ["drain"] + self.removal_events(mode) + ["recovered"] + period
            if self.size:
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
            self.last_qpc = self.launch_qpc = self.pressure_qpc = start
            self.launch_ms = event.get("at")
        return super().transition(event, previous, index, rounds, last_reply, population, live)

    def handoff(self, event, previous, index, rounds, last_reply):
        fields(event, "kind at mode end_qpc preparation_censuses", "launcher handoff")
        mode = self.current_mode()
        wave = self.order.index(mode)
        ordinal = len(self.transfers[mode])
        offsets = self.offsets[mode]
        check(ordinal < len(offsets) and mode == event["mode"] and
              uint(event["preparation_censuses"]) == offsets[ordinal] and
              rounds == self.wave_start(wave)+offsets[ordinal], "wrong handoff or preparation count")
        at = bracket(event, previous, "at")
        end = uint(event["end_qpc"])
        check(end >= self.last_qpc and (at-self.markers[-1][0]-32)*self.hz <= (end-self.pressure_qpc)*1000,
              "handoff precedes preparation work")
        self.last_qpc = end
        self.handoffs[mode] = (at, last_reply, index)
        self.transfers[mode].append(self.handoffs[mode])
        return at

    def arrival(self, event):
        if event["kind"] == "attach":
            return super().arrival(event)
        # The next packet can already be queued when this one is
        # accepted. Order readiness on the serial producer's timeline,
        # independent of handoffs and foreground census completions.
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

    @staticmethod
    def launch_intersections(arrivals, limits):
        for start, end in arrivals["ready"]:
            a, b = max(start, limits[0]), min(end, limits[1])
            if a < b:
                yield a, b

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
            incremental = mode in ("incremental", "serial_exit", "batch_exit")
            staged, resident, incoming, simultaneous, early = [], [], [], [], []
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
                            simultaneous.extend(self.launch_intersections(arrivals, limits))
                        else:
                            resident.append(limits)
                    elif row["role"] == mode and reply == row["first_qualified_reply"]:
                        incoming.append(limits)
                        if incremental and reply <= handoff[1]:
                            early.extend(self.launch_intersections(arrivals, limits))
            launch = intersect(arrivals["ready"], slices)
            first = intersect(incoming, slices)
            during = intersect(simultaneous, slices)
            after = intersect(resident, slices)
            verified = bool(after["overlapping_ticks"] and (not self.size or
                (launch["slice_completions"] and launch["overlapping_ticks"] and first["overlapping_ticks"] and
                 (mode == "blocking" or during["overlapping_ticks"]))))
            result[mode] = dict(launch=launch, assignment=intersect(arrivals["attach"], slices),
                                preparation_success=intersect(staged, slices), resident_success=after,
                                first_success=first, launch_dispatch_intersections=during, verified=verified)
            if incremental:
                early_overlap = intersect(early, slices)
                result[mode]["early_success_intersections"] = early_overlap
                if self.size and not early_overlap["overlapping_ticks"]:
                    result[mode]["verified"] = False
        work["pipeline_overlap"] = result
        work["pipeline_verified"] = work["overlap_verified"] and all(r["verified"] for r in result.values())
        return work

    def batch_summary(self, wave, mode, item, pressure):
        offsets = self.offsets[mode]
        size = self.size // len(offsets)
        full = item.pop("first_census_reply")
        item.update(full_census_reply=full, before_full_selection=item.pop("previous_selection"),
                    full_selection=item.pop("first_selection"), admission_batches=[])
        batches = item["admission_batches"]
        check(len(self.transfers[mode]) == len(offsets), "missing batch handoff")
        if size:
            for i, (at, previous, event) in enumerate(self.transfers[mode]):
                slot = self.wave_start(wave)+offsets[i]
                admission = self.censuses[slot][0]
                reply = self.steps[slot-1]["admission_reply"]
                waits = item["entry_waits"][i*size:(i+1)*size]
                check(previous+1 == reply and len(waits) == size and
                      all(w["admission_reply"] == reply for w in waits), "batch missed its own census")
                batches.append(dict(ordinal=i+1, handoff_event=event, admission_reply=reply,
                                    preparation_censuses=offsets[i], marker_to_admission_ms=admission-pressure[0],
                                    handoff_to_admission_ms=admission-at, generations=len(waits),
                                    first_before_full=sum(w["first_reply"] is not None and w["first_reply"] < full
                                                          for w in waits),
                                    ready_to_first_ms=distribution(w["ready_to_first_ms"] for w in waits
                                                                   if w["first_reply"] is not None)))
        item.update(batch_count=len(batches), first_before_full=sum(b["first_before_full"] for b in batches),
                    marker_to_first_batch_ms=batches[0]["marker_to_admission_ms"] if batches else None)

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
            if self.batched:
                self.batch_summary(wave, mode, item, pressure)
            for pair in item["initial_crossings"]:
                pair["admission_crossing"] = entry_gap(original[pair["truth_event"]],
                    (prior[0], admission, prior[1], handoff[1]), (admission, drain[0], handoff[1], drain[1]))
            item["admission_crossing_ms"] = distribution(p["admission_crossing"]["crossing_ms"]
                for p in item["initial_crossings"] if p["admission_crossing"]["crossing_ms"] is not None)
        return result


def compare_pipeline(workload, first="concurrent", second="blocking"):
    result = difference(workload, first, second)
    entries = workload["phase_measurements"]["entries"]
    crossings = {mode: {p["truth_event"]: p["admission_crossing"]["crossing_ms"]
                        for p in entry["initial_crossings"]} for mode, entry in entries.items()}
    for delta in result["original_deltas"]:
        a, b = (crossings[m][delta["truth_event"]] for m in (first, second))
        delta["admission_crossing_ms"] = None if a is None or b is None else a-b
    result["admission_crossing_ms"] = distribution(d["admission_crossing_ms"] for d in result["original_deltas"]
                                                   if d["admission_crossing_ms"] is not None)
    return result


def compare_admission(workload):
    result = compare_pipeline(workload, "incremental", "whole")
    entries = workload["phase_measurements"]["entries"]
    # The originals are paired by generation. Each wave gets fresh
    # newcomers, so compare ranks of the groups, never individual PIDs.
    changes = {}
    for label in ("ready_to_admission_ms", "admission_to_first_ms", "ready_to_first_ms"):
        a, b = (entries[mode]["entry_timings"][label] for mode in ("incremental", "whole"))
        changes[label] = {rank: a[rank]-b[rank] if a["n"] and b["n"] else None
                          for rank in ("p50", "p95", "p99", "maximum")}
    result["newcomer_rank_deltas"] = changes
    return result


def admission_campaign(plan, rows):
    return pipeline_campaign(plan, rows, compare_admission, "incremental_minus_whole")


def pipeline_campaign(plan, rows, compare=compare_pipeline, direction="concurrent_minus_blocking"):
    def withheld(row):
        if not row["passed"]:
            return "workload_failed"
        if not all(job["phase_measurements"]["image_work"]["pipeline_verified"] for job in row["workloads"]):
            return "no_verified_overlap"
        return None

    result = phase_campaign(plan, rows, compare, "image_mib", lambda s: s["image_mib"], withheld=withheld)
    return dict(result, direction=direction)
