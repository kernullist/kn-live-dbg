"""Compare arriving and resident module cohorts during verified image work."""
from owned_module_benchmark import check, identity, uint
from owned_module_entry import Entry, compare_entries, entry_gap
from owned_module_image import ImageRequests, intersect, sweep_report
from owned_module_intervals import distribution
from owned_module_recovery import TIERS, original_window, phase_campaign, selection_summary


ON = "with_image"
OFF = "without_image"


class Burst(ImageRequests, Entry):
    def __init__(self, events, name, manifest, collector, ready):
        settings = manifest["burst_schedule"]
        self.bind_image(manifest, collector, ready)
        self.mib = settings["image_mib"]
        self.sweep = {}
        self.arrivals = {mode: {"ready": [], "attach": []} for mode in settings["entry_order"]}
        super().__init__(events, name, settings)

    def schedule_events(self, name, schedule):
        period = ["pace", "inventory"] * self.width
        expected = ["pace", "inventory"] * (self.warmup-1) + ["steady"] + period
        for i, mode in enumerate(self.order):
            start = self.wave_start(i)
            expected.append("image_begin" if mode == ON else "pressure")
            expected += [mode]*self.size + ["attach"]*self.size + period
            expected.append("image_end" if mode == ON else "drain")
            expected += ["exit"]*self.size + ["recovered"] + period
            if self.size:
                self.births[start, mode] = self.size
                self.departures[start+self.width, "pressure_removed"] = self.size
        return expected

    def arrival(self, event):
        # The controller brackets the complete launch/confirmation or
        # assignment/check operation. Preserve the ordinary actor checks.
        record = event.copy()
        start = uint(record.pop("begin_qpc", None))
        end = uint(record.pop("end_qpc", None))
        check(self.last_qpc <= start <= end and len(self.markers) in (1, 4),
              "arrival outside its controller interval")
        if event["kind"] == "ready":
            earlier, later = event.get("launch"), event.get("confirmed")
        else:
            earlier, later = event.get("start"), event.get("end")
        check((uint(later)-uint(earlier)-32)*self.hz <= (end-start)*1000,
              "arrival counter cannot cover the recorded operation")
        self.last_qpc = end
        self.arrivals[self.current_mode()][event["kind"]].append((start, end))
        return record

    def marker(self, event, replies, previous, index, rounds):
        wave, stage = divmod(len(self.markers), 3)
        kind = event["kind"]
        check(wave < 2 and self.order[wave] == ON and stage < 2 and
              kind == ("image_begin", "image_end")[stage] and
              rounds == self.warmup+(2*wave+1+stage)*self.width, "misplaced burst sweep")
        payload, reply, previous = self.request(event, replies, previous, index)
        # Include startup in pressure and shutdown in removal. Marker
        # responses have no observations and cannot count as dispatches.
        self.markers.append((event["start"], reply, index))
        self.sweep[kind] = (len(self.requests)-1, (self.requests[-1][1], payload))
        return previous

    def overlap(self, members):
        low, opening = self.sweep["image_begin"]
        high, closing = self.sweep["image_end"]
        work = sweep_report(True, self.mib, self.hz, opening, closing, self.requests[low+1:high])
        slices = closing[1]["sweep_slices"]
        arrivals = self.arrivals[ON]
        for mode in self.order:
            check(all(len(v) == self.size for v in self.arrivals[mode].values()), "incomplete arrival bounds")
        # The initial ready response is reply 1. All subsequent pre-finish
        # replies have a native request bracket, including the two markers.
        def spans(role, first_only):
            result = []
            for row in members:
                if row["role"] != role:
                    continue
                for reply, _ in row.get("dispatches", []):
                    if not low < reply-2 < high:
                        continue
                    if first_only and reply != row["first_qualified_reply"]:
                        continue
                    op, limits = self.requests[reply-2]
                    check(op == "dispatch", "unbound arrival dispatch")
                    result.append(limits)
            return result

        launch = intersect(arrivals["ready"], slices)
        assigned = intersect(arrivals["attach"], slices)
        original = intersect(spans("initial", False), slices)
        incoming = intersect(spans(ON, False), slices)
        first = intersect(spans(ON, True), slices)
        work["burst_overlap"] = dict(launch=launch, assignment=assigned, original=original,
                                     incoming=incoming, first_success=first)
        work["burst_verified"] = bool(work["overlap_verified"] and original["overlapping_ticks"] and
            (not self.size or (launch["slice_completions"] and launch["overlapping_ticks"] and
                               first["overlapping_ticks"])))
        return work

    def phases(self, members, cutoff):
        result = super().phases(members, cutoff)
        result.update(first_qpc=self.first_qpc, last_qpc=self.last_qpc, image_work=self.overlap(members))
        return self.service_windows(result, members, (cutoff, 1+len(self.requests)))

    def service_windows(self, result, members, final):
        original = {r["truth_event"]: r for r in members if r["role"] == "initial"}
        for wave, mode in enumerate(self.order):
            item = result["entries"][mode]
            start, drain, removed = self.markers[3*wave:3*wave+3]
            next_start = self.markers[3] if wave == 0 else final
            slot = self.wave_start(wave) + self.extra[wave]
            # Baseline and recovery use the same replies between waves.
            # Resident excludes the interval spent bringing in new children.
            pressure = start[0], drain[0], start[1], drain[1]
            resident = self.censuses[slot][0], drain[0], item["first_census_reply"]-1, drain[1]
            recovery = removed[0], next_start[0], removed[1], next_start[1]
            choices = [(set(p), loan) for _, p, loan in self.censuses[slot:slot+2*self.width]]
            for pair in item["initial_crossings"]:
                row = original[pair["truth_event"]]
                key = identity(self.events[row["truth_event"]-1]["child"])
                pair.update(tier=TIERS[(key[0]//4) % 3],
                            resident=original_window(row, key, choices[:self.width], resident),
                            recovery=original_window(row, key, choices[self.width:], recovery),
                            drain_crossing=entry_gap(row, pressure, recovery))
            item["selection_by_tier"] = selection_summary(item["initial_crossings"], "pressure", self.width+self.extra[wave])
            item["resident"] = self.phase(*resident[:2], self.width)
            item["resident"]["initial"] = self.cohort(original.values(), True, bounds=resident)
            item["pressure"]["added"] = self.cohort([r for r in members if r["role"] == mode], True, bounds=pressure)
            item["drain_crossing_ms"] = distribution(p["drain_crossing"]["crossing_ms"]
                for p in item["initial_crossings"] if p["drain_crossing"]["crossing_ms"] is not None)
        return result


def difference(workload, first=ON, second=OFF):
    result = compare_entries(workload, first, second)
    entries = workload["phase_measurements"]["entries"]
    pairs = {mode: {p["truth_event"]: p for p in entries[mode]["initial_crossings"]} for mode in (first, second)}
    for label in ("resident", "recovery"):
        for delta in result["original_deltas"]:
            a, b = (pairs[mode][delta["truth_event"]][label] for mode in (first, second))
            delta[label+"_peak_ms"] = a["longest_unobserved_ms"] - b["longest_unobserved_ms"]
        result[label+"_peak_ms"] = distribution(r[label+"_peak_ms"] for r in result["original_deltas"])
    return result


def burst_campaign(plan, rows):
    def withheld(row):
        if not row["passed"]:
            return "workload_failed"
        if not all(job["phase_measurements"]["image_work"]["burst_verified"] for job in row["workloads"]):
            return "no_verified_overlap"
        return None

    result = phase_campaign(plan, rows, difference, "image_mib", lambda s: s["image_mib"], withheld=withheld)
    return dict(result, direction="with_image_minus_without_image")
