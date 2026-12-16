"""Check ordered admission of serial and prestarted children to one private job."""
from owned_module_benchmark import bracket, check, fields, identity
from owned_module_intervals import distribution
from owned_module_recovery import TIERS, check_membership, original_window, phase_campaign
from owned_module_steady import Sustained


def tiers(keys):
    return {label: sum((pid//4) % 3 == i for pid, _ in keys) for i, label in enumerate(TIERS)}


class Entry(Sustained):
    def __init__(self, events, name, schedule, *, preparation=None):
        self.width = schedule.get("entry_rounds", schedule.get("burst_rounds"))
        self.order = schedule["entry_order"]
        self.extra = preparation if preparation is not None else [0, 0]
        self.admission_slots = {}
        self.size = schedule["burst"] if name == "changing" else 0
        self.markers = []
        self.censuses = []
        super().__init__(events, name, schedule, prepared=self.size if "prepared" in self.order else 0)

    def wave_start(self, i):
        return self.warmup + (1+2*i)*self.width + sum(self.extra[:i])

    def schedule_events(self, name, schedule):
        expected = ["pace", "inventory"] * (self.warmup-1)
        period = ["pace", "inventory"] * self.width
        expected += ["steady", *period]
        if self.size:
            self.births[0, "prepared"] = self.size
        for i, mode in enumerate(self.order):
            start = self.wave_start(i)
            expected.append("pressure")
            if mode == "serial" and self.size:
                expected += ["serial"] * self.size
                self.births[start, "serial"] = self.size
            expected += ["attach"] * self.size + period
            expected += ["drain"] + ["exit"] * self.size + ["recovered"] + period
            if self.size:
                self.departures[start+self.width, "pressure_removed"] = self.size
        return expected

    def transition(self, event, previous, index, rounds, last_reply, population, live):
        step = len(self.markers)
        wave, stage = divmod(step, 3)
        kind = event["kind"]
        check(wave < 2, "extra entry marker")
        target = self.wave_start(wave) + (self.width+self.extra[wave] if stage else 0)
        check(kind == ("pressure", "drain", "recovered")[stage] and rounds == target,
              "misplaced entry marker")
        mode = self.order[wave]
        if kind == "recovered":
            check_membership(event, previous, population, live, retired_role=mode)
            check(last_reply == self.markers[-1][1], "dispatch during entry removal")
        else:
            fields(event, "kind at mode" if stage == 0 else "kind at", "entry boundary")
            bracket(event, previous, "at")
            if stage == 0:
                check(event["mode"] == mode, "wrong entry order")
        self.markers.append((event["at"], last_reply, index))
        return event["at"]

    def current_mode(self):
        check(1 <= len(self.markers) <= 6, "no active entry")
        return self.order[(len(self.markers)-1)//3]

    def attach(self, event, previous, index, rounds, population, live):
        fields(event, "kind key parent start end", "private job assignment")
        end = bracket(event, previous, "start", "end")
        key = identity(event["key"])
        mode = self.current_mode()
        pending = next((k for k, r in population.items() if r["role"] == mode and not r["member"]), None)
        check(len(self.markers) in (1, 4) and rounds == len(self.censuses) and
              key == pending == identity(event["parent"]) and key in live, "unexpected deferred identity or order")
        population[key].update(member=True, attach_event=index, attach_start=event["start"], attach_end=end)
        return end

    def retire(self, key, population, live):
        mode = self.current_mode()
        oldest = next((k for k, r in population.items() if r["role"] == mode and k in live and r["member"]), None)
        check(len(self.markers) in (2, 5) and key == oldest, "unexpected entry retirement")

    def exit_reason(self, rounds):
        return "pressure_removed"

    def selection(self, population, members, picked, loan, admission, number):
        super().selection(population, members, picked, loan, admission, number)
        self.censuses.append((admission, list(picked), loan))

    def phases(self, members, cutoff):
        start = self.setup_timeline()
        self.spans["assignment_ms"] = [(r["attach_start"], r["attach_end"]) for r in members if "attach_event" in r]
        def key(row):
            return identity(self.events[row["truth_event"]-1]["child"])

        original = [r for r in members if r["role"] == "initial"]
        check(len(original) == 12 and all(r["exit_boundary"] == "workload_cutoff" for r in original),
              "different original generations")
        event_ids = {key(r): r["truth_event"] for r in members}

        def selection(j):
            return [event_ids[k] for k in self.censuses[j][1]]

        warmup = self.phase(start, self.cut, self.warmup)
        warmup["initial"] = self.cohort(original, False)
        result = dict(boundary_event=self.cut_event, last_warmup_reply=self.last_warmup_reply,
                      initial_tiers=tiers([key(r) for r in original]), warmup=warmup, entries={})
        left = self.cut, self.last_warmup_reply
        for n, mode in enumerate(self.order):
            pressure, drain, recovered = self.markers[3*n:3*n+3]
            begin = self.wave_start(n)
            i = begin + self.extra[n]
            first_reply = self.steps[i-1]["admission_reply"]
            base = (left[0], pressure[0], left[1], pressure[1])
            span = (pressure[0], drain[0], pressure[1], drain[1])
            baseline = self.phase(*base[:2], self.width)
            baseline["initial"] = self.cohort(original, True, bounds=base)
            load = self.phase(*span[:2], self.width+self.extra[n])
            load["initial"] = self.cohort(original, True, bounds=span)
            removal = self.phase(drain[0], recovered[0], 0)
            removal["membership_rechecks"] = len(self.events[recovered[2]-1]["samples"])-1
            admission = self.censuses[i][0]
            extras = [r for r in members if r["role"] == mode]
            slots = self.admission_slots.get(mode, [i]*self.size)
            check(len(extras) == len(slots) == self.size and all(
                  r["exit_boundary"] == "pressure_removed" and
                  r.get("admission_reply") == self.steps[slot-1]["admission_reply"] and
                  r["admission"] == self.censuses[slot][0] for r, slot in zip(extras, slots)),
                  "entry not observed in the assigned census")
            waits = [entry_wait(r, self.events[r["truth_event"]-1]) for r in extras]
            initial = []
            choices = [(set(picked), loan) for _, picked, loan in self.censuses[begin-self.width:i+self.width]]
            for row in original:
                before = original_window(row, key(row), choices[:self.width], base)
                during = original_window(row, key(row), choices[self.width:], span)
                crossing = entry_gap(row, base, span)
                initial.append(dict(truth_event=row["truth_event"], baseline=before, pressure=during, **crossing))
            result["entries"][mode] = dict(
                ordinal=n+1, pressure_event=pressure[2], drain_event=drain[2], recovered_event=recovered[2],
                baseline=baseline, pressure=load, removal=removal, added_tiers=tiers([key(r) for r in extras]),
                previous_selection=selection(i-1), first_selection=selection(i), first_census_reply=first_reply,
                marker_to_admission_ms=admission-pressure[0], entry_waits=waits,
                entry_timings=entry_stats(waits), initial_crossings=initial,
                crossing_ms=distribution(r["crossing_ms"] for r in initial if r["crossing_ms"] is not None))
            left = recovered[:2]
        final = self.steps[-1]["admission_reply"] + len(self.censuses[-1][1])
        last = self.phase(left[0], cutoff, self.width)
        last["initial"] = self.cohort(original, True, bounds=(left[0], cutoff, left[1], final))
        result["recovery"] = last
        return result


def entry_wait(row, event):
    # The OS assignment happened inside the call bracket. Do not place
    # membership at a particular tick within it.
    ready, start, end = row["ready"], row["attach_start"], row["attach_end"]
    admission, success = row["admission"], row["first_success"]
    check(ready <= start <= end <= admission and (success is None or admission <= success),
          "invalid ready, assignment or admission bounds")
    return dict(truth_event=row["truth_event"], attach_event=row["attach_event"],
                admission_reply=row["admission_reply"], first_reply=row["first_qualified_reply"],
                launch_to_ready_ms=ready-event["launch"], ready_to_assignment_start_ms=start-ready,
                assignment_ms=end-start, assignment_end_to_admission_ms=admission-end,
                ready_to_admission_ms=admission-ready, admission_to_first_ms=None if success is None else success-admission,
                ready_to_first_ms=None if success is None else success-ready)


def entry_stats(waits):
    return dict(generations=len(waits), no_success=sum(w["first_reply"] is None for w in waits),
                **{k: distribution(w[k] for w in waits if w[k] is not None)
                   for k in ("launch_to_ready_ms", "ready_to_assignment_start_ms", "assignment_ms",
                             "assignment_end_to_admission_ms", "ready_to_admission_ms", "admission_to_first_ms",
                             "ready_to_first_ms")})


def entry_gap(row, base, pressure):
    # Count a crossing only with both witnesses in the adjacent phases.
    hits = row.get("hits", [])
    prev = next(((n, t) for n, t in reversed(hits) if base[2] < n <= base[3]), None)
    first = next(((n, t) for n, t in hits if pressure[2] < n <= pressure[3]), None)
    return dict(before_reply=prev[0] if prev else None, after_reply=first[0] if first else None,
                previous_to_marker_ms=pressure[0]-prev[1] if prev else None,
                marker_to_first_ms=first[1]-pressure[0] if first else None,
                crossing_ms=first[1]-prev[1] if prev and first else None)


def compare_entries(workload, first="serial", second="prepared"):
    entries = workload["phase_measurements"]["entries"]
    a, b = entries[first], entries[second]
    prior_rows = {r["truth_event"]: r for r in a["initial_crossings"]}
    paired = []
    for y in b["initial_crossings"]:
        x = prior_rows[y["truth_event"]]
        pressure = x["pressure"]["longest_unobserved_ms"] - y["pressure"]["longest_unobserved_ms"]
        prior = x["baseline"]["longest_unobserved_ms"] - y["baseline"]["longest_unobserved_ms"]
        paired.append(dict(truth_event=y["truth_event"], pressure_peak_ms=pressure, baseline_peak_ms=prior,
                           pressure_increase_ms=pressure-prior,
                           crossing_ms=None if x["crossing_ms"] is None or y["crossing_ms"] is None
                           else x["crossing_ms"]-y["crossing_ms"]))
    return dict(marker_to_admission_ms=a["marker_to_admission_ms"]-b["marker_to_admission_ms"],
                added_tiers_equal=a["added_tiers"] == b["added_tiers"], original_deltas=paired,
                **{k: distribution(r[k] for r in paired if r[k] is not None)
                   for k in ("pressure_peak_ms", "baseline_peak_ms", "pressure_increase_ms", "crossing_ms")})


def entry_campaign(plan, rows):
    result = phase_campaign(plan, rows, compare_entries, "first_entry", lambda setting: setting["entry_order"][0])
    return dict(result, direction="serial_minus_prepared")
