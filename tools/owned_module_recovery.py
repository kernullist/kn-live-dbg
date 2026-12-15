"""Compare the same original job members before, during and after churn."""
from owned_module_benchmark import bracket, check, fields, uint
from owned_module_intervals import campaign_intervals, distribution
from owned_module_steady import Sustained, compact
from owned_module_study import uncertain_slots


TIERS = ("watched", "priority", "background")


def check_membership(event, previous, population, live, *, retired_role=None):
    fields(event, "kind start at samples", "recovered membership")
    bracket(event, previous, "start", "at")
    expected = {k[0] for k in live if population[k]["member"]}
    retired = {k[0] for k, r in population.items() if r["exit_boundary"] == "pressure_removed"
               and (retired_role is None or r["role"] == retired_role)}
    allowed = expected | retired
    check(len(expected) == 12 and expected.isdisjoint(retired), "unexpected population after drain")
    samples = event["samples"]
    check(type(samples) is list and 1 <= len(samples) <= 101, "invalid membership sample count")
    now = event["start"]
    for i, sample in enumerate(samples, 1):
        fields(sample, "at assigned pids", "recovery membership observation")
        now = bracket(sample, now, "at")
        pids = sample["pids"]
        check(type(pids) is list and len(expected) <= len(pids) <= len(allowed) and
              all(uint(pid, 0xffffffff) > 4 for pid in pids) and pids == sorted(set(pids)) and
              expected <= set(pids) <= allowed, "unexpected recovery membership")
        assigned = uint(sample["assigned"], len(allowed))
        check(assigned >= len(expected), "undercounted job membership")
        settled = assigned == len(pids) == len(expected)
        check(settled == (i == len(samples)), "recovery requires the first exact membership observation")
    check(now == event["at"] and now-event["start"] <= 1000, "recovery witness outside deadline")


class Recovery(Sustained):
    def __init__(self, events, name, schedule):
        super().__init__(events, name, schedule)
        self.width = schedule["phase_rounds"]
        self.markers = {}
        self.selections = []

    def exit_reason(self, rounds):
        if rounds == self.warmup + 2*self.width:
            return "pressure_removed"
        return "scheduled_replacement"

    def transition(self, event, previous, index, rounds, last_reply, population, live):
        kind = event["kind"]
        expected = self.warmup + (1 if kind == "pressure" else 2)*self.width
        check(rounds == expected and kind not in self.markers, "misplaced recovery marker")
        if kind == "recovered":
            check_membership(event, previous, population, live)
            self.recheck_count = len(event["samples"])-1
            self.membership_ms = event["at"]-event["start"]
        else:
            fields(event, "kind at", "recovery boundary")
            bracket(event, previous, "at")
        self.markers[kind] = (event["at"], index, last_reply)
        return event["at"]

    def selection(self, population, members, picked, loan, admission, number):
        super().selection(population, members, picked, loan, admission, number)
        self.selections.append((set(picked), loan))

    def phases(self, members, cutoff):
        start = self.setup_timeline()
        original = [r for r in members if r["role"] == "initial"]
        growth = [r for r in members if r["role"] == "growth"]
        replacements = [r for r in members if r["role"] == "replacement"]
        check(len(original) == 12 and all(r["exit_boundary"] == "workload_cutoff" for r in original),
              "original generation lost during recovery")
        warmup = self.phase(start, self.cut, self.warmup)
        warmup["initial"] = self.cohort(original, False)
        pressure, drain, recovered = (self.markers[k] for k in ("pressure", "drain", "recovered"))
        check(drain[2] == recovered[2], "dispatch during removal")
        final = 1+sum(1+len(chosen) for chosen, _ in self.selections)
        bounds = dict(baseline=(self.cut, pressure[0], self.last_warmup_reply, pressure[2]),
                      pressure=(pressure[0], drain[0], pressure[2], drain[2]),
                      recovery=(recovered[0], cutoff, recovered[2], final))
        removal = self.phase(drain[0], recovered[0], 0)
        removal.update(removed=sum(r["exit_boundary"] == "pressure_removed" for r in members),
                       membership_rechecks=self.recheck_count, membership_wait_ms=self.membership_ms)
        markers = {k: dict(truth_event=v[1], preceding_reply=v[2]) for k, v in self.markers.items()}
        result = dict(boundary_event=self.cut_event, last_warmup_reply=self.last_warmup_reply,
                      before_census_controls=len(members)-len(original)-len(growth)-len(replacements),
                      recovery_markers=markers, warmup=warmup, removal=removal)
        pairs = []
        for row in original:
            key = tuple(self.events[row["truth_event"]-1]["child"])
            tier = TIERS[(key[0]//4) % 3]
            before = [(n, t) for n, t in row.get("hits", []) if n <= drain[2]]
            after = [(n, t) for n, t in row.get("hits", []) if n > recovered[2]]
            a, first = before[-1] if before else (None, row["ready"])
            b, last = after[0] if after else (None, cutoff)
            crossing = dict(gap_from_reply=a, gap_to_reply=b, gap_ms=last-first,
                            recovered_to_first_ms=last-recovered[0] if after else None,
                            elapsed_parts=self.elapsed(first, last))
            pair = dict(truth_event=row["truth_event"], tier=tier, removal_gap=crossing)
            for i, (label, limits) in enumerate(bounds.items()):
                left = self.warmup + i*self.width
                choices = self.selections[left:left+self.width]
                pair[label] = original_window(row, key, choices, limits)
            pairs.append(pair)
        result["original_trajectories"] = pairs
        for label, limits in bounds.items():
            phase = self.phase(limits[0], limits[1], self.width)
            phase["initial"] = self.cohort(original, True, bounds=limits)
            phase["selection_by_tier"] = selection_summary(pairs, label, self.width)
            if label == "pressure":
                phase["growth"] = self.cohort(growth, True, bounds=limits)
                phase["replacement"] = self.cohort(replacements, True, bounds=limits)
            result[label] = phase
        result["recovered_to_first_ms"] = distribution(p["removal_gap"]["recovered_to_first_ms"] for p in pairs
                                                       if p["removal_gap"]["gap_to_reply"] is not None)
        return result


def original_window(row, key, choices, bounds):
    start, end, previous, final = bounds
    successes = [tick for n, tick in row.get("hits", []) if previous < n <= final]
    selected = loans = skipped = longest = 0
    for chosen, loan in choices:
        loans += loan == key
        if key in chosen:
            selected += 1
            skipped = 0
        else:
            skipped += 1
            longest = max(skipped, longest)
    check(selected == sum(previous < n <= final for n, _ in row.get("dispatches", [])),
          "selection and dispatch windows differ")
    edges = [start, *successes, end]
    return dict(selected=selected, not_selected=len(choices)-selected, longest_skip_censuses=longest,
                reservations=loans, successes=len(successes), failed_attempts=selected-len(successes),
                longest_unobserved_ms=max(b-a for a, b in zip(edges, edges[1:])))


def selection_summary(pairs, label, width):
    result = {}
    for tier in TIERS:
        group = [p[label] for p in pairs if p["tier"] == tier]
        totals = {k: sum(r[k] for r in group) for k in
                  ("selected", "not_selected", "reservations", "successes", "failed_attempts")}
        result[tier] = dict(generations=len(group), opportunities=width*len(group), **totals,
                            longest_skip_censuses=max((r["longest_skip_censuses"] for r in group), default=None))
    return result


def changes(workload):
    phases = workload["phase_measurements"]
    baseline = phases["baseline"]["initial"]
    result = {}
    for label in ("pressure", "recovery"):
        actual = phases[label]["initial"]
        x, y = actual["successful_revisit_ms"]["p99"], baseline["successful_revisit_ms"]["p99"]
        differences = [p[label]["longest_unobserved_ms"]-p["baseline"]["longest_unobserved_ms"]
                       for p in phases["original_trajectories"]]
        result[label+"_minus_baseline"] = dict(
            longest_gap_ms=actual["longest_unobserved_ms"]["maximum"]-baseline["longest_unobserved_ms"]["maximum"],
            revisit_p99_ms=x-y if x is not None and y is not None else None,
            no_success=actual["no_success"]-baseline["no_success"],
            generations_worse=sum(d > 0 for d in differences),
            original_gap_deltas_ms=distribution(differences))
    return result


def recovery_campaign(plan, rows):
    return phase_campaign(plan, rows, changes, "replace_every", lambda setting: setting["replace_every"])


def phase_campaign(plan, rows, compare, group_name, group_value, *, size_key="burst", withheld=None):
    # Check overlap before splitting by setting. Even a run in another
    # group can interfere with a comparison on the same host.
    uncertain = uncertain_slots(rows)
    groups, comparisons = {}, []
    for row in rows:
        setting = row["condition"]
        groups.setdefault((setting[size_key], group_value(setting)), []).append(row)
        item = dict(slot=row["slot"], withheld=None, by_workload=None)
        if row["workloads"] is None:
            item["withheld"] = "no_verified_package"
        elif row["slot"] in uncertain:
            item["withheld"] = "order_or_overlap"
        elif withheld:
            item["withheld"] = withheld(row)
        if item["withheld"] is None:
            item["by_workload"] = {w["workload"]: compare(w) for w in row["workloads"]}
        comparisons.append(item)
    conditions = []
    excluded = {c["slot"] for c in comparisons if c["withheld"] is not None}
    for (burst, value), slots in groups.items():
        counts = dict(planned=len(slots), passed=sum(r["passed"] for r in slots))
        windows = campaign_intervals(dict(attempts=slots, counts=counts), plan["max_gap_ms"])
        windows["initial_max_gap_deltas"] = [d for d in windows["initial_max_gap_deltas"] if d["slot"] not in excluded]
        conditions.append(dict(**{size_key: burst, group_name: value}, slots=[r["slot"] for r in slots],
                               verified=windows["verified_slots"], **counts, observation_intervals=windows))
    for row in rows:
        if row["workloads"] is not None:
            compact(row["workloads"])
    return dict(max_gap_ms=plan["max_gap_ms"], conditions=conditions, comparisons=comparisons)
