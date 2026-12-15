"""Reconstruct observation gaps from checked child lifetimes and native dispatch replies."""
from collections import Counter

from owned_module_benchmark import WORLDS, check, decimal, fields


def distribution(values):
    """Exact nearest ranks over this population. Empty samples have no latency."""
    ordered = sorted(values)
    n = len(ordered)

    def rank(percent):
        return ordered[(percent*n+99)//100-1] if n else None

    return dict(n=n, p50=rank(50), p95=rank(95), p99=rank(99), maximum=rank(100))


def upper(value):
    return (1 << (value or 0).bit_length())-1


def histogram(values):
    stats = distribution(values)
    return dict(samples=stats["n"], max_ms=stats["maximum"] or 0,
                p95_upper_ms=upper(stats["p95"]), p99_upper_ms=upper(stats["p99"]))


def check_service_bounds(actual, bounds):
    """Failure completion can precede reply emission. Test feasibility, not equality."""
    check(actual["samples"] == len(bounds), "different failure count")
    if not bounds:
        check(actual == histogram([]), "nonempty timing without failures")
        return
    # For a sample at a given rank, impose the lowest possible time in
    # its reported bucket. Sorted upper bounds must admit all these minima.
    low = 0
    maximum = actual["max_ms"]
    buckets = {p: actual[f"p{p}_upper_ms"] for p in (95, 99)}
    for i, bound in enumerate(sorted(bounds), 1):
        ranks = [v for p, v in buckets.items() if i == (p*len(bounds)+99)//100]
        low = max([low, maximum if i == len(bounds) else 0, *((v+1)//2 for v in ranks)])
        check(low <= min(bound, maximum) and all(upper(low) == v for v in ranks),
              "failure timing outside dispatch bounds")


class Timings:
    """Native debt is per census residency. Child windows survive census omissions."""

    def __init__(self):
        self.exact = {name: [] for name in ("first_observation_wait", "successful_revisit", "observed_service")}
        self.bounded = {name: [] for name in ("failed_service", "cancelled_service")}

    def dispatch(self, row, data, previous, reply):
        result = data["result"]
        check(result != "invalid_clock", "unusable dispatch clock")
        if result == "observed":
            tick = data["last_success"]
            self.exact["observed_service"].append(tick-data["start"])
            if previous is None:
                self.exact["first_observation_wait"].append(tick-row["source_first_seen"])
            else:
                self.exact["successful_revisit"].append(tick-previous)
            row.setdefault("hits", []).append((reply, tick))
        else:
            metric = "cancelled_service" if result == "cancelled" else "failed_service"
            self.bounded[metric].append(data["end"]-data["start"])

    def verify(self, ledger):
        check(decimal(ledger.get("invalid_clock_samples")) == 0, "clock errors in observation ledger")
        for name in (*self.exact, *self.bounded):
            row = ledger.get(name)
            fields(row, "samples max_ms p95_upper_ms p99_upper_ms", name)
            actual = {key: decimal(value) for key, value in row.items()}
            if name in self.exact:
                check(histogram(self.exact[name]) == actual, "different native timing for "+name)
            else:
                check_service_bounds(actual, self.bounded[name])

    def report(self, cases):
        return dict(by_generation=cohort(cases), native_ledger_ms={k: distribution(v) for k, v in self.exact.items()},
                    dispatch_upper_bounds_ms={k: distribution(v) for k, v in self.bounded.items()})


def window(row):
    start, end = row["ready"], row["window_end"]
    hits = row.get("hits", [])
    first = row.get("admission")
    times = [start, *(tick for _, tick in hits), end]
    check(times == sorted(times) and (not hits or first is not None and start <= first <= hits[0][1]) and
          (first is None or start <= first <= end), "observation outside child lifetime")
    gaps = [b-a for a, b in zip(times, times[1:])]
    peak = gaps.index(max(gaps))
    if not hits:
        phase = "never_observed"
    elif peak == 0:
        phase = "ready_to_first"
    elif peak == len(hits):
        phase = "tail"
    else:
        phase = "revisit"
    return dict(role=row["role"], end_event=row["window_end_event"], span_ms=end-start,
                right_censored=row["exit_boundary"] == "workload_cutoff",
                admission_reply=row.get("admission_reply"), ready_to_admission_ms=None if first is None else first-start,
                admission_to_first_ms=hits[0][1]-first if hits else None,
                ready_to_first_ms=hits[0][1]-start if hits else None,
                successes=[dict(reply=n, since_ready_ms=tick-start) for n, tick in hits],
                tail_ms=gaps[-1], longest_unobserved_ms=gaps[peak], longest_gap_phase=phase,
                gap_from_reply=hits[peak-1][0] if peak else None,
                gap_to_reply=hits[peak][0] if peak < len(hits) else None)


def population(rows):
    windows = [r["observation_window"] for r in rows]
    revisits = [b["since_ready_ms"]-a["since_ready_ms"] for w in windows
                for a, b in zip(w["successes"], w["successes"][1:])]
    return dict(generations=len(rows), never_admitted=sum(not r["admitted"] for r in rows),
                never_observed=sum(not w["successes"] for w in windows),
                right_censored=sum(w["right_censored"] for w in windows),
                successful_revisit_ms=distribution(revisits),
                **{key: distribution(w[key] for w in windows if w[key] is not None)
                   for key in ("ready_to_admission_ms", "ready_to_first_ms", "admission_to_first_ms",
                               "tail_ms", "longest_unobserved_ms")})


def cohort(cases):
    # Keep the original entrants, including the selected exit and replacements'
    # predecessors. Restricting to survivors would change the population.
    return dict(all=population(cases), initial=population([r for r in cases if r["observation_window"]["role"] == "initial"]))


def campaign_intervals(report, limit):
    """Each verified slot is paired. A missing run can never improve the verdict."""
    complete = report["counts"]["planned"] == report["counts"]["passed"]
    scopes = {name: [] for name in WORLDS}
    deltas = []
    for slot in report["attempts"]:
        if slot["workloads"] is None:
            continue
        peaks = {}
        for scope in slot["workloads"]:
            name = scope["workload"]
            scopes[name].extend(scope["cases"])
            peaks[name] = scope["observation_intervals"]["by_generation"]["initial"]["longest_unobserved_ms"]["maximum"]
        deltas.append(dict(slot=slot["slot"], changing_minus_fixed_ms=peaks["changing"]-peaks["fixed"]))
    result = dict(verified_slots=len(deltas), planned_slots=report["counts"]["planned"],
                  complete=complete, initial_max_gap_deltas=deltas, by_workload={})
    for name, cases in scopes.items():
        summary = cohort(cases)
        if limit is not None:
            for group, values in summary.items():
                windows = [r["observation_window"] for r in cases
                           if group == "all" or r["observation_window"]["role"] == "initial"]
                phases = Counter(w["longest_gap_phase"] for w in windows if w["longest_unobserved_ms"] > limit)
                exceeded = sum(phases.values())
                values["gap_budget"] = dict(max_gap_ms=limit, exceeded=exceeded, exceeded_by_phase=dict(sorted(phases.items())),
                    admitted_after_limit=sum((w["ready_to_admission_ms"] or 0) > limit for w in windows),
                    status="exceeded" if exceeded else "within_recorded_windows" if complete else "incomplete")
        result["by_workload"][name] = summary
    return result
