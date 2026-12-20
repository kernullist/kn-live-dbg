"""Replay diagnostic queue bounds and locked writer waits in private page-pacing recordings."""
import argparse
from bisect import bisect_right
import json
from pathlib import Path
import runpy
import sys


HERE = Path(__file__).resolve()
B = runpy.run_path(str(HERE.with_name("balanced_page_pacing.py")))
R, P, C, E, check = (B[k] for k in ("R", "P", "C", "E", "check"))
u, PAGES, EVENTS, LEAD = (P[k] for k in ("u", "PAGES", "EVENTS", "LEAD"))
DRAIN = P["A"]["DRAIN"]
THRESHOLD, CAPACITY = DRAIN["THRESHOLD"], DRAIN["LIMIT"]
OTHER = EVENTS - 2 * PAGES
SCHEMA = "kn.page_queue_evidence.v1"
SOURCE = C["sha"](HERE.read_bytes())


def check_sources():
    B["check_sources"]()
    check(C["sha"](HERE.read_bytes()) == SOURCE, "queue reader changed")


class Queue:
    """The lock orders a push or pop even when their microsecond readings tie."""

    def __init__(self, inserted, depths, removals):
        self.ticks, self.depths, self.crossings = [], [0], []
        self.removals = removals
        self.pop_ticks = []
        count = len(inserted)
        check(count == len(depths) == len(removals), "incomplete queue")
        # With i pushes and j pops already done, the next action has
        # rank i+j. The producer observes i-j just before a push.
        actions = [None] * (2 * count)

        def put(rank, depth, tick, delta):
            check(0 <= rank < len(actions) and actions[rank] is None, "conflicting queue rank")
            actions[rank] = (depth, tick, delta)

        for i, (depth, tick) in enumerate(zip(depths, inserted)):
            put(2 * i - depth, depth, tick, 1)
        for j, row in enumerate(removals):
            d, tick = u(row["depth_before_pop"]), u(row["removed_us"])
            check(u(row["pop_number"]) == j + 1, "wrong removal ordinal")
            put(2 * j + d, d, tick, -1)
            self.pop_ticks.append(tick)
            if d == THRESHOLD:
                self.crossings.append(j + 1)
        for depth, tick, delta in actions:
            check(self.depths[-1] == depth and 0 <= depth + delta <= CAPACITY, "unreachable queue depth")
            check(not self.ticks or self.ticks[-1] <= tick, "queue clock reversal")
            self.ticks.append(tick)
            self.depths.append(depth + delta)
        check(self.depths[-1] == 0, "undrained queue")
        self.peak = max(self.depths)

    def observe(self, tick, pops, depth, crossings):
        rank = 2 * pops + depth
        check(rank < len(self.depths) and self.depths[rank] == depth and
              (rank == 0 or self.ticks[rank - 1] <= tick) and
              (rank == len(self.ticks) or tick <= self.ticks[rank]) and
              bisect_right(self.crossings, pops) == crossings, "wrong locked observation")
        if pops < len(self.removals) and self.removals[pops].get("pop_lock") is not None:
            check(tick <= u(self.removals[pops]["pop_lock"]["lock_acquired_us"]), "observation inside locked removal")

    def wait(self, ordinal, report):
        w = report["consumer_wait"]
        start, resume = u(report["first_wait_us"]), u(w["resumed_us"])
        before, after = u(w["wait_pops"]), u(w["resume_pops"])
        seen, reached = u(w["wait_crossings"]), u(w["resume_crossings"])
        initial, final = u(w["wait_depth"]), u(w["resume_depth"])
        self.observe(start, before, initial, seen)
        self.observe(resume, after, final, reached)
        check(initial >= THRESHOLD > final and before < after and seen < reached and
              not report["stop_observed"], "incomplete writer wait")
        first, last = self.crossings[seen], self.crossings[reached - 1]
        removed = self.pop_ticks[before]
        begin, end = self.pop_ticks[first - 1], self.pop_ticks[last - 1]
        sleep = u(report["pressure_sleep_us"])
        check(u(w["relief_pop"]) == last and u(w["relief_us"]) == end and
              start <= removed <= begin <= end <= resume <= u(report["push_start_us"]) and
              sleep <= resume - start, "invalid relief clock")
        return dict(writer_page=ordinal, wait_pops=before, resume_pops=after,
                    first_crossing_pop=first, relief_pop=last, downward_crossings=reached - seen,
                    first_wait_us=start, first_removal_us=removed, first_crossing_us=begin,
                    relief_us=end, resumed_us=resume, pressure_sleep_us=sleep,
                    wait_to_first_crossing_us=begin - start, refill_span_us=end - begin,
                    relief_to_resume_us=resume - end, wait_to_resume_us=resume - start)


def bounds(pages, profile, initial, paced, inserted, depths):
    grants = profile["read_permits"]
    check(len(pages) == PAGES and len(grants) == PAGES - initial and
          u(profile["page_lead"]) == (LEAD if paced else 0), "wrong read gate")
    startup = 2 * initial + OTHER
    # A grant beyond the initial fill requires 2*(p - lead) prior
    # removals for page p > lead. Earlier pages need none. Without
    # pacing, only the physical queue capacity bounds the later fill.
    later = 2 * LEAD + OTHER if paced else CAPACITY
    for k, (tick, depth) in enumerate(zip(inserted, depths, strict=True), 1):
        # At most OTHER events can come from non-page work. Each page
        # emits at most two, even with interleaved jobs and traversals.
        n = max(0, (k - OTHER + 1) // 2)
        if n:
            check(u(pages[n - 1]["read_start_us"]) <= tick, "admission precedes required read")
        if n > initial:
            grant = grants[n - initial - 1]
            required = 2 * max(n - LEAD, 0) if paced else 0
            check(required <= u(grant["pops_after"]) <= k - 1 - depth and
                  u(grant["finish_us"]) <= tick and depth + 1 <= later, "admission precedes required removals")
        else:
            check(depth + 1 <= startup, "startup queue bound")
    return dict(startup_pages=initial, page_lead=LEAD if paced else 0,
                startup_depth_bound=startup, later_depth_bound=later,
                bound_excludes_wait=max(startup, later) < THRESHOLD)


def replay(mixed, mode, maxima):
    check(mixed["name"] == "mixed", "expected the mixed workload")
    events = mixed["diagnostic_admissions"]
    inserted = list(map(u, events["inserted_us"]))
    depths = list(map(u, events["depth_before"]))
    rows = [r for batch in mixed["drain_batches"] for r in batch["removals"]]
    queue = Queue(inserted, depths, rows)
    status = mixed["status"]
    check(len(rows) == EVENTS and not u(status["diagnostic_queue_dropped"]) and
          queue.peak == u(status["diagnostic_queue_peak"]), "wrong diagnostic totals")
    pages = [j for j in mixed["jobs"] if j["schema"] == "kn.page_io.v1"]
    initial = P["INITIAL"] if mode in (P["FREE"], P["PACED"], P["FIXED"], P["ADAPTIVE"]) else P["initial_pages"](mode)
    proof = bounds(pages, mixed["page_pacing"], initial, mode != P["FREE"], inserted, depths)
    waits = []
    for ordinal, page in enumerate(pages, 1):
        report = page["reporting"]
        waiting = report["consumer_wait"] is not None
        check(u(report["pressure_waits"]) == int(waiting), "missing writer observation")
        if waiting:
            waits.append(queue.wait(ordinal, report))
    durations = [w["wait_to_resume_us"] for w in waits]
    check(max(durations, default=None) == maxima["writer_wait_us"] and sum(durations) == maxima["run_wait_us"],
          "writer durations differ from pressure metrics")
    check(not proof["bound_excludes_wait"] or queue.peak < THRESHOLD, "wait contradicts queue bound")
    return dict(**proof, admission_count=len(inserted), removal_count=len(rows), observed_queue_peak=queue.peak,
                threshold_crossings=len(queue.crossings), writer_wait_episodes=waits)


def read(path, digest):
    raw = C["read_bytes"](Path(path), C["MAX_BYTES"])
    check(C["sha"](raw) == C["pin"](digest), "wrong queue input")
    return raw


def result(raw, row, slot):
    mixed = json.loads(raw.decode("utf-8-sig"))["runs"][1]
    metrics = row["pressure_maxima"]
    evidence = replay(mixed, row["mode"], metrics)
    return dict(slot=slot, receipt_sha256=row["receipt_sha256"], outcome="recorded", mode=row["mode"],
                exceeded=row["exceeded"], pressure_maxima=metrics, queue_evidence=evidence)


def summarize(rows):
    groups = {}
    for r in rows:
        if r["outcome"] == "recorded":
            groups.setdefault(r["mode"], []).append(r["queue_evidence"])
    reports = []
    for mode, group in groups.items():
        episodes = [w for item in group for w in item["writer_wait_episodes"]]
        counts = [len(item["writer_wait_episodes"]) for item in group]
        reports.append(dict(mode=mode, observed=len(group),
                            bound_excludes_runs=sum(item["bound_excludes_wait"] for item in group),
                            threshold_reached_runs=sum(item["observed_queue_peak"] >= THRESHOLD for item in group),
                            runs_with_writer_wait=sum(n > 0 for n in counts),
                            observed_queue_peak=max(item["observed_queue_peak"] for item in group),
                            refilled_episodes=sum(w["downward_crossings"] > 1 for w in episodes),
                            wait_to_first_crossing_us=C["summary"]([w["wait_to_first_crossing_us"] for w in episodes]),
                            relief_to_resume_us=C["summary"]([w["relief_to_resume_us"] for w in episodes]),
                            wait_to_resume_us=C["summary"]([w["wait_to_resume_us"] for w in episodes],
                                                          P["LIMITS"]["writer_wait_us"])))
    return dict(queue_recordings=rows, queue_by_mode=reports, planned_slots=len(rows),
                recorded_slots=sum(len(group) for group in groups.values()))


def development(index, digest, inputs):
    # The full index fixes the order and both page timelines. Earlier
    # recordings did not bind the page-only control in their own reader.
    groups = [(index, digest)]
    prior, _ = E["exclusions"](groups)
    records = C["document"](index, digest)["excluded_page_recordings"]
    check(len(inputs) == len(records), "supply the entire index in order")
    rows = []
    for slot, (path, identity) in enumerate(zip(inputs, records), 1):
        raw = read(path, identity["receipt_sha256"])
        row, _ = P["analyze"](raw, set())
        check(E["identity"](raw) == identity, "different development timeline")
        rows.append(result(raw, row, slot))
    for path, identity in zip(inputs, records):
        read(path, identity["receipt_sha256"])
    check(E["exclusions"](groups)[0] == prior, "development index changed")
    check_sources()
    return dict(schema=SCHEMA, queue_reader_sha256=SOURCE, writer_threshold=THRESHOLD, queue_capacity=CAPACITY,
                development=prior,
                reference_limits=P["LIMITS"], scope="development", verdict=None, **summarize(rows))


def registered(root, plan, snapshot, groups):
    # Keep the original evaluator authoritative for the verdict, plan,
    # series boundaries, chronology, missing attempts and prior split.
    schema = C["document"](root / R["PLAN"], plan)["schema"]
    reader = R if schema == R["SCHEMA"] else B
    base = reader["evaluate"](root, plan, snapshot, groups)
    series = []
    with R["exclusive"](root):
        for s in base["repeat_series"]:
            rows = []
            for r in s["pacing_recordings"]:
                slot = r["slot"]
                if r["outcome"] == "recorded":
                    raw = read(C["raw_path"](root, slot), r["receipt_sha256"])
                    item = result(raw, r, slot)
                else:
                    item = dict(slot=slot, outcome=r["outcome"], receipt_sha256=None, queue_evidence=None)
                rows.append(dict(item, ceiling=r["ceiling"]))
            series.append(dict(series_id=s["series_id"], verdict=s["verdict"], complete=s["complete"],
                               pressure_arms=s["pressure_arms"], **summarize(rows)))
        current = reader["read_plan"](root, plan)
        frozen = C["document"](root / R["SNAPSHOT"], snapshot)
        state = dict(R["attempts"](root, current, plan), sealed_by_recorder=base["sealed_by_recorder"])
        check(C["encoded"](frozen) == C["encoded"](state), "changed queue snapshot")
        check(E["exclusions"](groups)[0] == base["development"], "different development split")
        check_sources()
    return dict(schema=SCHEMA, queue_reader_sha256=SOURCE, writer_threshold=THRESHOLD, queue_capacity=CAPACITY,
                scope="registered", plan_schema=schema,
                repeat_series=series, **{k: base[k] for k in ("plan_sha256", "snapshot_sha256", "sealed_by_recorder",
                                                           "binary_sha256", "development", "reference_limits",
                                                           "complete", "verdict")})


def main():
    args = sys.argv[1:]
    if not C["FILES"]["safe_outputs"](args, directories=("--directory",)):
        return 1
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    sub = parser.add_subparsers(dest="action", required=True)
    dev = sub.add_parser("development", allow_abbrev=False, help="replay one complete development index")
    dev.add_argument("--index", type=Path, required=True)
    dev.add_argument("--index-sha256", required=True)
    dev.add_argument("--input", action="append", type=Path, required=True, metavar="RECORDING")
    reg = sub.add_parser("registered", allow_abbrev=False, help="replay a fixed or balanced ceiling registration")
    reg.add_argument("--directory", type=Path, required=True)
    reg.add_argument("--plan-sha256", required=True)
    reg.add_argument("--snapshot-sha256", required=True)
    reg.add_argument("--development", action="append", required=True, nargs=2, metavar=("INDEX", "SHA256"))
    flags = [v.partition("=")[0] for v in args if v.startswith("--")]
    single = [k for k in flags if k not in ("--development", "--input")]
    if len(single) != len(set(single)):
        parser.error("specify each option once except --input and --development")
    opt = parser.parse_args(args)
    if opt.action == "development":
        report = development(opt.index, opt.index_sha256, opt.input)
    else:
        report = registered(opt.directory, opt.plan_sha256, opt.snapshot_sha256, opt.development)
    print(json.dumps(report, separators=(",", ":"), allow_nan=False))
    return 0 if opt.action == "development" or report["verdict"] == "within_limits" else 2


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (AssertionError, ArithmeticError, AttributeError, LookupError, OSError, RecursionError,
            StopIteration, TypeError, ValueError) as error:
        print(f"page queue replay failed ({type(error).__name__})", file=sys.stderr)
        sys.exit(1)
