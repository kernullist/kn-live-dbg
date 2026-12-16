"""Replay the owned analysis rotation against native scheduler and publication clocks."""
import argparse
import hashlib
import json
from pathlib import Path
import runpy
import subprocess
import sys

GAP = runpy.run_path(str(Path(__file__).with_name("analyze-consumer-gaps.py")))
SCHED = runpy.run_path(str(Path(__file__).with_name("test-analysis-scheduling.py")))
DRAIN = GAP["RECORD"]["DRAIN"]
STAGES = SCHED["STAGES"]
LIVE, TI, EVENTS, IMAGES = 2, 3, 5, 8
ACTIVE = (LIVE, TI, EVENTS, IMAGES)
u = GAP["unsigned"]
dist = GAP["distribution"]


class Rotation:
    """Replay each selection using readiness before that callback."""

    def __init__(self, oracle):
        self.oracle = oracle
        self.ready = SCHED["ReadyLedger"]()
        self.cursor = self.exhausted = self.last_ms = 0
        self.turns = []
        self.starts = [[] for _ in STAGES]
        self.ends = [[] for _ in STAGES]
        self.late = [0] * 9
        self.deferred = [0] * 9

    def begin(self, ticks, size):
        # Begin, a selection and return pair per callback, one terminal
        # selection, then turn end. At most four stages are enabled.
        self.oracle.check(isinstance(ticks, list) and 1 <= size <= 5 and len(ticks) == size * 2 + 1,
                          "complete millisecond selection trace")
        self.ticks = list(map(u, ticks))
        self.oracle.check([self.last_ms, *self.ticks] == sorted([self.last_ms, *self.ticks]),
                          "scheduler clock order within and across turns")
        self.last_ms = self.ticks[-1]
        self.turns.append(self.last_ms - self.ticks[0])
        self.visited = set()

    def choose(self, i, row):
        now = self.ticks[2 * i + 1]
        remaining = 250 - (now - self.ticks[0])
        self.oracle.check(type(row["status_due"]) is bool, "explicit status readiness")
        pending = [0] * 9
        pending[LIVE], pending[TI] = u(row["live"]), u(row["ti"])
        pending[EVENTS], pending[IMAGES] = u(row["events"]) + row["status_due"], u(row["images"])
        ready = [bool(v) for v in pending]
        candidates = [k for k in range(9) if ready[k] and k not in self.visited]
        if remaining <= 0:
            self.exhausted += 1
            for k in candidates:
                self.deferred[k] += 1
            candidates = []
        choice = min(candidates, key=lambda k: (k - self.cursor) % 9, default=None)
        self.oracle.check(row["selected"] == (None if choice is None else STAGES[choice]) and
                          (choice is None) == (2 * i + 3 == len(self.ticks)), "rotation, deferral and terminal check")
        self.ready.sample(now, ready, choice)
        self.pending = pending
        if choice is None:
            self.oracle.check(row["allowance_ms"] == "0" and row["peer_left"] == "0", "no phantom callback")
            return None
        allowance = min(25, remaining)
        self.oracle.check(u(row["allowance_ms"]) == allowance, "real remaining turn allowance")
        end = self.ticks[2 * i + 2]
        self.starts[choice].append(now)
        self.ends[choice].append(end)
        self.late[choice] += end - now > allowance
        self.visited.add(choice)
        self.cursor = (choice + 1) % 9
        return choice

    def verify(self, report):
        oracle = self.oracle
        SCHED["report"](oracle, report)
        self.ready.verify(oracle, report)
        oracle.check(report["clock_domain"] == "GetTickCount64_ms" and
                     report["next_stage"] == STAGES[self.cursor] and report["active_stage"] is None and
                     report["active_allowance_ms"] == "0" and report["active_service_ms"] is None and
                     report["stopped_turns"] == report["invalid_clocks"] == report["reentrant_calls"] == "0" and
                     u(report["turns"]) == len(self.turns) and u(report["exhausted_turns"]) == self.exhausted and
                     u(report["turn_overruns"]) == sum(t > 250 for t in self.turns), "complete ordinary turns")
        oracle.histogram(report["turn_service"], self.turns)
        for k, stage in enumerate(report["stages"]):
            start, end = self.starts[k], self.ends[k]
            oracle.check(stage["dispatches"] == stage["returned"] == str(len(start)) and stage["faults"] == "0" and
                         stage["last_dispatch_ms"] == (str(start[-1]) if start else None) and
                         stage["last_return_ms"] == (str(end[-1]) if end else None) and
                         u(stage["overruns"]) == self.late[k] and u(stage["budget_deferrals"]) == self.deferred[k],
                         "dispatch counts, allowance overruns and unfinished work")
            if k in ACTIVE:
                oracle.check(u(stage["pending"]) == self.pending[k] and
                             stage["dependency"] == ("none" if self.pending[k] else "empty"),
                             "terminal readiness of each owned stage")
            oracle.histogram(stage["service"], [b - a for a, b in zip(start, end)])
            oracle.histogram(stage["dispatch_gap"], [b - a for a, b in zip(start, start[1:])])
            oracle.histogram(stage["failed_service"], [])


class Progress:
    """Measure queue work separately from stage eligibility and selection."""

    def __init__(self):
        self.since = self.last = None
        self.first, self.revisit, self.dispatch = [], [], []
        self.selected = self.empty = self.idle = self.items = 0

    def observe(self, at, count):
        if not count:
            self.since = self.last = None
        elif self.since is None:
            self.since = at

    def service(self, begin, popped, first=None, last=None):
        self.selected += 1
        if self.since is None:
            # A due status can also consume entries arriving after selection.
            self.idle += 1
        if not popped:
            self.empty += 1
            return
        self.items += popped
        if first is not None:
            self.dispatch.append(first - begin)
        else:
            first = last = begin
        if self.since is None:
            return
        if self.last is None:
            self.first.append(first - self.since)
        else:
            self.revisit.append(first - self.last)
        self.last = last

    def summary(self):
        return dict(calls=self.selected, empty_at_selection=self.idle, no_progress=self.empty, items=self.items,
                    observed_to_first=dist(self.first), revisit=dist(self.revisit),
                    dispatch_to_pop=dist(self.dispatch),
                    waiting_for_first=self.since is not None and self.last is None)


def stream(trial):
    """Merge ordinary drain entries and caller actions using their ordinals."""
    n = 0
    for action in trial["consumer_activities"]:
        while n < u(action["after_drains"]):
            batch = trial["drain_batches"][n]
            tail = batch["drain_tail"]
            costs = tail["post_drain_ends_us"]
            yield "events", u(tail["consumer_entry_us"]), u(costs.get("status_record", costs["drain_accounting"]))
            n += 1
        yield action["task"], u(action["begin_us"]), u(action["end_us"])


def replay(oracle, t, mode):
    turns, batches = t["analysis_turns"], t["drain_batches"]
    pages = [j for j in t["jobs"] if j["schema"] == "kn.page_io.v1"]
    images = [j for j in t["jobs"] if j.get("family") == "image_reads"]
    ops = list(stream(t))
    index = next(i for i, op in enumerate(ops) if op[0] == "writer_start") + 1
    trace = Rotation(oracle)
    progress = {k: Progress() for k in ACTIVE}
    pops = [(u(r["removed_us"]), u(r["depth_before_pop"])) for b in batches for r in b["removals"]]
    ticks = [r[0] for r in pops]
    calls = removed = inserted = due = wave = previous = 0
    peers = {LIVE: 0, TI: 0}
    arrivals = 640 if mode == "peers" else 0
    pending = False
    admitted = 0
    observed = []
    multi = joint = 0

    def take(task):
        nonlocal index
        name, a, b = ops[index]
        oracle.check(name == task, "scheduled work matches the caller order")
        index += 1
        return a, b

    for turn in turns:
        while ops[index + 1][0] == "sleep":
            oracle.check(not pending and not any(peers.values()), "no sleep with outstanding owned work")
            take("poll")
            take("sleep")
        a, b = take("poll")
        count = u(turn["pages"])
        oracle.check(previous <= count <= len(pages) and
                     (not count or u(pages[count - 1]["writer_return_us"]) <= b) and
                     (count + 1 >= len(pages) or a <= u(pages[count + 1]["dispatched_us"])),
                     "monotone completed-page barrier inside the observed writer sequence")
        previous = count
        if not pending and wave < 3 and count >= (wave + 1) * 128:
            pending = True
            admitted, b = take("admit")
            for k in peers:
                peers[k] += arrivals
        points = turn["decisions"]
        cursor = u(turn["begin_us"])
        oracle.check(isinstance(points, list) and b <= cursor, "turn begins after the triggering poll or admission")
        trace.begin(turn["selection_ms"], len(points))
        for i, row in enumerate(points):
            at, depth = u(row["at_us"]), u(row["events"])
            start_ms = trace.ticks[2 * i + 1]
            oracle.check(cursor <= at and u(row["live"]) == peers[LIVE] and u(row["ti"]) == peers[TI] and
                         u(row["images"]) == int(pending), "readiness and peer work conservation")
            choice = trace.choose(i, row)
            oracle.check(start_ms >= due if row["status_due"] else trace.ticks[2 * i] < due,
                         "status decision lies between the adjacent budget samples")
            DRAIN["observed_depth"](oracle, pops, ticks, at, removed, depth)
            oracle.check(removed + depth >= inserted, "insertion count cannot run backward")
            inserted = removed + depth
            if i == 0:
                oracle.check(pending or any(peers.values()) or depth >= 32, "observed trigger for this turn")
                multi += bool(depth and pending)
                joint += bool(depth and pending and all(peers.values()))
            for k, n in ((LIVE, peers[LIVE]), (TI, peers[TI]), (EVENTS, depth), (IMAGES, pending)):
                progress[k].observe(at, n)
            cursor = at
            if choice is None:
                continue
            if choice not in peers:
                oracle.check(row["peer_left"] == "0", "only ingestion stages change peer counts")
            if choice in peers:
                begin, cursor = take("live" if choice == LIVE else "ti")
                left = u(row["peer_left"])
                count_out = peers[choice] - left
                oracle.check(0 <= count_out <= 512, "one bounded ingestion call")
                peers[choice] = left
                progress[choice].service(begin, count_out)
            elif choice == EVENTS:
                begin, cursor = take("events")
                batch = batches[calls]
                rows = batch["removals"]
                tail = batch["drain_tail"]
                checked = u(tail["status_checked_ms"])
                oracle.check(start_ms <= checked <= trace.ticks[2 * i + 2] and
                             (rows or not depth or batch["exit_reason"] == "budget"),
                             "status and zero-progress event calls stay within the selected budget clock")
                if checked >= due:
                    due = checked + 5000
                first = u(rows[0]["removed_us"]) if rows else None
                last = u(rows[-1]["removed_us"]) if rows else None
                progress[EVENTS].service(begin, len(rows), first, last)
                calls += 1
                removed += len(rows)
            else:
                begin, end = take("image")
                _, cursor = take("bundle")
                pending = False
                wave += 1
                page = u(pages[128 * wave - 1]["writer_return_us"])
                first = u(images[wave]["first_read_start_us"])
                published = u(t["sweeps"][wave]["manifest_end_us"])
                oracle.check(page <= admitted <= begin <= first <= end and first <= published,
                             "ordered page return, submission, scan and manifest")
                progress[IMAGES].service(begin, 1)
                observed.append(dict(wave=wave, page_to_admit_us=admitted - page, admit_to_read_us=first - admitted,
                                     page_to_read_us=first - page, page_to_manifest_us=published - page))
            oracle.check(at <= begin, "decision precedes its real callback")
        oracle.check(cursor <= u(turn["end_us"]) <= ops[index][1], "terminal check precedes the next poll")
    while ops[index + 1][0] == "sleep":
        take("poll")
        take("sleep")
    take("poll")
    oracle.check(not pending and wave == 3 and not any(peers.values()) and calls + 1 == len(batches) and
                 [item[0] for item in ops[index:]] == ["worker_join", "writer_join"] and
                 u(t["peer_ingested"]) == 3 * arrivals and t["peer_dropped"] == "0", "finish and join every stage")
    trace.verify(t["analysis_report"])
    oracle.check(removed + len(batches[-1]["removals"]) == len(pops), "explicit shutdown population")
    return dict(turns=len(turns), exhausted=trace.exhausted, events_with_image=multi, all_four_ready=joint,
                scheduled_images=observed, shutdown_pops=len(pops) - removed,
                stage_opportunities={STAGES[k]: dict(progress[k].summary(), overruns=trace.late[k],
                                                     budget_deferrals=trace.deferred[k]) for k in ACTIVE},
                read_end_to_close=dist(u(p["close_end_us"]) - u(p["read_end_us"]) for p in pages))


def analyze(data):
    oracle = SCHED["Oracle"]()
    mode = data["mode"]
    oracle.check(data["schema"] == "kn.analysis_load_test.v1" and mode in ("rotation", "peers") and
                 set(data) == {"schema", "mode", "driver_loaded", "clock_domain", "passed", "runs"} and
                 isinstance(data["runs"], list), "private rotation workload")
    for run in data["runs"]:
        extra = {"analysis_report", "analysis_turns", "peer_ingested", "peer_dropped"}
        oracle.check("io" not in run and extra.intersection(run) == (extra if run["name"] == "mixed" else set()) and
                     not {"image_opportunities", "wait_depths"}.intersection(run), "one unambiguous caller")
    trial = data["runs"][1]
    turns = trial["analysis_turns"]
    oracle.check(isinstance(turns, list) and turns, "observed scheduler turns required")
    budgets = [u(d["allowance_ms"]) for t in turns for d in t["decisions"] if d["selected"] == STAGES[EVENTS]]
    # Use all existing page, file, artifact, event, status and shutdown checks.
    # The rotation below independently recomputes the supplied allowances.
    prior = GAP["analyze"](dict(data, schema="kn.publication_load_test.v1"),
                           image_mode=mode, analysis_budgets=budgets)
    mixed = prior["trials"][1]
    oracle.check(prior["all_receipts_present"] and mixed["name"] == "mixed" and
                 mixed["diagnostic_drops"] == 0 and mixed["events_popped"] == 2069, "complete mixed population")
    result = replay(oracle, trial, mode)
    return dict(schema="kn.analysis_load_analysis.v1", mode=mode, checks=oracle.checks + prior["checks"],
                events_popped=mixed["events_popped"], diagnostic_drops=mixed["diagnostic_drops"],
                writer_wait=mixed["wait_decomposition"]["wait_to_resume"],
                wait_outside=mixed["wait_decomposition"]["outside_drain"],
                wait_during_image=mixed["wait_outside_stages"]["image"], **result)


def read(raw):
    result = analyze(json.loads(raw.decode("utf-8-sig"), object_pairs_hook=GAP["LOAD"]["unique_object"]))
    result["receipt_sha256"] = hashlib.sha256(raw).hexdigest()
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--input", type=Path, help="private native analysis-load recording")
    source.add_argument("--exe", type=Path, help="run an owned KnLiveDbg executable")
    parser.add_argument("--mode", choices=("rotation", "peers"), help="required with --exe")
    args = parser.parse_args()
    if bool(args.exe) != bool(args.mode):
        parser.error("specify --mode only and always with --exe")
    if args.exe:
        exe = args.exe.resolve(strict=True)
        binary = hashlib.sha256(exe.read_bytes()).hexdigest()
        raw = subprocess.check_output([str(exe), "--self-test", "analysis-load", args.mode], timeout=300)
        report = read(raw)
        if report["mode"] != args.mode or hashlib.sha256(exe.read_bytes()).hexdigest() != binary:
            raise ValueError("binary or mode changed")
        report["binary_sha256"] = binary
    else:
        report = read(args.input.read_bytes())
    print(json.dumps(report, ensure_ascii=True, separators=(",", ":")))


if __name__ == "__main__":
    try:
        main()
    except (AssertionError, IndexError, KeyError, TypeError, ValueError, AttributeError, OSError,
            RecursionError, subprocess.SubprocessError) as error:
        reason = str(error) if isinstance(error, AssertionError) else type(error).__name__
        print(f"analysis rotation replay failed ({reason})", file=sys.stderr)
        sys.exit(1)
