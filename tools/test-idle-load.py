"""Exercise idle-load replay with controlled clocks and optional owned receipts."""
import argparse
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import runpy
import subprocess
import sys

SCRIPT = Path(__file__).with_name("analyze-analysis-load.py")
M = runpy.run_path(str(SCRIPT))
Oracle = M["SCHED"]["Oracle"]


def reject(oracle, operation, why):
    try:
        operation()
    except (AssertionError, IndexError, KeyError, TypeError, ValueError):
        oracle.check(True, why)
    else:
        raise AssertionError("accepted " + why)


def mutations(oracle, verify, cases):
    for row, key, invalid in cases:
        original, row[key] = row[key], invalid
        reject(oracle, verify, key)
        row[key] = original


def controls(oracle):
    # Separate, deliberately offset clocks. The second check can service
    # work, but no more time remains once the scheduler sees its inputs.
    def hist(count):
        return dict(samples=str(count), max_ms="0", p95_upper_ms="0")

    def turn(a, b, tick):
        return dict(begin_us=str(a), end_us=str(b), selection_ms=[str(tick)] * 3)

    def file(ready, taken):
        return dict(ready_us=str(ready), taken_us=str(taken))

    first = dict(after_turn="1", start_us="1000", return_us="201000", start_ms="800", return_ms="1000",
                 deadline_ms=None, checks=[])
    last = dict(after_turn="2", start_us="208000", return_us="420000", start_ms="1010", return_ms="1220",
                deadline_ms=None, checks=[])
    h = dict(schema="kn.analysis_idle.v1", clock_domain="GetTickCount64_ms", maximum_extra_turns_per_window="1",
             hard_deadline_enforced=False, waiting=False, windows="2", completed="2", interrupted="0", turns="0",
             suppressed="0", stale="0", metadata_signals="0", content_signals="0", coalesced="0", claims="0",
             late="0", cancelled="0", faults="0", overruns="0", service=hist(0), wait=dict(samples="2", max_ms="210", p95_upper_ms="255"),
             signal_to_claim=hist(0))
    t = dict(analysis_turns=[turn(30, 900, 780), turn(203000, 207000, 1001)],
             idle_windows=[first, last], idle_report=h, analysis_report=dict(deadline_limited_turns="0"),
             preparation_waves=[
                 dict(metadata=file(5, 7), content=file(8, 10)),
                 dict(metadata=file(11, 30), content=file(35, 50)),
                 dict(metadata=file(80, 90), content=file(100, 120)),
                 dict(metadata=file(190, 230), content=file(300000, 425002))])
    polls = [(20, 25), (202000, 202900), (425000, 425020)]

    def verify(mode="signal"):
        return M["idle_plan"](oracle, t, mode, polls)

    offered, resumes, metrics = verify("timer")
    oracle.check(not offered and resumes == {0: 202000, 1: 425000} and metrics["windows"] == 2 and
                 metrics["end_to_ordinary_poll_us"]["max_us"] == 218000, "two regular returns")
    mutations(oracle, lambda: verify("timer"), [(h, "wait", hist(2)), (first, "return_us", "1000"),
                                                (t["analysis_report"], "deadline_limited_turns", "1")])
    stale = dict(hint="3", checked_ms="853", current=False)
    fresh = dict(hint="2", checked_ms="1209", current=True)
    first["checks"].append(stale)
    last["checks"].append(fresh)
    h.update(claims="2", stale="1", metadata_signals="4", content_signals="4", signal_to_claim=hist(2),
             late="1", coalesced="5")
    oracle.check(verify()[2]["late"] == 1 and not verify()[0], "late claim leaves the ordinary turn intact")
    t["preparation_waves"][-1]["content"]["taken_us"] = "411000"
    last["deadline_ms"] = "1210"
    t["analysis_report"]["deadline_limited_turns"] = "1"
    h.update(late="0", turns="1", overruns="1", service=dict(samples="1", max_ms="2", p95_upper_ms="3"))
    t["analysis_turns"].append(turn(411000, 412000, 1211))
    polls.insert(2, (409000, 410000))
    offered, resumes, metrics = verify()
    oracle.check(offered == {2: 1210} and resumes[2] == resumes[1] == 425000 and
                 metrics["ordinary_poll_gap_us"]["sum_us"] == 424980, "extra poll does not advance cadence")
    reject(oracle, lambda: verify("timer"), "notified recording relabeled as timer")
    mutations(oracle, verify, [
        (last, "after_turn", "3"), (last, "start_ms", "995"), (last, "return_ms", "1209"),
        (first, "checks", [fresh]), (first, "return_us", "202001"), (stale, "current", True),
        (fresh, "checked_ms", "1059"), (last, "checks", [fresh, fresh]), (fresh, "hint", "1"),
        (fresh, "current", False), (last, "deadline_ms", "1209"), (last, "deadline_ms", "1221"),
        (last, "deadline_ms", None), (last, "return_us", "411999"), (h, "windows", "3"),
        (h, "overruns", "0"), (h, "stale", "0"), (h, "claims", "3"), (h, "coalesced", "6"),
        (h, "interrupted", "1"), (h, "waiting", True), (h, "service", hist(0)),
        (h, "metadata_signals", "0"), (h, "signal_to_claim", hist(3)), (h["service"], "p95_upper_ms", "0"),
        (t["analysis_report"], "deadline_limited_turns", "0")])
    row = dict(status_due=False, live="0", ti="0", events="0", images="1", peer_left="0",
               selected=None, allowance_ms="0")
    r = M["Rotation"](oracle)
    r.begin(["1211"] * 3, 1, offered[2])
    oracle.check(r.choose(0, row) is None and r.exhausted == r.deferred[M["IMAGES"]] == 1,
                 "no new allowance after the borrowed deadline")
    r.begin(["1212", "1214", "1221", "1221", "1221"], 2, 1220)
    choose = dict(row, selected="image_sweeps", allowance_ms="6")
    oracle.check(r.choose(0, choose) == M["IMAGES"] and r.late[M["IMAGES"]] == 1,
                 "two milliseconds checking pending work count against the deadline")
    oracle.check(r.choose(1, row) is None and r.exhausted == 2, "one late callback cannot extend the turn")
    r.begin(["1222"] * 5, 2)
    oracle.check(r.choose(0, dict(choose, allowance_ms="25")) == M["IMAGES"], "next ordinary turn recovers")


def handoff_controls(oracle):
    def batch(first, end, spent=False):
        return dict(drain_start_us=str(first), prepared_us=str(end), shutdown=False,
                    exit_reason="budget" if spent else "empty", removals=[])

    def wave(take, submit):
        return dict(metadata=dict(taken_us=str(take)), content=dict(queued_us=str(submit)),
                    eligible_us=str(submit + 20))

    report = dict(schema="kn.image_content_handoff.v1", candidates="3", queued="1", busy="0", no_slot="1",
                  no_budget="1", not_due="0", refused="0", faults="0")
    trial = dict(content_handoff=report, preparation_waves=[{}, wave(10, 11), wave(40, 54), wave(80, 92)],
                 drain_batches=[batch(9, 13), batch(38, 45), batch(79, 88, True)],
                 sweeps=[dict(manifest_end_us="50"), dict(manifest_end_us="76")])
    polls = [(51, 55), (90, 95)]

    def run(mode="handoff"):
        return M["content_handoff"](oracle, trial, mode, polls)

    result = run()
    oracle.check(result["content_origins"] == ["drain", "later_poll", "later_poll"] and
                 result["drain_to_request_us"]["sum_us"] == 27, "immediate submission and two bounded deferrals")
    reject(oracle, lambda: run("signal"), "unexpected early work")
    mutations(oracle, run, [
        (report, "candidates", "2"), (report, "queued", "2"), (report, "busy", "1"),
        (report, "queued", True), (report, "faults", "1"), (report, "schema", ""),
        (trial["drain_batches"][0], "shutdown", True), (trial["drain_batches"][0], "prepared_us", "10"),
        (trial["drain_batches"][2], "removals", [1]), (trial["sweeps"][0], "manifest_end_us", "39"),
        (trial["preparation_waves"][1]["content"], "queued_us", "8"),
        (trial["preparation_waves"][2]["content"], "queued_us", "47")])
    # Both possible explanations fall on wave two. They cannot also
    # account for wave three, which has neither pressure nor a spent budget.
    trial["drain_batches"][1]["exit_reason"] = "budget"
    trial["drain_batches"][2]["exit_reason"] = "empty"
    reject(oracle, run, "one stalled interval counted as two deferrals")
    trial["drain_batches"][1]["exit_reason"] = "empty"
    trial["drain_batches"][2]["exit_reason"] = "budget"
    report.update(candidates="0", queued="0", no_slot="0", no_budget="0")
    trial["preparation_waves"][1] = wave(10, 21)
    polls.append((20, 22))
    oracle.check(run("signal")["content_origins"] == ["later_poll"] * 3, "ordinary poll fallback")
    trial["preparation_waves"][1] = wave(21, 21)
    oracle.check(run("timer")["content_origins"][0] == "same_poll", "same poll at equal timestamps")
    reject(oracle, run, "handoff mode requires counts even when nothing queued")


def native(oracle, path):
    raw = path.read_bytes()
    data = json.loads(raw.decode("utf-8-sig"), object_pairs_hook=M["GAP"]["LOAD"]["unique_object"])
    t = data["runs"][1]
    report = M["analyze"](data)
    cli = subprocess.run([sys.executable, "-I", "-B", str(SCRIPT), "--input", str(path)],
                         capture_output=True, check=True, timeout=120)
    oracle.check(json.loads(cli.stdout) == dict(report, receipt_sha256=hashlib.sha256(raw).hexdigest()) and
                 report["schema"] == "kn.idle_load_analysis.v1", "exact replay through the file reader")
    ledger, waits, turns = t["idle_report"], t["idle_windows"], t["analysis_turns"]
    timing = report["idle_timing"]
    # Classify callbacks by containment in the publication clock. Do not
    # use the scheduler or the reported after_turn/deadline to assign them.
    def within(at):
        return any(int(w["start_us"]) < at < int(w["return_us"]) for w in waits)

    calls = t["consumer_activities"]
    polls = [int(c["begin_us"]) for c in calls if c["task"] == "poll" and
             int(c["begin_us"]) >= int(waits[0]["start_us"])]
    oracle.check(len(polls) == len(turns) and timing["windows"] + timing["extra_turns"] == len(turns),
                 "one following poll per turn")
    pops = [int(r["removed_us"]) for b in t["drain_batches"] for r in b["removals"]]
    oracle.check(len(pops) == report["events_popped"] == 2069 and report["diagnostic_drops"] == 0 and
                 report["shutdown_pops"] == len(t["drain_batches"][-1]["removals"]) and
                 all(report["stage_opportunities"][k]["items"] == 1920 for k in ("live_events", "ti_events")),
                 "all peer and event work accounted for")
    images = [int(j["first_read_start_us"]) for j in t["jobs"] if j.get("family") == "image_reads"][1:]
    oracle.check(len(images) == 3 and all(not within(int(c["begin_us"])) for c in calls if c["task"] == "admit"),
                 "admissions only on ordinary turns")
    # Times equal to a boundary are inherently ambiguous at microsecond precision.
    def enclosed(at):
        return any(int(w["start_us"]) <= at <= int(w["return_us"]) for w in waits)

    for values, count in ((pops, "extra_pops"), (images, "extra_images"), (polls, "extra_turns")):
        oracle.check(sum(map(within, values)) <= timing[count] <= sum(map(enclosed, values)), count)
    for i, image in enumerate(images):
        row, costs = report["scheduled_images"][i], report["preparation_waves"][i]
        wave = t["preparation_waves"][i + 1]
        oracle.check(within(image) <= row["in_extra_turn"] <= enclosed(image) and
                     costs["ready_to_read_us"] == image - int(wave["content"]["ready_us"]) and
                     costs["between_phases_us"] == int(wave["content"]["queued_us"]) - int(wave["metadata"]["taken_us"]),
                     "owned read, phase handoff and actual turn")
    if "content_handoff" in t:
        stats = timing["content_handoff"]
        queued = pickup = 0
        for i, wave in enumerate(t["preparation_waves"][1:]):
            take, submit = int(wave["metadata"]["taken_us"]), int(wave["content"]["queued_us"])
            batches = t["drain_batches"]
            in_drain = lambda at: any(int(b["drain_tail"]["consumer_entry_us"]) <= at <= int(b["prepared_us"])
                                      for b in batches if not b["shutdown"])
            origin = "drain" if in_drain(submit) else "later_poll" if in_drain(take) else "same_poll"
            oracle.check(origin == stats["content_origins"][i], "actual metadata and content caller")
            pickup += in_drain(take)
            queued += in_drain(submit)
        oracle.check(queued == stats["queued"] and pickup == stats["metadata_in_drain"],
                     "handoff counters use actual transfers")
        mutations(oracle, lambda: M["analyze"](data),
                  [(t["content_handoff"], "candidates", "4"), (t["content_handoff"], "queued", "4")])
        if data["mode"] == "handoff":
            saved = t.pop("content_handoff")
            reject(oracle, lambda: M["analyze"](data), "missing handoff ledger")
            t["content_handoff"] = saved
    original = deepcopy(waits)
    first = waits[0]
    mutations(oracle, lambda: M["analyze"](data), [
        (data, "mode", "signal" if data["mode"] == "timer" else "timer"),
        (data, "schema", "kn.preparation_load_test.v1"), (t, "idle_windows", waits[:-1]),
        (first, "after_turn", "0"), (first, "start_us", "0"), (first, "return_ms", first["start_ms"]),
        (ledger, "interrupted", "1"),
        (ledger, "turns", "999"), (t["analysis_report"], "deadline_limited_turns", "999"),
        (t["preparation_waves"][1]["content"], "ready_us", "0"),
        (turns[0]["decisions"][0], "allowance_ms", "26")])
    oracle.check(waits == original and M["analyze"](data) == report, "positive control after mutations")
    return report["checks"]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", nargs="+", type=Path, default=[])
    args = parser.parse_args()
    oracle = Oracle()
    controls(oracle)
    handoff_controls(oracle)
    replay = sum(native(oracle, path) for path in args.input)
    print(f"idle load controls={oracle.checks} replay_checks={replay} files={len(args.input)}")


if __name__ == "__main__":
    main()
