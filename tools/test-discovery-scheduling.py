"""Independent discovery-cycle, request, failure and real worker-gate controls."""
import argparse
from collections import deque
import hashlib
import json
from pathlib import Path
import subprocess

GROUPS = ["runtime", "hidden", "mapper", "kernel_pages", "user", "inline", "threads", "channels", "kernel_images", "page_candidates"]
FIRST = [0, 1, 2, 14, 16, 21, 22, 23, 24, 25]
COUNT = [1, 1, 12, 2, 5, 1, 1, 1, 1, 1]
DELAY = [0, 1000, 1000, 2000, 1500, 2000, 2000, 0, 0, 0]
ROTATION = "persistent_group_and_phase_rotation.v1"
PERIODIC = "persistent_group_and_phase_rotation.v2"
PHASES = ["runtime_provider", "hidden_processes", "mapper_remnants", "pool_images", "unbacked_drivers", "module_inventory",
          "image_integrity", "driver_tamper", "hook_callbacks", "callback_lifecycle", "platform_evidence", "hook_input",
          "graphics_dispatch", "graphics_references", "cpu_integrity", "orphan_pages", "user_prune", "user_logging",
          "user_hostility", "user_handles", "user_capabilities", "inline_patches", "kernel_threads", "communication",
          "kernel_images", "page_candidates"]


class Oracle:
    def __init__(self):
        self.checks = 0

    def check(self, ok, why):
        self.checks += 1
        if not ok:
            raise AssertionError(why)

    def histogram(self, actual, values):
        ordered = sorted(values)
        p95 = ordered[(len(ordered) * 95 + 99) // 100 - 1] if ordered else 0
        self.check(actual == {"samples": str(len(values)), "max_ms": str(max(values, default=0)),
                              "p95_upper_ms": str((1 << p95.bit_length()) - 1)}, "independent ordered-sample histogram")


def run_json(exe, *args):
    result = subprocess.run([str(exe.resolve()), *args], capture_output=True, text=True, encoding="utf-8", timeout=120)
    if result.returncode:
        raise AssertionError(f"fixture exit {result.returncode}: {result.stderr}")
    return json.loads(result.stdout)


def contract(o, report):
    o.check(report["schema"] == "kn.discovery_scheduling.v1" and report["policy"] in (ROTATION, PERIODIC),
            "discovery schema and policy")
    o.check(type(report.get("last_was_hidden")) is bool if report["policy"] == PERIODIC
            else "last_was_hidden" not in report, "selection state matches the policy")
    if report["policy"] == PERIODIC:
        o.check(report["cpu_next_section"] in {str(i) for i in range(12)}, "bounded CPU continuation")
        o.check(report["callback_next_section"] in {str(i) for i in range(8)}, "bounded callback continuation")
    o.check(report["turn_budget_ms"] == "250" and report["debt_scope"] == "scheduled_discovery_cycle_due", "cooperative scope")
    o.check(all(report[k] is False for k in ("target_success_reported", "hard_deadline_enforced", "individual_scanner_preemption",
                                            "shutdown_drain_included")) and report["interleaved_analysis_in_turn_service"] is True,
            "no successful-target, preemption, shutdown or hard-deadline inference")
    o.check([g["group"] for g in report["groups"]] == GROUPS and [p["phase"] for p in report["phases"]] == PHASES,
            "complete production phase inventory")


def driver_timing(o, rows):
    calls = [("modules", 102, 102), ("directory", 105, 425), ("backrefs", 425, 434), ("type_list", 434, 439)]
    lengths = dict(all=4, short=3, no_calls=0, inventory_failed=1, directory_failed=2, partial=4, cancel=2,
                   fault=2, rollback=4, bad_order=4, retry=2, reset=4)
    o.check(len(rows) == len(lengths) and {r["name"] for r in rows} == lengths.keys(), "complete driver corpus")
    for row in rows:
        name, final = row["name"], row["final"]
        contract(o, final)
        phase = final["phases"][4]
        o.check(row["operations"] == lengths[name] and row["threw"] == (name == "fault"),
                "preserve operation count and exception")
        record = final["last_driver_pass"]
        if name in ("reset", "bad_order", "rollback"):
            o.check(record is None and phase["attempts"] == ("0" if name == "reset" else "1"),
                    "never publish stale or impossible measurements")
            continue
        attempts = 2 if name == "retry" else 1
        outcome = dict(fault="faulted", cancel="cancelled").get(name, "returned")
        begin = 425 if name == "retry" else 100
        end = dict(short=438, no_calls=102, inventory_failed=102, directory_failed=425, fault=425,
                   cancel=425, retry=427).get(name, 443)
        failure = dict(inventory_failed="modules", directory_failed="directory", partial="backrefs",
                       fault="directory").get(name)
        measured = []
        outside = end - begin
        for call, start, finish in calls[:0 if name == "retry" else lengths[name]]:
            result = "returned_true" if failure != call else "fault" if name == "fault" else "returned_false"
            measured.append(dict(call=call, begin_ms=str(start), end_ms=str(finish), result=result))
            if call in ("backrefs", "type_list"):
                measured[-1]["metadata_state"] = ("retained" if name != "partial" else
                                                  "changed" if call == "backrefs" else "sequence")
            outside -= finish - start
        o.check(record == dict(attempt=str(attempts), outcome=outcome, dispatch_ms=str(begin), end_ms=str(end),
                               calls=measured, outside_calls_ms=str(outside)), "exact closed driver intervals")
        o.check(phase["attempts"] == str(attempts) and phase["last_attempt_ms"] == str(begin) and
                phase["last_return_ms"] == (str(end) if outcome == "returned" else None), "driver attempts and clocks")
        o.histogram(phase["service"], [end - begin] if outcome == "returned" else [])
        o.histogram(phase["failed_service"], [325] if name == "fault" else [])
        o.histogram(phase["cancelled_service"], [325] if name in ("cancel", "retry") else [])


def deterministic(o, data):
    names = {"fixed", "flood", "churn", "blocked", "slow", "head_fault", "midcycle_request", "yield_fault", "stop",
             "reentrant", "backward_between", "backward_inside", "last_phase_overrun", "depletion", "cancel", "continued", "continued_slow"}
    current = data["scenarios"][0]["final"]["policy"] == PERIODIC
    if current:
        driver_timing(o, data["driver_passes"])
        names.update(("periodic", "periodic_spike", "periodic_cancel", "periodic_alone", "periodic_busy", "driver_cancel",
                      "periodic_cpu", "periodic_cpu_stall", "periodic_cpu_yield",
                      "periodic_callbacks", "periodic_callbacks_stall", "periodic_callbacks_yield"))
    o.check(data["schema"] == "kn.discovery_scheduler_fixtures.v1" and data["synthetic_clock"] is True and
            len(data["scenarios"]) == len(names) and
            {s["name"] for s in data["scenarios"]} == names, "explicit complete synthetic corpus")
    for scenario in data["scenarios"]:
        name = scenario["name"]
        load = name.startswith("periodic")
        callbacks = name.startswith("periodic_callbacks")
        turns = 480 if callbacks else 240 if load else 160
        interval = 4000 if name == "flood" else 100000 if name in ("midcycle_request", "last_phase_overrun", "depletion") else 0
        reserve = current and (load or interval > 0)
        last_hidden = spike = False
        cpu, callback, passes, after_yield = 0, 0, 0, 0
        dispatch_order = []
        peer_visits = []
        o.check(len(scenario["turns"]) == turns and (scenario["final"]["policy"] == PERIODIC) == current,
                "fixed turn count and policy")
        groups = [dict(due=None, request=None, next=0, active=False, fault=False, invalid=False, started=0, returned=0,
                       faulted=0, invalid_cycles=0, requests=0, coalesced=0, consumed=0, deferrals=0,
                       wait=[], service=[], failed=[], due_return=[], due_fault=[]) for _ in GROUPS]
        phases = [dict(attempts=0, returned=0, faults=0, cancelled=0, continued=0, overruns=0, last=None, last_return=None, service=[], failed=[], cancelled_service=[], continued_service=[], gap=[])
                  for _ in PHASES]
        ring = deque(range(10))
        last_clock = None
        turn_service, exhausted, overrun, stopped, invalid, yield_faults = [], 0, 0, 0, 0, 0
        cancelled_turns = 0

        def request(items):
            for i, due in items:
                g = groups[i]
                g["requests"] += 1
                if g["request"] is not None:
                    g["coalesced"] += 1
                    due = min(due, g["request"])
                g["request"] = due

        def due(g):
            return min(g["due"], g["request"]) if g["request"] is not None else g["due"]

        def ready(i, time, completed, enabled):
            g = groups[i]
            return i not in completed and enabled[i] and (g["active"] or time >= due(g))

        for index, turn in enumerate(scenario["turns"]):
            request(turn["requests"])
            begin, now, enabled = turn["begin"], turn["begin"], turn["enabled"]
            expected_enabled = [(index + i) % 5 < 3 if name == "churn" else False if name == "blocked" and i == 2 and index < 12
                                else i == 2 if name == "midcycle_request" else i == 1 if name == "periodic_alone"
                                else True for i in range(10)]
            o.check(enabled == expected_enabled, "actual configured binding changes")
            if last_clock is not None and begin < last_clock:
                invalid += 1
                o.check(not turn["trace"] and turn["end"] == begin and not turn["threw"], "backward inter-turn clock cannot advance a partial cycle")
                continue
            last_clock = begin
            if groups[0]["due"] is None:
                for i, g in enumerate(groups):
                    g["due"] = begin + DELAY[i]
            completed, valid = set(), True
            for position, call in enumerate(turn["trace"]):
                eligible = [i for i in ring if ready(i, now, completed, enabled)]
                if reserve and 1 in eligible:
                    eligible.remove(1)
                    eligible.insert(len(eligible) if last_hidden else 0, 1)
                selected = eligible[0] if eligible else None
                group, phase = call["group"], call["phase"]
                o.check(selected == group and now == call["begin"] and now - begin < 250,
                        f"{name}: ready group rotation and shared budget")
                last_hidden = group == 1
                dispatch_order.append(group)
                if not last_hidden and not (callbacks and phase == 8 and callback):
                    peer_visits.append(group)
                if not (reserve and last_hidden):
                    while ring[0] != group:
                        ring.rotate(-1)
                    ring.rotate(-1)
                g, p = groups[group], phases[phase]
                first = not g["active"]
                o.check(phase == FIRST[group] + g["next"] and call["first"] == (g["next"] == 0), "partial cycle preserves phase order after wait or failure")
                if first:
                    g.update(active=True, fault=False, invalid=False, cycle_due=due(g), cycle_start=now)
                    g["started"] += 1
                    g["wait"].append(now - g["cycle_due"])
                    if g["request"] is not None and g["request"] <= now:
                        g["request"] = None
                        g["consumed"] += 1
                if current:
                    o.check(call["due"] == g["cycle_due"] and call["dispatch"] == now, "preserve cycle debt and dispatch")
                request(call["requests"])
                g["next"] += 1
                p["attempts"] += 1
                if p["last"] is not None and now >= p["last"]:
                    p["gap"].append(now - p["last"])
                p["last"] = now
                fault = call["fault"]
                cancelled = call["cancelled"]
                continued = call["continued"]
                partial = name in ("continued", "continued_slow") and phase == 18 and index < 30
                sectioned = name.startswith("periodic_cpu") and phase == 14 or callbacks and phase == 8
                if sectioned:
                    # Replay the wall clock using the independently tracked
                    # next candidate deadline and the ordered part costs.
                    start = callback if callbacks else cpu
                    costs = (7828, 3359, 2906, 3000, 3125, 0, 4000, 2890) if callbacks else (2000,) * 12
                    elapsed, boundaries = 37, 0
                    slow_yield = name.endswith("_yield")
                    deadline = due(groups[1])
                    for part in range(start, len(costs)):
                        if part == (0 if callbacks else 4) and name.endswith("_stall") and not spike:
                            elapsed, spike = elapsed + 25000, True
                        else:
                            elapsed += 900 if slow_yield else costs[part]
                        if now + elapsed >= deadline or part + 1 == len(costs):
                            break
                        if callbacks or part < 10:
                            boundaries += 1
                            elapsed += 1000 if slow_yield else 51
                            if now + elapsed >= deadline:
                                after_yield += 1
                                break
                    o.check(call["sections"] == list(range(start, part + 1)) and call["head"] is (start == 0)
                            and call["boundaries"] == boundaries, "section order, per-entry binding and analysis service")
                    partial = part + 1 < len(costs)
                    if callbacks:
                        callback = part + 1 if partial else 0
                        if partial:
                            o.check(start < callback <= 7, "only forward progress holds the callback slot")
                            ring.rotate(1)
                    else:
                        cpu = part + 1 if partial else 0
                    passes += not partial
                o.check(continued == partial, "only injected or periodic continuation")
                o.check(fault == (name == "head_fault" and phase == 2), "only injected scanner faults")
                driver_stop = name == "driver_cancel" and phase == 4 and not cancelled_turns
                o.check(cancelled == (name == "cancel" and index == 0 or driver_stop or
                                      name == "periodic_cancel" and last_hidden and not cancelled_turns),
                        "only injected pre-entry or in-flight cancellation")
                p["faults"] += fault
                p["cancelled"] += cancelled
                p["continued"] += continued
                p["returned"] += not fault and not cancelled and not continued
                g["fault"] |= fault
                end = call["end"]
                if driver_stop:
                    o.check(end == now + 3200 and call["requests"] == [[2, end]] and not call["first"],
                            "work elapsed and a new request arrived during the third mapper phase")
                if load:
                    if sectioned:
                        duration = elapsed
                    elif cancelled:
                        duration = 0
                    elif last_hidden:
                        duration = 5000 if now - g["cycle_due"] < 10000 else 0
                    elif name == "periodic_spike" and phase == 14 and not spike:
                        duration, spike = 25000, True
                    else:
                        duration = 6000 if name == "periodic_busy" else 4000
                    o.check(end == now + duration, "known synthetic service or stale dispatch")
                if end < last_clock:
                    invalid += 1
                    valid = False
                    g["invalid"] = True
                else:
                    last_clock = end
                    p["continued_service" if continued else "cancelled_service" if cancelled else "failed" if fault else "service"].append(end - now)
                    p["overruns"] += end - now > 250 - (now - begin)
                    if not fault and not cancelled and not continued:
                        p["last_return"] = end
                if cancelled:
                    g["next"] -= 1
                    cancelled_turns += 1
                    now = end
                    o.check(position == len(turn["trace"]) - 1 and g["active"], "cancelled entry preserves its pending phase and cycle debt")
                    break
                if continued:
                    g["next"] -= 1
                    completed.add(group)
                    o.check(g["active"], "continued phase keeps original cycle debt")
                if g["next"] == COUNT[group]:
                    completed.add(group)
                    delay = 5000 if load and last_hidden else interval
                    g.update(active=False, next=0, due=(end if valid else now) + delay)
                    g["faulted" if g["fault"] else "returned"] += 1
                    if g["invalid"]:
                        g["invalid_cycles"] += 1
                    else:
                        g["failed" if g["fault"] else "service"].append(end - g["cycle_start"])
                        g["due_fault" if g["fault"] else "due_return"].append(end - g["cycle_due"])
                now = end
                if fault or not valid:
                    o.check(position == len(turn["trace"]) - 1, "fault/clock reversal ends this turn after cursor advancement")
                    break
                if name == "yield_fault" and index == 0:
                    yield_faults += 1
                    o.check(position == len(turn["trace"]) - 1, "analysis yield fault preserves completed scanner work")
                    break
                if name == "flood":
                    now += 50
                    last_clock = now
            o.check(now == turn["end"], "analysis yield time is charged to the enclosing turn")
            o.check(turn["threw"] == (any(c["fault"] for c in turn["trace"]) or name == "yield_fault" and index == 0), "failure propagation")
            if valid:
                turn_service.append(now - begin)
                overrun += now - begin > 250
                last_clock = now
                if not turn["threw"] and len(turn["trace"]) < 26 and not any(c["cancelled"] for c in turn["trace"]):
                    if name == "stop" and turn["trace"]:
                        stopped += 1
                        o.check(len(turn["trace"]) == 1, "stop preserves remaining phases")
                    elif now - begin >= 250:
                        exhausted += 1
                        for i, g in enumerate(groups):
                            g["deferrals"] += ready(i, now, completed, enabled)
                    else:
                        o.check(not any(ready(i, now, completed, enabled) for i in range(10)), "no unaccounted eligible scanner skipped")
        final, snapshot = scenario["final"], scenario["snapshot_ms"]
        contract(o, final)
        if current:
            o.check(final["last_was_hidden"] is last_hidden, "candidate eligibility survives turn boundaries")
            o.check(final["cpu_next_section"] == str(cpu), "CPU cursor matches completed sections")
            o.check(final["callback_next_section"] == str(callback), "callback cursor matches completed sections")
        o.check(final["active_phase"] is None and final["active_service_ms"] is None and final["next_group"] == GROUPS[ring[0]], "active state released and cursor retained")
        o.check([int(final[k]) for k in ("turns", "exhausted_turns", "overrunning_turns", "stopped_turns", "invalid_clocks", "analysis_yield_faults", "reentrant_calls")] ==
                [turns, exhausted, overrun, stopped, invalid, yield_faults, int(name == "reentrant")], f"{name}: actual turn outcomes")
        o.histogram(final["turn_service"], turn_service)
        o.check(int(final["cancelled_turns"]) == cancelled_turns, "cancellations are separate from completed and stopped turns")
        o.check(int(final["requests"]) == sum(g["requests"] for g in groups), "all request admissions counted")
        for i, (actual, g) in enumerate(zip(final["groups"], groups)):
            for key, model in (("requests", "requests"), ("coalesced_requests", "coalesced"), ("consumed_request_batches", "consumed"),
                               ("started_cycles", "started"), ("returned_cycles", "returned"), ("faulted_cycles", "faulted"),
                               ("cycles_without_valid_clock", "invalid_cycles"), ("budget_deferrals", "deferrals")):
                o.check(int(actual[key]) == g[model], f"{name}: group {i} {key}")
            pending = g["cycle_due"] if g["active"] else due(g)
            o.check(actual["cycle_active"] == g["active"] and actual["next_phase"] == PHASES[FIRST[i] + g["next"]] and
                    int(actual["remaining_phases"]) == COUNT[i] - g["next"], "retained phase cursor")
            o.check(actual["request_due_ms"] == (str(g["request"]) if g["request"] is not None else None) and int(actual["periodic_due_ms"]) == g["due"],
                    "coalescing retains earliest request and does not overwrite periodic cadence")
            o.check(actual["pending_since_ms"] == (str(pending) if g["active"] or snapshot >= pending else None) and
                    actual["pending_age_ms"] == (str(snapshot - pending) if snapshot >= pending else None), "original cycle debt survives partial service")
            for key, model in (("due_to_first_dispatch", "wait"), ("cycle_service", "service"), ("failed_cycle_service", "failed"),
                               ("due_to_returned_cycle", "due_return"), ("due_to_faulted_cycle", "due_fault")):
                o.histogram(actual[key], g[model])
        for actual, p in zip(final["phases"], phases):
            o.check(all(int(actual[k]) == p[k] for k in ("attempts", "returned", "faults", "cancelled", "continued", "overruns")), "exact scanner outcomes")
            o.check(actual["last_attempt_ms"] == (str(p["last"]) if p["last"] is not None else None) and
                    actual["last_return_ms"] == (str(p["last_return"]) if p["last_return"] is not None else None), "return clocks exclude fault and invalid clock")
            for key, model in (("service", "service"), ("failed_service", "failed"), ("cancelled_service", "cancelled_service"), ("continued_service", "continued_service"), ("attempt_gap", "gap")):
                o.histogram(actual[key], p[model])
        if name == "driver_cancel":
            mapper = [call for turn in scenario["turns"] for call in turn["trace"] if call["group"] == 2]
            o.check([call["phase"] for call in mapper[:5]] == [2, 3, 4, 4, 5] and
                    len({call["due"] for call in mapper[:5]}) == 1 and
                    phases[4]["cancelled_service"] == [3200] and groups[2]["consumed"] == 1,
                    "retry interrupted work with original debt before consuming the pending request")
        elif name == "periodic_alone":
            o.check(len(dispatch_order) > 1 and set(dispatch_order) == {1}, "no dependency on disabled peers")
        elif name == "midcycle_request":
            o.check(groups[2]["returned"] == 2 and groups[2]["consumed"] == 2 and groups[2]["request"] is None,
                    "request admitted during active cycle causes a distinct later cycle")
        elif name in ("last_phase_overrun", "depletion"):
            o.check(all(p["attempts"] == 1 for p in phases), "each scanner executes exactly once in a single requested cycle")
        else:
            o.check(all(p["attempts"] > 0 for p in phases), f"{name}: long tails and all independent scanners receive service")
        if name == "head_fault":
            o.check(groups[2]["faulted"] > 0 and phases[13]["returned"] > 0, "repeated failing head cannot starve its own group tail")
        if load and name != "periodic_alone":
            peers = [g for g in dispatch_order if g != 1]
            order = [g for g in range(10) if g != 1]
            o.check(all(g == order[i % 9] for i, g in enumerate(peer_visits)), "ordered peer progress under load")
            if callbacks:
                o.check(len(peers) - len(peer_visits) == phases[8]["continued"] - bool(callback),
                        "only actual callback resumes can share an earlier peer visit")
                chain = 0
                for g in peers:
                    chain = chain + 1 if g == 2 else 0
                    o.check(chain <= 8, "a callback phase cannot hold the peer slot beyond its last section")
            o.check(not any(a == b == 1 for a, b in zip(dispatch_order, dispatch_order[1:])), "no consecutive priority")
            late = sum(value >= 10000 for value in groups[1]["wait"])
            o.check(late == int(name in ("periodic_spike", "periodic_cpu_stall", "periodic_callbacks_stall")),
                    "retain the nonpreemptible delay without repeated expiry")
            if name.startswith("periodic_cpu") or callbacks:
                split = 8 if callbacks else 14
                o.check(passes == phases[split]["returned"] > 0 and phases[split]["continued"] > 0,
                        "section passes resume to the tail")
                o.check(phases[split + 1]["returned"] > 0, "subsequent phase still runs")
                if name.endswith("_yield"):
                    o.check(after_yield > 0, "candidate became due during interleaved analysis")
                print(name, "passes", passes, "continuations", phases[split]["continued"], "after yield", after_yield)
            print(name, "candidate cycles", groups[1]["started"], "late", late, "peer phases", len(peers))


def integration(o, data):
    expected = 32 if data["pending"]["policy"] == PERIODIC else 15
    o.check(data["schema"] == "kn.discovery_scheduler_test.v1" and data["passed"] is True and data["checks"] == expected,
            "actual worker controls passed")
    o.check(data["driver_loaded"] is False and data["worker_native_phases_dispatched"] is False and
            "native_scans_executed" not in data, "worker binding-gate scope is separate from the native fixtures")
    for key in ("pending", "stopped", "pipeline"):
        contract(o, data[key])
        if data[key]["policy"] == PERIODIC:
            o.check(data[key]["last_driver_pass"] is None, "no phantom driver service")
        o.check(all(p["attempts"] == "0" for p in data[key]["phases"]), "actual absent-binding gate prevents every native discovery dispatch")
    stopped = data["stopped"]
    o.check(int(stopped["turns"]) >= 2 and stopped["active_phase"] is None, "observed worker completed and joined")
    o.check(all(stopped["groups"][i]["request_due_ms"] is not None for i in (2, 3, 4)), "unserved mapper/page/user requests survive worker stop")


def connection_report(o, raw, pin):
    # The standalone process creates its first connection in the first row.
    # Compare the entire fixed record, including field types and scope labels.
    o.check(0 < len(raw) <= 4096 and hashlib.sha256(raw).hexdigest() == pin.lower(), "connection report size or digest")
    lines = raw.replace(b"\r\n", b"\n").split(b"\n")
    o.check(len(lines) == 25 and not lines[-1], "24 complete connection trials")
    epoch = 0
    for index, line in enumerate(lines[:-1]):
        action = ("keep", "close", "replace")[index % 3]
        epoch += 1
        before = epoch
        if action == "replace":
            epoch += 1
        expected = dict(sections=index // 3, action=action, before=before, after=0 if action == "close" else epoch,
                        controlled_prefix=True, surface_walk=False, passed=True)
        o.check(line == json.dumps(expected, separators=(",", ":")).encode("ascii"), f"connection trial {index + 1}")


def connection_controls(o):
    rows = []
    for depth in range(8):
        base = 4 * depth
        for name, start, end in (("keep", base + 1, base + 1), ("close", base + 2, 0), ("replace", base + 3, base + 4)):
            rows.append(('{"sections":%d,"action":"%s","before":%d,"after":%d,'
                         '"controlled_prefix":true,"surface_walk":false,"passed":true}\n'
                         % (depth, name, start, end)).encode("ascii"))
    clean = b"".join(rows)
    for raw in (clean, clean.replace(b"\n", b"\r\n")):
        connection_report(o, raw, hashlib.sha256(raw).hexdigest())
    changes = [clean[:-1], clean + rows[-1], clean[len(rows[0]):], clean.replace(b'"before":1,', b'"before":true,'),
               clean.replace(b'"after":0,', b'"after":2,', 1), clean.replace(b'"after":4,', b'"after":3,'),
               clean.replace(b'"before":1,', b'"before":1,"before":1,'), clean.replace(b'"surface_walk":false', b'"surface_walk":true'),
               clean.replace(b'"controlled_prefix":true', b'"controlled_prefix":false'), clean.replace(b'"passed":true', b'"passed":false')]
    trials = [(raw, hashlib.sha256(raw).hexdigest()) for raw in changes]
    for raw, pin in trials + [(clean, "0" * 64)]:
        rejected = False
        try:
            connection_report(Oracle(), raw, pin)
        except AssertionError:
            rejected = True
        o.check(rejected, "altered connection report rejected")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--core-exe", type=Path)
    parser.add_argument("--exe", type=Path)
    parser.add_argument("--callback-epochs", type=Path, help="offline JSONL from the controlled callback connection lab")
    parser.add_argument("--callback-sha256", help="independently retained SHA-256 of the lab report")
    args = parser.parse_args()
    if (args.callback_epochs is None) != (args.callback_sha256 is None):
        parser.error("supply both --callback-epochs and --callback-sha256")
    if not args.core_exe and not args.exe and not args.callback_epochs:
        parser.error("provide --core-exe, --exe or --callback-epochs")
    oracle = Oracle()
    if args.core_exe:
        deterministic(oracle, run_json(args.core_exe, "--discovery-scheduling-json"))
        connection_controls(oracle)
    if args.exe:
        integration(oracle, run_json(args.exe, "--self-test", "discovery-scheduler"))
    if args.callback_epochs:
        with args.callback_epochs.open("rb") as stream:
            connection_report(oracle, stream.read(4097), args.callback_sha256)
    print(f"Discovery scheduling oracle: {oracle.checks} checks passed")


if __name__ == "__main__":
    main()
