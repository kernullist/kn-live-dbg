"""Qualify request event identity and signal ordering within one native wait."""
import re


TIMEOUT, FAILED = 258, 0xffffffff
NOT_SAME_OBJECT = 1656
PROBES = ("before", "first_clear", "last_clear", "first_signal", "failed_probe", "after")


def require(test, reason):
    if not test:
        raise ValueError(reason)


def number(value, limit=FAILED):
    require(type(value) is int and 0 <= value <= limit, "invalid witness count or status")
    return value


def coordinate(value):
    if value is None:
        return None
    require(type(value) is str and re.fullmatch(r"[1-9][0-9]{0,19}", value) and int(value) < 1 << 64,
            "invalid event witness coordinate")
    return int(value)


def validate(w, count):
    require(type(w) is dict and w.keys() == set("wait_begin_qpc wait_return_qpc observer_tid setup_win32 worker_win32 sweeps slots".split()),
            "invalid event witness")
    coordinate(w["wait_begin_qpc"])
    coordinate(w["wait_return_qpc"])
    for key in ("observer_tid", "setup_win32", "worker_win32"):
        number(w[key])
    number(w["sweeps"], 8192)
    require(type(w["slots"]) is list and len(w["slots"]) == count, "witness roster size differs from wait")
    for s in w["slots"]:
        keys = "operation_event wait_input witness_handle duplicate_win32 close_win32 same_as_wait_inputs comparison_win32 signal_regressed".split()
        require(type(s) is dict and s.keys() == set(keys) | set(PROBES), "invalid event witness slot")
        for k in ("operation_event", "wait_input", "witness_handle"):
            coordinate(s[k])
        number(s["duplicate_win32"])
        number(s["close_win32"])
        pairs = s["same_as_wait_inputs"]
        require(type(pairs) is list and len(pairs) == count and all(x is None or type(x) is bool for x in pairs)
                and type(s["signal_regressed"]) is bool, "invalid event identity comparisons")
        errors = s["comparison_win32"]
        require(type(errors) is list and len(errors) == count, "invalid event comparison status roster")
        for error in errors:
            if error is not None:
                number(error)
        for k in PROBES:
            p = s[k]
            if p is None:
                continue
            require(type(p) is dict and p.keys() == {"begin_qpc", "end_qpc", "wait_result", "win32"}, "invalid event probe")
            coordinate(p["begin_qpc"])
            coordinate(p["end_qpc"])
            rc = number(p["wait_result"])
            require(rc in (0, TIMEOUT, FAILED) and bool(number(p["win32"])) == (rc == FAILED), "invalid event probe status")
            if k in ("first_clear", "last_clear", "first_signal", "failed_probe"):
                require(rc == {"first_clear": TIMEOUT, "last_clear": TIMEOUT, "first_signal": 0, "failed_probe": FAILED}[k],
                        "event probe differs from its recorded role")


def interval(p):
    if p and p["begin_qpc"] and p["end_qpc"]:
        return int(p["begin_qpc"]), int(p["end_qpc"])
    return None


def argument_conflicts(row, line, rows, lines):
    conflicts = set()
    admit, submit = rows[lines["admit"]-1], rows[lines["submit"]-1]
    if any(row[key] != submit[key] for key in ("directory_handle", "overlapped")):
        conflicts.update((lines["submit"], line))
    if any(row[key] != admit["created_event"] for key in ("operation_event", "checked_event") if key in row):
        conflicts.update((lines["admit"], line))
    return sorted(conflicts)


def request_issue(rows, request):
    lines = request["observation_lines"]
    if not all(k in lines for k in ("admit", "submit", "probe", "result", "release")):
        return "request_lifetime_unobserved"
    release = rows[lines["release"]-1]
    if (not rows[lines["submit"]-1]["ok"] or release["quiesce_result"] != 0 or not request["resources_released"] or
            any(s["state"] == "IdentityConflict" for s in request["states"])):
        return "request_lifetime_unqualified"
    return None


def probe_issue(slot, begin, end, sweeps):
    p = {k: interval(slot[k]) for k in PROBES}
    if not begin or not end or begin > end or not p["before"] or not p["after"]:
        return "probe_clock_unavailable"
    if any(slot[k] and (not p[k] or p[k][0] > p[k][1]) for k in PROBES):
        return "probe_clock_conflict"
    inner = ("first_clear", "last_clear", "first_signal", "failed_probe")
    if (p["before"][1] > begin or end > p["after"][0] or
            any(v and (v[0] < p["before"][1] or v[1] > p["after"][0]) for v in (p[k] for k in inner))):
        return "probe_clock_conflict"
    first, last = p["first_clear"], p["last_clear"]
    # First and last clear may be a single observation. The worker makes one
    # synchronous probe per slot per sweep; distinct calls cannot overlap.
    retained = [p[k] for k in ("first_clear", "first_signal", "failed_probe") if p[k]]
    if last and last != first:
        retained.append(last)
    ordered = sorted(retained)
    if (bool(first) != bool(last) or (first and last and first != last and first[1] > last[0]) or
            bool(sweeps) != bool(retained) or len(retained) > sweeps or
            any(a[1] > b[0] for a, b in zip(ordered, ordered[1:]))):
        return "worker_observations_inconsistent"
    if slot["failed_probe"] or any(slot[k]["wait_result"] == FAILED for k in ("before", "after")):
        return "event_query_failed"
    return None


def serialized_probes(slots):
    # The issuer checks slots in array order. One worker performs every sweep.
    before = [p for s in slots if (p := interval(s["before"]))]
    after = [p for s in slots if (p := interval(s["after"]))]
    for phase in (before, after):
        if any(a[1] > b[0] for a, b in zip(phase, phase[1:])):
            return False
    retained = []
    for s in slots:
        for key in ("first_clear", "last_clear", "first_signal", "failed_probe"):
            p = interval(s[key])
            if p and (key != "last_clear" or p != interval(s["first_clear"])):
                retained.append(p)
    retained.sort()
    if retained and ((before and before[-1][1] > retained[0][0]) or (after and retained[-1][1] > after[0][0])):
        return False
    return all(a[1] <= b[0] for a, b in zip(retained, retained[1:]))


def regressed(rows, wait_all):
    # The issuer never resets or resubmits a generation's manual-reset event.
    signaled, conflicts = set(), set()
    for row in rows:
        g = row["generation"]
        if row["kind"] in ("probe", "wait_probe", "result"):
            if row["event_result"] == TIMEOUT and g in signaled:
                conflicts.add(g)
            if row["event_result"] == 0:
                signaled.add(g)
        if row["kind"] != "wait":
            continue
        gens, slots = row["generations"], row["event_witness"]["slots"]
        known_before = signaled | {g for g, s in zip(gens, slots) if s["before"] and s["before"]["wait_result"] == 0}
        rc = row["result"]
        if wait_all and rc == TIMEOUT and all(g in known_before for g in gens):
            conflicts.update(gens)
        elif not wait_all and rc != FAILED:
            # A prior positive cannot be skipped by wait-any, including on timeout.
            conflicts.update(set(gens[:rc]) & known_before)
        for g, s in zip(gens, slots, strict=True):
            early, late = s["before"], s["after"]
            clear = any(s[k] and s[k]["wait_result"] == TIMEOUT for k in PROBES)
            positive = any(s[k] and s[k]["wait_result"] == 0 for k in PROBES)
            first, last = interval(s["first_signal"]), interval(s["last_clear"])
            if (s["signal_regressed"] or (g in signaled and clear) or
                    (early and early["wait_result"] == 0 and clear) or (positive and late and late["wait_result"] == TIMEOUT) or
                    (first and last and first[1] < last[0])):
                conflicts.add(g)
            if positive:
                signaled.add(g)
        if rc < len(gens):
            signaled.update(gens if wait_all else [gens[rc]])
    return conflicts


def relate(rows, assessment, disputed, wait_all):
    requests = {r["generation"]: r for r in assessment["requests"]}
    issues = {g: request_issue(rows, r) for g, r in requests.items()}
    reversals = regressed(rows, wait_all)
    witnesses = [r["event_witness"] for r in rows if r["kind"] == "wait"]
    previous_end = None
    clock_conflict = False
    for witness in witnesses:
        bounds = [interval(p) for s in witness["slots"] for p in (s["before"], s["after"])]
        begin, end = coordinate(witness["wait_begin_qpc"]), coordinate(witness["wait_return_qpc"])
        starts = [v[0] for v in bounds if v] + ([begin] if begin else [])
        ends = [v[1] for v in bounds if v] + ([end] if end else [])
        if starts and previous_end and min(starts) < previous_end:
            clock_conflict = True
        if ends:
            previous_end = max(ends)
    waits = []
    for line, row in enumerate(rows, 1):
        if row["kind"] != "wait":
            continue
        w, gens, rc = row["event_witness"], row["generations"], row["result"]
        begin, end = coordinate(w["wait_begin_qpc"]), coordinate(w["wait_return_qpc"])
        members, reasons, clears, signals = [], set(), {}, {}
        addresses, directories, operations, aliases = [], [], [], []
        if not rows[0]["event_qpc_frequency"] or clock_conflict:
            reasons.add("wait_clock_unqualified")
        if not serialized_probes(w["slots"]):
            reasons.add("probe_clock_conflict")
        if w["setup_win32"] or w["worker_win32"] or w["observer_tid"] in (0, rows[0]["tid"]):
            reasons.add("worker_unavailable")
        if line in disputed:
            reasons.add("native_wait_disputed")
        for i, (g, s) in enumerate(zip(gens, w["slots"], strict=True)):
            req = requests[g]
            lines = req["observation_lines"]
            ref = rows[lines["submit"]-1]
            addresses.append(ref["operation_event"])
            directories.append(ref["directory_handle"])
            operations.append(ref["overlapped"])
            aliases.append(s["witness_handle"])
            expected = [j == i for j in range(len(gens))]
            if (s["duplicate_win32"] or not s["witness_handle"] or s["close_win32"] or
                    s["operation_event"] != ref["operation_event"] or s["wait_input"] != rows[lines["admit"]-1]["created_event"] or
                    s["same_as_wait_inputs"] != expected or any(
                        status not in ((0,) if same else (0, NOT_SAME_OBJECT))
                        for same, status in zip(expected, s["comparison_win32"], strict=True))):
                reasons.add("handle_identity_unqualified")
            if issues[g]:
                reasons.add(issues[g])
            if g in reversals:
                reasons.add("event_state_conflict")
            issue = probe_issue(s, begin, end, w["sweeps"])
            if issue:
                reasons.add(issue)
            for key in ("first_clear", "last_clear"):
                p = interval(s[key])
                if p and begin and end and begin < p[0] <= p[1] < end:
                    clears[g] = (key, p)
            for key in ("before", "first_signal"):
                p = interval(s[key])
                if p and s[key]["wait_result"] == 0 and end and p[1] < end:
                    signals[g] = (key, p)
                    break
            members.append(dict(generation=g, slot=i, request_lines=lines, outcome=req["outcome"],
                                interior_clear_probe=clears[g][0] if g in clears else None,
                                prior_signal_probe=signals[g][0] if g in signals else None))
        inputs = [s["wait_input"] for s in w["slots"]]
        if (not all(inputs) or any(len(set(v)) != len(v) for v in (addresses, directories, operations, inputs, aliases))
                or set(aliases + directories) & set(inputs + addresses) or set(aliases) & set(directories)):
            reasons.add("roster_identity_conflict")
        selected = gens[rc] if not wait_all and rc < len(gens) else None
        accepted = gens if wait_all and rc < len(gens) else [selected] if selected is not None else []
        if any(not w["slots"][i]["after"] or w["slots"][i]["after"]["wait_result"] != 0
               for i, g in enumerate(gens) if g in accepted):
            reasons.add("return_signal_conflict")
        if any(requests[g]["outcome"] == "UnknownOutcome" for g in accepted):
            reasons.add("request_result_unconfirmed")
        satisfied = accepted if not reasons else []
        sole = selected if satisfied and selected is not None and all(
            s["after"]["wait_result"] == TIMEOUT for i, s in enumerate(w["slots"]) if gens[i] != selected) else None
        last = []
        if wait_all and satisfied:
            last = [g for g in gens if g in clears and all(
                other in signals and signals[other][1][1] < clears[g][1][0] for other in gens if g != other)]
        waits.append(dict(wait_line=line, native_result=rc, members=members, native_selected_generation=selected,
                          issues=sorted(reasons), satisfied_generations=satisfied, sole_signaled_at_return=sole,
                          signaled_during_wait=[g for g in satisfied if g in clears],
                          last_signal_generation=last[0] if len(last) == 1 else None, observations=w))
    return waits
