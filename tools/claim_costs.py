"""Replay signed, ordered local trial costs without consulting the live machine."""
from collections import Counter

from claim_cohort import fraction
from owned_module_benchmark import COST_COUNTERS, check, decimal, encoded, fields, identity, sha, uint
from saved_etl_comparison import digest


METRICS = ("elapsed_ns", "window_ns", *COST_COUNTERS, "peak_job_bytes")


def validate(plan, arms):
    fields(plan, "first_arm environment", "cost plan")
    check(uint(plan["first_arm"], len(arms)), "invalid starting arm")
    env = plan["environment"]
    fields(env, "boot_sha256 windows_build python_version pointer_bits", "measurement environment")
    digest(env["boot_sha256"])
    version = env["python_version"]
    check(uint(env["windows_build"], 0xffffffff) and uint(env["pointer_bits"]) in (32, 64) and
          type(version) is list and len(version) == 3 and all(uint(v, 65535) >= 0 for v in version),
          "invalid measurement environment")


def schedule(registration, slots):
    """Storage is round-major. Chain the actual dispatch order, including holes and lost replies."""
    arms = len(registration.arms)
    previous = registration.pin
    steps = {r: {} for r in registration.rounds}
    position = occupied = skipped = lost = 0
    for i in range(1, len(registration.cases) + 1):
        for r in registration.rounds:
            first = (registration.cost_plan["first_arm"] + i + r - 3) % arms
            offset = ((r-1)*len(registration.cases) + i-1)*arms
            for index in range(arms):
                j = (first + index) % arms + 1
                row = slots[offset + j-1]
                position += 1
                step = dict(position=position, prefix_sha256=previous, skipped=skipped, lost=lost)
                steps[r][i, j] = step
                if len(registration.rounds) == 2:
                    step["round"] = r
                    previous = sha(encoded([previous, i, r, j, row]))
                else:
                    previous = sha(encoded([previous, i, j, row]))
                if row["admission"] is None:
                    skipped += 1
                else:
                    occupied = position
                    lost += row["returned"] is None
    return steps, occupied


def snapshot(sample):
    if uint(sample["win32"], 0xffffffff):
        fields(sample, "win32", "failed job query")
        return None
    fields(sample, "win32 total active " + " ".join(COST_COUNTERS), "job counters")
    check(uint(sample["active"], uint(sample["total"], 0xffffffff)), "missing controller")
    return {k: decimal(sample[k]) for k in COST_COUNTERS}


def verify(record, proof, generations, prompt):
    fields(record, "controller begin_ns end_ns before after peak_win32 peak_job_bytes", "dispatch measurement")
    process = proof["process"]
    controller = identity(record["controller"])
    check(controller not in generations, "repeated controller generation")
    generations.add(controller)
    broker = process.get("process_times")
    if broker is not None:
        check(controller[0] != broker["pid"] and (broker["win32"] or
              decimal(controller[1]) <= decimal(broker["created_100ns"])), "invalid controller lifetime")
    if proof["worker"]:
        check(controller[0] != proof["worker"]["process"]["pid"], "worker aliases controller")
    start, end = decimal(record["begin_ns"]), decimal(record["end_ns"])
    check(0 < start < end and decimal(process["elapsed_ns"]) <= end - start, "invalid dispatch window")
    peak = record["peak_job_bytes"]
    if uint(record["peak_win32"], 0xffffffff):
        check(peak is None, "peak reported despite failed query")
    else:
        decimal(peak)
    before, after = record["before"], record["after"]
    base, final = snapshot(before), snapshot(after)
    values = dict(elapsed_ns=process["elapsed_ns"], window_ns=str(end - start))
    if base is not None:
        check(before["total"] == 1, "job not fresh")
    if final is not None:
        minimum = 1 + int(broker is not None) + int(proof["worker"] is not None)
        check(after["total"] >= minimum, "missing job participants")
    if base is None or final is None:
        state = "query_failed"
    else:
        check(all(final[k] >= base[k] for k in COST_COUNTERS), "job counter regression")
        # The broker and worker can each bring a console host into this job.
        if after["active"] != 1 or after["total"] > (5 if broker else 1):
            state = "unexpected_population"
        else:
            values.update({k: str(final[k] - base[k]) for k in COST_COUNTERS})
            state = "peak_unavailable"
            if peak is not None and decimal(peak):
                values["peak_job_bytes"] = peak
                state = "measured"
    return dict(state=state, prompt_sha256=prompt, observation=record, metrics=values)


def series(values, count, *, peak=False):
    # No zero fill. A peak across attempts is the largest observed job peak.
    result = dict(coverage=fraction(len(values), count))
    result["maximum" if peak else "sum"] = str((max if peak else sum)(values)) if values else None
    return result


def arm_summary(rows, arm, role):
    proofs = [r["attempts"][arm-1]["execution"] for r in rows]
    measurements = [p["cost"] for p in proofs if "cost" in p]
    metrics = {}
    for key in METRICS:
        values = [int(c["metrics"][key]) for c in measurements if key in c["metrics"]]
        metrics[key] = series(values, len(rows), peak=key == "peak_job_bytes")
    return dict(arm=arm, role=role, registered=len(rows), outcomes=dict(Counter(p["state"] for p in proofs)),
                accounting=dict(Counter(p["cost"]["state"] if "cost" in p else "absent" for p in proofs)),
                measured=fraction(sum(c["state"] == "measured" for c in measurements), len(rows)), metrics=metrics)


def paired(rows, roles):
    if len(roles) != 2:
        return None
    if roles[0] != roles[1]:
        return dict(scope="different_roles", eligible=fraction(0, len(rows)))
    differences = []
    for row in rows:
        a, b = (t["execution"] for t in row["attempts"])
        if not all(p["worker"] and p["cost"]["state"] == "measured" for p in (a, b)):
            continue
        left, right = a["cost"], b["cost"]
        if left["prompt_sha256"] != right["prompt_sha256"]:
            continue
        differences.append({key: int(right["metrics"][key]) - int(left["metrics"][key]) for key in METRICS})
    deltas = {}
    for key in METRICS:
        values = sorted(d[key] for d in differences)
        n = len(values)
        deltas[key] = dict(sum=str(sum(values)), median_twice=str(values[(n-1)//2] + values[n//2])) if n else None
    return dict(scope=roles[0], eligible=fraction(len(differences), len(rows)), arm2_minus_arm1=deltas)


def summary(rows, roles):
    result = dict(arms=[arm_summary(rows, i, role) for i, role in enumerate(roles, 1)], paired=paired(rows, roles))
    if len(roles) == 2:
        result["by_first_arm"] = [
            dict(first_arm=i, paired=paired([r for r in rows if r["attempts"][i-1]["execution"]["order"]["position"] % 2],
                                           roles)) for i in (1, 2)]
    return result


def report(plan, roles, rows, steps):
    last_end = 0
    for (i, j), step in steps.items():
        proof = rows[i-1]["attempts"][j-1]["execution"]
        proof["order"] = step
        if "cost" in proof:
            window = proof["cost"]["observation"]
            check(decimal(window["begin_ns"]) >= last_end, "out of order dispatch")
            last_end = decimal(window["end_ns"])
    overall = summary(rows, roles)
    complete = all(a["measured"]["numerator"] == len(rows) for a in overall["arms"])
    families = sorted({r["family"] for r in rows})
    return dict(plan=plan, scope="controller_job", complete=complete, overall=overall,
                by_family={f: summary([r for r in rows if r["family"] == f], roles) for f in families})
