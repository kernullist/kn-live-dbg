"""Compare two model artifacts under both execution orders on every registered question."""
from fractions import Fraction
from statistics import median

from claim_cohort import DECISIONS, fraction
from claim_costs import METRICS
from owned_module_benchmark import check, decimal


ORDER = "reverse_within_question"


def validate(arms, roles):
    check(len(arms) == 2 and roles and roles[0] == roles[1], "two matching worker roles required")
    a, b = arms
    check(a["exe_sha256"] == b["exe_sha256"] and a["worker_sha256"] == b["worker_sha256"] and
          a["model_sha256"] != b["model_sha256"], "hold the broker and worker constant and vary the model")


def check_windows(rounds):
    # Each round is ordered on its own. Also check the boundaries where
    # control passes from one round to the other, including missing slots.
    last = 0
    for question in zip(*(r["questions"] for r in rounds), strict=True):
        for row in question:
            trials = sorted(row["attempts"], key=lambda t: t["execution"]["order"]["position"])
            for trial in trials:
                cost = trial["execution"].get("cost")
                if cost is not None:
                    window = cost["observation"]
                    check(decimal(window["begin_ns"]) >= last, "overlapping repeated dispatch")
                    last = decimal(window["end_ns"])


def arm_summary(pairs, index, role):
    retained = stable = changed = verified = known = correct = 0
    sources = {}
    for source, label, rows in pairs:
        attempts = [row["attempts"][index] for row in rows]
        a, b = (t["choice"] for t in attempts)
        available = all(t["execution"]["worker"] is not None for t in attempts)
        retained += available
        stable += available and a == b
        changed += available and a != b
        known += label != "unknown"
        match = available and label != "unknown" and DECISIONS.get(a) == DECISIONS.get(b) == label
        correct += match
        confirmed = match and all(t["status"] == "verified" for t in attempts)
        verified += confirmed
        sources[source] = sources.get(source, True) and confirmed
    n = len(pairs)
    return dict(arm=index+1, role=role, both_receipts=fraction(retained, n), same_choice=fraction(stable, n),
                changed_choice=fraction(changed, n), missing_pair=n-retained, both_correct_known=fraction(correct, known),
                both_verified=fraction(verified, n), all_claims_verified_twice=fraction(sum(sources.values()), len(sources)))


def exact(value):
    return dict(numerator=str(value.numerator), denominator=str(value.denominator))


def paired_costs(pairs, role):
    # Four calls give one observation. Average the two signed contrasts
    # before summarizing so an unmatched order never gets extra weight.
    observations = []
    for _, _, rows in pairs:
        proofs = [trial["execution"] for row in rows for trial in row["attempts"]]
        if not all(p["worker"] and p["cost"]["state"] == "measured" for p in proofs):
            continue
        if len({p["cost"]["prompt_sha256"] for p in proofs}) != 1:
            continue
        values = [p["cost"]["metrics"] for p in proofs]
        observations.append({k: Fraction(int(values[1][k]) - int(values[0][k]) +
                                         int(values[3][k]) - int(values[2][k]), 2) for k in METRICS})
    stats = {}
    for key in METRICS:
        values = [obs[key] for obs in observations]
        stats[key] = dict(mean=exact(sum(values) / len(values)), median=exact(median(values))) if values else None
    return dict(role=role, both_orders=fraction(len(observations), len(pairs)), arm2_minus_arm1=stats)


def comparison(rounds, questions, reference):
    """Score once per question and once per distinct source under the requested truth."""
    pairs = []
    for question in questions:
        rows = [r["questions"][question["case"]-1] for r in rounds]
        check(all(all(q[k] == question[k] for k in ("case", "family", "source_sha256", "claim", "selection"))
                  for q in rows), "different repeated question")
        pairs.append((question["source_sha256"], question[reference], rows))

    def group(items):
        role = rounds[0]["worker_receipts"][0]
        return dict(claims=len(items), distinct_sources=len({p[0] for p in items}),
                    known_claims=fraction(sum(label != "unknown" for _, label, _ in items), len(items)),
                    arms=[arm_summary(items, j, role) for j in range(2)], paired_costs=paired_costs(items, role))

    families = sorted({q["family"] for q in questions})
    return dict(reference=reference, overall=group(pairs),
                by_family={f: group([p for p in pairs if p[2][0]["family"] == f]) for f in families})


def combine(rounds, package_pin):
    check_windows(rounds)
    first = rounds[0]
    result = {k: first[k] for k in ("plan_sha256", "registration_sha256", "controller_sha256",
                                    "challenge", "worker_receipts", "execution_scope", "references_authenticated")}
    for key in ("execution_authenticated", "worker_execution_authenticated", "complete"):
        result[key] = all(r[key] for r in rounds)
    for key in ("confirmed_brokers", "confirmed_workers", "replayed_cpu_choices"):
        result[key] = fraction(sum(r[key]["numerator"] for r in rounds), sum(r[key]["denominator"] for r in rounds))
    result.update(schema="kn.claim_execution_report.v2", unit="claim", package_sha256=package_pin,
                  repeat_order=ORDER, rounds=rounds,
                  repeated=comparison(rounds, first["questions"], "reference"))
    return result, int(not result["complete"])
