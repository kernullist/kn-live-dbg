"""Summarize replayed questions once per declared group, without reading a second copy of the roster."""
from claim_cohort import DECISIONS, conflict, fraction
from owned_module_benchmark import check, encoded, sha


def add_option(parser):
    parser.add_argument("--group-results", action="count", default=0,
                        help="on replay or adjudication only, summarize by independence group and sample family, requires --split-corpus")


def validate_option(args):
    if getattr(args, "group_results", 0):
        check(args.group_results == 1 and args.action in ("replay", "adjudicate") and args.split_corpus,
              "expected one grouping request with a split corpus")


def decision(attempts, label):
    # One observation per question. Neither an extra order nor a successful retry
    # can add credit for an incomplete pair.
    choices = [a["choice"] for a in attempts]
    answered = all(c in DECISIONS for c in choices)
    correct = answered and all(DECISIONS[c] == label for c in choices)
    verified = correct and all(a["status"] == "verified" for a in attempts)
    workers = [a.get("execution", {}).get("worker") for a in attempts]
    cpu = verified and all(w is not None and w["kind"] == "cpu" for w in workers)
    return dict(answered=answered, abstained="C" in choices, missing_choice=None in choices,
                correct=correct, verified=verified, cpu_verified=cpu)


def members(items):
    # Group names are private. The pinned roster and the case numbers identify
    # each group even when names differ only by case.
    arms = []
    for index, values in enumerate(zip(*(item["arms"] for item in items), strict=True), 1):
        arms.append(dict(arm=index, **{k: sum(v[k] for v in values) for k in values[0]}))
    return dict(cases=[item["case"] for item in items], distinct_sources=len({p["source"] for p in items}),
                known=sum(p["known"] for p in items), native_conflicts=sum(p["conflict"] for p in items), arms=arms)


def partition(items, key, count):
    buckets = {}
    for item in items:
        buckets.setdefault(item["roster"][key], []).append(item)
    check(len(buckets) == count, "different group count")
    groups = [members(bucket) for bucket in buckets.values()]
    known = sum(g["known"] == len(g["cases"]) for g in groups)
    scores = []
    for j in range(len(groups[0]["arms"])):
        def whole(metric):
            return sum(g["arms"][j][metric] == len(g["cases"]) for g in groups)

        verified = whole("verified")
        scores.append(dict(arm=j+1, fully_answered=fraction(whole("answered"), count),
                           fully_correct=fraction(whole("correct"), count), fully_verified=fraction(verified, count),
                           fully_verified_known=fraction(verified, known),
                           fully_cpu_verified=fraction(whole("cpu_verified"), count)))
    return dict(unit=key, fully_known=fraction(known, count), groups=groups, scores=scores)


def summarize(report, development):
    """Only called after full replay, including independent adjudication when requested."""
    pin, roster = development[2]
    independent = "execution" in report
    execution = report["execution"] if independent else report
    split = execution["split"]
    check(split["claim_corpus_sha256"] == pin and split["plan_sha256"] == execution["plan_sha256"],
          "different split for grouping")
    rounds = execution.get("rounds", [execution])
    check(len(rounds) in (1, 2) and all(r.get("round", 1) == i for i, r in enumerate(rounds, 1)), "invalid orders")
    first = rounds[0]
    questions = report["questions"] if independent else first["questions"]
    key = "independent_reference" if independent else "reference"
    n = len(first["scores"])
    artifacts = [s["artifacts"] for s in first["scores"]]
    check(n in (1, 2) and all([s["artifacts"] for s in r["scores"]] == artifacts for r in rounds), "different arms")
    items = []
    for q, *rows in zip(questions, *(r["questions"] for r in rounds), strict=True):
        identity = ("case", "family", "source_sha256", "claim", "selection")
        check(q["case"] == len(items)+1 and all(row[k] == q[k] for row in rows for k in identity),
              "different question")
        source, label = q["source_sha256"], q[key]
        registered = q["submitted_reference"] if independent else label
        check(all(row["reference"] == registered and row["policy_verdict"] == rows[0]["policy_verdict"]
                  for row in rows), "different registered verdict")
        entry = roster[source]
        check(entry["partition"] == "heldout" and entry["task"] == q["family"], "different evaluation source")
        check(all([a["arm"] for a in row["attempts"]] == list(range(1, n+1)) for row in rows), "different trials")
        arms = [decision(attempts, label) for attempts in zip(*(r["attempts"] for r in rows), strict=True)]
        items.append(dict(case=q["case"], source=source, roster=entry, known=label != "unknown",
                          conflict=conflict(label, rows[0]["policy_verdict"]) is True, arms=arms))
    heldout = {s for s, entry in roster.items() if entry["partition"] == "heldout"}
    check(items and {p["source"] for p in items} == heldout, "incomplete evaluation roster")
    result = dict(schema="kn.claim_group_results.v1", claim_report_sha256=sha(encoded(report)),
                  claim_report_schema=report["schema"], complete=report["complete"], split=split,
                  package_sha256=execution["package_sha256"], execution_authenticated=execution["execution_authenticated"],
                  claim_group_reference=key, round_count=len(rounds), claims=len(items),
                  claim_independence_groups=partition(items, "independence_group", split["evaluation_independence_groups"]),
                  claim_sample_families=partition(items, "family", split["evaluation_sample_families"]))
    if independent:
        result.update(archive_sha256=report["archive_sha256"], submitted_conflicts=report["submitted_conflicts"])
    return result
