"""Count original Windows events within the registered comparison scope."""
from collections import Counter, defaultdict


BINARY = {"positive", "negative"}
OBSERVABLE = BINARY | {"abstain"}
TRUTHS = ("positive", "negative", "unknown")


def summarize(events, assessments, ratio):
    truth_counts = Counter()
    observable = Counter()
    alerted = Counter()
    decisions = Counter()
    confusion = Counter()
    for rows in events.values():
        truths = {row["truth"] for row in rows}
        truth = next(iter(truths)) if len(truths) == 1 else "unknown"
        outcomes = {assessments[row["id"]]["outcome"] if row["id"] in assessments else "missing" for row in rows}
        truth_counts[truth] += 1
        if outcomes & OBSERVABLE:
            observable[truth] += 1
        if "positive" in outcomes:
            alerted[truth] += 1
        if len(outcomes) == 1 and outcomes <= BINARY:
            decision = next(iter(outcomes))
        elif BINARY <= outcomes:
            decision = "conflicting"
        else:
            decision = "incomplete"
        decisions[decision] += 1
        confusion[truth, decision] += 1

    tp = confusion["positive", "positive"]
    fp = confusion["negative", "positive"]
    return dict(
        source_truth={key: truth_counts[key] for key in TRUTHS},
        observable_events_by_truth={key: observable[key] for key in TRUTHS},
        alerted_events_by_truth={key: alerted[key] for key in TRUTHS},
        false_alerts_per_observable_negative_event=ratio(alerted["negative"], observable["negative"]),
        consensus=dict(outcomes={key: decisions[key] for key in ("positive", "negative", "conflicting", "incomplete")},
                       true_positives=tp, false_positives=fp, true_negatives=confusion["negative", "negative"],
                       false_negatives=confusion["positive", "negative"], positive_truth_without_detection=truth_counts["positive"] - tp,
                       end_to_end_recall=ratio(tp, truth_counts["positive"]), observable_scope_recall=ratio(tp, observable["positive"]),
                       precision_known_truth=ratio(tp, tp + fp)))


def measure(cases, sources, scores_available, submitted, fresh_reader, scope_fields, ratio):
    events = defaultdict(lambda: defaultdict(list))
    registrations = Counter()
    unresolved = Counter()
    for source in sources:
        case = cases[source["case_id"]]
        key = tuple(case[field] for field in scope_fields)
        registrations[key] += 1
        if source["status"] == "read":
            events[key][source["recorded_origin_sha256"]].append(case)
        else:
            unresolved[key] += 1

    scopes = []
    complete = scores_available
    views = {"submitted": submitted}
    if fresh_reader is not None:
        views["fresh_reader"] = fresh_reader
    for key, count in sorted(registrations.items()):
        originals = events[key]
        scope = dict(zip(scope_fields, key), registered_case_rows=count, unresolved_case_rows=unresolved[key],
                     distinct_recorded_events=len(originals), repeated_case_rows=count - unresolved[key] - len(originals))
        for view, assessments in views.items():
            metrics = summarize(originals, assessments, ratio) if scores_available else None
            scope[view] = metrics
            if metrics is not None:
                outcomes = metrics["consensus"]["outcomes"]
                if metrics["source_truth"]["unknown"] or outcomes["conflicting"] or outcomes["incomplete"]:
                    complete = False
        scopes.append(scope)
    return dict(schema="kn.benchmark_unique_events.v1", scores_available=scores_available, complete=complete, scopes=scopes)
