"""Compare a registered type rule with a retained EVTX record and a reader's event XML."""
from collections import Counter
from functools import cache
from hashlib import sha256
from xml.etree import ElementTree

from retained_corpus import read_small
from retained_windows_events import GUID, event_system, origin, recorded_type


EMPTY_HOLES = sha256(b"[]").hexdigest()
BINARY = ("positive", "negative")


def read_rule(stream, originals, pin, decode):
    raw, status = read_small(stream, originals, pin, 4096)
    if raw is None:
        return status, None
    try:
        rule = decode(raw)
    except (ValueError, RecursionError):
        return "invalid", None
    if (type(rule) is not dict or rule.keys() != {"schema", "provider_guid", "event_id"} or
            rule["schema"] != "kn.windows_event_type.v1" or type(rule["provider_guid"]) is not str or
            not GUID.fullmatch(rule["provider_guid"]) or type(rule["event_id"]) is not int or
            not 0 <= rule["event_id"] <= 0xffffffff):
        return "invalid", None
    return "read", dict(provider_guid=rule["provider_guid"], event_id=rule["event_id"])


class EventTree(ElementTree.TreeBuilder):
    def doctype(self, name, pubid, system):
        raise ValueError("unexpected event XML doctype")


def read_observation(stream, originals, pin):
    raw, status = read_small(stream, originals, pin, 1 << 20)
    if raw is None:
        return status, None, None
    return parse_observation(raw)


def parse_observation(raw):
    try:
        event = ElementTree.fromstring(raw, parser=ElementTree.XMLParser(target=EventTree()))
        system, number = event_system(event)
        key = origin(system, number)
        fields = recorded_type(system)
    except (ElementTree.ParseError, LookupError, ValueError, OverflowError):
        return "invalid_xml", None, None
    return ("read" if fields is not None else "type_unavailable"), key, fields


def verdict(rule, fields):
    if rule is None or fields is None:
        return "unknown"
    return "positive" if rule == fields else "negative"


def compare(left, right):
    if left not in BINARY or right not in BINARY:
        return "not_comparable"
    return "agree" if left == right else "disagree"


def adjudicate(report, stream, originals, cases, assessments, decode, *, reader_output=None):
    @cache
    def rule_for(pin):
        return read_rule(stream, originals, pin, decode)

    @cache
    def observation_for(pin):
        if reader_output is not None:
            return read_observation(*reader_output, pin)
        return read_observation(stream, originals, pin)

    tool_retained = all(v == "verified" for v in report["coverage"]["tool_originals"].values())
    derived, scored, rules, rows = {}, {}, {}, []
    known = observed = 0
    for source in report["event_partition_check"]["cases"]:
        key = source["case_id"]
        case, assessment = cases[key], assessments.get(key)
        rule_pin = case["truth_ref_sha256"]
        rule_status, rule = rule_for(rule_pin)
        rules[rule_pin] = dict(status=rule_status, event_type=rule)
        source_status = source["status"]
        if source_status == "read" and (case["holes_sha256"] != EMPTY_HOLES or EMPTY_HOLES not in originals):
            source_status = "complete_extent_unverified"
        truth = verdict(rule, source.get("source_event_type")) if source_status == "read" else "unknown"
        if source_status == "read" and source["source_event_type"] is None:
            source_status = "type_unavailable"
        derived[key] = dict(case, truth=truth)
        known += truth != "unknown"

        submitted = assessment["outcome"] if assessment else "missing"
        evidence_pin = assessment["evidence_sha256"] if assessment else None
        observation_type = None
        if not assessment:
            status = "not_submitted"
        elif not tool_retained:
            status = "tool_originals_missing"
        elif source_status not in ("read", "type_unavailable"):
            status = "source_unavailable"
        else:
            status, xml_origin, observation_type = observation_for(evidence_pin)
            if xml_origin is not None and xml_origin != source["recorded_origin_sha256"]:
                status = "different_origin"
        prediction = verdict(rule, observation_type) if status == "read" else "unknown"
        # An event attached to an error or abstention is not a positive or negative decision.
        if submitted in BINARY:
            outcome = prediction if prediction in BINARY else "unavailable"
            observed += outcome in BINARY
        elif submitted == "abstain" and prediction == "unknown":
            outcome = "unavailable"
        else:
            outcome = submitted
        if assessment is not None:
            scored[key] = dict(outcome=outcome, elapsed_us=assessment["elapsed_us"])
        same_type = source["source_event_type"] == observation_type if source_status == status == "read" else None
        rows.append(dict(case_id=key, rule_sha256=rule_pin, rule_status=rule_status,
                         evidence_sha256=evidence_pin, source_status=source_status, source_truth=truth,
                         registered_truth=case["truth"], label_comparison=compare(case["truth"], truth),
                         observation_status=status, observed_event_type=observation_type, observation_verdict=prediction,
                         observed_type_matches_source=same_type,
                         submitted_outcome=submitted, scored_outcome=outcome, submission_comparison=compare(submitted, prediction),
                         submission_vs_source=compare(submitted, truth)))

    label_conflicts = sum(r["label_comparison"] == "disagree" for r in rows)
    submission_conflicts = sum(r["submission_comparison"] == "disagree" for r in rows)
    complete = known == observed == len(rows) and not (label_conflicts or submission_conflicts)
    report.update(schema="kn.benchmark_event_type_report.v1", truth_basis="registered_rule_on_retained_evtx",
                  assessment_basis="registered_rule_on_bound_reader_xml", event_type_adjudication=dict(
                      registered_cases=len(rows), source_truths_resolved=known, binary_assessments_replayed=observed,
                      contradicted_labels=label_conflicts, contradicted_submissions=submission_conflicts,
                      different_event_types=sum(r["observed_type_matches_source"] is False for r in rows),
                      submitted_outcomes=dict(Counter(r["submitted_outcome"] for r in rows)), rules=rules, cases=rows))
    return derived, scored, complete
