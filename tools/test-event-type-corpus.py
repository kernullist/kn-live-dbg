"""Replay registered event types against EVTX and captured reader XML through the corpus CLI."""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import runpy
import subprocess
import tempfile
from xml.etree import ElementTree

HERE = Path(__file__).resolve().parent
fixture = runpy.run_path(str(HERE / "test-event-corpus.py"))
cli, encode = fixture["cli"], fixture["encode"]
SYSMON = "5770385f-c22a-43e0-bf4c-06f5698ffbd9"
RULE = dict(schema="kn.windows_event_type.v1", provider_guid=SYSMON, event_id=6)
EXPECTED = ("negative", "positive")


def reader_xml(path, number, expected_id):
    if os.name == "nt":
        script = """
        $ErrorActionPreference = 'Stop'
        $r = @(Get-WinEvent -Path $env:KN_EVENT_SOURCE -FilterXPath ("*[System[EventRecordID=" + $env:KN_EVENT_NUMBER + "]]"))
        if ($r.Count -ne 1) { throw 'Nonunique selection' }
        try {
            [pscustomobject]@{guid=$r[0].ProviderId.ToString(); id=$r[0].Id; number=[string]$r[0].RecordId
                xml=[Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($r[0].ToXml()))} | ConvertTo-Json -Compress
        } finally { $r[0].Dispose() }
        """
        result = subprocess.check_output(["pwsh", "-NoProfile", "-NonInteractive", "-Command", script], timeout=60,
                                         env=dict(os.environ, KN_EVENT_SOURCE=str(path.resolve()), KN_EVENT_NUMBER=number))
        row = json.loads(result)
        assert (row["guid"], row["id"], row["number"]) == (SYSMON, expected_id, number)
        return base64.b64decode(row["xml"], validate=True)
    import pyevtx
    log = pyevtx.open(str(path))
    try:
        records = [xml for xml in (r.xml_string for r in log.records)
                   if ElementTree.fromstring(xml).findtext("{*}System/{*}EventRecordID") == number]
        assert len(records) == 1
        return records[0].encode("utf-8")
    finally:
        log.close()


class TypeCohort(fixture["Cohort"]):
    def __init__(self, root, selections, observations):
        super().__init__(root, selections)
        self.available = self.originals.copy()
        self.corpus["schema"] = "kn.benchmark_corpus.v4"
        rule = self.retain(encode(RULE))
        for value in (b"[]", b"no-real-binary", b"fixture-policy"):
            self.retain(value)
        for case, row, xml, truth in zip(self.corpus["cases"], self.results["assessments"], observations, EXPECTED, strict=True):
            case.update(task="sysmon-event-type", truth=truth, truth_ref_sha256=rule)
            row.update(outcome=truth, evidence_sha256=self.retain(xml))

    def retain(self, raw):
        pin = hashlib.sha256(raw).hexdigest()
        path = self.root / (pin + ".data")
        path.write_bytes(raw)
        self.available[pin] = path
        return pin

    def replay(self, name, exit_code, *, omit=(), flags=()):
        inputs = [*self.corpus["cases"], *self.results["assessments"], self.results["tool"]]
        refs = {value for obj in inputs for key, value in obj.items() if key.endswith("_sha256")}
        self.originals = {pin: path for pin, path in self.available.items() if pin in refs and pin not in omit}
        report = cli(self.pack(name, support=[]), exit_code, interpreter_flags=flags)
        assert report["schema"] == "kn.benchmark_event_type_report.v1"
        assert not any(report[k] for k in ("ground_truth_authenticated", "outcomes_independently_replayed",
                                           "independent_detection_validation", "target_probed"))
        return report


def tally(report):
    return tuple(sum(s["metrics"][k] for s in report["scopes"]) for k in
                 ("true_positives", "true_negatives", "false_positives", "positive_truth_not_detected"))


def change_xml(xml, local_name, value, attribute=None):
    root = ElementTree.fromstring(xml)
    element = root.find("{*}System/{*}" + local_name)
    if attribute:
        element.set(attribute, value)
    else:
        element.text = value
    return ElementTree.tostring(root, encoding="utf-8")


def adjudication_cases(root, selections, xml):
    cohort = TypeCohort(root, selections, xml)
    assert b"retained archive replay" in cli(cohort.documents(), 2)
    normal = cohort.replay("agree", 0)
    checked = normal["event_type_adjudication"]
    assert tally(normal) == (1, 1, 0, 0) and checked["source_truths_resolved"] == checked["binary_assessments_replayed"] == 2
    assert [r["source_event_type"]["event_id"] for r in normal["event_partition_check"]["cases"]] == [1, 6]
    assert [r["observed_event_type"]["provider_guid"] for r in checked["cases"]] == [SYSMON] * 2
    assert all(r["submission_comparison"] == r["label_comparison"] == "agree" for r in checked["cases"])
    original_plan = cohort.plan
    cases, rows = cohort.corpus["cases"], cohort.results["assessments"]
    for row, truth in zip(rows, reversed(EXPECTED)):
        row["outcome"] = truth
    reversed_report = cohort.replay("reversed", 1)
    assert cohort.plan == original_plan and reversed_report["scopes"] == normal["scopes"]
    assert reversed_report["event_type_adjudication"]["contradicted_submissions"] == 2
    for case, truth in zip(cases, reversed(EXPECTED)):
        case["truth"] = truth
    wrong_labels = cohort.replay("wrong-labels", 1)
    assert wrong_labels["scopes"] == normal["scopes"] and wrong_labels["event_type_adjudication"]["contradicted_labels"] == 2
    for i, case in enumerate(cases):
        case["truth"] = "unknown"
        rows[i]["evidence_sha256"] = cohort.retain(change_xml(xml[i], "EventID", ("6", "1")[i]))
    incorrect_reader = cohort.replay("incorrect-reader", 0)
    assert tally(incorrect_reader) == (0, 0, 1, 1)
    assert incorrect_reader["event_type_adjudication"]["different_event_types"] == 2
    assert all(r["submission_comparison"] == "agree" and r["submission_vs_source"] == "disagree"
               for r in incorrect_reader["event_type_adjudication"]["cases"])
    # Matching numbers under a different manifest provider are different event types.
    rows[1].update(outcome="negative", evidence_sha256=cohort.retain(change_xml(xml[1], "Provider",
                                      "{11111111-2222-3333-4444-555555555555}", "Guid")))
    assert tally(cohort.replay("other-provider", 0)) == (0, 0, 1, 1)
    rows[0].update(outcome="negative", evidence_sha256=cohort.retain(change_xml(xml[0], "EventID", "3")))
    same_verdict = cohort.replay("different-negative-types", 0)["event_type_adjudication"]["cases"][0]
    assert same_verdict["submission_vs_source"] == "agree" and same_verdict["observed_type_matches_source"] is False
    cases[1]["truth_ref_sha256"] = cohort.retain(encode(dict(RULE, event_id=1)))
    assert b"differs within one task" in cli(cohort.documents(), 2)
    cases[1]["truth_ref_sha256"] = None
    assert b"truth_ref_sha256" in cli(cohort.documents(), 2)
    print("Native event types 1 and 6, reversed submissions and labels, and two independently scored reading errors verified.")


def incomplete_cases(root, selections, xml):
    c = TypeCohort(root, selections, xml)
    cases, rows = c.corpus["cases"], c.results["assessments"]
    clean_xml = ElementTree.tostring(ElementTree.fromstring(xml[1]), encoding="utf-8")
    duplicate = ElementTree.fromstring(clean_xml)
    duplicate.find("{*}System").append(duplicate.find("{*}System/{*}EventID"))
    for name, raw, reason in (("other-record", xml[0], "different_origin"),
                              ("other-host", change_xml(xml[1], "Computer", "other-test-host"), "different_origin"),
                              ("no-guid", change_xml(xml[1], "Provider", "", "Guid"), "type_unavailable"),
                              ("bad-id", change_xml(xml[1], "EventID", "4294967296"), "type_unavailable"),
                              ("doctype", b"<!DOCTYPE Event>" + clean_xml, "invalid_xml"),
                              ("duplicate-id", ElementTree.tostring(duplicate), "type_unavailable"),
                              ("invalid", b"<Event", "invalid_xml"), ("oversize", bytes((1 << 20) + 1), "over_limit")):
        rows[1]["evidence_sha256"] = c.retain(raw)
        report = c.replay(name, 1)
        row = report["event_type_adjudication"]["cases"][1]
        assert row["observation_status"] == reason and row["source_truth"] == "positive"
        assert row["scored_outcome"] == "unavailable" and tally(report) == (0, 1, 0, 1)
    rows[1]["evidence_sha256"] = c.retain(ElementTree.tostring(ElementTree.fromstring(xml[1]), encoding="utf-16"))
    assert tally(c.replay("utf16", 0)) == (1, 1, 0, 0)
    for outcome in ("abstain", "error", "unavailable"):
        rows[1]["outcome"] = outcome
        report = c.replay(outcome, 1)
        assert report["event_type_adjudication"]["submitted_outcomes"][outcome] == 1
        assert report["scopes"][1]["metrics"]["outcomes"][outcome] == 1 and tally(report) == (0, 1, 0, 1)
    rows[1]["outcome"] = "abstain"
    assert c.replay("unbacked-abstention", 1, omit=[rows[1]["evidence_sha256"]])["scopes"][1]["metrics"]["outcomes"]["unavailable"] == 1
    rows[1]["outcome"] = "positive"
    for role, omit in (("missing-tool", c.results["tool"]["binary_sha256"]), ("missing-rule", cases[0]["truth_ref_sha256"]),
                       ("missing-holes", cases[0]["holes_sha256"]), ("missing-original", cases[1]["artifact_sha256"])):
        report = c.replay(role, 1, omit=[omit])
        adj = report["event_type_adjudication"]
        assert adj["source_truths_resolved"] == {"missing-tool": 2, "missing-rule": 0, "missing-holes": 0, "missing-original": 1}[role]
        assert adj["binary_assessments_replayed"] == int(role == "missing-original")
        assert bool(report["scopes"]) == (role != "missing-original")
    no_reader = c.replay("no-reader", 1, flags=("-E", "-S"))
    assert not no_reader["scopes"] and not no_reader["event_type_adjudication"]["source_truths_resolved"]
    rows.pop()
    missing = c.replay("not-submitted", 1)
    assert missing["scopes"][1]["metrics"]["outcomes"]["missing"] == 1 and tally(missing) == (0, 1, 0, 1)
    for name, raw in (("bad-rule", encode(dict(RULE, event_id=True))), ("oversize-rule", b" " * 4097)):
        for case in cases:
            case["truth_ref_sha256"] = c.retain(raw)
        report = c.replay(name, 1)
        assert not report["event_type_adjudication"]["source_truths_resolved"]
        assert all(s["metrics"]["truth"]["unknown"] == 1 for s in report["scopes"])
    print("Unbound, unreadable and missing evidence retained its planned denominator; failed partitions withheld scores.")


def shared_inputs(root, selections, xml):
    cohort = TypeCohort(root, selections, xml)
    cases, rows = cohort.corpus["cases"], cohort.results["assessments"]
    alternate = cohort.retain(encode(dict(RULE, event_id=1)))
    cases.append(dict(cases[0], id="other-task", task="type-one", truth_ref_sha256=alternate, truth="positive"))
    rows.append(dict(rows[0], case_id="other-task", outcome="positive"))
    report = cohort.replay("shared-observation", 0)
    adj = report["event_type_adjudication"]
    assert len(adj["rules"]) == 2 and [r["scored_outcome"] for r in adj["cases"]] == ["negative", "positive", "positive"]
    assert adj["rules"][alternate]["event_type"] == dict(provider_guid=SYSMON, event_id=1)
    assert report["event_partition_check"]["distinct_selected_origins"] == 2 and tally(report) == (2, 1, 0, 0)
    modified = cohort.retain(encode([{"offset": 0, "length": 1}]))
    cases[0]["holes_sha256"] = rows[0]["holes_sha256"] = modified
    gap = cohort.replay("declared-hole", 1)
    assert [r["source_truth"] for r in gap["event_type_adjudication"]["cases"]] == ["unknown", "positive", "positive"]
    padded = root / "padded.evtx"
    padded.write_bytes(selections[0][0].read_bytes() + bytes(65536))
    common = TypeCohort(root, fixture["split"](selections[0][0], "18762", padded, "18762"), (xml[0], xml[0]))
    split_report = common.replay("leaked-origins", 1)
    assert split_report["event_partition_check"]["source_population"]["shared_origin_count"] == 8
    assert not split_report["scopes"] and split_report["event_type_adjudication"]["binary_assessments_replayed"] == 2


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--fixtures", required=True, type=Path)
    parser.add_argument("--download", action="store_true")
    args = parser.parse_args()
    args.fixtures.mkdir(parents=True, exist_ok=True)
    sources = dict(fixture["AUDITS"]["published_archives"](args.fixtures, args.download))
    selections = fixture["split"](sources["audit-a"], "18762", sources["audit-b"], "24350")
    xml = [reader_xml(selection[0], selection[1], event_id) for selection, event_id in zip(selections, (1, 6))]
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        adjudication_cases(root, selections, xml)
        incomplete_cases(root, selections, xml)
        shared_inputs(root, selections, xml)


if __name__ == "__main__":
    main()
