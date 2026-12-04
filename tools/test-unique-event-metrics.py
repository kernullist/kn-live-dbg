"""Check original-event denominators through the retained corpus CLI."""
import argparse
import json
import os
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile


HERE = Path(__file__).resolve().parent
submission = runpy.run_path(str(HERE / "test-event-submission.py"))
reader, types, cli, sha = (submission[key] for key in ("reader", "types", "cli", "sha"))
fixture = reader["fixture"]
FLAG = ["--unique-events"]


def scope(section, partition, task="sysmon-event-type"):
    (row,) = [s for s in section["scopes"] if (s["partition"], s["task"]) == (partition, task)]
    return row


def counts(positive=0, negative=0, unknown=0):
    return dict(positive=positive, negative=negative, unknown=unknown)


def fraction(n, d):
    return dict(numerator=n, denominator=d, value=n / d if d else None)


def signed_alerts(root, selected, xml):
    image = root / "inert-reader"
    image.write_bytes(b"signed test reader identity")
    cohort = submission["registration"](root, selected, image)
    cases = cohort.corpus["cases"]
    cases.extend(dict(cases[0], id=f"repeat-{i}", family="second-development-family") for i in range(7))
    cohort.replay("registered-repetitions", 1)
    projected = [types["change_xml"](xml[0], "EventID", "6"), xml[1]]
    key = submission["Ed25519PrivateKey"].generate()
    signed, raw = submission["fixture_submission"](root, cohort, image, projected, key, "signed-alerts", ["positive"] * len(cases))
    filed = root / "separate-filing.json"
    filed.write_bytes(raw)
    base = cohort.replay_args() + submission["MODE"] + signed
    filing = ["--submitted-results", filed, sha(raw)]
    legacy = cli(base + filing, 0)
    report = cli(base + filing + FLAG, 0, interpreter_flags=("-I",))
    units = report.pop("unique_event_metrics")
    assert report == legacy and report["event_submission"]["confirmed_processes"] == 2
    assert units["complete"] and units["scores_available"] and units["schema"] == "kn.benchmark_unique_events.v1"
    dev = scope(units, "development")
    assert (dev["registered_case_rows"], dev["distinct_recorded_events"], dev["repeated_case_rows"], dev["unresolved_case_rows"]) == (8, 1, 7, 0)
    assert "fresh_reader" not in dev and scope(report, "development")["metrics"]["false_positives"] == 8
    errors = dev["submitted"]
    assert errors["source_truth"] == errors["observable_events_by_truth"] == errors["alerted_events_by_truth"] == counts(negative=1)
    assert errors["false_alerts_per_observable_negative_event"] == fraction(1, 1)
    assert errors["consensus"]["false_positives"] == 1 and errors["consensus"]["end_to_end_recall"] == fraction(0, 0)
    assert scope(units, "heldout")["submitted"]["consensus"]["true_positives"] == 1
    changed = json.loads(raw)
    changed["assessments"][0]["elapsed_us"] += 1
    filed.write_bytes(submission["canonical"](changed))
    withheld = cli(base + FLAG + ["--submitted-results", filed, sha(filed.read_bytes())], 1)["unique_event_metrics"]
    assert not withheld["complete"] and not withheld["scores_available"] and all(s["submitted"] is None for s in withheld["scopes"])
    print("Eight signed false-positive case rows yielded one alerted original across two family labels; a different filing withheld scores.", flush=True)


def mixed_readings(root, selected, xml):
    cohort = types["TypeCohort"](root, selected, xml)
    cases, rows = cohort.corpus["cases"], cohort.results["assessments"]
    source, selector = selected[0][:2]
    other = root / "second-export.evtx"
    if os.name == "nt":
        fixture["export"](source, other, selector)
        assert fixture["native_fields"](source, selector) == fixture["native_fields"](other, selector)
    else:
        other.write_bytes(source.read_bytes() + bytes(fixture["events"].CHUNK))
    other_pin = sha(other.read_bytes())
    assert other_pin != cases[0]["artifact_sha256"]
    cohort.available[other_pin] = other
    cases.append(dict(cases[0], id="another-read", artifact_sha256=other_pin, family="another-family"))
    rows.append(dict(rows[0], case_id="another-read", artifact_sha256=other_pin))
    rows[0].update(outcome="positive", evidence_sha256=cohort.retain(types["change_xml"](xml[0], "EventID", "6")))
    rule = cohort.retain(fixture["encode"](dict(types["RULE"], event_id=1)))
    cases.append(dict(cases[0], id="another-rule", task="match-one", truth_ref_sha256=rule, truth="positive"))
    rows.append(dict(rows[0], case_id="another-rule", evidence_sha256=cohort.retain(xml[0])))
    # Each registered row has a valid decision at this point. Only the original-event view sees the disagreement.
    cohort.replay("binary-disagreement", 0)
    units = cli(cohort.replay_args() + FLAG, 1)["unique_event_metrics"]
    dev = scope(units, "development")
    assert units["scores_available"] and not units["complete"]
    assert dev["registered_case_rows"] == 2 and dev["distinct_recorded_events"] == 1
    metrics = dev["submitted"]
    assert metrics["consensus"]["outcomes"] == dict(positive=0, negative=0, conflicting=1, incomplete=0)
    assert metrics["consensus"]["false_positives"] == metrics["consensus"]["true_negatives"] == 0
    assert metrics["alerted_events_by_truth"] == counts(negative=1) and metrics["false_alerts_per_observable_negative_event"] == fraction(1, 1)
    assert scope(units, "development", "match-one")["submitted"]["consensus"]["true_positives"] == 1
    cases.reverse()
    rows.reverse()
    cohort.replay("reversed-registration", 0)
    assert cli(cohort.replay_args() + FLAG, 1)["unique_event_metrics"] == units
    by_id = {c["id"]: c for c in cases}
    by_result = {r["case_id"]: r for r in rows}
    # Another original in the same file has positive truth and no submission. A bound abstention is observable.
    cases.append(dict(by_id["event-0"], id="not-read", windows_event_record_id="18766", truth="positive"))
    cases.append(dict(by_id["event-0"], id="abstained", windows_event_record_id="18763"))
    rows.append(dict(by_result["event-0"], case_id="abstained", outcome="abstain",
                     evidence_sha256=cohort.retain(types["reader_xml"](source, "18763", 11))))
    cases.append(dict(by_id["event-1"], id="failed-copy"))
    rows.append(dict(by_result["event-1"], case_id="failed-copy", outcome="error", evidence_sha256=None))
    cohort.replay("partial-coverage", 1)
    partial = cli(cohort.replay_args() + FLAG, 1)["unique_event_metrics"]
    dev = scope(partial, "development")
    assert (dev["registered_case_rows"], dev["distinct_recorded_events"], dev["repeated_case_rows"]) == (4, 3, 1)
    metrics = dev["submitted"]
    assert metrics["source_truth"] == counts(positive=1, negative=2) and metrics["observable_events_by_truth"] == counts(negative=2)
    assert metrics["false_alerts_per_observable_negative_event"] == fraction(1, 2)
    assert metrics["consensus"]["end_to_end_recall"] == fraction(0, 1) and metrics["consensus"]["observable_scope_recall"] == fraction(0, 0)
    held = scope(partial, "heldout")["submitted"]
    assert held["alerted_events_by_truth"] == counts(positive=1) and held["consensus"]["outcomes"]["incomplete"] == 1
    assert held["consensus"]["positive_truth_without_detection"] == 1 and held["consensus"]["false_negatives"] == 0
    # A record selector can be identified even when its extent ledger cannot establish the registered truth.
    by_id["another-read"]["holes_sha256"] = by_result["another-read"]["holes_sha256"] = cohort.retain(b"[1]")
    cohort.replay("partial-source-truth", 1)
    uncertain = scope(cli(cohort.replay_args() + FLAG, 1)["unique_event_metrics"], "development")["submitted"]
    assert uncertain["source_truth"] == counts(positive=1, negative=1, unknown=1)
    assert uncertain["alerted_events_by_truth"] == counts(unknown=1) and uncertain["false_alerts_per_observable_negative_event"] == fraction(0, 1)
    cohort.replay("missing-source", 1, omit=[other_pin])
    withheld = cli(cohort.replay_args() + FLAG, 1)["unique_event_metrics"]
    assert not withheld["scores_available"] and all(s["submitted"] is None for s in withheld["scopes"])
    dev = scope(withheld, "development")
    assert (dev["distinct_recorded_events"], dev["unresolved_case_rows"], dev["repeated_case_rows"]) == (3, 1, 0)
    by_id["another-read"].update(partition="heldout", family=by_id["event-1"]["family"],
                                 independence_group=by_id["event-1"]["independence_group"])
    cohort.replay("overlapping-partitions", 1)
    overlap = cli(cohort.replay_args() + FLAG, 1)
    assert "source_events_cross_partitions" in overlap["event_partition_check"]["issues"]
    assert all(s["submitted"] is None and s["unresolved_case_rows"] == 0 for s in overlap["unique_event_metrics"]["scopes"])
    print("Conflicting re-reads, abstention, missing decisions, partial source truth and a second task retained their own denominators.", flush=True)


def fresh_run(root, selected, xml):
    image = root / "fresh-reader"
    image.write_bytes(b"signed repeat reader identity")
    cohort = reader["corpus"](root, selected, xml, image, "fresh-baseline")
    cohort.results["assessments"].pop()
    cohort.replay("absent-submission", 1)
    body, blobs = reader["make_control"](cohort, xml, image)
    proof = reader["seal_control"](root, cohort, "fresh-run", body, submission["Ed25519PrivateKey"].generate(), blobs)
    flags = cohort.replay_args() + proof + FLAG
    units = cli(flags, 1)["unique_event_metrics"]
    held = scope(units, "heldout")
    assert units["scores_available"] and not units["complete"]
    assert held["submitted"]["consensus"]["end_to_end_recall"] == fraction(0, 1)
    assert held["fresh_reader"]["consensus"]["end_to_end_recall"] == fraction(1, 1)
    v3 = fixture["Cohort"](root, selected)
    assert b"v4 event type corpus" in cli(v3.pack("older") + FLAG, 2)
    target = root / "no-recovery"
    assert cli(flags + ["--get-original", sha(xml[0]), "--destination", target], 2) and not target.exists()
    assert cli(cohort.documents() + FLAG, 2)
    assert b"report replay" in cli(cohort.replay_args() + FLAG + ["--native-event-capture", target], 2) and not target.exists()
    alias = root / "input-alias"
    os.link(cohort.cp, alias)
    original = cohort.cp.read_bytes()
    with alias.open("ab") as errors:
        result = subprocess.run([sys.executable, "-B", HERE / "evaluate-corpus.py", "--unique-e", cohort.cp],
                                stderr=errors, stdout=subprocess.PIPE, timeout=30)
    assert result.returncode == 2 and not result.stdout and cohort.cp.read_bytes() == original
    print("Signed repetition kept the missing submission separate from the observed positive event.", flush=True)


def same_record_number(root, fixtures, heldout, heldout_xml):
    public = runpy.run_path(str(HERE / "test-etl-wininit.py"))["PUBLIC"]
    archives, origins, observations = [], [], []
    for name in ("museum", "system"):
        uri, size, digest, _, _ = public[name]
        source = fixture["AUDITS"]["fixed_file"](fixtures / (name + ".evtx"), "https://raw.githubusercontent.com/" + uri, size, digest, False)
        path = root / (name + "-136.evtx")
        fixture["export"](source, path, "136")
        archives.append(path)
        origins.append(fixture["native_fields"](path, "136")["origin"])
        observations.append(subprocess.check_output(["wevtutil", "qe", path, "/lf:true", "/f:xml", "/uni:true"], timeout=30))
    assert origins[0] != origins[1]
    selected = fixture["split"](archives[0], "136", heldout[0], heldout[1])
    cohort = types["TypeCohort"](root, selected, [observations[0], heldout_xml])
    pin = sha(archives[1].read_bytes())
    cohort.available[pin] = archives[1]
    cohort.corpus["cases"].append(dict(cohort.corpus["cases"][0], id="second-system", artifact_sha256=pin))
    cohort.results["assessments"].append(dict(cohort.results["assessments"][0], case_id="second-system", artifact_sha256=pin,
                                              evidence_sha256=cohort.retain(observations[1])))
    cohort.replay("same-record-number", 0)
    report = cli(cohort.replay_args() + FLAG, 0)
    assert [r["recorded_origin_sha256"] for r in report["event_partition_check"]["cases"] if r["windows_event_record_id"] == "136"] == origins
    dev = scope(report["unique_event_metrics"], "development")
    assert (dev["distinct_recorded_events"], dev["repeated_case_rows"], dev["submitted"]["consensus"]["true_negatives"]) == (2, 0, 2)
    print("Two native System events with record number 136 remained two events within one task and partition.", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fixtures", type=Path, required=True)
    fixtures = parser.parse_args().fixtures
    files = dict(fixture["AUDITS"]["published_archives"](fixtures, False))
    selected = fixture["split"](files["audit-a"], "18762", files["audit-b"], "24350")
    xml = [types["reader_xml"](source, number, code) for (source, number, _, _), code in zip(selected, (1, 6), strict=True)]
    for check in (signed_alerts, mixed_readings, fresh_run):
        with tempfile.TemporaryDirectory() as tmp:
            check(Path(tmp), selected, xml)
    if os.name == "nt":
        with tempfile.TemporaryDirectory() as tmp:
            same_record_number(Path(tmp), fixtures, selected[1], xml[1])
