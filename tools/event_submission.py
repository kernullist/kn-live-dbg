"""Produce and replay the submitter's own decisions from its recorded Windows reader processes."""
from event_type_adjudication import BINARY, read_rule, verdict
from event_reader_execution import canonical, query_rows
from owned_module_benchmark import check
from retained_corpus import MAX_DOCUMENT, read_small


def produce(template, cases, stream, originals, decode, body, queries):
    declared = template["tool"]
    check(not template["assessments"], "event submission requires a registration without assessments")
    check(declared["binary_sha256"] == body["reader_sha256"] and declared["config_sha256"] == body["config_sha256"],
          "submission reader image or configuration differs from registration")
    selected = {(q["artifact_sha256"], q["windows_event_record_id"]): q for q in queries}
    rules = {pin: read_rule(stream, originals, pin, decode)[1] for pin in {c["truth_ref_sha256"] for c in cases.values()}}
    rows = []
    for key, case in cases.items():
        q = selected[case["artifact_sha256"], case["windows_event_record_id"]]
        attempt, status = q["attempt"], q["status"]
        outcome = verdict(rules[case["truth_ref_sha256"]], q["observed_event_type"])
        if outcome == "unknown":
            outcome = "error" if status in ("reader_error", "timed_out", "launch_error") else "unavailable"
        evidence = attempt["stdout"]["original_sha256"] if status in ("read", "type_unavailable") else None
        elapsed = (int(attempt["ended_ns"]) - int(attempt["started_ns"])) // 1000 if attempt is not None else None
        rows.append(dict(case_id=key, artifact_sha256=case["artifact_sha256"], holes_sha256=case["holes_sha256"],
                         outcome=outcome, evidence_sha256=evidence, elapsed_us=elapsed))
    # The pinned executable digest is also the version identifier. Template display names are not process evidence.
    tool = dict(name="wevtutil", version=body["reader_sha256"], binary_sha256=body["reader_sha256"], config_sha256=body["config_sha256"])
    return dict(schema="kn.benchmark_results.v1", corpus_sha256=body["corpus_sha256"], run_id=template["run_id"], tool=tool, assessments=rows)


def replay(template, cases, stream, originals, decode, body, run_stream, blobs):
    queries = query_rows(body, run_stream, blobs)
    expected = produce(template, cases, stream, originals, decode, body, queries)
    raw, _ = read_small(run_stream, blobs, body["results_sha256"], MAX_DOCUMENT)
    check(raw == canonical(expected), "signed submission differs from the historical query outputs, rules or timings")
    return raw, expected, queries


def record(report, body, queries, run_pin, key_pin, template_pin, external):
    indices = {}
    for index, query in enumerate(queries, 1):
        indices[query["artifact_sha256"], query["windows_event_record_id"]] = index
        attempt = query["attempt"]
        times = attempt["process_times"] if attempt is not None else None
        query["execution_confirmed"] = (times is not None and not times["win32"] and attempt["image_binding"]["status"] == "matched"
                                        and int(times["exited_100ns"]) >= int(times["created_100ns"]))
    confirmed = sum(q["execution_confirmed"] for q in queries)
    rows = report["event_type_adjudication"]["cases"]
    for row, selection in zip(rows, report["event_partition_check"]["cases"], strict=True):
        row["submission_query"] = indices[selection["artifact_sha256"], selection["windows_event_record_id"]]
    binary = [row for row in rows if row["submitted_outcome"] in BINARY]
    bound = sum(row["observation_status"] == "read" for row in binary)
    complete = confirmed == len(queries) and bound == len(binary) and (external is None or external["matches_signed_results"])
    report.update(schema="kn.benchmark_event_submission_report.v1",
                  assessment_basis="signed_decisions_from_original_reader_output", latency_basis="signed_submission_attempt_elapsed_us",
                  historical_submission_execution_authenticated=complete, outcomes_independently_replayed=False,
                  event_submission=dict(run_sha256=run_pin, controller_key_sha256=key_pin, capture_nonce=body["capture_nonce"],
                      registration_results_sha256=template_pin, results_sha256=body["results_sha256"], os_build=body["os_build"],
                      reader_identity=body["reader_identity"], host_enrollment=body["host_enrollment"], timeout_ms=body["timeout_ms"],
                      sources=body["sources"], queries=queries, registered_queries=len(queries), confirmed_processes=confirmed,
                      binary_decisions=len(binary), bound_binary_decisions=bound,
                      signed_results_authenticated=True, external_submission=external))
    return complete
