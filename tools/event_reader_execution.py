"""Authenticate a fresh system reader run and compare its output with submitted event XML."""
from collections import defaultdict

from event_type_adjudication import BINARY, read_observation, verdict
from owned_module_benchmark import check, decimal, fields, sha, uint
from retained_corpus import MAX_DOCUMENT, MAX_PACKAGE
from saved_etl_builds import validate_times
from saved_etl_comparison import DIAGNOSTIC, MIB, digest, process_state

try:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    from file_read_scope import canonical, hex_value
except ImportError:
    raise ValueError("native event receipts require tools/requirements-native-event-reader.txt") from None


SCHEMA = "kn.windows_event_reader_execution.v1"
HOST_SCHEMA = "kn.windows_event_reader_execution.v2"
SUBMISSION_SCHEMA = "kn.windows_event_submission.v1"
DOMAIN = SCHEMA.encode("ascii") + b"\0"
EMPTY_OUTPUTS = {sha(b""), sha(b"\xff\xfe")}
SNAPSHOT_NAME = "source.evtx"


def argument_template(predicate):
    return ["qe", "{source}", "/lf:true", f"/q:*[System[{predicate}]]", "/f:xml", "/c:2", "/uni:true"]


MAX_RECORD = str((1 << 64) - 1)
NUMERIC_QUERY = argument_template("EventRecordID={number}")
MAXIMUM_QUERY = argument_template("EventRecordID>18446744073709551614")
NUMERIC_CONFIG = canonical(NUMERIC_QUERY)
FULL_WIDTH_CONFIG = canonical(dict(default=NUMERIC_QUERY, uint64_max=MAXIMUM_QUERY))
NUMERIC_PIN, FULL_WIDTH_PIN = sha(NUMERIC_CONFIG), sha(FULL_WIDTH_CONFIG)
CONFIGURATIONS = {NUMERIC_PIN: NUMERIC_CONFIG, FULL_WIDTH_PIN: FULL_WIDTH_CONFIG}


def capture_config(groups, declared_config):
    if declared_config == FULL_WIDTH_PIN or any(MAX_RECORD in numbers for numbers in groups.values()):
        return FULL_WIDTH_PIN
    return NUMERIC_PIN


def query_arguments(config, number):
    # Windows rejects the maximum numeric literal; quoted equality can silently miss a present record.
    template = MAXIMUM_QUERY if config == FULL_WIDTH_PIN and number == MAX_RECORD else NUMERIC_QUERY
    return [arg.format(source=SNAPSHOT_NAME, number=number) for arg in template]


def selections(cases):
    groups = defaultdict(set)
    for case in cases.values():
        groups[case["artifact_sha256"]].add(case["windows_event_record_id"])
    return {pin: sorted(groups[pin], key=int) for pin in sorted(groups)}


def identity(value, length):
    fields(value, "volume_serial file_id file_bytes opened_path_sha256", "held Windows file")
    check(hex_value(value["volume_serial"], 16) and hex_value(value["file_id"], 32) and
          uint(value["file_bytes"], MAX_PACKAGE) == length, "invalid held Windows file identity")
    digest(value["opened_path_sha256"])


def output_extent(value, blobs, limit):
    fields(value, "byte_count original_sha256 retained_sha256", "reader output extent")
    size = uint(value["byte_count"])
    whole, retained = digest(value["original_sha256"]), digest(value["retained_sha256"])
    check(retained in blobs and blobs[retained][1] == min(size, limit) and (size > limit or whole == retained),
          "reader output extent differs from its retained bytes")
    return retained


def verify(envelope, blobs, source_objects, cases, source_pin, plan_pin, key_pin, nonce, *, submission=False):
    fields(envelope, "schema public_key signature body", "signed event reader run")
    schema = envelope["schema"]
    schemas = (SUBMISSION_SCHEMA,) if submission else (SCHEMA, HOST_SCHEMA)
    check(schema in schemas and hex_value(envelope["public_key"], 64) and
          hex_value(envelope["signature"], 128), "invalid signed event reader run")
    public = bytes.fromhex(envelope["public_key"])
    check(sha(public) == key_pin, "untrusted event reader controller key")
    body = envelope["body"]
    try:
        Ed25519PublicKey.from_public_bytes(public).verify(bytes.fromhex(envelope["signature"]), schema.encode() + b"\0" + canonical(body))
    except InvalidSignature:
        raise ValueError("invalid event reader execution signature") from None
    extras = {SCHEMA: "", HOST_SCHEMA: " host_enrollment", SUBMISSION_SCHEMA: " host_enrollment results_sha256"}[schema]
    fields(body, "source_package_sha256 corpus_sha256 capture_nonce os_build reader_sha256 reader_identity "
                 "config_sha256 timeout_ms sources queries" + extras, "event reader execution")
    if schema == HOST_SCHEMA or body.get("host_enrollment") is not None:
        fields(body["host_enrollment"], "plan_sha256 host_sha256", "signed reader host enrollment")
        digest(body["host_enrollment"]["plan_sha256"])
        digest(body["host_enrollment"]["host_sha256"])
    check((body["source_package_sha256"], body["corpus_sha256"], body["capture_nonce"]) ==
          (source_pin, plan_pin, nonce), "event reader run belongs to another package, plan or challenge")
    image = digest(body["reader_sha256"])
    config = digest(body["config_sha256"])
    check(config in CONFIGURATIONS and config in blobs and blobs[config][1] == len(CONFIGURATIONS[config]) and
          image in blobs and blobs[image][1] > 0, "missing or unexpected event reader image or query configuration")
    identity(body["reader_identity"], blobs[image][1])
    check(0 < uint(body["os_build"], 0xffffffff) and 1 <= uint(body["timeout_ms"], 600000), "invalid reader build or deadline")
    groups = selections(cases)
    sources, queries = body["sources"], body["queries"]
    check(type(sources) is dict and sources.keys() == groups.keys() and type(queries) is list and
          len(queries) == sum(map(len, groups.values())), "incomplete registered query population")
    required = {image, config}
    if submission:
        result = digest(body["results_sha256"])
        check(result in blobs and 0 < blobs[result][1] <= MAX_DOCUMENT, "missing signed submission results")
        required.add(result)
    generations = set()
    last_end = index = 0
    for pin, numbers in groups.items():
        if pin in source_objects:
            identity(sources[pin], source_objects[pin][1])
        else:
            check(sources[pin] is None, "reader claims a missing source")
        for number in numbers:
            row = queries[index]
            index += 1
            fields(row, "artifact_sha256 windows_event_record_id attempt", "registered event reader query")
            check(row["artifact_sha256"] == pin and row["windows_event_record_id"] == number, "changed event reader selector")
            attempt = row["attempt"]
            if pin not in source_objects:
                check(attempt is None, "reader claims a query on a missing source")
                continue
            fields(attempt, "state exit_code final_exit_code os_error image_binding started_ns ended_ns process_times "
                            "arguments_sha256 stdout stderr", "reader attempt")
            check(attempt["arguments_sha256"] == sha(canonical(query_arguments(config, number))),
                  "event reader command differs from its selector")
            start, last, state, _ = process_state(attempt)
            check(start >= last_end, "overlapping serial event reader attempts")
            last_end = last
            validate_times(attempt["process_times"], state, generations)
            final = attempt["final_exit_code"]
            if state == "launch_error":
                check(final is None, "unstarted reader has a final exit code")
            else:
                uint(final, 0xffffffff)
                check(state != "exited" or final == attempt["exit_code"], "event reader exit codes disagree")
            for name, limit in (("stdout", MIB), ("stderr", DIAGNOSTIC)):
                required.add(output_extent(attempt[name], blobs, limit))
                check(state != "launch_error" or attempt[name]["byte_count"] == 0, "unstarted reader produced bytes")
    check(blobs.keys() == required, "unexpected or missing event reader originals")
    return body


def read_query(attempt, stream, blobs, *, observe=None):
    if attempt is None:
        return "original_missing", None, None
    if attempt["state"] != "exited":
        return attempt["state"], None, None
    if attempt["image_binding"]["status"] != "matched":
        return "image_unconfirmed", None, None
    times = attempt["process_times"]
    if times["win32"] or decimal(times["exited_100ns"]) < decimal(times["created_100ns"]):
        return "lifetime_unconfirmed", None, None
    if attempt["exit_code"]:
        return "reader_error", None, None
    out = attempt["stdout"]
    if out["byte_count"] > MIB:
        return "output_over_limit", None, None
    if out["original_sha256"] in EMPTY_OUTPUTS:
        return "no_event", None, None
    if observe is not None:
        return observe(out["retained_sha256"])
    return read_observation(stream, blobs, out["retained_sha256"])


def query_rows(body, stream=None, blobs=None, *, observe=None):
    queries = []
    for row in body["queries"]:
        status, origin, event_type = read_query(row["attempt"], stream, blobs, observe=observe)
        queries.append(dict(**row, status=status, observed_origin_sha256=origin, observed_event_type=event_type))
    return queries


def corroborate(report, stream, blobs, body, scored, run_pin, key_pin):
    imported = report["event_type_adjudication"]
    tool = report["tool"]
    image_matches = tool["binary_sha256"] == body["reader_sha256"]
    config_matches = tool["config_sha256"] == body["config_sha256"]
    queries = query_rows(body, stream, blobs)
    by_selector = {(r["artifact_sha256"], r["windows_event_record_id"]): i for i, r in enumerate(queries)}
    fresh = {}
    reproduced = confirmed = 0
    for source, case in zip(report["event_partition_check"]["cases"], imported["cases"], strict=True):
        key = case["case_id"]
        index = by_selector[source["artifact_sha256"], source["windows_event_record_id"]]
        query = queries[index]
        attempt = query["attempt"]
        bound = (query["status"] == "read" and case["source_status"] in ("read", "type_unavailable") and
                 query["observed_origin_sha256"] == source.get("recorded_origin_sha256"))
        rule = imported["rules"][case["rule_sha256"]]["event_type"]
        measured = verdict(rule, query["observed_event_type"]) if bound else "unknown"
        elapsed = (int(attempt["ended_ns"]) - int(attempt["started_ns"])) // 1000 if attempt is not None else None
        observed = measured
        if measured == "unknown":
            observed = "error" if query["status"] in ("launch_error", "reader_error", "timed_out") else "unavailable"
        fresh[key] = dict(outcome=observed, elapsed_us=elapsed)
        exact = attempt is not None and case["evidence_sha256"] is not None and (
            attempt["stdout"]["original_sha256"] == case["evidence_sha256"])
        qualifies = (image_matches and config_matches and exact and measured in BINARY and
                     case["observation_status"] == "read" and case["observation_verdict"] == measured)
        outcome = case["scored_outcome"]
        if outcome in BINARY:
            if qualifies:
                reproduced += 1
                confirmed += outcome == case["submitted_outcome"]
            else:
                outcome = "unavailable"
        elif outcome == "abstain" and not qualifies:
            outcome = "unavailable"
        case.update(reader_query=index + 1, reader_verdict=measured, reader_stdout_matches_evidence=exact,
                    imported_scored_outcome=case["scored_outcome"], scored_outcome=outcome)
        if key in scored:
            scored[key] = dict(outcome=outcome, elapsed_us=elapsed if image_matches and config_matches else None)
    complete = confirmed == len(imported["cases"])
    report.update(schema="kn.benchmark_event_reader_report.v1", assessment_basis="submitted_event_xml_reproduced_by_signed_reader_run",
                  outcomes_independently_replayed=complete, historical_submission_execution_authenticated=False,
                  latency_basis="fresh_reader_attempt_elapsed_us",
                  event_reader_execution=dict(run_sha256=run_pin, controller_key_sha256=key_pin, capture_nonce=body["capture_nonce"],
                      os_build=body["os_build"], reader_sha256=body["reader_sha256"], reader_identity=body["reader_identity"],
                      config_sha256=body["config_sha256"], timeout_ms=body["timeout_ms"], sources=body["sources"],
                      declared_reader_matches=image_matches, declared_config_matches=config_matches,
                      reproduced_binary_assessments=reproduced, confirmed_submitted_decisions=confirmed, queries=queries))
    return complete, fresh
