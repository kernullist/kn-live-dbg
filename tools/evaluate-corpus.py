"""Evaluate imported declarations or replay a pinned acquisition offline."""
import argparse
from collections import Counter, defaultdict
from contextlib import ExitStack
import hashlib
import json
import math
import os
from pathlib import Path
import re
import stat
import sys

if __name__ == "__main__" and getattr(sys.flags, "safe_path", sys.flags.isolated):
    sys.path.insert(0, str(Path(__file__).resolve().parent))


MAX_BYTES = 8 * 1024 * 1024
MAX_CASES = 4096
MAX_JSON_DEPTH = 128
JSON_DELIMITERS = re.compile(rb'\\.|"|[\[\]{}]')
LAYERS = {"synthetic", "owned_fixture", "authorized_sample", "independent_comparison"}
OUTCOMES = ("positive", "negative", "abstain", "unavailable", "error", "missing")
SCOPE_FIELDS = ("layer", "partition", "task", "unit")
IMPORTED_UNCERTAINTY = "declared_groups_and_imported_assessments_are_not_independently_validated_samples"
EVENT_CORPUS = "kn.benchmark_corpus.v3"
EVENT_TYPE_CORPUS = "kn.benchmark_corpus.v4"
EVENT_CORPORA = (EVENT_CORPUS, EVENT_TYPE_CORPUS)


class InvalidCorpus(ValueError):
    pass


def require(condition, message):
    if not condition:
        raise InvalidCorpus(message)


def members(value, keys, where):
    require(type(value) is dict and set(value) == set(keys.split()), f"invalid members: {where}")


def identifier(value, where):
    require(type(value) is str and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}", value) is not None,
            f"invalid identifier: {where}")


def digest(value, where, nullable=False):
    if nullable and value is None:
        return
    require(type(value) is str and re.fullmatch(r"[0-9a-f]{64}", value) is not None, f"invalid hash: {where}")


def choice(value, choices, where):
    require(type(value) is str and value in choices, f"invalid value: {where}")


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "duplicate JSON member")
        result[key] = value
    return result


def decode_document(raw):
    depth = 0
    in_string = False
    for match in JSON_DELIMITERS.finditer(raw):
        token = match[0]
        if token == b'"':
            in_string = not in_string
        elif not in_string and token in (b'[', b'{'):
            depth += 1
            require(depth <= MAX_JSON_DEPTH, "JSON nesting exceeds limit")
        elif not in_string and token in (b']', b'}'):
            depth -= 1
    def invalid_constant(_value):
        raise InvalidCorpus("non-finite JSON constant")
    def finite_float(value):
        number = float(value)
        require(math.isfinite(number), "non-finite JSON number")
        return number
    return json.loads(raw.decode("utf-8"), object_pairs_hook=unique_object,
                      parse_constant=invalid_constant, parse_float=finite_float)


def read_document(path):
    with path.open("rb") as source:
        raw = source.read(MAX_BYTES + 1)
    require(len(raw) <= MAX_BYTES, "input exceeds 8 MiB")
    return decode_document(raw), hashlib.sha256(raw).hexdigest()


def validate_corpus(corpus):
    members(corpus, "schema corpus_id cohort_id environment cases", "corpus")
    require(corpus["schema"] in ("kn.benchmark_corpus.v1", "kn.benchmark_corpus.v2", *EVENT_CORPORA), "unsupported corpus schema")
    event_cohort = corpus["schema"] in EVENT_CORPORA
    if event_cohort:
        from retained_windows_events import record_number
    identifier(corpus["corpus_id"], "corpus_id")
    identifier(corpus["cohort_id"], "cohort_id")
    env = corpus["environment"]
    members(env, "target_id snapshot_id os_build architecture hvci vbs verifier", "environment")
    identifier(env["target_id"], "target_id")
    identifier(env["snapshot_id"], "snapshot_id")
    if env["os_build"] is not None:
        identifier(env["os_build"], "os_build")
    choice(env["architecture"], {"amd64", "arm64", "x86", "unknown"}, "architecture")
    for key in ("hvci", "vbs", "verifier"):
        require(env[key] is None or type(env[key]) is bool, f"invalid environment flag: {key}")
    cases = corpus["cases"]
    require(type(cases) is list and 1 <= len(cases) <= MAX_CASES, "corpus requires 1..4096 cases")
    by_id = {}
    partition_bindings = {}
    task_rules = {}
    for case in cases:
        fields = "id family independence_group partition layer task unit artifact_sha256 holes_sha256 truth truth_ref_sha256"
        if event_cohort:
            fields += " windows_event_record_id"
        with_reference_file = (corpus["schema"] == "kn.benchmark_corpus.v2" and type(case) is dict and
                               "publisher_file_sha256" in case)
        members(case, fields + (" publisher_file_sha256 artifact_layout" if with_reference_file else ""), "case")
        if event_cohort:
            require(case["unit"] == "event" and record_number(case["windows_event_record_id"]),
                    "an event corpus requires an event unit and a canonical positive UInt64 record selector on every case")
        if with_reference_file:
            require(case["task"] == "publisher-target-bytes-match" and case["unit"] == "case",
                    "a publisher reference file requires a publisher file case")
            digest(case["publisher_file_sha256"], "publisher_file_sha256")
            choice(case["artifact_layout"], ("file_offsets", "packed"), "artifact_layout")
        for key in ("id", "family", "independence_group", "task"):
            identifier(case[key], key)
        choice(case["partition"], {"development", "heldout"}, "partition")
        choice(case["layer"], LAYERS, "layer")
        choice(case["unit"], {"case", "entity", "page", "event", "claim"}, "unit")
        choice(case["truth"], {"positive", "negative", "unknown"}, "truth")
        digest(case["artifact_sha256"], "artifact_sha256")
        digest(case["holes_sha256"], "holes_sha256")
        rule = case["truth_ref_sha256"]
        digest(rule, "truth_ref_sha256", nullable=case["truth"] == "unknown" and corpus["schema"] != EVENT_TYPE_CORPUS)
        if corpus["schema"] == EVENT_TYPE_CORPUS:
            require(task_rules.setdefault(case["task"], rule) == rule, "event type rule differs within one task")
        require(case["id"] not in by_id, "duplicate case id")
        by_id[case["id"]] = case
        bindings = [(key, case[key]) for key in ("family", "independence_group", "artifact_sha256")]
        if with_reference_file:
            bindings.append(("artifact_sha256", case["publisher_file_sha256"]))
        for binding in bindings:
            previous = partition_bindings.setdefault(binding, case["partition"])
            require(previous == case["partition"], f"development/heldout leakage: {binding[0]}")
    return by_id


def validate_results(results, corpus_hash, cases):
    members(results, "schema corpus_sha256 run_id tool assessments", "results")
    require(results["schema"] == "kn.benchmark_results.v1", "unsupported results schema")
    require(results["corpus_sha256"] == corpus_hash, "results refer to different corpus bytes")
    identifier(results["run_id"], "run_id")
    tool = results["tool"]
    members(tool, "name version binary_sha256 config_sha256", "tool")
    identifier(tool["name"], "tool.name")
    identifier(tool["version"], "tool.version")
    digest(tool["binary_sha256"], "tool.binary_sha256")
    digest(tool["config_sha256"], "tool.config_sha256")
    assessments = results["assessments"]
    require(type(assessments) is list and len(assessments) <= MAX_CASES, "too many assessments")
    by_id = {}
    for row in assessments:
        members(row, "case_id artifact_sha256 holes_sha256 outcome evidence_sha256 elapsed_us", "assessment")
        identifier(row["case_id"], "case_id")
        require(row["case_id"] in cases, "assessment refers to unknown case")
        require(row["case_id"] not in by_id, "duplicate assessment; keep repeated runs separate")
        case = cases[row["case_id"]]
        for key in ("artifact_sha256", "holes_sha256"):
            require(row[key] == case[key], f"assessment scope mismatch: {key}")
        choice(row["outcome"], set(OUTCOMES) - {"missing"}, "outcome")
        digest(row["evidence_sha256"], "evidence_sha256", nullable=row["outcome"] in {"unavailable", "error"})
        elapsed = row["elapsed_us"]
        require(elapsed is None or type(elapsed) is int and 0 <= elapsed <= (1 << 64) - 1, "invalid elapsed_us")
        by_id[row["case_id"]] = row
    require(len({tuple(c[k] for k in SCOPE_FIELDS) for c in cases.values()}) <= 512, "too many comparison scopes")
    return by_id


def ratio(numerator, denominator):
    return {"numerator": numerator, "denominator": denominator,
            "value": numerator / denominator if denominator else None}


def summarize(cases, assessments, uncertainty=IMPORTED_UNCERTAINTY):
    truth = Counter()
    outcomes = Counter()
    observed_truth = Counter()
    tp = fp = tn = unknown_predictions = 0
    elapsed = []
    for case in cases:
        row = assessments.get(case["id"])
        outcome = row["outcome"] if row is not None else "missing"
        truth[case["truth"]] += 1
        outcomes[outcome] += 1
        if outcome in {"positive", "negative", "abstain"}:
            observed_truth[case["truth"]] += 1
        if outcome == "positive":
            tp += case["truth"] == "positive"
            fp += case["truth"] == "negative"
            unknown_predictions += case["truth"] == "unknown"
        tn += outcome == "negative" and case["truth"] == "negative"
        if row is not None and row["elapsed_us"] is not None:
            elapsed.append(row["elapsed_us"])
    elapsed.sort()
    groups = {case["independence_group"] for case in cases}
    return {
        "cases": len(cases),
        "families": len({case["family"] for case in cases}),
        "declared_independence_groups": len(groups),
        "correlated_variants_present": len(groups) < len(cases),
        "truth": {key: truth[key] for key in ("positive", "negative", "unknown")},
        "outcomes": {key: outcomes[key] for key in OUTCOMES},
        "true_positives": tp, "false_positives": fp, "true_negatives": tn,
        "positive_truth_not_detected": truth["positive"] - tp,
        "positive_predictions_with_unknown_truth": unknown_predictions,
        "end_to_end_recall": ratio(tp, truth["positive"]),
        "observable_scope_recall": ratio(tp, observed_truth["positive"]),
        "precision_known_truth": ratio(tp, tp + fp),
        "false_positive_rate_observable": ratio(fp, observed_truth["negative"]),
        "uncertainty_interval": None,
        "uncertainty_reason": uncertainty,
        "reported_latency_us": {
            "known": len(elapsed), "unknown": len(cases) - len(elapsed),
            "includes_failed_attempts": True,
            "quantile_method": "nearest_rank",
            "p50": str(elapsed[math.ceil(len(elapsed) * 0.50) - 1]) if elapsed else None,
            "p95": str(elapsed[math.ceil(len(elapsed) * 0.95) - 1]) if elapsed else None,
            "p99": str(elapsed[math.ceil(len(elapsed) * 0.99) - 1]) if elapsed else None,
            "max": str(elapsed[-1]) if elapsed else None,
        },
    }


def comparison_scopes(cases, assessments, uncertainty=IMPORTED_UNCERTAINTY):
    cohorts = defaultdict(list)
    families = defaultdict(list)
    for case in cases.values():
        key = tuple(case[field] for field in SCOPE_FIELDS)
        cohorts[key].append(case)
        families[key + (case["family"],)].append(case)
    scopes = []
    for key, selected in sorted(cohorts.items()):
        scope = dict(zip(SCOPE_FIELDS, key))
        scope["metrics"] = summarize(selected, assessments, uncertainty)
        scope["families"] = [
            {"family": family, "metrics": summarize(families[key + (family,)], assessments, uncertainty)}
            for family in sorted({case["family"] for case in selected})
        ]
        scopes.append(scope)
    return scopes


def evaluate(corpus, corpus_hash, results, results_hash):
    cases = validate_corpus(corpus)
    require(corpus["schema"] not in EVENT_CORPORA, "registered Windows event selections require retained archive replay")
    assessments = validate_results(results, corpus_hash, cases)
    return {
        "schema": "kn.benchmark_report.v1", "corpus_id": corpus["corpus_id"],
        "cohort_id": corpus["cohort_id"], "run_id": results["run_id"],
        "corpus_sha256": corpus_hash, "results_sha256": results_hash,
        "environment": corpus["environment"], "tool": results["tool"],
        "assessment_basis": "imported_declarations", "artifacts_opened": False,
        "ground_truth_authenticated": False, "target_probed": False,
        "overall_ranking": None, "independent_detection_validation": False,
        "scopes": comparison_scopes(cases, assessments),
    }


def evaluate_owned(path, pin, *, intervals=False, bounds=None):
    from owned_module_benchmark import study_condition, verified_run
    manifest, scopes = verified_run(path, pin, decode_document, intervals=intervals, bounds=bounds)
    for scope in scopes:
        cases = [dict(id=row["id"], truth="positive", family="owned-main-module", independence_group=manifest["run_id"])
                 for row in scope["cases"]]
        assessments = {row["id"]: dict(outcome=row["outcome"], elapsed_us=int(row["elapsed_us"]))
                       for row in scope["cases"] if row["outcome"] != "missing"}
        metrics = summarize(cases, assessments)
        metrics["uncertainty_reason"] = "correlated_processes_in_one_controlled_run"
        scope.update(layer="owned_fixture", partition="development", task="acquire-owned-main-module",
                     unit="entity", entity_kind="process_generation", metrics=metrics)
    schema = "kn.owned_module_evaluation.v2" if intervals else "kn.owned_module_evaluation.v1"
    condition = study_condition(manifest)
    settings = {}
    if "removal_schedule" in manifest:
        schema = "kn.owned_module_evaluation.v11"
        settings.update(removal_schedule=condition, sweep_fixture_sha256=manifest["sweep_fixture_sha256"],
                        batch_censuses=manifest["batch_censuses"])
    elif "admission_schedule" in manifest:
        schema = "kn.owned_module_evaluation.v10"
        settings.update(admission_schedule=condition, sweep_fixture_sha256=manifest["sweep_fixture_sha256"],
                        batch_censuses=manifest["batch_censuses"])
    elif "pipeline_schedule" in manifest:
        schema = "kn.owned_module_evaluation.v9"
        settings.update(pipeline_schedule=condition, sweep_fixture_sha256=manifest["sweep_fixture_sha256"],
                        preparation_censuses=manifest["preparation_censuses"])
    elif "burst_schedule" in manifest:
        schema = "kn.owned_module_evaluation.v8"
        settings.update(burst_schedule=condition, sweep_fixture_sha256=manifest["sweep_fixture_sha256"])
    elif "image_schedule" in manifest:
        schema = "kn.owned_module_evaluation.v7"
        settings.update(image_schedule=condition, sweep_fixture_sha256=manifest["sweep_fixture_sha256"])
    elif "entry_schedule" in manifest:
        schema = "kn.owned_module_evaluation.v6"
        settings["entry_schedule"] = condition
    elif "recovery_schedule" in manifest:
        schema = "kn.owned_module_evaluation.v5"
        settings["recovery_schedule"] = condition
    elif "steady_schedule" in manifest:
        schema = "kn.owned_module_evaluation.v4"
        settings["steady_schedule"] = condition
    elif condition:
        schema = "kn.owned_module_evaluation.v3"
        settings["startup"] = condition["startup"]
    return dict(schema=schema, **settings,
                assessment_basis="pinned_owned_acquisition_replay",
                run_id=manifest["run_id"], package_sha256=pin, artifacts=manifest["artifacts"],
                environment=manifest["environment"], clock=manifest["clock"], cadence_ms=manifest["cadence_ms"],
                elapsed_basis="child_ready_to_first_qualified_observation_or_last_unsuccessful_dispatch",
                artifacts_opened=True, truth_basis="child_acknowledgements_and_controller_handle_witnesses",
                ground_truth_authenticated=False, acquisition_target_probed=True, target_probed=False,
                owner_loss_witnesses_reconciled=True,
                independent_detection_validation=False, overall_ranking=None, scopes=scopes)


def evaluate_campaign(path, snapshot_pin, plan_pin, *, intervals=False):
    import owned_module_campaign as campaign
    from owned_module_benchmark import PackagePinMismatch
    with path.open("rb") as stream:
        raw = stream.read(campaign.MAX_SNAPSHOT + 1)
    require(len(raw) <= campaign.MAX_SNAPSHOT and hashlib.sha256(raw).hexdigest() == campaign.digest(snapshot_pin),
            "campaign snapshot size or SHA-256 mismatch")
    plan, records = campaign.validate_snapshot(decode_document(raw), plan_pin)
    study = "startup_schedule" in plan
    recovery = "recovery_schedule" in plan
    entry = "entry_schedule" in plan
    image = "image_schedule" in plan
    burst = "burst_schedule" in plan
    pipeline = "pipeline_schedule" in plan
    admission = "admission_schedule" in plan
    removal = "removal_schedule" in plan
    steady = removal or admission or pipeline or burst or image or entry or recovery or "steady_schedule" in plan
    intervals = intervals or "max_gap_ms" in plan
    states, evidence = Counter(), Counter()
    admitted = assigned = reported = verified = passed = accounted = 0
    rows = []
    for row, state in records:
        end = row["ended"]
        states[state] += 1
        admitted += row["admitted"] is not None
        assigned += row["bound"] is not None
        reported += end is not None or row["loss"] is not None
        accounted += end is not None and end["job"] is not None
        result = dict(**row, status=state, workloads=None, evidence_status="no_publication_receipt",
                      admission_to_terminal_ms=None if end is None else end["tick_ms"] - row["admitted"]["tick_ms"])
        if study or steady:
            result.update(condition=campaign.condition(plan, row["slot"]), environment=None, passed=False)
        run = None
        if state == "published":
            try:
                bounds = (row["bound"]["tick_ms"], end["tick_ms"]) if study or steady else None
                run = evaluate_owned(campaign.package_path(path.parent, row["ticket"]), end["package_sha256"],
                                     intervals=intervals, bounds=bounds)
            except FileNotFoundError:
                result["evidence_status"] = "missing"
            except OSError:
                result["evidence_status"] = "unreadable"
            except PackagePinMismatch:
                result["evidence_status"] = "pin_mismatch"
            except (ValueError, TypeError, RecursionError, OverflowError):
                result["evidence_status"] = "invalid_records"
        if run is not None:
            require(run["run_id"] == row["ticket"] and all(run["artifacts"][k] == plan["inputs"][k] for k in campaign.IMAGES),
                    "replayed acquisition differs from registered inputs or ticket")
            require(("paired_costs" in run["scopes"][0]) == plan.get("paired_costs", False),
                    "paired measurement differs from the registered design")
            condition = next((run[key] for key in ("removal_schedule", "admission_schedule", "pipeline_schedule",
                                                    "burst_schedule",
                                                    "image_schedule", "entry_schedule",
                                                    "recovery_schedule", "steady_schedule") if key in run), None)
            if "startup" in run:
                condition = dict(startup=run["startup"], cadence_ms=run["cadence_ms"])
            require(condition == result.get("condition"), "startup measurement differs from the registered design")
            if study or steady:
                result.update(environment=run["environment"], passed=campaign.passed(end))
            gate = True
            for scope in run["scopes"]:
                changing = scope["workload"] == "changing"
                misses = sorted(r["exit_boundary"] for r in scope["cases"] if r["outcome"] != "positive")
                observed = scope["source_results"].get("observed", 0)
                expected = ["before_first_census"] if changing else []
                if changing and not steady:
                    expected.insert(0, "after_selection_before_dispatch")
                gate &= (misses == expected and observed > scope["metrics"]["true_positives"] and
                         scope["attempts"] == observed + int(changing and not steady))
            require((end["worker_exit"] == 0) == gate, "worker exit disagrees with replayed workload gate")
            minimum_processes = 1 + 3 + sum(1 + s["out_of_scope_controls"] + s["metrics"]["cases"] for s in run["scopes"])
            require(end["job"] is None or end["job"]["total"] >= minimum_processes, "job total omits a witnessed process")
            result["workloads"] = run["scopes"]
            result["evidence_status"] = "verified"
            verified += 1
            passed += campaign.passed(end)
        evidence[result["evidence_status"]] += 1
        rows.append(result)
    report = dict(schema="kn.owned_module_campaign_evaluation.v1", campaign_id=plan["campaign_id"],
                snapshot_sha256=snapshot_pin, plan_sha256=plan_pin, inputs=plan["inputs"], timeout_ms=plan["timeout_ms"],
                layer="owned_fixture", partition="development", unit="registered_acquisition_run",
                clock="GetTickCount64_ms", resource_scope="assigned_windows_job_including_descendants",
                declared_independence_groups=1, target_probed=False, independent_detection_validation=False,
                overall_ranking=None, counts=dict(planned=len(rows), admitted=admitted, worker_bound=assigned,
                                                  terminal=reported, unresolved=admitted-reported, unadmitted=len(rows)-admitted,
                                                  published_packages=states["published"], verified_packages=verified,
                                                  passed=passed, job_accounted=accounted,
                                                  admitted_without_process_truth=admitted-verified),
                outcomes={k: states[k] for k in ("unadmitted", "unresolved", "owner_lost", *campaign.OUTCOMES)},
                evidence={k: evidence[k] for k in ("no_publication_receipt", "verified", "missing", "unreadable", "pin_mismatch", "invalid_records")},
                evidence_survival_per_publication=ratio(verified, states["published"]),
                verified_packages_per_admission=ratio(verified, admitted), success_per_admission=ratio(passed, admitted),
                success_per_planned_run=ratio(passed, len(rows)), attempts=rows)
    if plan.get("paired_costs"):
        report["paired_costs_per_planned_run"] = ratio(verified, len(rows))
    if study:
        from owned_module_study import campaign_study
        report.update(schema="kn.owned_module_campaign_evaluation.v3", startup_study=campaign_study(rows, plan["max_gap_ms"]))
    elif removal:
        from owned_module_removal import removal_campaign
        report.update(schema="kn.owned_module_campaign_evaluation.v11", removal_campaign=removal_campaign(plan, rows))
    elif admission:
        from owned_module_pipeline import admission_campaign
        report.update(schema="kn.owned_module_campaign_evaluation.v10", admission_campaign=admission_campaign(plan, rows))
    elif pipeline:
        from owned_module_pipeline import pipeline_campaign
        report.update(schema="kn.owned_module_campaign_evaluation.v9", pipeline_campaign=pipeline_campaign(plan, rows))
    elif burst:
        from owned_module_burst import burst_campaign
        report.update(schema="kn.owned_module_campaign_evaluation.v8", burst_campaign=burst_campaign(plan, rows))
    elif image:
        from owned_module_image import image_campaign
        report.update(schema="kn.owned_module_campaign_evaluation.v7", image_campaign=image_campaign(plan, rows))
    elif entry:
        from owned_module_entry import entry_campaign
        report.update(schema="kn.owned_module_campaign_evaluation.v6", entry_campaign=entry_campaign(plan, rows))
    elif recovery:
        from owned_module_recovery import recovery_campaign
        report.update(schema="kn.owned_module_campaign_evaluation.v5", recovery_campaign=recovery_campaign(plan, rows))
    elif intervals:
        from owned_module_intervals import campaign_intervals
        report.update(schema="kn.owned_module_campaign_evaluation.v2",
                      observation_intervals=campaign_intervals(report, plan.get("max_gap_ms")))
        if steady:
            from owned_module_steady import steady_campaign
            report.update(schema="kn.owned_module_campaign_evaluation.v4",
                          steady_campaign=steady_campaign(plan, rows, report["observation_intervals"]))
    return report


def event_export_command(args, protected):
    import event_source_provenance as source
    import retained_corpus as archive
    from saved_etl_comparison import outputs_safe, write_result

    plan = source.read_plan(args.event_host_plan, decode_document)
    acquisition = source.acquisition_plan(plan)
    if args.export_event_source:
        from capture_event_source import capture
        report, status = capture(args, acquisition, plan)
    else:
        with archive.regular_file(args.open_event_export) as stream:
            row, blobs = source.read_export(stream, args.sha256, plan, hashlib.sha256(acquisition).hexdigest(), decode_document)
            if args.get_original is not None:
                digest(args.get_original, "exported EVTX digest")
                require(args.get_original in blobs, "original is absent from the signed channel export")
                archive.restore(stream, args.destination, args.get_original, blobs[args.get_original])
            report = dict(schema="kn.windows_event_export_report.v1", host_plan_sha256=args.event_host_plan[1], export=row)
            status = int(row["status"] != "complete")
    if not outputs_safe(protected):
        return 2
    return write_result((json.dumps(report, ensure_ascii=True, allow_nan=False) + "\n").encode("ascii")) or status


def retained_command(args, protected):
    import retained_corpus as archive
    from saved_etl_comparison import outputs_safe, write_result

    digest(args.plan_sha256, "registered corpus pin")
    host_plan = None
    if args.event_host_plan:
        import event_source_provenance as source_provenance
        host_plan = source_provenance.read_plan(args.event_host_plan, decode_document)
        require(host_plan["reader"] is not None, "the host plan must enroll the reader for this run")
        require(args.capture_nonce != host_plan["capture_nonce"], "the enrolled reader requires a separate challenge")
    if args.native_event_capture or args.native_event_run:
        digest(args.capture_nonce, "native event run challenge")
        if args.native_reader_sha256 is not None:
            digest(args.native_reader_sha256, "expected native event reader")
        if args.native_event_run:
            digest(args.native_key_sha256, "native event controller public key")
            digest(args.native_event_run[1], "native event run pin")
    if args.trusted_root_sha256 is not None:
        import publisher_truth
        digest(args.trusted_root_sha256, "trusted publisher root")
        minimum = publisher_truth.root_version_floor(args.minimum_root_version)
        if args.previous_checkpoint_sha256 is not None:
            digest(args.previous_checkpoint_sha256, "previous publisher checkpoint")
        if args.collector_key_sha256 is not None:
            digest(args.collector_key_sha256, "acquisition collector public key")
            digest(args.capture_nonce, "acquisition challenge")
            if args.observer_key_sha256 is not None:
                digest(args.observer_key_sha256, "file observer public key")
                require(args.observer_key_sha256 != args.collector_key_sha256, "collector and observer keys must differ")
    status = 0
    with ExitStack() as inputs:
        stream = None
        run_stream = None
        if args.write_archive:
            corpus_raw = archive.document_bytes(args.corpus)
            results_raw = archive.document_bytes(args.results)
        else:
            digest(args.sha256, "package pin")
            stream = inputs.enter_context(archive.regular_file(args.archive_corpus))
            corpus_raw, results_raw, originals = archive.read(stream, args.sha256, args.plan_sha256)
        corpus_pin = hashlib.sha256(corpus_raw).hexdigest()
        require(corpus_pin == args.plan_sha256, "registered corpus SHA-256 mismatch")
        corpus, results = decode_document(corpus_raw), decode_document(results_raw)
        cases = validate_corpus(corpus)
        event_cohort = corpus["schema"] in EVENT_CORPORA
        if args.unique_events:
            require(corpus["schema"] == EVENT_TYPE_CORPUS, "--unique-events requires a v4 event type corpus")
        require(not (event_cohort and args.trusted_root_sha256), "publisher file verification requires a file corpus")
        assessments = validate_results(results, corpus_pin, cases)
        tool = results["tool"]
        allowed = archive.references(cases, assessments, tool)
        if not args.write_archive:
            require(originals.keys() <= allowed, "unreferenced object in retained corpus")
        if args.native_event_capture or args.native_event_run:
            require(corpus["schema"] == EVENT_TYPE_CORPUS, "native event runs require a v4 event type corpus")
        if args.event_submission:
            require(not assessments, "event submission requires a registration without assessments")
        if args.native_event_run:
            import event_reader_execution as execution
            run_path, run_pin = args.native_event_run
            run_stream = inputs.enter_context(archive.regular_file(run_path))
            _, signed, run_blobs = archive.read(run_stream, run_pin, corpus_pin)
            body = execution.verify(decode_document(signed), run_blobs, originals, cases, args.sha256,
                                    corpus_pin, args.native_key_sha256, args.capture_nonce, submission=args.event_submission)
            require(args.native_reader_sha256 is None or body["reader_sha256"] == args.native_reader_sha256,
                    "signed run used another reader image")
            if args.event_submission:
                import event_submission
                template_pin = hashlib.sha256(results_raw).hexdigest()
                results_raw, results, original_queries = event_submission.replay(results, cases, stream, originals, decode_document,
                                                                                 body, run_stream, run_blobs)
                assessments = validate_results(results, corpus_pin, cases)
                tool = results["tool"]
                allowed = archive.references(cases, assessments, tool)
                external = None
                if args.submitted_results:
                    path, pin = args.submitted_results
                    digest(pin, "independently retained submission pin")
                    filed = archive.document_bytes(path)
                    require(hashlib.sha256(filed).hexdigest() == pin, "submitted results pin mismatch")
                    validate_results(decode_document(filed), corpus_pin, cases)
                    external = dict(results_sha256=pin, matches_signed_results=filed == results_raw)
        if args.write_archive:
            report = archive.seal(args.write_archive, corpus_raw, results_raw, args.original, allowed,
                                  with_publisher_files=corpus["schema"] == "kn.benchmark_corpus.v2")
        elif args.native_event_capture:
            require(os.name == "nt", "native event acquisition requires Windows")
            from capture_event_reader import capture
            report, status = capture(args, stream, corpus_raw, cases, originals, tool["config_sha256"], host_plan,
                                     submission_template=results if args.event_submission else None, decode=decode_document)
        elif args.get_original is not None:
            digest(args.get_original, "original pin")
            source, objects, package = (run_stream, run_blobs, run_pin) if args.native_event_run else (stream, originals, args.sha256)
            require(args.get_original in objects, "requested original was not retained")
            extent = objects[args.get_original]
            archive.restore(source, args.destination, args.get_original, extent)
            report = dict(schema="kn.benchmark_original_recovery.v1", package_sha256=package, corpus_sha256=corpus_pin,
                          original_sha256=args.get_original, original_bytes=extent[1])
        else:
            retained = originals.keys()
            if args.event_submission:
                submitted_evidence = {row["evidence_sha256"] for row in assessments.values()}
                retained = retained | (run_blobs.keys() & (submitted_evidence | {tool["binary_sha256"], tool["config_sha256"]}))
            scored, coverage = archive.evidence(cases, assessments, tool, retained, allowed)
            report = dict(schema="kn.benchmark_retained_report.v1", corpus_id=corpus["corpus_id"], cohort_id=corpus["cohort_id"],
                          run_id=results["run_id"], environment=corpus["environment"], tool=tool, package_sha256=args.sha256,
                          corpus_sha256=corpus_pin, results_sha256=hashlib.sha256(results_raw).hexdigest(),
                          assessment_basis="imported_assessments_with_verified_original_bytes", coverage=coverage,
                          assessments_with_originals_per_planned_case=ratio(len(scored), len(cases)),
                          assessments_with_originals_per_submitted=ratio(len(scored), len(assessments)),
                          ground_truth_authenticated=False, outcomes_independently_replayed=False,
                          target_probed=False)
            if args.trusted_root_sha256 is not None:
                cases, status = publisher_truth.adjudicate(report, stream, originals, cases,
                                                          args.trusted_root_sha256, args.verification_time,
                                                          decode_document, ratio, minimum, args.previous_checkpoint_sha256,
                                                          args.collector_key_sha256, args.capture_nonce, args.observer_key_sha256)
            split_verified = True
            if event_cohort:
                from retained_windows_events import verify
                with_types = corpus["schema"] == EVENT_TYPE_CORPUS
                check = verify(stream, originals, cases, with_types=with_types)
                report.update(schema="kn.benchmark_event_partition_report.v1", event_partition_check=check,
                              independent_detection_validation=False)
                split_verified = check["verified"]
                status = int(not split_verified)
                if with_types:
                    from event_type_adjudication import adjudicate
                    measured = None
                    cases, scored, complete = adjudicate(report, stream, originals, cases, assessments, decode_document,
                                                         reader_output=(run_stream, run_blobs) if args.event_submission else None)
                    if args.event_submission:
                        authenticated = event_submission.record(report, body, original_queries, run_pin, args.native_key_sha256, template_pin, external)
                        complete = complete and authenticated
                        if external is not None and not external["matches_signed_results"]:
                            split_verified = False
                        queries = original_queries
                    elif args.native_event_run:
                        reproduced, measured = execution.corroborate(report, run_stream, run_blobs, body, scored, run_pin, args.native_key_sha256)
                        queries = report["event_reader_execution"]["queries"]
                        complete = complete and reproduced
                    if host_plan is not None:
                        hosts = source_provenance.provenance(host_plan, args.event_host_plan[1], args.event_export, body,
                            args.native_key_sha256, check, queries, decode_document)
                        if not args.event_submission:
                            report["schema"] = "kn.benchmark_event_provenance_report.v1"
                        report["event_source_provenance"] = hosts
                        split_verified = split_verified and hosts["complete"]
                        complete = complete and hosts["complete"]
                    if args.native_event_run and not args.event_submission:
                        report["event_reader_execution"]["scopes"] = (comparison_scopes(cases, measured,
                            "registered_groups_are_not_independently_validated_samples") if split_verified else [])
                    if args.unique_events:
                        from unique_event_metrics import measure
                        units = measure(cases, check["cases"], split_verified, scored, measured, SCOPE_FIELDS, ratio)
                        report["unique_event_metrics"] = units
                        complete = complete and units["complete"]
                    if not complete:
                        status = 1
            report["scopes"] = comparison_scopes(cases, scored) if split_verified else []
        if args.trusted_root_sha256 is not None or "event_partition_check" in report:
            raw = (json.dumps(report, ensure_ascii=True, allow_nan=False, separators=(",", ":")) + "\n").encode("ascii")
            name = "event partition report" if event_cohort else "publisher report"
            require(len(raw) <= 32 * 1024 * 1024, name + " exceeds 32 MiB")
        else:
            raw = (json.dumps(report, ensure_ascii=True, allow_nan=False, indent=2) + "\n").encode("ascii")
            require(len(raw) <= 16 * 1024 * 1024, "report exceeds 16 MiB")
        if not outputs_safe(protected, stream) or (run_stream is not None and not outputs_safe((), run_stream)):
            return 2
        return write_result(raw) or status


def main():
    # Check even malformed or repeated selectors before argparse can write usage to an evidence file.
    owned = any(arg.startswith("--o") and any(name.startswith(arg.split("=", 1)[0])
                for name in ("--owned-module-campaign", "--owned-module-run")) for arg in sys.argv[1:])
    if owned:
        from owned_module_benchmark import safe_outputs
        if not safe_outputs(sys.argv[1:], snapshots=("--owned-module-campaign",)):
            return 2
    paired = any(arg.startswith("--sa") and "--saved-etl-comparison".startswith(arg.split("=", 1)[0])
                 for arg in sys.argv[1:])
    archive_flags = ("--archive-corpus", "--write-archive", "--original", "--get-original", "--destination", "--file-list",
                     "--trusted-root-sha256", "--verification-time", "--minimum-root-version", "--previous-checkpoint-sha256",
                     "--collector-key-sha256", "--capture-nonce", "--observer-key-sha256", "--native-event-capture",
                     "--native-event-run", "--native-signing-key", "--native-key-sha256", "--native-reader-sha256", "--native-timeout-ms",
                     "--event-host-plan", "--export-event-source", "--open-event-export", "--event-source-slot", "--event-export",
                     "--event-submission", "--submitted-results", "--unique-events")
    archived = any(arg.startswith("--") and any(flag.startswith(arg.split("=", 1)[0]) for flag in archive_flags)
                   for arg in sys.argv[1:])
    imported = any(arg.startswith("--c") and "--corpus".startswith(arg.split("=", 1)[0]) for arg in sys.argv[1:])
    guard_outputs = paired or archived or imported
    protected = sys.argv[1:]
    extra_files = []
    if guard_outputs:
        from saved_etl_comparison import outputs_safe
        if not outputs_safe(protected, local_only=paired or archived):
            return 2
    if archived:
        from retained_corpus import listed_originals
        try:
            extra_files = listed_originals(protected, decode_document)
        except (OSError, ValueError, RecursionError):
            if sys.stderr is not None and not stat.S_ISREG(os.fstat(sys.stderr.fileno()).st_mode):
                print("corpus evaluation failed: invalid or unreadable original file list", file=sys.stderr)
            return 2
        if extra_files:
            if not outputs_safe(extra_files):
                return 2
            protected = [*protected, *extra_files]
    cohort = any(arg.startswith("--e") and "--etl-reader-campaign".startswith(arg.split("=", 1)[0]) for arg in sys.argv[1:])
    if cohort:
        import saved_etl_campaign
        if not saved_etl_campaign.outputs_safe(sys.argv[1:], evaluator=True):
            return 2
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--corpus", type=Path)
    source.add_argument("--archive-corpus", type=Path, help="replay imported cases with their retained original bytes")
    source.add_argument("--export-event-source", type=Path, metavar="NEW_PACKAGE", help="capture a signed export from a registered local Windows channel")
    source.add_argument("--open-event-export", type=Path, metavar="PACKAGE", help="verify a signed channel export and optionally recover its EVTX")
    source.add_argument("--owned-module-run", type=Path, help="private acquisition package from the native workload")
    source.add_argument("--owned-module-campaign", type=Path, help="frozen private campaign snapshot beside its packages")
    parser.add_argument("--observation-intervals", action="store_true",
                        help="reconstruct generation gaps and verify timing for an owned module run or campaign")
    source.add_argument("--saved-etl-comparison", type=Path, help="private acquisition from capture-etl-comparison.py")
    source.add_argument("--etl-reader-campaign", type=Path, help="pinned registered ETL snapshot beside its original packages")
    parser.add_argument("--results", type=Path)
    parser.add_argument("--write-archive", type=Path, help="retain imported documents and selected originals in a new private package")
    parser.add_argument("--original", type=Path, action="append", default=[], help="original file to include, repeatable with --write-archive")
    parser.add_argument("--file-list", type=Path, help="operator-selected kn.benchmark_original_files.v1 list of original paths")
    parser.add_argument("--get-original", help="recover one retained original by SHA-256 after checking the entire corpus package")
    parser.add_argument("--destination", type=Path, help="new file to receive the selected original bytes")
    parser.add_argument("--trusted-root-sha256", help="independent trust anchor for publisher file comparisons")
    parser.add_argument("--minimum-root-version", help="lowest terminal version accepted from this publisher's retained root history")
    parser.add_argument("--previous-checkpoint-sha256", help="independently retained checkpoint of the previous publisher observation")
    parser.add_argument("--collector-key-sha256", help="require signed Windows read receipts under this Ed25519 public key hash")
    parser.add_argument("--capture-nonce", help="independently supplied 32-byte hex challenge for the acquisition run")
    parser.add_argument("--observer-key-sha256", help="require Windows I/O observations signed by a second pinned Ed25519 key")
    native = parser.add_mutually_exclusive_group()
    native.add_argument("--native-event-capture", type=Path, metavar="NEW_RUN", help="capture signed system wevtutil queries on retained EVTX")
    native.add_argument("--native-event-run", nargs=2, metavar=("RUN", "SHA256"), help="verify a captured event reader run and its original output")
    parser.add_argument("--event-submission", action="store_true", help="produce or verify the original submission from a registration with no assessments")
    parser.add_argument("--unique-events", action="store_true", help="count alerts and agreement per distinct recorded event and task during v4 archive replay")
    parser.add_argument("--submitted-results", nargs=2, metavar=("JSON", "SHA256"),
                        help="compare an independently retained result document with the signed original submission")
    parser.add_argument("--native-reader-sha256", help="expected SHA-256 of the installed system wevtutil.exe")
    parser.add_argument("--native-signing-key", type=Path, help="controller Ed25519 private key for native event capture")
    parser.add_argument("--native-key-sha256", help="independently pinned controller public key for native event replay")
    parser.add_argument("--native-timeout-ms", type=int, help="native query deadline, 1..600000 ms (default 30000)")
    parser.add_argument("--event-host-plan", nargs=2, metavar=("PLAN", "SHA256"), help="independently pinned host enrollment and channel selections")
    parser.add_argument("--event-source-slot", "--event-s", help="registered export slot to acquire from this Windows host")
    parser.add_argument("--event-export", action="append", default=[], nargs=2, metavar=("PACKAGE", "SHA256"),
                        help="signed original channel export to compare with the native reader run (repeatable)")
    parser.add_argument("--verification-time", help="publisher metadata verification time in UTC, YYYYMMDDTHHMMSSZ")
    parser.add_argument("--sha256", "--s", help="expected SHA-256 retained from acquisition")
    parser.add_argument("--build-sha256", nargs=2, metavar=("BASELINE_SHA", "CANDIDATE_SHA"),
                        help="require both product builds in that order in a saved ETL package or campaign")
    parser.add_argument("--plan-sha256", help="original campaign pin retained before acquisition")
    parser.add_argument("--study-sha256", help="independently retained corpus hash for a partitioned ETL campaign")
    args = parser.parse_args()
    if args.owned_module_run or args.owned_module_campaign or args.observation_intervals:
        flags = [arg.partition("=")[0] for arg in sys.argv[1:] if arg.startswith("--")]
        # A registered gap limit enables timing automatically. Also catch the
        # existing --s alias and unambiguous abbreviations of the same pin.
        for option in ("--owned-module-run", "--owned-module-campaign", "--sha256", "--plan-sha256"):
            if sum(option.startswith(flag) for flag in flags) > 1:
                parser.error("repeated owned module source or pin")
    if args.observation_intervals:
        allowed = {"--owned-module-run", "--owned-module-campaign", "--sha256", "--plan-sha256", "--observation-intervals"}
        if not (args.owned_module_run or args.owned_module_campaign) or set(flags) - allowed or len(set(flags)) != len(flags):
            parser.error("--observation-intervals requires an owned module source and each full option once")
    if args.unique_events and (not args.archive_corpus or args.native_event_capture or args.get_original is not None):
        parser.error("--unique-events requires --archive-corpus report replay")
    if args.event_submission and not (args.native_event_capture or args.native_event_run):
        parser.error("--event-submission requires --native-event-capture or --native-event-run")
    if args.submitted_results and not (args.event_submission and args.native_event_run and args.get_original is None):
        parser.error("--submitted-results requires a signed event submission report")
    exporting = args.export_event_source is not None or args.open_event_export is not None
    if exporting:
        allowed = ({"export_event_source", "event_source_slot", "native_signing_key"} if args.export_event_source else
                   {"open_event_export", "sha256", "get_original", "destination"}) | {"event_host_plan"}
        if not args.event_host_plan or any(value != parser.get_default(k) for k, value in vars(args).items() if k not in allowed):
            parser.error("signed channel exports require --event-host-plan and the options for the selected operation")
        if args.export_event_source and not (args.event_source_slot and args.native_signing_key):
            parser.error("--export-event-source requires --event-source-slot and --native-signing-key")
        if args.open_event_export and not args.sha256:
            parser.error("--open-event-export requires --sha256")
    elif args.event_source_slot is not None or (args.event_export and not (args.native_event_run and args.event_host_plan)) or (
            args.event_host_plan and (not (args.native_event_capture or args.native_event_run) or args.get_original is not None)):
        parser.error("event host provenance requires a native capture or replay, and --event-export requires replay with a host plan")
    if args.build_sha256 is not None and args.saved_etl_comparison is None and args.etl_reader_campaign is None:
        parser.error("--build-sha256 requires --saved-etl-comparison or --etl-reader-campaign")
    if args.native_event_capture or args.native_event_run:
        if not args.archive_corpus or args.capture_nonce is None or any(v is not None for v in (
                args.trusted_root_sha256, args.verification_time, args.minimum_root_version, args.previous_checkpoint_sha256,
                args.collector_key_sha256, args.observer_key_sha256)):
            parser.error("native event runs require --archive-corpus and --capture-nonce")
        if args.native_event_capture and (not args.native_signing_key or not args.native_reader_sha256 or
                                          args.native_key_sha256 is not None or args.get_original is not None):
            parser.error("native event capture requires --native-signing-key and --native-reader-sha256")
        if args.native_event_run and (not args.native_key_sha256 or args.native_signing_key is not None or args.native_timeout_ms is not None):
            parser.error("native event replay requires --native-key-sha256")
    elif not exporting and any(v is not None for v in (args.native_signing_key, args.native_reader_sha256, args.native_key_sha256, args.native_timeout_ms)):
        parser.error("native reader options require --native-event-capture or --native-event-run")
    elif (args.collector_key_sha256 is None) != (args.capture_nonce is None):
        parser.error("--collector-key-sha256 and --capture-nonce belong together")
    if args.observer_key_sha256 is not None and args.collector_key_sha256 is None:
        parser.error("--observer-key-sha256 requires the collector key and acquisition challenge")
    if any(value is not None for value in (args.trusted_root_sha256, args.verification_time,
                                           args.minimum_root_version, args.previous_checkpoint_sha256, args.collector_key_sha256)):
        if not (args.archive_corpus and args.trusted_root_sha256 and args.verification_time and args.get_original is None):
            parser.error("--trusted-root-sha256 and --verification-time require archive replay together")
    if args.study_sha256 is not None and args.etl_reader_campaign is None:
        parser.error("--study-sha256 requires --etl-reader-campaign")
    if args.etl_reader_campaign and (args.sha256 is None or args.plan_sha256 is None or args.results is not None):
        parser.error("--etl-reader-campaign requires --sha256 and --plan-sha256")
    if args.saved_etl_comparison and (args.sha256 is None or args.results is not None or args.plan_sha256 is not None):
        parser.error("--saved-etl-comparison requires --sha256 and accepts neither --results nor --plan-sha256")
    if args.write_archive and not (args.corpus and args.results and args.plan_sha256):
        parser.error("--write-archive requires --corpus, --results and the registered --plan-sha256")
    if (args.original or args.file_list is not None) and not args.write_archive:
        parser.error("--original and --file-list require --write-archive")
    if (args.get_original is not None or args.destination is not None) and not (
            (args.archive_corpus or args.open_event_export) and args.get_original and args.destination):
        mode = "--open-event-export" if args.open_event_export else "--archive-corpus"
        parser.error("--get-original and --destination belong together with " + mode)
    if args.archive_corpus and (args.sha256 is None or args.plan_sha256 is None or args.results is not None):
        parser.error("--archive-corpus requires --sha256 and --plan-sha256")
    if args.corpus and (args.results is None or args.sha256 is not None or (args.plan_sha256 is not None and not args.write_archive)):
        parser.error("--corpus requires only --results")
    if args.owned_module_run and (args.sha256 is None or args.results is not None or args.plan_sha256 is not None):
        parser.error("--owned-module-run requires only --sha256")
    if args.owned_module_campaign and (args.sha256 is None or args.plan_sha256 is None or args.results is not None):
        parser.error("--owned-module-campaign requires --sha256 and --plan-sha256")
    try:
        if exporting:
            return event_export_command(args, protected)
        if args.write_archive or args.archive_corpus:
            args.original.extend(extra_files)
            return retained_command(args, protected)
        if args.saved_etl_comparison:
            from saved_etl_comparison import local_path, replay, write_result
            path = local_path(args.saved_etl_comparison)
            flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NONBLOCK", 0)
            require(stat.S_ISREG(path.stat().st_mode), "a regular comparison package is required")
            with os.fdopen(os.open(path, flags), "rb") as stream:
                require(stat.S_ISREG(os.fstat(stream.fileno()).st_mode), "a regular comparison package is required")
                if not outputs_safe(sys.argv[1:], stream):
                    return 2
                report = replay(stream, args.sha256, decode_document, ratio, build_pins=args.build_sha256)
                if not outputs_safe(sys.argv[1:], stream):
                    return 2
                return write_result((json.dumps(report, indent=2, allow_nan=False) + "\n").encode("utf-8"))
        elif args.etl_reader_campaign:
            from saved_etl_comparison import local_path
            report = saved_etl_campaign.evaluate(local_path(args.etl_reader_campaign), args.sha256, args.plan_sha256,
                                                 decode_document, ratio, args.study_sha256, build_pins=args.build_sha256)
        elif args.owned_module_campaign:
            report = evaluate_campaign(args.owned_module_campaign, args.sha256, args.plan_sha256,
                                       intervals=args.observation_intervals)
        elif args.owned_module_run:
            report = evaluate_owned(args.owned_module_run, args.sha256, intervals=args.observation_intervals)
        else:
            corpus, corpus_hash = read_document(args.corpus)
            results, results_hash = read_document(args.results)
            report = evaluate(corpus, corpus_hash, results, results_hash)
        raw = (json.dumps(report, ensure_ascii=False, allow_nan=False, indent=2) + "\n").encode("utf-8")
        require(len(raw) <= 16 * 1024 * 1024, "report exceeds 16 MiB")
    except (OSError, ValueError, TypeError, RecursionError, OverflowError) as exc:
        if owned and not safe_outputs(sys.argv[1:], snapshots=("--owned-module-campaign",)):
            return 2
        if archived:
            from retained_corpus import OutputCollision
            if isinstance(exc, OutputCollision):
                return 2
        safe_diagnostic = not guard_outputs or outputs_safe(protected, local_only=paired or archived)
        if safe_diagnostic and (not cohort or saved_etl_campaign.outputs_safe(sys.argv[1:], evaluator=True)):
            reason = f"file I/O error {exc.errno}" if archived and isinstance(exc, OSError) else str(exc)
            print(f"corpus evaluation failed: {reason}", file=sys.stderr)
        return 2
    if cohort:
        from saved_etl_comparison import write_result
        return write_result(raw) if saved_etl_campaign.outputs_safe(sys.argv[1:], evaluator=True) else 2
    if imported and not outputs_safe(protected, local_only=False):
        return 2
    if owned and not safe_outputs(sys.argv[1:], snapshots=("--owned-module-campaign",)):
        return 2
    sys.stdout.buffer.write(raw)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
