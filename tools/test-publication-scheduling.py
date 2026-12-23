"""Independent family rotation and actual publication timing checks."""
import argparse
from collections import deque
import hashlib
import json
from pathlib import Path
import subprocess


class Oracle:
    def __init__(self):
        self.checks = 0

    def check(self, condition, message):
        self.checks += 1
        if not condition:
            raise AssertionError(message)


def run_json(exe, *arguments):
    result = subprocess.run([str(exe), *arguments], capture_output=True, text=True, encoding="utf-8", timeout=90)
    if result.returncode:
        raise AssertionError(f"fixture exit {result.returncode}: {result.stderr}")
    return json.loads(result.stdout)


def sweep_picker(oracle, actions):
    ring = deque(range(4))
    slots = loans = 0
    covered = set()
    oracle.check(len(actions) == 1024, "complete sweep decision schedule")
    for i, (mask, oldest, before, stopping, pressure, actual, observed_loans) in enumerate(actions):
        oracle.check((mask, oldest, before, stopping, pressure) ==
                     ((i * 13 + i // 16) % 16, i // 3 % 4, i % 3 != 0, i % 7 == 0, i % 5 == 0),
                     "sweep decision inputs")
        ready = [candidate for candidate in ring if mask & (1 << candidate)]
        expected = 4
        if ready:
            first = ready[0]
            elder = min(ready, key=lambda f: 1 if f == oldest else f + 10)
            loan = slots % 4 == 3 and elder != first
            chosen = elder if loan else first
            if before and stopping:
                covered.add("stop")
            elif before and chosen in (0, 2):
                covered.add(("barrier", chosen, loan))
            elif before and chosen == 3 and pressure:
                covered.add("pressure")
            else:
                expected = chosen
                if before:
                    covered.add(("pass", chosen, loan))
                if loan:
                    loans += 1
                else:
                    ring.rotate(-ring.index(first) - 1)
                slots += 1
        elif before:
            covered.add("empty")
        oracle.check((actual, observed_loans) == (expected, loans), f"sweep decision or cursor drift at {i}")
    wanted = {("pass" if f in (1, 3) else "barrier", f, loan) for f in range(4) for loan in (True, False)}
    oracle.check(wanted | {"stop", "pressure", "empty"} == covered, "ordinary and loan barriers and passes")


def core(oracle, exe):
    data = run_json(exe, "--publication-scheduling-json")
    oracle.check(data["schema"] == "kn.publication_picker_test.v1", "fixture schema")
    for scenario in data["scenarios"]:
        queues = [deque() for _ in range(4)]
        ring = deque(range(4))
        slots = 0
        loans = 0
        for op in scenario["operations"]:
            family = op["family"]
            if op["op"] == "push":
                admitted = len(queues[family]) < 12
                oracle.check(op["admitted"] == admitted, "bounded fixture admission")
                if admitted:
                    queues[family].append(op["now"])
            elif op["op"] == "clear":
                queues[family].clear()
            else:
                oracle.check(op["op"] == "select", "known operation")
                ready = [candidate for candidate in ring if queues[candidate]]
                if not ready:
                    expected = 4
                else:
                    expected = ready[0]
                    oldest = min(ready, key=lambda candidate: queues[candidate][0])
                    if slots % 4 == 3 and oldest != expected:
                        expected = oldest
                        loans += 1
                    else:
                        while ring[0] != expected:
                            ring.rotate(-1)
                        ring.rotate(-1)
                    queues[expected].popleft()
                    slots += 1
                oracle.check(family == expected and op["loans"] == loans,
                             f'{scenario["name"]}: bounded old-family loan must preserve ordinary cursor')
    sweep_picker(oracle, data["sweep_actions"])
    cases = {row["name"]: row["report"] for row in data["collections"]}
    expected = {"complete": "complete", "partial_job": "partial", "failed": "failed", "unknown": "complete",
                "rejected": "partial", "pending": "incomplete", "open": "incomplete", "closing": "incomplete",
                "empty": "empty", "invalid_acquisition": "complete", "invalid_closure": "incomplete",
                "late_admission": "incomplete", "duplicate_closure": "incomplete", "sweep_loss": "partial",
                "irp_unavailable": "partial", "optional_irp": "complete", "journal_only": "partial", "failed_closure": "partial", "auxiliary_only": "partial"}
    oracle.check(set(cases) == set(expected), "all collection boundary controls emitted")
    for name, report in cases.items():
        collection_contract(oracle, report)
        oracle.check(report["publication_outcome"] == expected[name], f"{name}: scoped collection outcome")
        oracle.check(report["writer_end_ms"] == (None if name in ("open", "closing") else "100"),
                     f"{name}: missing/duplicate closure never invents or renews original end")
        if name in ("partial_job", "rejected", "sweep_loss", "irp_unavailable"):
            oracle.check(report["closure_outcome"] == "complete" and report["acquisition_to_successful_close_ms"] is None,
                         "closed journal cannot erase publication failures, drops or auxiliary gaps")
    report = cases["complete"]
    oracle.check(report["first_known_acquisition_ms"] == "0" and report["last_known_acquisition_ms"] == "20" and
                 report["acquisition_to_successful_close_ms"] == "100" and report["known_acquisition_jobs"] == "2",
                 "earliest original acquisition survives out-of-order dispatch; zero is not missing")
    oracle.check(report["normal_attempts"] == report["shutdown_attempts"] == "1", "shutdown population stays explicit")
    for name in ("unknown", "empty", "invalid_acquisition"):
        oracle.check(not cases[name]["all_acquisitions_known"] and cases[name]["acquisition_to_successful_close_ms"] is None and
                     cases[name]["first_known_acquisition_ms"] is None, "no fabricated acquisition interval")
    oracle.check(cases["invalid_acquisition"]["invalid_clocks"] == "1" and cases["invalid_closure"]["protocol_errors"] == "1",
                 "malformed clocks cannot underflow or become valid closure latency")
    oracle.check(cases["optional_irp"]["phases"][2]["outcome"] == "not_applicable" and
                 cases["optional_irp"]["phases"][2]["journal_ms"] is None, "absent IRP is not a successful ledger commit")
    for name in ("journal_only", "failed_closure", "auxiliary_only"):
        oracle.check(cases[name]["closure_outcome"] == "failed" and cases[name]["publication_outcome"] == "partial",
                     "previous files or journal members do not invent partially successful closure")


def collection_contract(oracle, report):
    oracle.check(report["schema"] == "kn.collection_timing.v1" and report["scope"] == "capture_writer_session" and
                 report["clock_domain"] == "GetTickCount64_ms", "collection identity and clock scope")
    oracle.check(not report["timing_journal_member"] and not report["source_coverage_evaluated"] and
                 not report["captured_page_ledger"] and not report["hard_deadline_enforced"] and
                 not report["snapshot_atomic_with_producer_queues"], "runtime diagnostic does not expand durable/source coverage")
    oracle.check([p["phase"] for p in report["phases"]] == ["sweep_flush", "evidence_ledger", "irp_ledger", "image_journal"],
                 "original closure dependencies remain ordered")


def product_collection(oracle, data):
    report = data["collection"]
    for key in ("collection", "open_collection", "failed_collection", "empty_collection", "closed_with_failure", "no_files_collection", "auxiliary_collection"):
        collection_contract(oracle, data[key])
    oracle.check(data["recovered_closed"] and report["final"] and report["publication_outcome"] == report["closure_outcome"] == "complete",
                 "post-join collection agrees with actual offline journal recovery")
    oracle.check(report["attempts"] == report["admitted"] == report["complete_jobs"] == "5" and
                 report["known_acquisition_jobs"] == "3" and not report["all_acquisitions_known"] and
                 report["acquisition_to_successful_close_ms"] is None, "mixed origins retain explicit denominator")
    oracle.check(data["open_collection"]["publication_outcome"] == "incomplete" and not data["open_collection"]["final"] and
                 data["open_collection"]["writer_end_ms"] is None, "completed jobs do not close live collection")
    oracle.check(data["failed_collection"]["publication_outcome"] == "partial" and
                 data["failed_collection"]["phases"][3]["file_ms"] is not None and
                 data["failed_collection"]["phases"][3]["journal_ms"] is None, "failed closure preserves file-only milestone")
    oracle.check(data["empty_collection"]["publication_outcome"] == "empty" and
                 data["empty_collection"]["acquisition_to_successful_close_ms"] is None, "empty does not count as an acquisition success")
    oracle.check(data["closed_with_failure"]["publication_outcome"] == "partial" and
                 data["closed_with_failure"]["closure_outcome"] == "complete" and
                 data["closed_with_failure"]["complete_jobs"] == "0", "actual failed page survives successful journal closure accounting")
    oracle.check(data["no_files_collection"]["publication_outcome"] == data["no_files_collection"]["closure_outcome"] == "failed" and
                 data["no_files_collection"]["final"], "final no-files failure stays distinct from incomplete collection")
    oracle.check(data["auxiliary_collection"]["publication_outcome"] == "partial" and
                 data["auxiliary_collection"]["closure_outcome"] == "failed" and
                 int(data["auxiliary_collection"]["auxiliary_publication_successes"]) >= 1,
                 "actual retained reference survives failed primary publication and closure")
    receipts = data["receipts"]
    origins = [r for r in receipts if r["acquisition_start_ms"] is not None]
    first = min(int(r["acquisition_start_ms"]) for r in origins)
    last = max(int(r["acquisition_end_ms"]) for r in origins)
    oracle.check(int(report["first_known_acquisition_ms"]) == first and int(report["last_known_acquisition_ms"]) == last and
                 int(report["known_subset_start_to_writer_end_ms"]) == int(report["writer_end_ms"]) - first,
                 "collection spans derive from actual local per-job receipts")
    previous = max(int(r["service_end_ms"]) for r in receipts)
    for phase in report["phases"]:
        start, end = int(phase["start_ms"]), int(phase["end_ms"])
        oracle.check(previous <= start <= end and int(phase["service_ms"]) == end - start, "closure follows drained work in dependency order")
        previous = end
        for field in ("file_ms", "journal_ms"):
            if phase[field] is not None:
                oracle.check(start <= int(phase[field]) <= end, "actual closure milestone lies inside its own service")
        if phase["journal_ms"] is not None:
            oracle.check(int(phase["file_ms"]) <= int(phase["journal_ms"]), "closure journal follows its ledger file")
    oracle.check(previous <= int(report["writer_end_ms"]), "writer finished only after final closure")


def contract(oracle, report):
    oracle.check(report["schema"] == "kn.publication_scheduling.v1" and report["scope"] == "capture_writer_admitted_work",
                 "admitted writer scope")
    oracle.check(not report["hard_deadline_enforced"] and not report["shutdown_in_normal_samples"] and
                 not report["snapshot_atomic_across_queues"], "accounting limits explicit")
    oracle.check(report["active_family"] is None and all(row["pending"] == "0" for row in report["families"]),
                 "post-join pending/in-flight state is empty")
    return {row["family"]: row for row in report["families"]}


PAGE_STAGES = {
    "read_call": ("read_start_us", "read_end_us"),
    "read_end_to_queue": ("read_end_us", "queued_us"),
    "queue_wait": ("queued_us", "dispatched_us"),
    "dispatch_to_write": ("dispatched_us", "write_start_us"),
    "write_call": ("write_start_us", "write_end_us"),
    "write_end_to_flush": ("write_end_us", "flush_start_us"),
    "flush_call": ("flush_start_us", "flush_end_us"),
    "flush_end_to_close": ("flush_end_us", "close_end_us"),
    "read_start_to_close": ("read_start_us", "close_end_us"),
    "read_end_to_close": ("read_end_us", "close_end_us"),
}
PAGE_CLOCKS = list(dict.fromkeys(key for pair in PAGE_STAGES.values() for key in pair)) + ["writer_return_us"]


def page_histogram(values):
    ordered = sorted(values)
    result = {"samples": str(len(values)), "max_us": str(max(values, default=0))}
    for percent in (50, 95, 99):
        rank = (len(ordered) * percent + 99) // 100
        sample = ordered[rank - 1] if rank else 0
        result[f"p{percent}_upper_us"] = str((1 << sample.bit_length()) - 1)
    return result


def page_summary(oracle, summary, rows):
    oracle.check(summary["schema"] == "kn.page_publication.v1" and summary["clock_domain"] == "collector_steady_us" and
                 summary["scope"] == "finished_page_writer_attempts" and summary["completion"] == "full_write_flush_and_close"
                 and summary["percentiles"] == "log2_bucket_upper_bounds", "page scope, completion and units")
    for phase in ("normal", "shutdown"):
        members = [r for r in rows if (r["capture_shutdown"] or r["writer_shutdown"]) == (phase == "shutdown")]
        actual = summary[phase]
        known = [r for r in members if r["read_source"] is not None]
        completed = [r for r in known if r["outcome"] == "published"]
        failed = [r for r in known if r["outcome"] != "published"]
        oracle.check(actual["attempts"] == str(len(members)) and actual["invalid_timelines"] == "0" and
                     actual["no_read_origin"] == str(len(members) - len(known)) and
                     all(actual[k] == str(sum(r[k] for r in members)) for k in ("capture_shutdown", "writer_shutdown")),
                     f"{phase} page denominators")
        outcomes = ("exception", "budget_exhausted", "create_failed", "write_failed", "flush_failed", "close_failed", "published")
        oracle.check(actual["outcomes"] == {k: str(sum(r["outcome"] == k for r in members)) for k in outcomes},
                     f"{phase} page outcomes")
        for key, (start, end) in PAGE_STAGES.items():
            values = [int(r[end]) - int(r[start]) for r in completed]
            oracle.check(actual[key] == page_histogram(values), f"{phase} {key} recomputed from raw timestamps")
        values = [int(r["writer_return_us"]) - int(r["read_end_us"]) for r in failed]
        oracle.check(actual["read_end_to_failed_return"] == page_histogram(values), f"{phase} failed return latency")


def page_row(oracle, row, summary, content, source, capture_stop, writer_stop, outcome, previous):
    digest = hashlib.sha256(content).hexdigest()
    published = outcome == "published"
    oracle.check(row["schema"] == "kn.page_io.v1" and row["clock_domain"] == "collector_steady_us" and
                 row["collection_id"] == summary["collection_id"] and int(row["collection_id"]) > 0 and
                 row["content_sha256"] == digest and row["bytes"] == str(len(content)), "page identity and source bytes")
    oracle.check(row["read_source"] == source and row["capture_shutdown"] is capture_stop and
                 row["writer_shutdown"] is writer_stop and row["outcome"] == outcome and
                 all(row[k] is published for k in ("write_ok", "flush_ok", "close_ok")), "read provenance and file outcome")
    # Only open failures and exhausted reservations occur in the product failure fixtures.
    missing = set() if source else {"read_start_us", "read_end_us"}
    if not published:
        missing.update(("write_start_us", "write_end_us", "flush_start_us", "flush_end_us", "close_end_us"))
    oracle.check(all(row[k] is None if k in missing else str(int(row[k])) == row[k] and int(row[k]) >= 0
                     for k in PAGE_CLOCKS), "required clocks are decimal and unobserved stages are null")
    clocks = [int(row[k]) for k in PAGE_CLOCKS if k not in missing]
    oracle.check(clocks == sorted(clocks) and previous <= int(row["dispatched_us"]), "per-page order and serial writer")
    latency = str(int(row["close_end_us"]) - int(row["read_end_us"])) if source and published else None
    oracle.check(row["read_end_to_close_us"] == latency, "only the full path can report a read-to-close sample")
    return int(row["writer_return_us"])


def product_pages(oracle, data):
    initial = data["initial_pages"]
    receipts = [r for r in data["receipts"] if r["family"] == "captured_page"]
    oracle.check(len(receipts) == len(data["initial_io"]) == 2 and
                 initial["collection_id"] == data["collection"]["collection_id"], "mixed page collection")
    previous = 0
    for row, receipt, size in zip(data["initial_io"], receipts, (4096, 2)):
        native = size == 4096
        oracle.check(row["id"] == receipt["id"] and native == (receipt["acquisition_start_ms"] is not None),
                     "page and writer receipts agree on job and origin")
        previous = page_row(oracle, row, initial, b"1" * size, "ReadProcessMemory" if native else None,
                            native, False, "published", previous)
    page_summary(oracle, initial, data["initial_io"])

    expected = {"concurrent": (32, "published"), "deferred": (32, "published"), "drain": (2, "published"),
                "blocked": (2, "create_failed"), "budget": (2, "budget_exhausted")}
    oracle.check([run["name"] for run in data["page_runs"]] == list(expected), "all page scenarios executed once")
    for run in data["page_runs"]:
        name = run["name"]
        count, outcome = expected[name]
        drain = name not in ("concurrent", "deferred")
        rows, summary, files = run["io"], run["summary"], run["captures"]
        oracle.check(len(rows) == len(files) == count, f"{name} full denominator")
        capture = rows[0]["id"].split(":")[0]
        oracle.check(int(capture) > 0, "known capture id")
        previous = 0
        last_queue = 0
        for index, (row, file) in enumerate(zip(rows, files)):
            content = bytes([0x41 + index]) * 4096
            oracle.check(row["id"] == file["id"] == f"{capture}:{index * 4096}" and
                         file["sha256"] == hashlib.sha256(content).hexdigest() and
                         file["persisted"] is (outcome == "published"), f"{name} capture offset, bytes and published state")
            previous = page_row(oracle, row, summary, content, "ReadProcessMemory", drain, drain, outcome, previous)
            oracle.check(last_queue <= int(row["read_start_us"]), f"{name} sequential source reads")
            last_queue = int(row["queued_us"])
        if name != "concurrent":
            oracle.check(last_queue <= int(rows[0]["dispatched_us"]), f"{name} dispatch follows the last enqueue")
        page_summary(oracle, summary, rows)


ARTIFACT_STAGES = {
    "read_window": ("first_read_start_us", "last_read_end_us"),
    "last_read_to_queue": ("last_read_end_us", "queued_us"),
    "queue_wait": ("queued_us", "dispatched_us"),
    "dispatch_to_rename": ("dispatched_us", "primary_rename_us"),
    "rename_to_acceptance": ("primary_rename_us", "segment_accepted_us"),
    "acceptance_to_journal_return": ("segment_accepted_us", "journal_return_us"),
    "first_read_to_publication": ("first_read_start_us", "publication"),
    "last_read_to_publication": ("last_read_end_us", "publication"),
    "publication_to_return": ("publication", "writer_return_us"),
    "last_read_to_incomplete_return": ("last_read_end_us", "writer_return_us"),
}
ARTIFACT_CLOCKS = ("first_read_start_us", "last_read_end_us", "queued_us", "dispatched_us", "reference_ready_us",
                   "primary_save_start_us", "primary_rename_us", "primary_save_end_us", "slice_ready_us",
                   "journal_start_us", "segment_accepted_us", "journal_return_us", "writer_return_us")
CLOSURE_CLOCKS = ("evidence_ledger_rename_us", "image_ledger_rename_us", "closure_segment_accepted_us", "writer_end_us")


def decimal_ticks(oracle, row, fields, missing):
    values = []
    for key in fields:
        if key in missing:
            oracle.check(row[key] is None, f"{key} must stay unknown")
        else:
            value = row[key]
            oracle.check(isinstance(value, str) and value.isascii() and value.isdigit() and str(int(value)) == value,
                         f"{key} must be a decimal timestamp")
            values.append(int(value))
    oracle.check(values == sorted(values), "one monotonic timeline")
    return values


def artifact_values(rows, field):
    start, end = ARTIFACT_STAGES[field]
    values = []
    for row in rows:
        if not int(row["timed_reads"]):
            continue
        image = row["family"] == "image_reads"
        if field == "last_read_to_incomplete_return":
            if row["outcome"] == "complete":
                continue
        elif row["outcome"] != "complete" or row["input_gaps"] or row["journal_reused"]:
            continue
        elif field in ("rename_to_acceptance", "acceptance_to_journal_return") and not image:
            continue
        record = dict(row, publication=row["segment_accepted_us" if image else "primary_rename_us"])
        values.append(int(record[end]) - int(record[start]))
    return values


def artifact_stats(oracle, summary, rows):
    for family in ("image_reads", "evidence_bundle"):
        for phase in ("normal", "shutdown"):
            group = [r for r in rows if r["family"] == family and
                     (r["producer_shutdown"] or r["writer_shutdown"]) == (phase == "shutdown")]
            actual = summary[family][phase]
            counts = {"attempts": len(group), "invalid_timelines": 0,
                      "no_read_origin": sum(r["timed_reads"] == "0" for r in group)}
            for outcome in ("complete", "partial", "failed"):
                counts[outcome] = sum(r["outcome"] == outcome for r in group)
            for key, flag in (("input_gaps", "input_gaps"), ("files", "file_published"), ("commits", "journal_committed"),
                              ("reused", "journal_reused"), ("indexed", "journal_indexed")):
                counts[key] = sum(r[flag] for r in group)
            oracle.check(all(actual[k] == str(n) for k, n in counts.items()), f"{family} {phase} denominators")
            for key in ARTIFACT_STAGES:
                oracle.check(actual[key] == page_histogram(artifact_values(group, key)),
                             f"{family} {phase} {key} from raw receipts")


def artifact_receipt(oracle, run, row, index):
    name, summary = run["name"], run["summary"]
    image = row["family"] == "image_reads"
    control = name == "controls"
    # Index within this family in producer admission order.
    retained = control and (not image or index == 0)
    gap = control and image and index == 2
    conflict = control and not image and index == 1
    missing_recipe = control and image and index == 1
    related = image and name in ("mixed", "auxiliary")
    file = not conflict and name != "auxiliary"
    commit = image and name in ("mixed", "controls")
    outcome = ("failed" if conflict else "partial" if name in ("blocked_journal", "auxiliary") or missing_recipe
               else "complete")
    oracle.check(row["schema"] == "kn.artifact_io.v1" and row["collection_id"] == summary["collection_id"] and
                 row["clock_domain"] == "collector_steady_us" and row["timeline_valid"] is True,
                 "artifact identity and clock")
    oracle.check(row["writer_shutdown"] is (name != "mixed") and row["producer_shutdown"] is (name == "blocked_journal")
                 and row["input_gaps"] is gap and row["outcome"] == outcome, "artifact phase and eligibility")
    oracle.check(row["file_published"] is file and row["primary_in_transaction"] is (image and file) and
                 row["journal_committed"] is commit and row["journal_indexed"] is commit and
                 row["journal_reused"] is False and row["reference_reused"] is False,
                 "physical file, attempted membership, new transaction and index are independent")
    digest = row["file_sha256"]
    oracle.check((isinstance(digest, str) and len(digest) == 64 and set(digest) <= set("0123456789abcdef"))
                 if file else digest is None, "hash only when the original exists")
    sequence = row["segment_sequence"]
    oracle.check((isinstance(sequence, str) and int(sequence) > 0) if commit else sequence is None,
                 "only a committed transaction has a sequence")
    reads, size = int(row["retained_reads"]), int(row["retained_bytes"])
    oracle.check((reads > 0 and size > 0) if related else (reads, size) == ((1, 32) if image else (2, 40)),
                 "accepted parser calls or retained bundle spans")
    oracle.check((row["timed_reads"], row["timed_bytes"]) == (("0", "0") if retained else (str(reads), str(size))),
                 "historical inputs cannot acquire fresh endpoints")
    missing = set()
    if retained:
        missing.update(("first_read_start_us", "last_read_end_us"))
    if not related:
        missing.update(("reference_ready_us", "slice_ready_us"))
    if not file:
        missing.add("primary_rename_us")
    if not image:
        missing.update(("journal_start_us", "journal_return_us"))
    if not commit:
        missing.add("segment_accepted_us")
    decimal_ticks(oracle, row, ARTIFACT_CLOCKS, missing)
    endpoint = "segment_accepted_us" if image else "primary_rename_us"
    duration = (str(int(row[endpoint]) - int(row["last_read_end_us"]))
                if outcome == "complete" and not retained and not gap else None)
    oracle.check(row["last_read_to_publication_us"] == duration, "no invented duration for incomplete or historical inputs")


def product_artifacts(oracle, data):
    cases = {"mixed": (1, 1, 2, 1, True), "blocked_journal": (1, 0, 1, 0, False),
             "auxiliary": (1, 0, 0, 0, False), "controls": (3, 2, 4, 3, True)}
    oracle.check([r["name"] for r in data["artifact_runs"]] == list(cases), "all artifact scenarios")
    for run in data["artifact_runs"]:
        name, summary, rows = run["name"], run["summary"], run["io"]
        images, bundles, files, members, closed = cases[name]
        oracle.check(summary["schema"] == "kn.artifact_publication.v1" and
                     summary["scope"] == "finished_artifact_writer_attempts" and
                     summary["clock_domain"] == "collector_steady_us" and int(summary["collection_id"]) > 0 and
                     summary["percentiles"] == "log2_bucket_upper_bounds", "qualified artifact report")
        oracle.check(run["reopened"] == files and run["verified_members"] == members and
                     run["journal_closed"] is closed, f"{name} physical files and independently recovered journal")
        oracle.check(len(rows) == images + bundles == len({r["id"] for r in rows}) and
                     all(int(r["id"]) > 0 for r in rows), "one receipt per original job")
        # The controlled producer assigns increasing IDs. Retention lanes may
        # choose a later ID first. Keep the original row order for clock checks.
        admitted = sorted(rows, key=lambda r: int(r["id"]))
        if name == "controls":
            oracle.check([r["family"] for r in admitted] ==
                         ["evidence_bundle", "image_reads", "evidence_bundle", "image_reads", "image_reads"],
                         "control jobs match the fixture's admission order")
        for family, count in (("image_reads", images), ("evidence_bundle", bundles)):
            selected = [r for r in admitted if r["family"] == family]
            oracle.check(len(selected) == count, f"{name} {family} jobs")
            for index, row in enumerate(selected):
                artifact_receipt(oracle, run, row, index)
        sequences = [int(r["segment_sequence"]) for r in rows if r["journal_committed"]]
        oracle.check(sequences == sorted(set(sequences)) and len(sequences) == members, "unique segment order")
        if name == "controls":
            oracle.check(sequences == [1, 2, 3], "all three raw jobs are members before closure")
        artifact_stats(oracle, summary, rows)
        missing = set(CLOSURE_CLOCKS[:-1]) if name == "auxiliary" else (
            {"closure_segment_accepted_us"} if not closed else set())
        closing = decimal_ticks(oracle, summary, CLOSURE_CLOCKS, missing)
        previous = 0
        for row in rows:
            oracle.check(previous <= int(row["dispatched_us"]), "writer serializes original jobs")
            previous = int(row["writer_return_us"])
        oracle.check(previous <= closing[0], "ledger and closure follow the last job")
        if name == "mixed":
            oracle.check(summary["collection_id"] == data["collection"]["collection_id"] and
                         {r["id"] for r in rows} == {r["id"] for r in data["receipts"]
                                                   if r["family"] in ("image_reads", "evidence_bundle")},
                         "join artifact clocks to original family receipts")
            oracle.check(data["open_artifacts"] == dict(summary, **dict.fromkeys(CLOSURE_CLOCKS)),
                         "completed jobs do not predate ledger timestamps into an open collection")


SWEEP_CLOCKS = ("ready_us", "interleaved_start_us", "interleaved_end_us", "manifest_start_us",
                "claim_start_us", "claim_end_us", "save_start_us", "manifest_rename_us", "save_end_us",
                "journal_start_us", "segment_accepted_us", "journal_return_us", "manifest_end_us")
SWEEP_STAGES = {
    "ready_to_start": ("ready_us", "manifest_start_us"),
    "claim_call": ("claim_start_us", "claim_end_us"),
    "save_call": ("save_start_us", "save_end_us"),
    "journal_to_acceptance": ("journal_start_us", "segment_accepted_us"),
    "acceptance_to_return": ("segment_accepted_us", "journal_return_us"),
    "manifest_service": ("manifest_start_us", "manifest_end_us"),
    "uncommitted_service": ("manifest_start_us", "manifest_end_us"),
}


def sweep_stats(oracle, summary, rows, phase):
    oracle.check(summary["schema"] == "kn.sweep_publication.v1" and
                 summary["clock_domain"] == "collector_steady_us" and
                 summary["percentiles"] == "log2_bucket_upper_bounds" and
                 summary["active_since_us"] is None and summary["pending_since_us"] is None,
                 "no pending or active manifest after join")
    for group in ("normal", "shutdown", "collection_close"):
        members = rows if group == phase else []
        complete = [r for r in members if r["journal_committed"] and r["claim_written"] and not r["journal_reused"]]
        failed = [r for r in members if not r["journal_committed"]]
        counts = {"attempts": len(members), "invalid_timelines": 0,
                  "interleaved_bundles": sum(r["interleaved_family"] == "evidence_bundle" for r in members),
                  "interleaved_pages": sum(r["interleaved_family"] == "captured_page" for r in members)}
        for key, flag in (("files", "file_published"), ("claims", "claim_written"), ("commits", "journal_committed"),
                          ("reused", "journal_reused"), ("indexed", "journal_indexed")):
            counts[key] = sum(r[flag] for r in members)
        expected = {k: str(v) for k, v in counts.items()}
        for key, (start, end) in SWEEP_STAGES.items():
            samples = failed if key == "uncommitted_service" else complete
            expected[key] = page_histogram([int(r[end]) - int(r[start]) for r in samples])
        oracle.check(summary[group] == expected, f"{group} sweep counts and histograms from raw clocks")


def sweep_wave(oracle, run, jobs, i, prior):
    name, summary, row = run["name"], run["summary"], run["sweeps"][i]
    blocked, conflict, closing = name == "blocked_manifest", name == "blocked_case", name == "incomplete"
    shutdown = closing or name == "drain"
    fixed = not name.startswith("arrivals_")
    page_only = name.startswith("page_")
    families = [j.get("family", "captured_page") for j in jobs]
    expected = ["image_reads", "captured_page" if page_only or i == 1 else "evidence_bundle"]
    if fixed and not page_only:
        expected.append("captured_page")
    oracle.check(families == expected if not i else sorted(families) == sorted(expected),
                 "fixed order at startup and exact family membership on each later arrival")
    prev = prior
    for family, job in zip(families, jobs):
        times = decimal_ticks(oracle, job, ("queued_us", "dispatched_us", "writer_return_us"), set())
        oracle.check(prior <= times[0] and prev <= times[1] and job["writer_shutdown"] is shutdown and
                     job["collection_id"] == summary["collection_id"] and job["clock_domain"] == "collector_steady_us",
                     "same session, next wave follows observed completion, no writer overlap")
        job_id = job["id"].removesuffix(":0") if family == "captured_page" else job["id"]
        oracle.check(job_id.isascii() and job_id.isdigit() and not job_id.startswith("0") and
                     (family != "captured_page" or job["id"] == job_id + ":0"), "positive job ID and page offset")
        if family == "captured_page":
            page_row(oracle, job, summary, bytes((0x33, 0x35)), None, False, shutdown, "published", prev)
        else:
            failed = conflict and family == "evidence_bundle"
            image = family == "image_reads"
            oracle.check(job["schema"] == "kn.artifact_io.v1" and job["timeline_valid"] is True and
                         job["file_published"] is (not failed) and job["outcome"] == ("failed" if failed else "complete")
                         and job["journal_committed"] is image and job["journal_indexed"] is image and
                         job["segment_sequence"] == (str(i * 2 + 1) if image else None),
                         "raw segment precedes manifest and an independent failure remains visible")
        prev = times[2]
    index = families.index("image_reads")
    source = jobs[index]
    oracle.check(row["sweep_id"].startswith(summary["collection_id"] + "-") and
                 row["sweep_id"].split("-", 1)[1].isdigit(), "sweep belongs to this collection")
    oracle.check(row["schema"] == "kn.sweep_io.v1" and row["clock_domain"] == "collector_steady_us" and
                 row["collection_id"] == summary["collection_id"] and row["timeline_valid"] is True and
                 row["trigger_read_set_id"] == (None if closing else source["id"]) and
                 row["at_collection_close"] is closing and row["ready_shutdown"] is shutdown and
                 row["writer_shutdown"] is shutdown, "trigger and phase")
    oracle.check(all(row[k] is (not blocked) for k in ("file_published", "claim_written", "journal_committed",
                                                      "journal_indexed")) and row["journal_reused"] is False and
                 row["segment_sequence"] == (None if blocked else str(i * 2 + 2)), "manifest journal order")
    missing = {"manifest_rename_us", "journal_start_us", "segment_accepted_us", "journal_return_us"} if blocked else set()
    other = row["interleaved_family"]
    allow = name.endswith("_interleaved") or blocked or conflict
    if not i:
        oracle.check(other == (expected[1] if allow else None) and
                     max(int(j["queued_us"]) for j in jobs) <= int(source["dispatched_us"]),
                     "first jobs queued before dispatch, with exactly the selected independent turn")
    elif allow and index == 0 and int(jobs[1]["queued_us"]) <= int(source["dispatched_us"]):
        oracle.check(other == families[1], "a waiting independent arrival uses its turn")
    if other is None:
        missing.update(("interleaved_start_us", "interleaved_end_us"))
        oracle.check(row["interleaved_id"] is None, "no invented intervening ID")
    else:
        oracle.check(allow and index + 1 < len(jobs) and families[index + 1] == other, "permitted adjacent family")
        neighbor = jobs[index + 1]
        oracle.check(row["interleaved_id"] == neighbor["id"] and
                     row["interleaved_start_us"] == neighbor["dispatched_us"] and
                     row["interleaved_end_us"] == neighbor["writer_return_us"], "intervening job joins exactly")
    decimal_ticks(oracle, row, SWEEP_CLOCKS, missing)
    ready, start, end = (int(row[k]) for k in ("ready_us", "manifest_start_us", "manifest_end_us"))
    if closing:
        oracle.check(prev <= ready, "incomplete sweep taken after draining all originals")
    else:
        oracle.check(int(source["journal_return_us"]) <= ready <= int(source["writer_return_us"]) <= start,
                     "terminal readiness inside source job after journal return")
        next_index = index + (2 if other else 1)
        if next_index < len(jobs):
            oracle.check(end <= int(jobs[next_index]["dispatched_us"]), "manifest precedes all remaining work")
    return max(prev, end)


def product_sweeps(oracle, data):
    names = ["fixed_inline", "fixed_interleaved", "arrivals_interleaved", "arrivals_inline",
             "blocked_manifest", "blocked_case", "drain", "incomplete", "page_inline", "page_interleaved"]
    oracle.check([r["name"] for r in data["sweep_runs"]] == names, "all sweep publication controls")
    for run in data["sweep_runs"]:
        name, jobs, rows, summary = run["name"], run["jobs"], run["sweeps"], run["summary"]
        waves = 3 if name.startswith("arrivals_") else 1
        width = 2 if waves == 3 or name.startswith("page_") else 3
        blocked = name == "blocked_manifest"
        oracle.check(len(jobs) == waves * width == len({j["id"] for j in jobs}) and
                     len(rows) == waves == len({r["sweep_id"] for r in rows}) and
                     run["replayed"] == waves - blocked and run["segments"] == 2 * waves + 1 - blocked,
                     f"{name} exact original jobs, unique sweeps, replay and recovered closure")
        collection = run["collection"]
        collection_contract(oracle, collection)
        oracle.check(collection["collection_id"] == summary["collection_id"] and int(summary["collection_id"]) > 0 and
                     collection["final"] and collection["writer_finished"] and collection["closure_outcome"] == "complete"
                     and collection["publication_outcome"] == ("partial" if blocked or name == "blocked_case" else "complete")
                     and collection["admitted"] == collection["attempts"] == str(len(jobs)) and
                     collection["sweep_publication_failures"] == ("2" if blocked else "0") and
                     collection["complete_jobs"] == str(len(jobs) - (name == "blocked_case")) and
                     collection["invalid_clocks"] == collection["protocol_errors"] == "0",
                     f"{name} collection distinguishes closure from publication")
        prior = 0
        for i in range(waves):
            prior = sweep_wave(oracle, run, jobs[i * width:(i + 1) * width], i, prior)
        phase = "collection_close" if name == "incomplete" else "shutdown" if name == "drain" else "normal"
        sweep_stats(oracle, summary, rows, phase)


def idle_writer(oracle, control):
    oracle.check(type(control) is dict and set(control) ==
                 {"notifications", "before_wait", "timeouts", "publications"}, "missing idle writer exercise")
    for name, expected in (("notifications", 5), ("before_wait", 0), ("timeouts", 0)):
        oracle.check(type(control[name]) is int and control[name] == expected, "four admissions and a final stop")
    report = control["publications"]
    rows = contract(oracle, report)
    families = {"image_reads", "evidence_bundle", "irp_capture", "captured_page"}
    oracle.check(len(report["families"]) == 4 and set(rows) == families, "one idle turn for each family")
    for family, row in rows.items():
        normal, closed = row["normal"], row["shutdown"]
        oracle.check(row["admitted"] == "1" and row["rejected"] == ("1" if family == "captured_page" else "0"),
                     "the empty page was rejected before waking the writer")
        oracle.check(normal["attempts"] == normal["complete"] == normal["file_publications"] == "1" and
                     normal["invalid_clocks"] == normal["failed"] == normal["partial"] == closed["attempts"] == "0",
                     "one successful normal publication preceded each return to idle")


def product(oracle, exe):
    data = run_json(exe, "--self-test", "publication-scheduler")
    oracle.check(data["schema"] == "kn.publication_writer_test.v1" and data["passed"] and not data["driver_loaded"],
                 "owned writer fixture succeeds without driver")
    idle_writer(oracle, data.get("idle_writer"))
    normal = contract(oracle, data["normal"])
    failed = contract(oracle, data["shutdown"])
    for family, row in normal.items():
        wanted = 2 if family == "captured_page" else 1
        count = row["normal"]
        oracle.check(int(count["attempts"]) == wanted and int(count["complete"]) == wanted and
                     count["failed"] == count["partial"] == "0" and count["invalid_clocks"] == "0", "actual complete family counts")
        oracle.check(int(count["file_publications"]) == wanted and
                     int(count["journal_commits"]) == (1 if family in ("image_reads", "irp_capture") else 0),
                     "file-only family cannot invent a collection commit")
        oracle.check(row["shutdown"]["attempts"] == "0", "normal writer stopped only after observed completion")
        known = 0 if family == "irp_capture" else 1
        oracle.check(int(count["acquisition_end_to_file"]["samples"]) == known and
                     int(count["acquisition_start_to_file"]["samples"]) == known and
                     int(count["unknown_acquisition_origins"]) == wanted - known,
                     "live caller window only; opaque/historical origin remains unknown")
    partial = failed["image_reads"]["shutdown"]
    oracle.check(partial["partial"] == partial["file_publications"] == "1" and partial["journal_commits"] == partial["complete"] == "0",
                 "physical file survives failed journal membership")
    page = failed["captured_page"]["shutdown"]
    oracle.check(page["failed"] == "1" and page["file_publications"] == "0" and failed["captured_page"]["normal"]["attempts"] == "0",
                 "failed shutdown does not improve normal publication timing")
    oracle.check(len(data["receipts"]) == 5, "one completion receipt per actual job")
    for receipt in data["receipts"]:
        oracle.check(receipt["schema"] == "kn.publication_timing.v1" and receipt["clock_domain"] == "GetTickCount64_ms" and
                     receipt["complete"] and not receipt["shutdown"], "qualified receipt scope")
        start, end, queued = (int(receipt[key]) for key in ("service_start_ms", "service_end_ms", "queued_ms"))
        oracle.check(queued <= start <= int(receipt["file_ms"]) <= end, "actual file milestone lies inside service")
        if receipt["journal_ms"] is not None:
            oracle.check(int(receipt["file_ms"]) <= int(receipt["journal_ms"]) <= end, "journal follows original file")
        if receipt["acquisition_start_ms"] is not None:
            first, last = int(receipt["acquisition_start_ms"]), int(receipt["acquisition_end_ms"])
            oracle.check(first <= last <= queued, "explicit acquisition window precedes admission")
    product_collection(oracle, data)
    product_pages(oracle, data)
    product_artifacts(oracle, data)
    product_sweeps(oracle, data)
    invalid = subprocess.run([str(exe), "--self-test", "publication-scheduler", "extra"],
                             capture_output=True, text=True, encoding="utf-8", timeout=30)
    oracle.check(invalid.returncode == 2 and not invalid.stdout.strip() and "usage:" in invalid.stderr, "strict CLI grammar")
    help_result = subprocess.run([str(exe), "--help"], capture_output=True, text=True, encoding="utf-8", timeout=30)
    oracle.check(help_result.returncode == 0 and "publication-scheduler" in help_result.stdout, "help exposes owned test")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--core-exe", type=Path)
    parser.add_argument("--exe", type=Path)
    args = parser.parse_args()
    if not args.core_exe and not args.exe:
        parser.error("one executable is required")
    oracle = Oracle()
    if args.core_exe:
        core(oracle, args.core_exe.resolve())
    if args.exe:
        product(oracle, args.exe.resolve())
    print(f"publication scheduling oracle passed: {oracle.checks} checks; qualified collector clock; no driver")


if __name__ == "__main__":
    main()
