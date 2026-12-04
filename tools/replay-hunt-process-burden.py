"""Reconcile a pinned native hunt report with its process lifetimes and original finding rows."""
import argparse
from collections import Counter
import json
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
if getattr(sys.flags, "safe_path", sys.flags.isolated):
    sys.path.insert(0, str(HERE))
from owned_module_benchmark import check, decimal, encoded, sha, uint
import retained_corpus as archive
from saved_etl_comparison import digest, outputs_safe, write_result

SCHEMA = "kn.hunt_process_burden.v1"
HOUR = 36_000_000_000


def unique(items):
    obj = dict(items)
    check(len(obj) == len(items), "duplicate JSON field")
    return obj


def decode(raw):
    return json.loads(raw, object_pairs_hook=unique, parse_constant=lambda _: check(False, "invalid JSON number"))


def ratio(n, d):
    return dict(numerator=str(n), denominator=str(d), value=n / d)


def equal(actual, expected, name):
    # Python considers True == 1, including in nested evidence objects.
    check(actual == expected and (type(expected) not in (bool, int) or type(actual) is type(expected)), "inconsistent " + name)
    if isinstance(expected, dict):
        for key, value in expected.items():
            equal(actual[key], value, name)
    if isinstance(expected, list):
        for a, b in zip(actual, expected):
            equal(a, b, name)
    if type(expected) is float:
        check(type(actual) in (int, float), "invalid numeric " + name)


def replay(document):
    full = document.get("schema") == "kn-live-dbg.hunt.v1"
    rec = document["process_burden"] if full else document
    check(rec["schema"] == SCHEMA and rec["clock"] == "QueryUnbiasedInterruptTimePrecise" and
          rec["incident_key"] == "boot_pid_creation_finding_class", "unrecognized capture contract")
    image = rec["scope"] == "hunt_image_path"
    check((image and not full) or rec["scope"] == "selected_hunt_findings", "invalid hunt scope")
    planned, pause = uint(rec["planned_rounds"], 64), uint(rec["pause_ms"], 60000)
    check(planned and (image or (planned, pause) == (1, 0)), "invalid round registration")
    failure = rec["capture_failure"]
    check(failure in (None, "target_enrollment_incomplete", "hunt_scan_failed", "process_inventory_failed"), "invalid failure")
    rounds = rec["rounds"]
    check(type(rounds) is list and len(rounds) == (planned if failure is None else 0) and
          (image or full == (failure is None)), "missing source hunt or rounds")
    boot = rec["boot_id"]
    check(type(boot) is str and (not boot or re.fullmatch("[a-f0-9]{32}", boot)), "invalid boot identity")
    begin, end = decimal(rec["begin_100ns"]), decimal(rec["end_100ns"])
    check(end >= begin or end == 0, "reversed trial clock")
    timed = bool(begin and end > begin)
    targets = rec["targets"]
    check(type(targets) is list and 1 <= len(targets) <= 32, "invalid process registration")
    cohort = {}
    for target in targets:
        pid = uint(target["pid"], 0xffffffff)
        created = decimal(target["creation_filetime"])
        check(pid > 4 and created and pid not in cohort, "ambiguous target")
        state = target["opening"]
        check(state in ("live", "exited", "open_failed", "generation_unconfirmed", "unavailable"), "invalid opening state")
        bound_pid = uint(target["handle_pid"], 0xffffffff)
        bound_time = decimal(target["handle_creation_filetime"])
        error, identity_error = uint(target["open_win32_error"], 0xffffffff), uint(target["identity_win32_error"], 0xffffffff)
        if state == "open_failed":
            check(error and not bound_pid and not bound_time, "inconsistent failed open")
        elif state != "generation_unconfirmed":
            check(not error and not identity_error and (bound_pid, bound_time) == (pid, created), "unbound process handle")
        else:
            check(not error and (bound_pid, bound_time) != (pid, created), "inconsistent generation mismatch")
        cohort[pid] = dict(created=created, opening=state, exit_observed=state == "exited",
                           rounds=0, last_live=0, classes=Counter(), unbound=0)
    complete = failure is None
    previous = begin
    for index, batch in enumerate(rounds):
        tick = decimal(batch["before_fence_100ns"])
        check(previous <= tick <= end, "round outside observation interval")
        if index and timed:
            check(tick - previous >= pause * 10000, "registered pause missing")
        previous = tick
        raw = batch["findings"] if image else document["findings"]
        check(type(raw) is list, "missing original findings")
        equal(batch["source_finding_count"], len(raw), "source population")
        views = batch["targets"]
        equal([v["pid"] for v in views], list(cohort), "round target population")
        image_complete = True
        for view in views:
            pid = view["pid"]
            target = cohort[pid]
            fence = view["fence"]
            check(fence in ("live", "exited", "unavailable"), "invalid round fence")
            if image:
                status = view["image_status"]
                check(status in ("live", "exited", "unavailable", "open_failed", "generation_unconfirmed", "image_query_failed"),
                      "invalid image query state")
                code = uint(view["image_win32_error"], 0xffffffff)
                check(bool(code) == (status == "image_query_failed"), "inconsistent image query error")
                if target["opening"] != "live":
                    equal(status, target["opening"], "unenrolled image lookup")
                if target["opening"] == "live" and target["exit_observed"]:
                    check(status in ("exited", "unavailable"), "image sampled after process exit")
                target["exit_observed"] |= status == "exited"
                available = status == "live"
                if available:
                    check(type(view.get("image_path")) is str and view["image_path"], "missing original image path")
                else:
                    check("image_path" not in view, "unexpected unavailable image path")
                observed = bool(available and boot and target["opening"] == "live")
                image_complete &= available
            else:
                rows = [p for p in document["processes"] if p["pid"] == pid]
                identity = dict(pid=pid, boot_id=boot, creation_filetime=str(target["created"]))
                observed = bool(boot and target["opening"] == "live" and len(rows) == 1 and
                                rows[0]["hunt_observation_identity"] == identity and rows[0]["lifecycle_changed_before_triage"] is False)
            check(not target["exit_observed"] or fence != "live", "live fence after process exit")
            check(target["opening"] != "open_failed" or fence == "unavailable", "fence on an unopened process")
            target["exit_observed"] |= fence == "exited"
            if fence == "live" and target["opening"] == "live" and boot:
                target["last_live"] = tick
            equal(view["source_generation_matches"], observed, "source generation")
            target["rounds"] += observed
            matches = []
            for n, finding in enumerate(raw):
                if finding["pid"] != pid:
                    continue
                cls, evidence = finding["class"], finding["evidence"]
                check(type(cls) is str, "invalid finding class")
                if image:
                    check(available and cls == "process_masquerade" and "system_name_from_non_system_path" in finding["reasons"]
                          and evidence["api_image_path"] == view["image_path"], "image finding differs from source query")
                identity = dict(pid=pid, boot_id=boot, creation_filetime=str(target["created"]))
                linked = bool(observed and cls and finding["hunt_observation_identity"] == identity and evidence.get("boot_id") == boot and
                              evidence.get("process_create_time") == str(target["created"]))
                matches.append(dict(index=n, **{"class": cls}, linked=linked))
                if linked:
                    target["classes"][cls] += 1
                else:
                    target["unbound"] += 1
            equal(view["finding_rows"], matches, "finding row membership")
        if image:
            check(all(type(row["pid"]) is int and row["pid"] in cohort for row in raw), "unexpected image finding target")
        source_complete = image_complete if image else document["summary"]["coverage_complete"]
        check(type(source_complete) is bool, "invalid source coverage")
        equal(batch["source_complete"], source_complete, "source coverage")
        complete &= source_complete
    if rounds:
        equal(previous, end, "last measurement tick")
    all_times, ticks = True, 0
    for i, record in enumerate(targets):
        target = cohort[record["pid"]]
        close = record["closing"]
        check(close in ("live", "exited", "unavailable"), "invalid closing state")
        if rounds:
            equal(close, rounds[-1]["targets"][i]["fence"], "closing fence")
        else:
            check(not target["exit_observed"] or close != "live", "live closing fence after process exit")
            check(target["opening"] != "open_failed" or close == "unavailable", "closing fence on an unopened process")
        held = bool(timed and boot and target["opening"] == "live" and close == "live")
        span = end - begin if held else 0
        lower = span if held else max(0, target["last_live"] - begin) if timed else 0
        equal(record["verified_minimum_100ns"], str(lower), "minimum process lifetime")
        equal(record["observed_process_hours"], ratio(span, HOUR) if held else None, "target exposure")
        equal(record["observed_rounds"], target["rounds"], "target rounds")
        equal(record["finding_rows_by_class"], dict(target["classes"]), "target findings by class")
        ticks += span
        all_times &= held and ticks <= 0xffffffffffffffff
        complete &= held and target["rounds"] == planned and not target["unbound"]
    links = sum(sum(t["classes"].values()) for t in cohort.values())
    incidents = sum(len(t["classes"]) for t in cohort.values())
    complete = bool(complete and all_times and ticks and incidents <= 0xffffffffffffffff // HOUR)
    result = dict(linked_finding_rows=links, unbound_finding_rows=sum(t["unbound"] for t in cohort.values()),
                  linked_investigations=incidents, observed_process_hours=ratio(ticks, HOUR) if all_times else None,
                  incidents_per_observed_process_hour=ratio(incidents * HOUR, ticks) if complete else None, complete=complete)
    for key, value in result.items():
        equal(rec[key], value, key)
    return dict(schema="kn.hunt_process_burden_replay.v1", scope=rec["scope"], hunt_mode=document["mode"] if full else None, enrolled_processes=len(cohort),
                recorded_rounds=len(rounds), capture_failure=failure, **result)


def main():
    if not outputs_safe(sys.argv[1:]):
        return 2
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("report")
    parser.add_argument("--sha256", required=True)
    parser.add_argument("--latency", action="store_true", help="resolve the first linked finding and its observation window")
    parser.add_argument("--publication", help="detached native publication receipt")
    parser.add_argument("--publication-sha256", help="independently retained hash of the receipt")
    args = parser.parse_args()
    if bool(args.publication) != bool(args.publication_sha256) or (args.publication and not args.latency):
        parser.error("supply --publication and --publication-sha256 together with --latency")
    try:
        pin = digest(args.sha256)
        with archive.regular_file(args.report) as src:
            raw = src.read((128 << 20) + 1)
            check(len(raw) <= 128 << 20 and sha(raw) == pin, "invalid report size or SHA-256")
            document = decode(raw)
            result = replay(document)
            if args.latency:
                from hunt_observation_latency import observations
                receipt = None
                if args.publication:
                    with archive.regular_file(args.publication) as opened:
                        data = opened.read(16385)
                        check(len(data) <= 16384 and sha(data) == digest(args.publication_sha256), "invalid publication receipt or SHA-256")
                        receipt = decode(data)
                result = observations(document, result, pin, receipt)
            if not outputs_safe(sys.argv[1:], src):
                return 2
            result["source_sha256"] = pin
            return write_result(encoded(result)) or int(not result["complete"])
    except archive.OutputCollision:
        return 2
    except (ValueError, KeyError, TypeError, AttributeError, OSError, OverflowError, RecursionError) as error:
        if outputs_safe(sys.argv[1:]):
            print("hunt burden replay failed: " + str(error), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
