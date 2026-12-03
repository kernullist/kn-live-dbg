"""Compare the elapsed and process CPU times of two builds reading one retained ETL."""
import re
from fractions import Fraction

from saved_etl_comparison import (FAMILIES, WITH_DISK_IO, attempt, check, compare_counts, config, decimal,
                                  digest, encoded, fields, registration, sha, uint)


SCHEMA = "kn.etl_reader_build_comparison.v1"
REGISTERED = "kn.etl_reader_build_comparison.v2"
REGISTERED_REPORT = "kn.etl_reader_build_evaluation.v2"
METRICS = ("elapsed", "user_cpu", "kernel_cpu")
MAX_PAIRS = 8


def order(pair_count):
    check(1 <= uint(pair_count, MAX_PAIRS), "expected 1..8 build pairs")
    roles = []
    for i in range(pair_count):
        roles.extend(("candidate", "baseline") if i % 2 else ("baseline", "candidate"))
    return [*roles, "tracerpt"]


def binary_pins(programs):
    fields(programs, "baseline candidate tracerpt", "build comparison binaries")
    pins = {role: digest(programs[role]) for role in ("baseline", "candidate", "tracerpt")}
    check(len(set(pins.values())) == 3, "use two different builds and the Windows reader")
    return pins


def plan(source_pin, config_pin, pair_count, programs):
    return dict(source_sha256=source_pin, config_sha256=config_pin, binaries=binary_pins(programs),
                pairs=pair_count, order=order(pair_count))


def validate_times(times, state, seen):
    if state == "launch_error":
        check(times is None, "a failed launch supplied process times")
        return
    fields(times, "pid win32 created_100ns exited_100ns kernel_100ns user_100ns", "final process times")
    pid = uint(times["pid"], 0xffffffff)
    check(pid > 0, "invalid reader process")
    names = ("created_100ns", "exited_100ns", "kernel_100ns", "user_100ns")
    if uint(times["win32"], 0xffffffff):
        check(all(times[k] is None for k in names), "failed process query supplied times")
        return
    created, exited, _, _ = (decimal(times[k]) for k in names)
    check(created and exited and (pid, created) not in seen, "absent or repeated reader process lifetime")
    seen.add((pid, created))


def measurements(reader):
    times = reader["process_times"]
    result = {"elapsed": int(reader["elapsed_ns"])}
    if times is not None and times["win32"] == 0:
        result.update(user_cpu=100*int(times["user_100ns"]), kernel_cpu=100*int(times["kernel_100ns"]))
    return result


def summary(samples):
    n = len(samples)
    median = None
    if n:
        ordered = sorted(samples)
        middle = Fraction(ordered[(n-1)//2] + ordered[n//2], 2)
        median = dict(numerator=str(middle.numerator), denominator=str(middle.denominator))
    return dict(measured_pairs=n, longer=sum(d > 0 for d in samples), shorter=sum(d < 0 for d in samples),
                equal=samples.count(0), median_ns=median)


def evaluate(manifest, decode, package_pin, expected_builds):
    registered = manifest.get("schema") == REGISTERED
    fields(manifest, "schema source_sha256 source_bytes config config_sha256 os_build tools plan plan_sha256 attempts summary" +
           (" registration" if registered else ""), "two-build acquisition")
    check(registered or manifest["schema"] == SCHEMA, "invalid two-build acquisition schema")
    if registered:
        registration(manifest["registration"])
    pin, size = digest(manifest["source_sha256"]), uint(manifest["source_bytes"])
    cfg = manifest["config"]
    check(type(cfg) is dict, "invalid build reader configuration")
    with_disk = cfg == config(pin, cfg.get("timeout_ms"), True)
    check(cfg == config(pin, cfg.get("timeout_ms"), with_disk) and sha(encoded(cfg)) == manifest["config_sha256"],
          "build reader configuration mismatch")
    families = WITH_DISK_IO if with_disk else FAMILIES
    check(type(manifest["os_build"]) is str and re.fullmatch(r"[0-9]{1,6}(\.[0-9]{1,6}){2}", manifest["os_build"]),
          "invalid reader OS build")
    tools, recorded = manifest["tools"], manifest["plan"]
    fields(tools, "baseline candidate tracerpt", "three pinned readers")
    check(type(recorded) is dict and all(type(t) is dict for t in tools.values()), "invalid build comparison plan")
    if registered:
        digest(tools["tracerpt"].get("expected_sha256"))
    verified = plan(pin, manifest["config_sha256"], recorded.get("pairs"), {r: t.get("before_sha256") for r, t in tools.items()})
    check(recorded == verified and sha(encoded(recorded)) == manifest["plan_sha256"], "build comparison plan mismatch")
    if expected_builds is not None:
        check(tuple(map(digest, expected_builds)) == (verified["binaries"]["baseline"], verified["binaries"]["candidate"]),
              "supplied build pins differ from the recorded roles")
    attempts = manifest["attempts"]
    check(type(attempts) is list and len(attempts) == len(verified["order"]), "build comparison attempt count differs")
    observations, lifetimes = [], set()
    previous_end = 0
    for item, role in zip(attempts, verified["order"]):
        fields(item, "role binary_sha256 reader process_times", "build reader observation")
        check(item["role"] == role and item["binary_sha256"] == verified["binaries"][role], "reader order or binary differs from plan")
        row = item["reader"]
        reader = attempt("tracerpt" if role == "tracerpt" else "native", tools[role], row, pin, size, manifest["summary"], decode, families)
        start, end = decimal(row["started_ns"]), decimal(row["ended_ns"])
        check(previous_end <= start < end, "overlapping or empty build reader interval")
        previous_end = end
        validate_times(item["process_times"], reader["process_state"], lifetimes)
        reader.update(role=role, started_ns=row["started_ns"], ended_ns=row["ended_ns"], process_times=item["process_times"])
        observations.append(reader)
    oracle = observations[-1]["counts"]
    for reader in observations[:-1]:
        verdicts, agreed, _ = compare_counts(reader["counts"], oracle, families)
        reader.update(families=verdicts, all_registered_counts_agree=agreed == len(families))
    pairs, samples = [], {k: [] for k in METRICS}
    for i in range(0, len(observations)-1, 2):
        first, second = observations[i:i+2]
        entries = {r["role"]: r for r in (first, second)}
        differences = None
        if oracle is None:
            status = "windows_reader_unavailable"
        elif not all(r["all_registered_counts_agree"] for r in entries.values()):
            status = "reader_results_unqualified"
        else:
            status = "compared"
            a, b = (measurements(entries[r]) for r in ("baseline", "candidate"))
            differences = dict.fromkeys(METRICS)
            for key in a.keys() & b.keys():
                change = b[key]-a[key]
                differences[key] = str(change)
                samples[key].append(change)
        pairs.append(dict(pair=i//2+1, first=first["role"], attempts=[i+1, i+2], status=status, candidate_minus_baseline_ns=differences))
    report = dict(schema="kn.etl_reader_build_evaluation.v1", package_sha256=package_pin, source_sha256=pin, source_bytes=size,
                  reader_os_build=manifest["os_build"], config=cfg, plan=verified, plan_sha256=manifest["plan_sha256"],
                  planned_pairs=len(pairs), compared_pairs=len(samples["elapsed"]), attempts=observations, pairs=pairs,
                  changes={k: summary(v) for k, v in samples.items()})
    if registered:
        report.update(schema=REGISTERED_REPORT, registration=manifest["registration"], campaign_plan_checked=False)
    return report
