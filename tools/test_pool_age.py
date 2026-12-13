"""Independent age checks for the Windows kernel pool workload."""
import copy
import json
from pathlib import Path
import shutil
import subprocess

from owned_module_benchmark import check, sha
from pool_lifetime_diagnosis import diagnose
from pool_lifetime_age import compare_age


MS = 1_000_000
CELLS = ("freed_by_age", "freed_after_age", "unfreed_at_age", "age_censored")


def project(exe, lives, ms):
    result = subprocess.run([exe, "--project-age", str(ms)], input=json.dumps(lives).encode(),
                            capture_output=True, timeout=30, check=True)
    rows = json.loads(result.stdout)
    rows.update(status="measured", group_index=0, group_count=1, min_steady_ms=30, min_followup_ms=10,
                lost_events=0, lost_buffers=0, pool_row_counts=dict(selected=len(lives), unusable_target=0),
                pool_age_ms=ms, work_window=dict(begin_ns=10*MS, round_end_ns=[n*MS for n in (20, 30, 40, 50)],
                                                 cleanup_complete_ns=60*MS, observation_end_ns=70*MS))
    diagnose(rows)
    return rows, compare_age(rows, ms)


def expected(lives, age):
    # Compare the original intervals directly with a point on each allocation's clock.
    def total(items):
        return dict(count=len(items), bytes=sum(v[2] for v in items))

    known, possible = [], []
    minimum = maximum = 0
    for birth, free, size in lives:
        cutoff = birth + age
        if free is not None:
            stop = min(cutoff, free)
            if free > cutoff:
                known.append((birth, free, size))
            maximum += (stop-birth) * size
        else:
            stop = min(cutoff, 70*MS)
            (known if stop == cutoff else possible).append((birth, free, size))
            maximum += age * size
        minimum += (stop-birth) * size
    return dict(survivors_at_age=dict(lower=total(known), upper=total(known+possible)),
                exposure_lower_byte_ns=str(minimum), exposure_upper_byte_ns=str(maximum))


def check_projection(exe, lives, ms):
    rows, result = project(exe, lives, ms)
    check((rows, result) == project(exe, lives[::-1], ms), "age result depends on interval order")
    check(result["steady"] == expected([v for v in lives if v[0] > 20*MS], ms*MS), "steady age exposure differs")
    check(len(result["by_birth_round"]) == 4 and result["attributed_cause"] is None, "invalid age report")
    evidence = dict(age_support=[], age_counterevidence=[], age_unknown=[])
    for i, row in enumerate(result["by_birth_round"]):
        subset = [v for v in lives if (i+1)*10*MS < v[0] < (i+2)*10*MS]
        source = "/pool_projection/age_by_birth_round/" + str(i)
        check(row == dict(source=source, **expected(subset, ms*MS)), "age bounds differ for a birth round")
        if i:
            bounds = row["survivors_at_age"]
            kind = "age_support" if bounds["lower"]["count"] else (
                "age_unknown" if bounds["upper"]["count"] or not subset else "age_counterevidence")
            evidence[kind].append(source)
    claim = result["hypothesis"]
    check(all(claim[key] == pointers for key, pointers in evidence.items()), "wrong evidence for age claim")
    state = ("contradicted_in_trace" if evidence["age_counterevidence"] else
             "unresolved" if evidence["age_unknown"] else "supported_in_trace")
    check(claim["state"] == state and claim["unobserved"] and claim["next_observation"], "wrong age claim")
    censored = any(free is None and birth + ms*MS > 70*MS for birth, free, _ in lives)
    check(result["reason"] == ("age_followup_incomplete" if censored else None), "wrong censoring state")
    return rows, result


def age_controls(exe):
    first, second = [check_projection(exe, [(21*MS, 22*MS, 3), (22*MS, t*MS, 16)], 5) for t in (24, 28)]
    check(all(first[0][k] == second[0][k] for k in ("selected_group", "releases_by_birth_round")) and
          [v[1]["steady"]["survivors_at_age"]["lower"]["bytes"] for v in (first, second)] == [0, 16],
          "prior equivalent projections did not separate at five milliseconds")
    lives = [(11*MS, None, 23), (22*MS, 22*MS, 2), (22*MS, 27*MS-1, 3), (22*MS, 27*MS, 5),
             (22*MS, 27*MS+1, 7), (32*MS, 78*MS, 11), (32*MS, 78*MS, 11), (45*MS, None, 17)]
    for ms in (1, 5, 25, 26, 46, 59, 60, 2**31-1):
        check_projection(exe, lives, ms)
    check_projection(exe, [(15*MS, 55*MS, 10)], 5)
    check_projection(exe, [(22*MS, 2**63-1, 2**63-1)], 2**31-1)
    check_projection(exe, [(22*MS, None, 2**63-1)], 2**31-1)
    rows, _ = project(exe, lives, 26)
    # Change fields independently without changing the old phase matrix.
    for key, value in (("pool_age_ms", True), ("pool_age_ms", 27), ("age_by_birth_round", []),
                       ("status", "partial"), ("lost_events", 1), ("group_count", 0)):
        reject(dict(rows, **{key:value}), 26)
    for value in ("0", "01", "-1", "1.0", True, 425000000, "9"*36):
        other = copy.deepcopy(rows)
        other["age_by_birth_round"][3]["age_censored"]["age_exposure_byte_ns"] = value
        reject(other, 26)
    other = copy.deepcopy(rows)
    other["age_by_birth_round"][3]["age_censored"]["example"]["birth_ns"] -= MS
    reject(other, 26)
    other = copy.deepcopy(rows)
    other["age_by_birth_round"][2]["freed_after_age"]["example"]["matching_rows"] = 1
    reject(other, 26)
    # Both release phases have one distinct witness, but both frees precede the requested age.
    pair, _ = project(exe, [(22*MS, 25*MS, 1), (23*MS, 57*MS, 2)], 50)
    bucket = pair["age_by_birth_round"][1]["freed_by_age"]
    check(bucket["age_exposure_byte_ns"] == str(71*MS), "missing second release witness")
    bucket["age_exposure_byte_ns"] = str(70*MS)
    reject(pair, 50)
    print("Equal prior phase projections separated at 5 ms. Exact cutoffs, censoring, duplicate rows and wide products verified.", flush=True)


def reject(rows, ms):
    try:
        diagnose(rows)
        compare_age(rows, ms)
    except ValueError:
        return
    raise ValueError("inconsistent age evidence accepted")


def check_age_table(report, diagnosis, original):
    rows = report["pool_projection"]
    prior = diagnosis["pool_projection"]
    check(report["status"] == "measured" and report["pool_age_ms"] == rows["pool_age_ms"] == 25 and
          report["diagnosis"] == diagnosis["diagnosis"] and
          all(rows[k] == prior[k] for k in prior if k != "schema"), "age selection changed a diagnosis")
    result = report["pool_age_comparison"]
    check(len(rows["age_by_birth_round"]) == len(original) == len(result["by_birth_round"]), "missing age rows")
    steady_count = steady_bytes = area = 0
    for i, cells in enumerate(original):
        check(len(cells) == 4, "incomplete age oracle")
        for name, cell in zip(CELLS, cells):
            value = rows["age_by_birth_round"][i][name]
            obs, raw = value["example"], cell["members"]
            check(value["age_exposure_byte_ns"] == cell["age_exposure_byte_ns"] and
                  [value["total"][key] for key in ("count", "bytes")] == raw["sums"] and
                  ([obs[key] for key in ("birth_ns", "free_ns", "bytes", "matching_rows")] if obs else None) == raw["example"],
                  "age group, representative or exposure differs from the original pool table")
        check(cells[3]["members"]["sums"] == [0, 0], "unexpected short horizon")
        if i:
            steady_count += sum(c["members"]["sums"][0] for c in cells[1:3])
            steady_bytes += sum(c["members"]["sums"][1] for c in cells[1:3])
            area += sum(int(c["age_exposure_byte_ns"]) for c in cells)
    expected_live = dict(count=steady_count, bytes=steady_bytes)
    check(result["steady"] == dict(survivors_at_age=dict(lower=expected_live, upper=expected_live),
                                   exposure_lower_byte_ns=str(area), exposure_upper_byte_ns=str(area)),
          "age report totals disagree with original rows")
    return steady_count, steady_bytes, area


def guide_age(root, source, activity, adapter, study_file, status):
    repo = Path(__file__).resolve().parents[1]
    doc = (repo/"docs/COMMAND_REFERENCE.md").read_text(encoding="utf-8")
    part = doc.split("### Compare pool allocations at a fixed age\n", 1)[1]
    block = part.split("```powershell\n", 1)[1].split("\n```", 1)[0]
    script = root/"pool-age-guide.ps1"
    script.write_text("""param($etl, $activity, $adapter, $report, $destination, $expected)
$ErrorActionPreference = 'Stop'
$prior = Get-Content -LiteralPath $report -Raw | ConvertFrom-Json
$detailArgs = @('--etl', $etl, '--sha256', $prior.source_sha256, '--activity', $activity,
    '--adapter', $adapter, $prior.adapter.package_sha256, '--min-steady-ms', '100', '--min-followup-ms', '75',
    '--diagnose-group', '0')
""" + block + """
if ($LASTEXITCODE -ne [int]($expected -ne 'measured') -or $ageReceipt.status -ne $expected) { throw 'Age replay failed' }
[IO.File]::Move((Get-Item -LiteralPath $ageFile).FullName, $destination)
Write-Output ('age-digest ' + $ageReceipt.report_sha256)
""", encoding="utf-8-sig")
    for name in ("powershell.exe", "pwsh.exe"):
        shell = shutil.which(name)
        if shell:
            output = root/(name+"-age.json")
            child = subprocess.run([shell, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", script,
                                    source, str(activity), adapter, study_file, output, status],
                                   cwd=repo, capture_output=True, timeout=120, check=True)
            raw = output.read_bytes()
            check(b"age-digest " + sha(raw).encode("ascii") in child.stdout.splitlines(), "guide file digest mismatch")
            report = json.loads(raw)
            check(report["schema"] == "kn.pool_lifetime_age.v1" and report["status"] == status and
                  report["group_index"] == 0 and report["pool_age_ms"] == 25 and
                  (report["pool_age_comparison"]["steady"] is not None) == (status == "measured"),
                  "age example did not open the expected group")
            print(name, status, "age example reproduced", flush=True)
