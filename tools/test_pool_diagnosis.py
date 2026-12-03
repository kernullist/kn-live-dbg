"""Independent interval and claim checks used by the Windows pool workload test."""
import copy
import hashlib
import json
from pathlib import Path
import shutil
import subprocess

from owned_module_benchmark import check
from pool_lifetime_diagnosis import diagnose


STAGES = ("freed_by_last_round", "freed_during_cleanup", "freed_during_followup", "freed_later_in_trace", "no_observed_free")
CLAIMS = ("repeated_steady_retention", "warmup_survivors_explained_every_cutoff", "some_steady_births_were_freed_after_followup",
          "unreachable_allocation", "intentional_resource_exhaustion")
YES, NO, OPEN = "supported_in_trace", "contradicted_in_trace", "unresolved"


def check_claims(rows, diagnosis, expected):
    facts = diagnosis["facts"]
    for fact in facts:
        check(fact["sources"], "fact lacks a source")
        for path in fact["sources"]:
            check(path.startswith("/pool_projection/"), "fact cites another source")
            node = rows
            for part in path.removeprefix("/pool_projection/").split("/"):
                node = node[int(part)] if isinstance(node, list) else node[part]
            check(isinstance(node, dict) and ("count" in node or "total" in node), "citation missed its original counts")
    claims = diagnosis["hypotheses"]
    check([c["candidate"] for c in claims] == list(CLAIMS) and
          [c["state"] for c in claims] == [*expected, OPEN, OPEN] and diagnosis["attributed_cause"] is None,
          "source intervals support different explanations")
    for c in claims:
        check(c["next_observation"] and all(type(i) is int and 0 <= i < len(facts)
              for key in ("supporting_facts", "counterevidence", "unresolved_facts") for i in c[key]), "invalid claim citation")
        check(c["state"] != YES or c["supporting_facts"], "supported claim has no evidence")
        check(c["state"] != NO or c["counterevidence"], "contradicted claim has no evidence")
    check(all(not c["supporting_facts"] and not c["counterevidence"] and c["unobserved"] for c in claims[-2:]),
          "pool intervals attributed reachability or intent")


def controlled_cases(exe):
    def project(lives):
        child = subprocess.run([exe, "--project-diagnosis"], input=json.dumps(lives).encode(), capture_output=True,
                               timeout=15, check=True)
        rows = json.loads(child.stdout)
        rows.update(status="measured", group_index=0, group_count=1, min_steady_ms=30, min_followup_ms=10,
                    lost_events=0, lost_buffers=0, pool_row_counts=dict(selected=len(lives), unusable_target=0),
                    work_window=dict(begin_ns=10_000_000, round_end_ns=[n*1_000_000 for n in (20, 30, 40, 50)],
                                     cleanup_complete_ns=60_000_000, observation_end_ns=70_000_000))
        return rows

    first = [(22, 64, 16)] * 2 + [(32, 80, 16)] * 2
    second = [(22, 80, 16)] * 2 + [(32, 64, 16)] * 2
    a, b = project(first), project(second)
    check(a["selected_group"] == b["selected_group"], "control lost its identical study totals")
    for rows, named_round in ((a, 2), (b, 1)):
        comparison = diagnose(rows)
        check_claims(rows, comparison, (NO, NO, YES))
        cited = comparison["hypotheses"][2]["supporting_facts"]
        check([comparison["facts"][i]["round"] for i in cited] == [named_round], "late free cited the wrong birth round")
        sample = rows["releases_by_birth_round"][named_round]["freed_later_in_trace"]["example"]
        check((sample["matching_rows"], sample["bytes"], sample["free_ns"]) == (2, 16, 80_000_000), "duplicate rows collapsed")
    tied = [(22, 81, 4), (22, 80, 16), (22, 80, 8), (22, 80, 8)]
    ordered = project(tied)
    witness = ordered["releases_by_birth_round"][1]["freed_later_in_trace"]["example"]
    check(ordered == project(tied[::-1]) and (witness["free_ns"], witness["bytes"], witness["matching_rows"]) == (80_000_000, 8, 2),
          "earliest example depends on enumeration order or lost its multiplicity")
    mixed = [(22, None, 10), (32, None, 20), (42, None, 30), (25, 80, 3), (25, 80, 2), (25, 80, 2), (24, 80, 5)]
    for lives, expected in ((mixed, (YES, NO, YES)), (mixed[:3], (YES, NO, OPEN)),
                            ([(12, 61, 40), (22, 24, 8)], (NO, YES, NO)), ([(22, 24, 8)], (NO, NO, NO)),
                            ([(12, 61, 40)], (NO, YES, "no_steady_births"))):
        rows = project(lives)
        check(rows == project(list(reversed(lives))), "diagnosis depends on table enumeration order")
        check_claims(rows, diagnose(rows), expected)
    altered = copy.deepcopy(a)
    altered["releases_by_birth_round"][2], altered["releases_by_birth_round"][1] = altered["releases_by_birth_round"][1:3]
    for bad in (altered, dict(a, lost_events=1), dict(a, status="partial", reason="trace_loss"), dict(a, group_count=0)):
        try:
            diagnose(bad)
        except ValueError:
            continue
        raise ValueError("inconsistent source generated a diagnosis")
    print("Identical study totals separated by birth round. Duplicate examples, mixed lifetimes, shorter-lived allocations and censored frees verified.", flush=True)


def check_original(report, study, raw_group, selected):
    rows = report["pool_projection"]
    idx = selected["index"]
    group = study["pool_groups"][idx]
    check(report["schema"] == "kn.pool_lifetime_diagnosis.v1" and report["status"] == "measured" and
          rows["selected_group"] == group and rows["group_index"] == idx == report["group_index"] and
          rows["group_count"] == len(study["pool_groups"]) and
          (group["tag"], group["pool_type"]) == (selected["tag"], selected["pool_type"]), "selected a different group")
    check(all(rows[k] == study[k] for k in ("source_sha256", "activity_id", "pool_row_counts", "work_window", "pool_clock_rows")),
          "diagnosis lost the original activity or denominator")
    cells = selected["byBirth"]
    check(len(cells) == len(rows["releases_by_birth_round"]), "source birth round missing")
    for actual, original in zip(rows["releases_by_birth_round"], cells):
        for stage, source in zip(STAGES, original):
            cell, raw = actual[stage], source["example"]
            ex = cell["example"]
            check([cell["total"]["count"], cell["total"]["bytes"]] == source["sums"] and
                  ([ex[k] for k in ("birth_ns", "free_ns", "bytes", "matching_rows")] if ex else None) == raw,
                  "published cohort or example differs from original SDK intervals")
    steady = cells[1:]
    outstanding = raw_group["live"]
    growth = all(outstanding[i+1][1] > outstanding[i][1] and row[4]["sums"][0] for i, row in enumerate(steady))
    warm = [sum(cell["sums"][i] for cell in cells[0][1:]) for i in (0, 1)]
    plateau = warm[0] > 0 and all(c == warm for c in outstanding)
    later = sum(r[3]["sums"][0] for r in steady)
    censored = sum(r[4]["sums"][0] for r in steady)
    delayed = YES if later else OPEN if censored else NO
    if not any(v[0] for v in raw_group["born"][1:]):
        delayed = "no_steady_births"
    check_claims(rows, report["diagnosis"], (YES if growth else NO, YES if plateau else NO, delayed))
    return later, censored


def guide_check(root, source, activity, adapter, study_file, status):
    repo = Path(__file__).resolve().parents[1]
    doc = (repo/"docs/COMMAND_REFERENCE.md").read_text(encoding="utf-8")
    section = doc.split("### Compare explanations for a kernel pool allocation group\n", 1)[1]
    block = section.split("```powershell\n", 1)[1].split("\n```", 1)[0]
    script = root/"diagnosis-guide.ps1"
    script.write_text("""param($etl, $activity, $adapter, $report, $outputFile, $expected)
$ErrorActionPreference = 'Stop'
$prior = Get-Content -LiteralPath $report -Raw | ConvertFrom-Json
$query = @('--etl', $etl, '--sha256', $prior.source_sha256, '--activity', $activity,
    '--adapter', $adapter, $prior.adapter.package_sha256, '--min-steady-ms', '100', '--min-followup-ms', '75')
""" + block + """
if ($LASTEXITCODE -ne [int]($expected -ne 'measured') -or $detailReceipt.status -ne $expected) { throw 'Guide replay failed' }
[IO.File]::Move((Get-Item -LiteralPath $detailFile).FullName, $outputFile)
Write-Output ('guide-digest ' + $detailReceipt.report_sha256)
""", encoding="utf-8-sig")
    for shell in ("powershell.exe", "pwsh.exe"):
        program = shutil.which(shell)
        if not program:
            continue
        dest = root/(shell + "-guide.json")
        child = subprocess.run([program, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", script,
                                source, str(activity), adapter, study_file, dest, status], cwd=repo, capture_output=True, timeout=90)
        check(child.returncode == 0 and dest.exists(), shell + " diagnosis procedure failed")
        raw = dest.read_bytes()
        digest = hashlib.sha256(raw).hexdigest().encode("ascii")
        check(b"guide-digest " + digest in child.stdout.splitlines(), "operator receipt does not match the saved file")
        result = json.loads(raw)
        check(result["status"] == status and result["group_index"] == 0 and
              len(result["diagnosis"]["hypotheses"]) == (5 if status == "measured" else 0), "guide opened an unexpected diagnosis")
        print(shell, status, "operator example reproduced", flush=True)
