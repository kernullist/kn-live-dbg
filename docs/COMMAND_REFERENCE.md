# Command guide

This guide describes workflows and output contracts. `help <command>` and
`<command> help` provide the current grammar; `KnLiveDbg.exe --help all` is
available without elevation, a driver, or symbols. Tab completion uses the same
command definitions in the local and remote consoles.

## Restricted one-shot launches

On current `main`, put `--mode offline`, `--mode observe`, `--mode collect`
or `--mode lab` first. Each invocation runs one operation and exits before controller startup.
Use `--mode <mode> --help` for that mode's operation list. All four accept
`--capabilities` for the compiled inventory across all launch paths.

Offline mode also accepts [one kernel dump from standard input](#diagnose-a-kernel-dump-in-restricted-offline-mode).
For diagnosis the parent can also pass [saved event files by handle](#compare-inherited-events-with-a-kernel-dump).
The gate rejects named dump and event files.

The offline and observe modes can query one saved `kn.execution_trace.v1` file or a native
`kn.etl_profile.v1` through `v12` CPU profile page. Redirect a
readable regular file on a fixed local volume to standard input. For example,
in **cmd.exe**, using a saved trace named `saved trace.kntrace` in the working
directory, run

```bat
KnLiveDbg.exe --mode offline trace - /limit 2 < "saved trace.kntrace"
```

The result carries the SHA-256 of the exact bytes read. To continue, pass
`/cursor` with the returned token, the same limit and the same input file.
The 2 MiB input limit also applies here. A pipe, device, metadata-only handle,
conflicting writer, offline file or unqualified volume produces an unavailable
result. The parser accepts only trace data. It never resolves paths from the
record or opens a file named on the command line in these modes.

For a valid request, send the result to a local console, a local pipe or
the default stream of a resident file on a fixed local volume. Use a
different file from standard input. The reader checks open file identities
even if the names differ. If the destination fails these checks, help and
capability requests return 3 and trace queries return 2.

On current `main`, restricted launch denials and selector errors go to
standard output only on a local console or pipe. Trace syntax errors use
the same rule on standard error. With disk redirection the process
returns the original error code without writing that diagnostic. This
also covers unknown operations and arguments. A valid trace query whose
input is unavailable can still write its JSON report to a separate file.
Always redirect to a new destination. A shell can truncate an existing
file before KnLiveDbg starts.

To generate text from an approved local GGUF, use the standalone command
`KnLiveDbg.exe --offline ai infer <model.gguf> <model-sha256> <worker-sha256>`
and enter the question on standard input. For redirected disk output,
choose a new, empty local file with one name and the file position at zero.
[Local model setup, output and limits](AI_ASSISTED_WORKFLOWS.md#run-a-local-model)

For historical image or IRP counts, `--offline ai preview` takes the model,
both approved digests and a private disclosure directory. `--offline ai explain`
takes the same arguments followed by the reviewed SHA-256. The result includes
the original minimized facts alongside the model's advisory text. [Review and run a local explanation](AI_ASSISTED_WORKFLOWS.md#explain-a-reviewed-image-or-irp-package-locally)

Use `--offline ai investigate` and `--offline ai check-claims` to test specific
claims about the same counts. [Check claims against private package counts](#check-claims-against-private-package-counts)

`KnLiveDbg.exe --mode observe --capabilities --probe --allow-residency` reads
one known 32-byte range in its own process. The consent flag allows the read
to affect page residency. The report includes the process generation, the read
receipt and a `process_handle_timeline` for this invocation. A successful sample
records the open, the source's duplicate, and a close for each acquisition.
It marks native sources as outside
the launch policy. The command exits 1 if it cannot confirm the expected bytes.

A denied operation exits 5 with `blocked_by_policy`. Invalid selector syntax
exits 2. A misplaced or repeated selector fails before other launch options
can run. Controller sessions, evidence-store writes, MCP and remote connections
require a separate launch.

### Inspect inherited trace reads

For `--mode offline` and `--mode observe`, add `/input-reads` after
`trace -` or after the V8 digest. In **cmd.exe** use

```bat
KnLiveDbg.exe --mode offline trace - /input-reads /limit 2 < "saved trace.kntrace"
KnLiveDbg.exe --mode observe trace - /v8 %PROFILE_SHA256% /input-reads < "profile.log"
```

The private `input_reads` report covers only the file on standard input.
The limit is 2 MiB for JSON and 64 MiB for the V8 text log. These modes
accept no named code log. The same query and cursor work with the option
on or off. A complete file read can accompany an invalid cursor, malformed
input, a partial source or a V8 digest mismatch. Check the outer status
before using any samples.

Check `stage` and `status` first. Null file size means no measurement.
`requested_bytes` includes the last attempted block even if it failed.
`bytes_read` reports actual transfer, including a prefix before an error.
`reopen_ntstatus` is null when the reader never tried to reopen the handle.
A decimal string of zero means the reopen succeeded. Keep all results
private. The [reader contract](ARCHITECTURE.md#inherited-trace-reads)
describes error domains, output checks and cancellation limits.

### Collect approved event and semaphore samples

`--mode collect` allows one passive capture on current `main`. The parent
chooses the handles and authorizes the cost of the complete request. Use
the following arguments in order after `KnLiveDbg.exe`.

```text
--mode collect --wait-objects sample <samples> <spacing-ms> --allow-capture --max-observations <budget> <selectors>
```

* Choose 1–8 samples, 0–5000 ms between samples and 1–16 selectors.
  Each selector is `--inherited-event <handle>` or
  `--inherited-semaphore <handle>`. Supply distinct decimal child handle
  values. Use an explicit inheritance list and grant exactly query-state
  access (1). The child checks the type, rights and inheritance flag before
  sampling. It disallows standard handles, names and active waits.
* Set a budget of 1–128 observations. The command refuses the entire request
  if samples multiplied by selectors exceeds it. Two handles to one object
  each cost one observation per sample. Missing rows and failed snapshots
  count too. The limit covers selected observations. Windows snapshots the
  collector's own handle table, which can include other handles. Only
  selected rows enter the journal. Retained handles may delay object deletion.
* Use a local pipe for live JSONL records. For disk output use a new empty,
  writable file with one link and offset zero. The collector buffers the
  journal and rechecks the destination after cleanup. Keep it private.
  Exit 0 indicates a completed capture, 1 an incomplete capture or setup
  failure, 3 an output failure and 5 a policy refusal. Treat a missing or
  broken journal as incomplete even if the process has exited.

This Windows Python example creates its own unnamed event. Save it as
`sample_event.py` in a private working directory and run
`python sample_event.py <path-to-KnLiveDbg.exe>` once there.

```python
import ctypes as c
from ctypes import wintypes as w
import hashlib
import os
import subprocess
import sys

k = c.WinDLL("kernel32", use_last_error=True)
k.CreateEventExW.argtypes = [w.LPVOID, w.LPCWSTR, w.DWORD, w.DWORD]
k.CreateEventExW.restype = w.HANDLE
k.CloseHandle.argtypes = [w.HANDLE]
h = k.CreateEventExW(None, None, 2, 1)  # initially signaled, query state only
if not h:
    raise c.WinError(c.get_last_error())
try:
    os.set_handle_inheritable(h, True)
    start = subprocess.STARTUPINFO()
    start.lpAttributeList = {"handle_list": [h]}
    with open("event.jsonl", "xb") as out:
        result = subprocess.run([sys.argv[1], "--mode", "collect", "--wait-objects",
                                 "sample", "2", "100", "--allow-capture",
                                 "--max-observations", "2", "--inherited-event", str(h)],
                                stdin=subprocess.DEVNULL, stdout=out, startupinfo=start,
                                close_fds=True, timeout=15)
finally:
    k.CloseHandle(h)
result.check_returncode()
with open("event.jsonl", "rb") as journal:
    print(hashlib.sha256(journal.read()).hexdigest())
```

Run `python <repo>/tools/replay-wait-objects.py event.jsonl --sha256 <printed-digest> --slot 0`
to check the saved slot. The `collection` field reports the approved budget,
recorded attempts and duplicate close results. If a line is missing, only
the contiguous prefix contributes to those counts and `totals_confirmed`
stays false. [Check a claim about the recorded state](#verify-event-and-semaphore-claims)
or [review the validation limits](VALIDATION.md#restricted-event-and-semaphore-collection).

### Approve one lab wait

Use `--mode lab` only with a trusted local launcher and disposable objects
you control. The launcher must explicitly allow both observation and
possible consumption. It then reviews a specific offer over two dedicated
local pipes. An approved wait can reset an auto-reset event or decrement
a semaphore. A manual-reset event remains signaled on success.

```text
--mode lab --wait-objects any|all <timeout-ms> --allow-capture --allow-consume --max-satisfied <limit> <selectors>
```

1. Choose 1–16 distinct, unnamed objects. Pass each decimal child handle
   as `--inherited-event <handle>` or `--inherited-semaphore <handle>`.
   Grant exactly query state and synchronization (`0x100001`). Use an
   explicit inheritance list. Set a timeout of 0–30000 ms and a limit
   of 1–16 satisfied slots. A successful `any` selects one slot. For
   `all`, the limit must cover every slot, including manual-reset events.
2. Supply a fresh read-only pipe on standard input and a separate write-only
   pipe on standard output. Read and preserve the JSONL bytes as they arrive.
   Check the plan, admissions, first snapshot and ordered `possible_effects`
   in `wait_offer`. The state may change while the launcher reviews it.
3. To approve, send the ASCII word `approve`, one space, the offer's
   32-character `challenge` and a single LF in one write. Alternatively,
   send `decline` and LF. Flush within 5000 ms. The child inspects the
   pending bytes in place. Discard the pipe after this request.
4. Keep reading through EOF. An approved `wait_decision` and a delivered
   `wait_intent` precede the single native wait. Only `wait_return`
   establishes the recorded native outcome. Exit 0 includes a recorded
   timeout. A declined, expired or skipped wait or incomplete data returns
   1. Channel failures can return 3 and policy refusals return 5.
   **Never repeat a wait to recover a missing result.** The object may
   already have changed. Keep the original bytes for replay.

This Windows Python example authorizes consumption of one permit from a
new semaphore it creates. Save it as `lab_wait.py` in a private directory.
Run `python lab_wait.py <path-to-KnLiveDbg.exe> --consume-one` with a
trusted development build. The parent saves `lab.jsonl` and prints its
SHA-256. A fresh output path is required.

```python
import ctypes as c
from ctypes import wintypes as w
import hashlib
import json
import os
import subprocess
import sys

if len(sys.argv) != 3 or sys.argv[2] != "--consume-one":
    raise SystemExit("Provide the trusted executable path and --consume-one.")
k = c.WinDLL("kernel32", use_last_error=True)
k.CreateSemaphoreExW.argtypes = [w.LPVOID, w.LONG, w.LONG, w.LPCWSTR, w.DWORD, w.DWORD]
k.CreateSemaphoreExW.restype = w.HANDLE
k.CloseHandle.argtypes = [w.HANDLE]
h = k.CreateSemaphoreExW(None, 1, 2, None, 0, 0x100001)
if not h:
    raise c.WinError(c.get_last_error())
try:
    os.set_handle_inheritable(h, True)
    startup = subprocess.STARTUPINFO()
    startup.lpAttributeList = {"handle_list": [h]}
    cmd = [sys.argv[1], "--mode", "lab", "--wait-objects", "any", "0",
           "--allow-capture", "--allow-consume", "--max-satisfied", "1",
           "--inherited-semaphore", str(h)]
    digest = hashlib.sha256()
    with open("lab.jsonl", "xb") as log, subprocess.Popen(
            cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            startupinfo=startup, close_fds=True) as child:
        rows = []
        for line in child.stdout:
            log.write(line)
            log.flush()
            digest.update(line)
            row = json.loads(line)
            rows.append(row)
            if row["kind"] == "wait_offer":
                plan, bindings, before, offer = rows
                ok = (plan["pid"] == child.pid and plan["mode"] == "any"
                      and plan["timeout_ms"] == 0 and plan["lab"]["max_satisfied"] == 1
                      and plan["selectors"] == [dict(type="semaphore", source="inherited", name_utf16le=None)]
                      and bindings["admissions"] == [dict(status="opened", win32=0)]
                      and before["objects"][0]["state"] == dict(current_count=1, maximum_count=2)
                      and offer["possible_effects"] == ["semaphore_decrement"])
                reply = "approve " + offer["challenge"] if ok else "decline"
                child.stdin.write((reply + "\n").encode("ascii"))
                child.stdin.flush()
        code = child.wait()
    print(digest.hexdigest())
    raise SystemExit(code)
finally:
    k.CloseHandle(h)
```

Run `python <repo>/tools/replay-wait-objects.py lab.jsonl --sha256 <printed-digest> --slot 0 --investigate`.
The example should show approval, selection and consumption, and a final
count of zero in the slot observations. [Lab validation limits](VALIDATION.md#confirmed-lab-waits)

### Recover a local lab wait operation

Use `tools/wait-lab-operation.py` on Windows to keep the request and
result across launcher restarts. The launcher creates fresh unnamed
objects and hands a single child only the handles needed for its wait.
**Approval includes the parent's zero-timeout checks.** These can reset
a remaining signal or consume every remaining permit after the child exits.
Use this workflow only for disposable lab objects.

From the repository root in PowerShell, set `$exe` to the trusted
development executable's full path and `$pin` to its independently
verified lowercase SHA-256. Keep the directory, ID, digests and all
output private. Use a console or pipes for both stdout and stderr.
Initialize a new directory on a fixed local volume once.

```powershell
$tool = '.\tools\wait-lab-operation.py'
$store = Join-Path $env:LOCALAPPDATA ("KnWait-" + [guid]::NewGuid().ToString('N'))
python -I -B $tool init --store $store
if ($LASTEXITCODE -ne 0) { throw 'Store unavailable' }
$plan = python -I -B $tool prepare --store $store --exe $exe --sha256 $pin `
    --mode any --timeout-ms 0 --object auto:1 --object sem:2:3 | ConvertFrom-Json
if ($LASTEXITCODE -ne 0) { throw 'Request unavailable' }
$id = $plan.scope.operation
$store
$plan | ConvertTo-Json -Depth 8
```

Save `$store`, `$id` and `$plan.request_sha256` separately before
approval. Review `scope`, `request` and `expected`. Choose `any` or
`all`, 0–30000 milliseconds and 1–16 ordered `--object` arguments.
Use `auto:0`, `auto:1`, `manual:0` or `manual:1` for clear or signaled
events. For `sem:count:maximum`, count runs from zero through maximum,
and maximum runs from 1 through 16. Here slot 0 should win, leaving
the semaphore at two until the parent checks it.

Only after approving this exact request, run the following command once.

```powershell
python -I -B $tool run --store $store --operation $id --exe $exe --approve $plan.request_sha256
```

After a disconnect, restore `$tool`, `$store` and `$id` in a new shell
under the same Windows account. Use `status` even when `run` returned
no output. Save the latest `head_sha256` independently and supply it
to `status --head` to require that exact checkpoint on later reads.
If the native offer was recorded, `investigate` replays the available
original bytes for one zero-based slot.

```powershell
$status = python -I -B $tool status --store $store --operation $id | ConvertFrom-Json
if ($LASTEXITCODE -gt 1) { throw 'Operation unavailable' }
$status | ConvertTo-Json -Depth 8
if ($status.journal_sha256) {
    python -I -B $tool investigate --store $store --operation $id --head $status.head_sha256 --slot 0
}
```

| State | What the record establishes |
| --- | --- |
| `prepared` | The request exists. No admission is visible. |
| `unknown_outcome` | Admission exists. The child may have changed an object. Never retry to recover a result. |
| `wait_skipped` | The native journal records a skip. Check approval delivery and the original decision. |
| `effect_unverified` | A wait return exists. The evidence needed to verify its effect is incomplete. |
| `verification_failed` | The completed wait, expected effect, parent probes or cleanup disagree. |
| `verified` | The observed selection or timeout, states and cleanup agree. |

Exit 0 means initialization or preparation succeeded, the operation
verified, or the requested native replay was complete. Exit 1 includes a
prepared status, other unverified states and partial replay. Exit 2
covers invalid input, duplicate execution and unavailable evidence.
Exit 3 indicates an unsuitable output destination or failed result
delivery. A busy or torn checkpoint can prevent lookup. Retry only the
read. [Storage and recovery limits](VALIDATION.md#local-lab-wait-recovery)

### Signal one object during a lab wait

On development main, start with the private directory, trusted `$exe`,
`$pin` and `$tool` from [local lab recovery](#recover-a-local-lab-wait-operation).
The following request allows one parent thread to release one permit on
slot 1. Slot 0 stays clear. The same approval covers thread observation
and the destructive probes after child exit.

```powershell
$plan = python -I -B $tool prepare --store $store --exe $exe --sha256 $pin `
    --mode any --timeout-ms 4000 --object auto:0 --object sem:0:3 --signal-slot 1 | ConvertFrom-Json
if ($LASTEXITCODE -ne 0) { throw 'Request unavailable' }
$id = $plan.scope.operation
$plan | ConvertTo-Json -Depth 12
```

Use one zero-based `--signal-slot` on `prepare` and a timeout of
1–30000 ms. The target must start clear or at count zero. For `any`,
all other slots must start unavailable. For `all`, all others must
start ready. An event gets one `SetEvent` and a semaphore gets one
`ReleaseSemaphore` with count 1. Review the slot, action, sample budget
and expected selection. Save the ID and request digest separately.
After approving this exact plan, run once.

```powershell
$run = python -I -B $tool run --store $store --operation $id --exe $exe `
    --approve $plan.request_sha256 | ConvertFrom-Json
if ($LASTEXITCODE -gt 1) { throw 'Check status before taking further action' }
$status = python -I -B $tool status --store $store --operation $id | ConvertFrom-Json
if ($LASTEXITCODE -gt 1) { throw 'Status unavailable' }
$status.parent_signal | ConvertTo-Json -Depth 12
if ($status.journal_sha256) {
    python -I -B $tool investigate --store $store --operation $id --head $status.head_sha256 --slot 1
}
```

Pin the latest head separately for later replay. For this request,
expect slot 1 selected, a previous semaphore count of zero, and a final
timeout probe for each object. The [timing checks](ARCHITECTURE.md#observing-a-parent-signal-during-a-wait)
require a live x64 thread observation. A missing sample, short timeout
or failed call can leave the wait unverified. `status` and `investigate`
return 1 for an unverified result even with a complete child journal.
Read the recorded outcome without repeating the operation. Omitting
`--signal-slot` retains the original v1 request and response formats.

## Check claims against private package counts

Choose a private package created with `--offline !kmon redact-image` or
`redact-irp`. The commands reopen the private store and verify its access
policy, physical identity, manifest and facts. They need neither a model
nor the original capture. Use a fresh local file outside the package for
redirected output. Keep both input and output private.

The following PowerShell example submits the first decisive verdict with
all its evidence IDs. The initial report lists every hypothesis, including
the missing evidence for inconclusive ones.

```powershell
$package = Read-Host 'Private disclosure package directory'
$json = & .\KnLiveDbg.exe --offline ai investigate $package
if ($LASTEXITCODE -ne 0) { throw 'Package investigation failed' }
$report = $json | ConvertFrom-Json
$report.hypotheses | Format-Table claim,verdict,missing_evidence
if ($null -ne $report.plan.next_observation) {
    $report.plan.next_observation | Format-List kind,requirement,affected_claims
}
$row = $report.hypotheses | Where-Object { $_.verdict -in @('supported', 'refuted') } | Select-Object -First 1
if ($null -ne $row) {
    $proposal = [ordered]@{
        schema = 'kn.disclosure_claim_proposal.v1'
        policy = $report.policy
        manifest_sha256 = $report.manifest_sha256
        facts_sha256 = $report.facts_sha256
        claims = @(@{ claim = $row.claim; verdict = $row.verdict; evidence_ids = @($row.evidence_ids) })
    }
    $proposal | ConvertTo-Json -Compress -Depth 6 | & .\KnLiveDbg.exe --offline ai check-claims $package
}
```

Supply 1–8,192 bytes of UTF-8 JSON on standard input. Include one or more
distinct claims from the selected package. Each verdict must be `supported`
or `refuted` and cite the exact set of distinct evidence IDs in any order.
Each ID resolves to a JSON pointer within `facts`. A change to either file
invalidates the previous IDs. The proposed fields cannot select an input
path, provider or action.

The `plan` in each report states the selected claims, unresolved claims
and stop reason. An investigation selects every claim. A proposal selects
only the claims you submitted. A non-null `plan.next_observation` identifies
one missing prerequisite, the claims it affects and the IDs of the fields
behind the suggestion. No additional observation is authorized or performed.
For example, `excluded_range_scope` means that the original comparison
excluded part of the recorded extent. Review that scope before drawing a
whole-extent conclusion. [How the next observation is selected](ARCHITECTURE.md#choosing-an-observation-for-an-inconclusive-claim)

Exit 0 means the investigation completed or every submitted claim verified.
The report's `all_verified` field is null when there was no proposal.
Exit 1 with a report identifies rejected rows in `checks`. Exit 1 without a
report indicates a package or output guard failure. Exit 2 indicates invalid
syntax, a malformed proposal or mismatched hashes. Exit 3 indicates a failed
output write. [Verdict rules](ARCHITECTURE.md#historical-package-claim-policy)

### Review a package in the local console

The interactive console accepts a file for the proposal. Use the same
UTF-8 JSON and size limit as the one-shot command. Quote paths with spaces.

```text
ai investigate "C:\evidence\private counts"
ai check-claims "C:\evidence\private counts" "C:\evidence\proposal.json"
```

Read `all_verified` and `checks` in the JSON report. A missing argument,
invalid proposal or unavailable file produces no report. Neither action
can run from an AI plan or remote session. Both require a direct local
operator and bypass command history, progress display and AI transcripts.
The surrounding interactive session retains its normal driver and provider
settings. Use the separate `--offline` launch to work without that session.

### Check a local model proposal

On current `main`, choose an exact claim name from the `hypotheses`
array returned by `ai investigate`. These commands work in the local
operator console and with the `KnLiveDbg.exe --offline` prefix. Quote
paths containing spaces. Supply the approved SHA-256 values for the
local GGUF and the adjacent `KnOfflineModel.exe` with claim support.

```text
ai propose preview <model.gguf> <model-sha256> <worker-sha256> <private-package> <claim>
ai propose run <model.gguf> <model-sha256> <worker-sha256> <private-package> <claim> <review-sha256>
```

For example, select `difference_in_compared_bytes` for an image package
or `requests_retained` for an IRP package. Preview displays the exact
question and facts under `request.prompt`. Review them alongside the two
proposals and their citations in `request.choices`. No worker runs during
preview. Keep the approved `review_sha256` separately and pass it to
`run` with the same inputs. This approval covers one local model choice
per invocation. Changing the claim, worker, model or package requires a
new review.

| Offline exit | Output |
|---|---|
| 0 | Preview, or a verified proposal with `model_claims_verified=true` |
| 1 | A `not_verified` or `abstained` assessment, or an operational failure with no assessment |
| 2 | Incorrect syntax, invalid digest format or unknown claim for this package |
| 3 | Output write failed |

For a proposed answer, `proposal` contains exactly the object accepted by
the [independent checker](#check-claims-against-private-package-counts).
Save that object as compact UTF-8 without a BOM and pass it to
`ai check-claims`. Compare the selected claim, verdict and evidence IDs.
Exact compact bytes also reproduce `investigation.proposal_sha256`.
For an abstention, both `proposal` and `investigation` are null. No
result approves a follow-up or an external transfer. Keep the output in
a private location outside the package.
[Model and checker contract](ARCHITECTURE.md#checking-a-local-model-choice)

### Replay a missing IRP report

Use this development command when `plan.next_observation.kind` is
`capture_time_claim_report`. Select a private package prepared by
`--offline !kmon redact-irp` from a raw v2 capture. Supply a separate
`kn.irp_claim_publication.v1` file containing that exact capture and the
original report. The publication can be up to 16 MiB. Supply the retained
reference image (up to 64 MiB) or the word `none` if the capture recorded
zero reference bytes. The command never searches adjacent files.

Use these forms in the local console or prepend `KnLiveDbg.exe --offline`
for a separate process. Append `/proposal <file>` to each command to
restrict the selection to the claims in the same saved proposal. Named
inputs must be resident on a fixed local volume. Each proposal or receipt
must contain 1–8,192 bytes of UTF-8.

```text
ai follow-irp preview <package> <publication.knirp> <reference.knblob|none> [/proposal <file>]
ai follow-irp run <package> <publication.knirp> <reference.knblob|none> <review-sha256> [/proposal <file>]
ai follow-irp verify <package> <publication.knirp> <reference.knblob|none> <review-sha256> <receipt.json> [/proposal <file>]
ai follow-irp resolve <package> <publication.knirp> <reference.knblob|none> <review-sha256> <receipt.json> [/proposal <file>] [/check-claims <file>]
```

Inspect the request and compare the hashes with your retained records.
Preview hashes the files without parsing the publication. Keep the approved
`review_sha256` independently of the receipt. Use a new absolute file path
in a private local directory outside the package for the receipt.

```powershell
$package = Read-Host 'Private package directory'
$publication = Read-Host 'Original IRP publication'
$reference = Read-Host 'Retained reference file or none'
$preview = & .\KnLiveDbg.exe --offline ai follow-irp preview $package $publication $reference
if ($LASTEXITCODE -ne 0) { throw 'IRP review unavailable' }
$preview
$approved = Read-Host 'After checking the request, enter the approved review SHA-256'
if ($approved -ne ($preview | ConvertFrom-Json).review_sha256) { throw 'Review declined' }
$receiptPath = Read-Host 'New absolute receipt path'
$receipt = & .\KnLiveDbg.exe --offline ai follow-irp run $package $publication $reference $approved
if ($LASTEXITCODE -ne 0) { throw 'Original report could not be reproduced' }
$bytes = [Text.Encoding]::UTF8.GetBytes(($receipt -join ''))
$stream = [IO.File]::Open($receiptPath, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
try { $stream.Write($bytes, 0, $bytes.Length) } finally { $stream.Dispose() }
& .\KnLiveDbg.exe --offline ai follow-irp verify $package $publication $reference $approved $receiptPath
if ($LASTEXITCODE -ne 0) { throw 'Receipt verification failed' }
($receipt | ConvertFrom-Json).updates | Format-Table claim,previous_verdict,verdict
```

Verification replays the approved inputs and compares the entire receipt.
Preserve the original UTF-8 bytes without a BOM or reformatting. One final
LF or CRLF is optional. A digest can be reused for identical inputs. Each
invocation permits at most one replay and grants no transfer authority.
The interactive command requires a direct local operator and bypasses
history and AI transcripts. Keep all output private.

The offline command returns 0 for success and 1 for a denied operation,
ineligible claim selection, rejected proposal, changed approval, failed
replay or receipt mismatch. Exit 2 covers syntax, malformed approval
digests and unreadable proposal or receipt files. Exit 3 indicates a failed
output write. [Receipt and evidence rules](ARCHITECTURE.md#replaying-a-selected-irp-report)
and [resolution results and exit codes](#resolve-claims-after-a-follow-up)

### Check restored image sweep entries

On current `main`, use this command when the investigation selects
`unobserved_range_coverage` for `qualified_match_across_recorded_extent`.
Supply the private image package, the exact sweep file used to prepare it
and a retained full manifest of the same completed traversal. Both files
must be plain sweep manifests or both must carry their original claim
reports. A different sweep, a new capture or an interrupted traversal
cannot fill this gap.

Use these forms directly in the local console or prepend
`KnLiveDbg.exe --offline`. Quote paths containing spaces. If a proposal
selected the claim, pass the same file to each invocation.

```text
ai follow-image preview <package> <original.knsweep> <restored.knsweep> <artifact-root> [/proposal <file>]
ai follow-image run <package> <original.knsweep> <restored.knsweep> <artifact-root> <review-sha256> [/proposal <file>]
ai follow-image verify <package> <original.knsweep> <restored.knsweep> <artifact-root> <review-sha256> <receipt.json> [/proposal <file>]
ai follow-image resolve <package> <original.knsweep> <restored.knsweep> <artifact-root> <review-sha256> <receipt.json> [/proposal <file>] [/check-claims <file>]
```

Choose the directory containing `image-reads` and `image-references` as
`<artifact-root>`. It must hold both a `.knslice` and a `.knreads` for
each retained read set and the common `.knblob` reference. Use resident
files on a fixed local volume. The operation accepts up to 32 slices,
2 MiB per manifest or slice file, 32 MiB total for the slice and read
files, and 64 MiB for the reference. Proposals and receipts are limited
to 1–8,192 UTF-8 bytes each.

1. Inspect the preview. Compare the two file hashes, the selected claim,
   the number of restored entries and the [input digest](ARCHITECTURE.md#replaying-restored-image-sweep-entries)
   with the records you kept. Keep the approved `review_sha256` separately.
2. Supply that digest to `run`. Save the private JSON receipt as UTF-8 in
   a new file outside the package. Retain its exact bytes. One final LF
   or CRLF is optional.
3. Pass the approved digest and the receipt file to `verify`. A successful
   check reproduces the receipt. Read `result.updates[0].verdict` in the
   receipt for the claim, which can still be `inconclusive`.

Each approved invocation permits at most two original-policy sweep
replays. No command starts live collection or grants transfer authority.
The local operator restriction and offline exit codes are the same as for
[IRP report replay](#replay-a-missing-irp-report).

### Resolve claims after a follow-up

On current `main`, use `resolve` with the same arguments as `verify` to
reproduce a receipt and see how the result affects each selected claim.
Keep passing the exact original `/proposal` file if you used it at preview.
For example, after the [IRP walkthrough](#replay-a-missing-irp-report)
you can inspect the newly established facts in PowerShell.

```powershell
$result = & .\KnLiveDbg.exe --offline ai follow-irp resolve $package $publication $reference $approved $receiptPath
if ($LASTEXITCODE -ne 0) { throw 'Could not reproduce the approved receipt' }
$report = $result | ConvertFrom-Json
$report.updates | Format-Table claim,previous_verdict,verdict,missing_evidence
$report.evidence | Format-Table pointer,id
```

In `kn.followup_resolution.v1`, `receipt_verified` covers the replay.
Read `updates[].verdict` for the current decision. When an original
proposal exists, `original_check.agrees_with_update` compares its verdict
with that decision. A null comparison means the claim remains open.
The original check still reads `verdict_not_established`. Without an
original proposal, `original_check` is null.

To check a new proposal, append `/check-claims <file>` to `resolve` after
any `/proposal <file>`. Supply a separate resident local UTF-8 file of
1–8,192 bytes. Its JSON object accepts exactly these fields.

| Field | Required value |
|---|---|
| `schema` | `kn.followup_claim_proposal.v1` |
| `policy` | `kn.disclosure_claim_policy.v1` |
| `review_sha256`, `receipt_sha256` | Both lowercase digests from the reproduced result |
| `claims` | One or more distinct claims from `updates`, each with only `claim`, `verdict` and `evidence_ids` |

Use `supported` or `refuted` and cite each required ID from that update
exactly once. The checker accepts any order. A subset of the updated
claims is allowed. The response lists one check per submitted row.
Without a new proposal, `checks` is empty and `all_revisions_verified`
is null. Keep both records private and outside the package.

| Offline exit | Meaning for `resolve` |
|---|---|
| 0 | Report produced without a new proposal, or all submitted revisions verified |
| 1 | Report with at least one unverified revision, or no report on an operational failure, changed approval or receipt mismatch |
| 2 | Invalid syntax, digest format, unreadable text input, or malformed or mismatched revision. No report |
| 3 | Output write failed |

[How the checker separates the two decisions](ARCHITECTURE.md#resolving-follow-up-claims)

## Capability reports and evidence commands

`KnLiveDbg.exe --capabilities` prints selected compiled source contracts without
opening a target. Add `--probe` to read a known 32-byte range in the command's own
process and query an existing default native device's ABI/session. It never
starts or loads the driver. The JSON reports source open, sample read, layout,
semantic and environment validation separately: the owned read is available only
for that control range, and native connection success remains partial. Unsupported
backends stay unsupported and untested environments remain unvalidated. Exit 0
means the report was produced, including denied/unavailable probe states; invalid
arguments exit 1 before any probe, and output failures exit 2. Redirected JSON is
UTF-8, including localized status text. Native calls have no hard timeout.
Runtime probe JSON contains private process/address metadata and is not a public
support certificate. The compiled report's `probe_contracts` lists each
standalone invocation and what it checks. Match an operation's `probe_contract`
to a catalog ID to find its scope. A null value means the executable declares
no standalone probe for that operation. Look up the same domain, operation
and backend in the [address table](SUPPORT_MATRIX.md#address-and-backend-contracts)
and the [requirements and limits table](SUPPORT_MATRIX.md#requirements-and-limits).
Inspect each [selected path](SUPPORT_MATRIX.md#selected-address-paths) for
its reader, decoder, width basis and direct probe. `virtual_bits` lists the
declared shapes. A runtime receipt records the actual selection. A null
`decoded_field_bytes` means raw bytes and a null `direct_probe` means no
sample probe is declared for the path. The
[compiled check](MANUAL_TEST_CHECKLIST.md#compiled-matrix) reads the
tables without running the probe commands.

### Check local trace CPU features

On current `main`, inspect the CPU features visible to the running Windows
instance before planning a hardware trace. Run the standalone command from
a native x64 session. The first example shows one row per feature. The second
requires Intel PT memory output on every active logical processor.

```powershell
$exe = (Get-Item -LiteralPath .\x64\Release\KnLiveDbg.exe).FullName
$report = & $exe --capabilities --probe-trace-cpu | ConvertFrom-Json
$report.capabilities | Where-Object backend -eq cpuid |
    Select-Object operation, availability, cpuid_evidence

$pt = & $exe --capabilities --probe-trace-cpu --require-all intel_pt_memory | ConvertFrom-Json
$code = $LASTEXITCODE
$pt.probe.trace_processors | Select-Object group, number, status, trace_cpuid
```

Use one of these names with `--require-all`.

| Feature | What the CPU must report |
| --- | --- |
| `intel_pt_memory` | Intel PT with ToPA or single-range output |
| `amd_ibs_fetch` | Valid AMD IBS fetch sampling support |
| `amd_ibs_op` | Valid AMD IBS operation sampling support |

Without a requirement, exit 0 means the inventory classified all three
features, even when none is advertised. With a requirement, only
`advertised_all` for that feature passes. A missing flag, support on a
subset of CPUs, an unknown required flag or incomplete coverage returns 1
with a report. Invalid arguments return 1 without a report. Output failure
returns 2. Use `cpuid_evidence` to distinguish absence from unknown results.

Each worker briefly pins itself to the CPUs allowed in its group.
`outside_affinity` counts an excluded CPU as unknown and makes the report
incomplete. No trace starts and no driver opens. A passing check leaves
`trace_activation` at `not_probed`.
Check the actual collector, permissions, virtualization policy, loss and
code versions separately. A local result cannot qualify the CPU in a saved
trace. Keep the inventory and its processor masks private.
[Measurement details](ARCHITECTURE.md#local-trace-cpu-inventory) and
[validation limits](VALIDATION.md#local-trace-cpu-checks)

### Check a saved kernel stop and first stack frame

On development main, `--capabilities --probe-crash` checks whether
DbgEng can compare one local AMD64 kernel dump with its header. Use
the complete file's SHA-256. This example computes it from the local
copy. Compare it against any independently supplied pin before use.

```powershell
$dump = Get-Item -LiteralPath '.\saved-kernel.dmp'
$pin = (Get-FileHash -LiteralPath $dump.FullName -Algorithm SHA256).Hash
$json = & KnLiveDbg.exe --capabilities --probe-crash $dump.FullName --sha256 $pin
$code = $LASTEXITCODE
if ($code -eq 2) { throw 'Check the arguments and output destination.' }
$report = $json | ConvertFrom-Json
$row = $report.capabilities | Where-Object operation -eq 'crash_diagnosis'
$row | Select-Object availability, availability_scope, crash_probe_status
$row.probe_stages
$report.probe.crash_sample
```

Look for `compared` and exit 0. The [scope](SUPPORT_MATRIX.md#standalone-probe-contracts)
covers the saved stop code, four parameters and the first frame's
instruction and stack pointers. It leaves the unwind, host crash and
cause unverified. Register queries can be unavailable even when the
first frame matches. Inspect `debugger_calls` in `probe` for individual
call results. Use [crash diagnosis](#diagnose-a-saved-kernel-dump) for the underlying values.

Exit 1 covers a partial comparison or unavailable input. A matching
tuple with `unqualified_dump_attributes` is partial. A wrong pin leaves
the debugger unopened. Exit 2 covers usage and output errors. Redirect
output to a separate file and keep it private. Restricted launch modes
reject the named dump. [Probe stages](ARCHITECTURE.md#saved-crash-capability-probe)

### Probe saved trace and dump files

To check what a saved Windows ETL contains, supply the file and its SHA-256 to
the standalone probe. In this example, `case.etl.sha256` contains the 64 hex
digits supplied with the capture. The probe reads the ETL before controller startup.

```powershell
$etl = (Get-Item -LiteralPath .\case.etl).FullName
$pin = (Get-Content -LiteralPath .\case.etl.sha256 -Raw).Trim()
$report = & .\x64\Release\KnLiveDbg.exe --capabilities --probe-etl $etl --sha256 $pin | ConvertFrom-Json
$report.capabilities | Where-Object backend -eq etl | Select-Object operation, availability, record_evidence
```

The probe checks CPU samples, context switches, disk I/O and hard page faults. In a
`saved_etl_probe` report, `record_evidence` gives the decoded and unsupported
counts and the first decoded event's one-based position among all records. Its
payload length and SHA-256 identify the original bytes at that position.
`available` applies to a record family in the supplied file. A family with
unsupported layouts, missing records or a capture coverage gap reports `partial`.
`no_matching_records_observed` means the reader reached the end without seeing
that family. A failed pin or scan gives `unavailable` and null record evidence.
The file hash identifies the bytes. Producer authenticity and the target
environment still require independent evidence.

The ETL probe exits 0 for a stable scan with matching buffer totals and no
reported loss, including a file with zero records in all four families. Exit 1 covers a
coverage gap or an unusable source. Exit 2 covers syntax and output errors,
including a redirected output whose identity cannot be separated from the input.
Restricted launches reject this named-file operation. A rejection with a named
ETL returns its exit code silently when standard output points to disk, since
checking a possible file alias would require opening a named input.

Add `--platform` to inspect the OS, CPU and boot configuration recorded in
the file. The report and replay procedure are documented under
[saved ETL platform evidence](#read-platform-evidence-from-a-saved-etl).

For a saved AMD64 full dump, `--probe-dump` takes the SHA-256 of the first
8,192 bytes. Use the header digest recorded with the capture when available.
The following PowerShell example computes the digest locally for a repeatable
read and checks the 16-byte module list head declared by the header.

```powershell
$dump = (Get-Item -LiteralPath .\case.dmp).FullName
$pin = python -c "import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],'rb').read(8192)).hexdigest())" $dump
$report = & .\x64\Release\KnLiveDbg.exe --capabilities --probe-dump $dump --header-sha256 $pin | ConvertFrom-Json
$report.capabilities | Where-Object { $_.operation -eq 'read_virtual' -and $_.backend -eq 'dump' } |
    Select-Object availability, probe_stages, range_evidence
```

Add `--range <hex-va> <decimal-length>` to read 1 through 4,096 bytes at an
explicit virtual address. The optional trailing `--expect-sha256 <digest>`
compares the complete sample with known bytes. Hex input accepts either case.
The header pin covers the header alone. The sample hash and each span hash
identify bytes read from the selected range. The default list control also
checks reciprocal links using the selected paging depth. An explicit address
has no object semantics, even when its digest matches.

Exit 0 qualifies the selected range. Exit 1 includes a header mismatch,
unusable source, sparse range, incomplete list control or sample digest
mismatch. Exit 2 indicates invalid arguments or an output failure. A range
with holes retains the offset, length and original state for each span.
`range_evidence` is null when the source or default range could not be
qualified for a read. Named dumps use the same restricted-launch and
output-alias protections as named ETLs. These checks apply to writes by the
running command. A shell can truncate its destination before launch. Saved
dump reports are private.

### Check the existing native connection

`KnLiveDbg.exe --capabilities --probe` reads its own 32-byte control,
then attempts the default device once. It does not load a driver.
`--mode observe --capabilities --probe --allow-residency` limits the test
to the control range. In this mode `probe.native_connection` is null and
the launch policy blocks implemented native rows.

For an attempted connection, inspect the [private call results](ARCHITECTURE.md#native-connection-evidence)
in `probe.native_connection`. `open_win32_status` distinguishes, for example,
an absent default name (2) from a busy controller (170). Either leaves
`version_query` and `session_query` null. An attempted query has a delivery
flag, Win32 code, byte count and a nullable reply. A complete but invalid
reply stays visible alongside `rejection`. Failed version qualification
prevents the session query. A null rejection means the connection passed
both checks. Native availability reaches at most `partial`. Check close
results separately. Keep the report and its nested replies private.

`process_handles_acquired` and `process_handles_closed` count successful
Windows calls during the self-probe. A failed close retains its acquisition
ID and Win32 error in the timeline. `probe_handles_closed` requires equal
counts and a successful close for any native device the probe opened.
`native_close_succeeded` and `native_close_win32_status` are null when the
probe had no native device to close. [Process handle evidence](TIMELINE_COMMAND_USAGE.md#inspect-process-handle-ownership)

The probe's `process_read_set` contains the same read as `process_read`, with
operation/receipt IDs, source/range provenance and shared budget denominators.
`recording_complete` means every attempted read has a completed receipt, including
failed reads; it does not mean the target was fully read or validated. It is
private `kn.read_set.v1` evidence, and its caller-declared target labels are not
an authenticated target identity. `native_read_observation_contract` and
`native_translation_observation_contract` are null until ABI qualification.
After qualification they report the advertised optional read and
[translation](ARCHITECTURE.md#native-translation-read-status) features.
The probe makes no native sample claim. Other direct collectors still
need separate integration.

Saved KMON evidence can also be investigated without elevation, driver loading,
or symbols: `KnLiveDbg.exe --offline !kmon evidence <directory> /json`,
`--offline !kmon replay <file.kncase> /json`, or `--offline !kmon why <file.kncase>`.
Use `--offline !kmon inventory <directory> <new-snapshot-directory> /json` to
publish a private inventory, then add `/inventory <snapshot-directory>` to
`evidence`. Its result and inventory cursors have different scopes; follow the
[offline investigation workflow](KMON_ANALYST_SURFACES.md#영구-증거와-오프라인-조사).
See [offline evidence and interpretation limits](KMON_ANALYST_SURFACES.md).

To build an inventory across processes, include `/resume` on the first
direct offline call and repeat it with the same source and output. For example,
`KnLiveDbg.exe --offline !kmon inventory cases index-001 /resume /chunks 4 /json`
commits up to four new 128-entry chunks per call. Both `checkpointed` and `ok`
return exit 0. Wait for `ok` and a nonempty `snapshot_digest` before using
`/inventory index-001`. Keep the source stopped throughout. A different
membership or file generation needs a fresh output directory.

Add `/verify-entries N` to spread the final read of originals across calls.
For example, repeat `KnLiveDbg.exe --offline !kmon inventory cases index-001 /resume /chunks 4 /verify-entries 64 /json`.
Each call verifies at most 64 additional members once construction is complete.
`verified_entries` counts the entire checked prefix, `reused_verified_entries`
counts rows accepted from the preceding signed record, and `read_bytes`
counts source payload bytes read in this call. Use the same executable and
Windows profile. The first signed record creates a non-exportable signing key
in that user's Windows software key store. Keep the output directory private.
A damaged signature, a different executable, or a key from another profile
returns `invalid_verification_checkpoint`. Use a fresh bounded output or omit
`/verify-entries` to recheck all originals in one call.
After `deadline_exhausted`, the next bounded call can use the last completed
verification record. The full catalog and construction-chain checks still
have to fit within an invocation.

To reconcile publications across all query windows, run
`KnLiveDbg.exe --offline !kmon evidence cases /inventory index-001 /closure /json`.
Supply the source and index on local fixed drives. A reparse point in either
directory path returns `invalid_path`.
The command rereads the valid members of the completed v1 snapshot and reports
unique bundles, duplicate files, conflicting ledgers and missing publications.
Each unambiguous collection ledger is also checked against the canonical UTF-8
byte count of its unique bundles. The ledger's failed and dropped counts
remain visible even when all reported writes can be accounted for.

The default budget is 8 GiB of original payloads with a 120,000 ms cooperative
deadline. Use `/max-bytes N` and `/deadline-ms N` to set positive decimal
limits for one call. Budget exhaustion or an invalid index returns a null
`assessment`. A terminated CLI process can leave no report. Rerun the command
from the beginning. A completed
scan with gaps returns `partial_inventory` and the measured global counts.
Exit 0 indicates reconciled publication counts and bytes, 1 indicates gaps
or an incomplete scan, 2 indicates invalid arguments, and 3 indicates output
failure. The command always writes JSON. Case filters and cursors apply to the
ordinary paged query. To preserve a selected group of snapshots for use
after the original directories are gone, [archive and restore case inventories](#archive-and-restore-case-inventories).

`KnLiveDbg.exe --offline !kmon init-store <new-root> [/acl-only] [/json]`
creates a new private local root under an existing directory. By default it
requires EFS encryption and a protected current-user/SYSTEM ACL. `/acl-only`
explicitly omits the encryption requirement. An existing root is rejected;
an EFS failure never silently downgrades. Failed initialization may leave an
empty or policy-bearing private staging directory, reported as
`temporary_directory`, for manual inspection.

`KnLiveDbg.exe --offline !kmon privacy <root> [/audit] [/json]` verifies the
root's policy, principal, physical identity and protections. `/audit` also checks
the existing descendants within explicit entry/depth/time bounds. Both commands
always emit private `kn.evidence_privacy.v1` JSON; exit 0 means `ready`, 1 means
unavailable/denied/incomplete, 2 means invalid grammar and 3 means output failure.
Redirected JSON is UTF-8. An output failure does not undo an already initialized
root; inspect that explicit path again. These commands do not start a
driver or acquisition session. Windows may activate its EFS service for encryption.

Use `!kmon start /private-log <root>` to require that policy and an initial tree
audit for a KMON session. This option is mutually exclusive with `/log`, applies
only at the first start, and never creates or falls back to an ordinary root.
Stop the session before moving the root or replacing its policy. EFS account
keys must remain available for later replay; the tool does not export or back
them up. Administrator/recovery-agent access, owner changes, exports outside the
root and external transfer/redaction require separate controls. See the
[privacy scope and limits](ARCHITECTURE.md#private-evidence-roots).

`KnLiveDbg.exe --offline !kmon redact-image <recipe-directory|kncapture|knslice|knsweep>
<new-private-root> [/acl-only] [/json]` replays a saved original and publishes
minimized comparison counts plus a private original-hash linkage. A direct
`recipe.knverify` path is also accepted. The default requires EFS; no target
acquisition or AI provider request occurs. `--offline !kmon disclosure <root> [/json]` inspects
the completed package. Both always emit private `kn.disclosure_package.v1` JSON:
0 means ready, 1 denied/unavailable/incomplete, 2 invalid grammar and 3 output
failure. Publication is create-new; an output failure does not undo it.

`KnLiveDbg.exe --offline !kmon redact-irp <capture.knirp> <new-private-root> [/acl-only] [/json]`
creates a private package of historical IRP counts. A raw v2 capture yields
observed counts and a null original-claim field. A capture with an embedded
claim report also yields its outcome and omission counts after exact
reproduction. Use `disclosure <root>` to inspect it and `ai share preview <root>`
to review the minimized facts and destination. EFS is the default. Exit codes
match `redact-image`. [IRP disclosure semantics](ARCHITECTURE.md#minimized-irp-disclosure)

Use [`ai show [pending|tools|plan|evidence]`](AI_ASSISTED_WORKFLOWS.md#approve-local-tools)
for local inspection. On current `main`, an unknown view or an extra argument
returns usage without contacting a provider. To check a pending tool review
without cancelling it, use `ai show pending` or `ai show tools`. Enter
`ai go <review-id> confirm` or `ai no` on one line without quotes.

In the local console, `ai share preview <root>` displays and pins the exact facts
and HTTP destination without sending. On current `main`,
[control characters in the destination](VALIDATION.md#ai-disclosure-destination-fields-on-2026-12-23)
block review. Check the URL, model and reasoning effort in `ai config status`.
Quote a path containing spaces for preview. Type
`ai share send <review-id> confirm` on one line without quotes to approve
that review once. The [share commands](VALIDATION.md#private-ai-share-commands-on-2026-12-23)
bypass command history, progress display and the AI transcript.
`log enable` skips interactive editing for every command and omits
`ai share` output. Keep terminal scrollback and redirected output private.
`ai share cancel` revokes it. After changing provider settings or policy,
run `ai share preview` again. Restoring a previous setting leaves the old
[review ID expired](VALIDATION.md#ai-disclosure-approval-lifetime-on-2026-12-23).
A private intent must commit before dispatch.
Configuration or payload changes, partial packages and reused approvals
are denied. Failed or uncertain transfers need a new review and explicit decision;
they are not retried automatically. Raw captured output cannot be sent through
`ai explain`/`analyze` or automatic tool explanations. Operator-authored prompts
remain provider requests. See [minimized image disclosure](ARCHITECTURE.md#minimized-image-disclosure)
and the [AI workflow](AI_ASSISTED_WORKFLOWS.md#review-minimized-image-evidence).

`KnLiveDbg.exe --offline !kmon journal <collection-directory> [/index] [/json]`
verifies a stopped `collections/<collection-id>` image or IRP journal and returns
private `kn.evidence_journal_recovery.v1` JSON. It reports the committed prefix,
closure/unknown tail, exact collection-scoped byte denominators and committed
sweep paths. File presence alone does not establish membership. A live writer
holds the exclusive collection lock, so recovery reports unavailable while it
is active. `/index` resumes publication of derived chunks and an immutable head;
original files are revalidated even if an index exists. Corrupt existing output
is preserved and reported. No orphan deletion or new target acquisition occurs.
Exit 0 means a verified prefix and, when requested, a ready index; the prefix can
still have an unknown tail. Exit 1 means unavailable/incomplete recovery or index
failure, and 2 means invalid grammar. A valid retired journal returns 0 without
`/index` and reports historical manifest membership. It returns 1 with
`/index` and `index_status:retired`. Pass a returned active sweep path relative to the
artifact root to `replay-image` or `graph` for separate policy verification.
See [journal bounds and recovery semantics](ARCHITECTURE.md#image-collection-publication-journal).

`KnLiveDbg.exe --offline !kmon store <artifact-root> /scan-catalog [/limit 1..1024] [/cursor token] [/json]`
checks the original journals and members of a stopped store in collection-name
order. Each call checks up to 64 collections by default. Save its
`next_scan_cursor` locally when the status is `more`, then pass that value to
the next call. After an interruption, retry the last acknowledged cursor. On
`complete`, pass the returned `scan_receipt` to the inventory command below.
Each row reports its own closure, unresolved input or retirement. The page
status describes progress through the catalog.

`KnLiveDbg.exe --offline !kmon store <artifact-root> /scan-files [/limit 1..1024] [/cursor token] [/json]`
reads physical original files in 64 KiB blocks, up to 64 blocks by default.
Each row identifies the path, byte offset, actual length and SHA-256, or
records why the entry could not be included. Save `next_file_cursor` when
the status is `more`. After an interruption, pass the last saved value to
`/cursor` to resume within the file. A locked range can be retried after it
becomes readable. A namespace mismatch requires a fresh scan. On `complete`,
pass `file_receipt` to the full inventory. Keep the ranges and tokens private.

`KnLiveDbg.exe --offline !kmon store <artifact-root> [/scan-receipt token] [/file-receipt token] [/retention] [/artifacts [/limit 1..4096] [/cursor token]] [/json]`
audits stopped image and IRP collections together and returns private
`kn.evidence_store_inventory.v1` JSON. It reports closed/open/unresolved roots,
exact member/path/content byte denominators and protected retention classes.
With `/file-receipt`, the inventory rechecks the range hashes against its
own reads of original files. Loose files can use the remaining 8 GiB
aggregate read budget after journal reads. Pass the same receipts when
requesting the next artifact detail page.
`/artifacts` includes per-path ownership detail. For example,
`store <artifact-root> /artifacts /limit 100` starts a page. When
`artifact_page_status` is `more`, pass its `next_artifact_cursor` to the next
`store <artifact-root> /artifacts /cursor <token>` call. `artifact_row_offset`
counts earlier rows and `artifact_rows_remaining` counts later rows.
Restart from the first page after a cursor mismatch. A loose direct or scoped approval reports `approval_catalog` on its
root. Present declared inputs list `uncommitted_approval_referrers` with the
root path, physical SHA-256 and whether the input matched. The summary counts
unreadable catalogs, missing inputs and mismatched inputs.
For a loose image capture, read, slice or sweep, inspect `image_catalog` on the
root and `uncommitted_image_referrers` on each present input. Referrers report the
physical root hash, expected input hash, digest basis and whether the input
matched. A sweep identifies reads and slices by their unwrapped payload hashes.
Images identify PE references by their file hashes. IRP captures report
`irp_catalog`. A present IRP reference lists each referring capture under
`irp_referrers`, including the expected byte count and whether the capture
belongs to a journal. The inventory counts missing and mismatched IRP
references per capture. Active participating
publishers make the audit unavailable. The exclusive audit lease blocks new
publication attempts until the audit finishes. Use it
after collection stops. Exit 0 means complete verified membership and artifact
inventory and a usable requested page. Exit 1 covers partial or unavailable
inventory, cursor mismatch and a row exceeding the page budget. Exit 2 means
invalid grammar and exit 3 means offline output failure. The returned
report grants no deletion authority. See [scope, coordination and bounds](ARCHITECTURE.md#image-store-membership-inventory).

Before retiring a collection, [check which files would still be referenced](#collection-retirement-impact)
with `store <artifact-root> /impact <collection-id>`.

`KnLiveDbg.exe --offline !kmon retire-collection <artifact-root> <policy.json> [/pool <root>]... [/scan-receipt token] [/file-receipt token] [/apply] [/json]`
ends an identified closed collection's retention. Save a verified store
inventory and prepare the private policy with
`python tools/new-evidence-gc-policy.py --inventory inventory.json --retire-collection 7 --reason "retention period ended" --output retire.json`.
The helper defaults to a 24-hour minimum closure-file age and a 128 MiB limit
on exclusively owned nonledger bytes. Preflight reports the exclusive, shared
and failure-ledger impacts. Adding `/apply` records the policy and those counts
in the collection's retirement receipt. Exit 0 means planned, retired or a
matching receipt was reused. Exit 1 means denied or incomplete, 2 means
invalid grammar and 3 means output failure. Inspect the receipt after an
interrupted apply or output failure. [Retirement semantics](ARCHITECTURE.md#closed-collection-retirement)

For a store with more than 1,024 collections, pass the terminal `scan_receipt`
from `store /scan-catalog` on both preflight and apply. For more than 1 GiB of
loose-file reads, pass the terminal `file_receipt` from `store /scan-files`.
The two options can be combined and also apply to `gc`. Each command reads the
current originals under its own exclusive lease and evaluates the policy only
after the supplied receipts verify. A catalog supports up to 16,384 entries
and the full inspection has an aggregate 8 GiB read budget.

To budget routine originals across closed KMON image, IRP and native image
acquisition collections, save a successful `store <artifact-root> /retention`
report as UTF-8 in a private directory. Each root reports its class and
exclusive routine bytes.
For a native acquisition, `source_copies` on its root lists the original
file digests, the retained collection ID and the number of active copies.
Its exclusive routine bytes count the extra named files that retirement
would release. The class totals cover the whole store even when artifact
detail is paged.
For a 128 MiB target, run
`python tools/new-evidence-gc-policy.py --inventory inventory.json --retire-excess-routine 134217728 --reason "routine archive budget" --output routine.json`.
Use `--minimum-age-seconds` for the minimum closure age and `--byte-limit`
for the maximum exclusive bytes per withdrawal. Preflight with
`KnLiveDbg.exe --offline !kmon retire-collection <artifact-root> routine.json`.
Add `/apply` to publish the retirement receipt. Refresh the inventory before
selecting another collection. A separate file GC policy is required to reclaim
physical files. See the [cross-collection routine budget](ARCHITECTURE.md#cross-collection-routine-budget)
and [file selection after retirement](#select-files-after-routine-retirement).

`KnLiveDbg.exe --offline !kmon gc <artifact-root> <policy.json> [/peer <root>]... [/scan-receipt token] [/file-receipt token] [/apply operation-id] [/json]`
preflights an explicit policy by default. Prepare one with
`python tools/new-evidence-gc-policy.py --inventory inventory.json --path image-reads/reads-123-4.knreads --reason "obsolete unpublished observation" --output policy.json`.
The input must be a successful `store /artifacts` page containing all selected
paths. When saving it in PowerShell,
use `Set-Content -Encoding utf8`. The helper defaults to a 24-hour minimum file
age and 128 MiB total named bytes. Repeat `--path` for explicit additional members.
Review the generated policy and preflight result before using `/apply` with a
canonical decimal operation ID of at most 20 digits. The same ID resumes that
exact operation. To preserve inputs needed in another store, use a
[guarded file policy](#protect-inputs-in-other-stores).

Retirement changes the catalog recovery rows. Removing a named file changes
the file scan. Before retrying with receipts, repeat the affected scan and
pass its new terminal token with the original policy and, for GC, the same
operation ID. GC checks the durable intent and per-file outcome on that retry.

GC denies removal of inputs held by uncommitted image archives, approvals and IRP captures
on initial preflight and retry. An unreadable declaration protects possible
inputs in its family. To withdraw an eligible loose sweep or approval, select
the root in a separate operation. A later preflight checks whether any
surviving capture, read, slice, sweep, approval or journal still needs the
selected files. An IRP capture in a closed journal can also name a PE that
was absent at publication. Once that PE appears, GC protects it.

To release files after retirement, save a fresh `store /artifacts` inventory.
Use `--from-retired-collection 7` with one or more `--path` arguments to the
same helper and a new policy output. It selects only `retired_requires_policy`
rows owned by that retired collection. GC validates the named retirement
receipt and current dependencies again. The inventory reports historical
membership and distinguishes verified replacements, absent paths and paths
whose current contents or presence could not be established.

Exit 0 means planned or historically completed. Exit 1 covers denial,
incomplete work and unresolved deletion outcomes. Exit 2 means invalid
grammar. Exit 3 means the CLI could not write the result. After an output
failure during apply, inspect the private operation history before retrying.
`deleted_this_call` excludes old receipts and absence after an interrupted
intent. Receipt reuse never deletes a later replacement. This command is
offline-only and does not remove committed roots or failure ledgers. See
[GC policy, audit and interruption semantics](ARCHITECTURE.md#explicit-uncommitted-artifact-gc).

`KnLiveDbg.exe --offline !kmon relate <2..32 file.kncase paths> [/input-reads] [/event-times receipt-directory [/etw-deliveries]] [/mapping-generations receipt-directory [/page-content] [/allocation-bases]] [/arrival-times receipt-directory] [/publication-times receipt-directory] [/clock-witness file.jws trusted-p256-point] [/gap-ms 0..300000]
[/limit 1..128] [/cursor token] [/budget-ms 0..5000] [/json]` evaluates temporal
candidates across explicit retained observations. Defaults are a 30,000 ms
recorded gap, 64 pair decisions and a 1,000 ms query budget. The separate input
budget is 5 seconds / 64 MiB. No target acquisition or provider request occurs.

Every pair retains its requirements and contradictions. `supported` requires
matching recorded local-collector, process-generation, source and clock bounds;
legacy or missing origin assertions remain unfulfilled. It does not establish
mapping continuity, execution, writing or causality. All observations and source
digests accompany each page. Continue with the same content membership, gap and
limit; a zero query budget defers the query. Output is private
`kn.temporal_facts.v1` JSON with or without `/json`. Exit 0 means the query ran,
even when no pair is supported; 1 means invalid/unavailable input or cursor,
cancellation or budget deferral; 2 invalid grammar; 3 output failure. This command
is offline-only. See [cross-bundle temporal candidates](ARCHITECTURE.md#cross-bundle-temporal-candidates).

<a id="temporal-input-reads"></a>

**Check the original files in a temporal query**

```powershell
KnLiveDbg.exe --offline !kmon relate 1.kncase 2.kncase /input-reads /event-times case-event-times /etw-deliveries /json
```

With `/input-reads`, the private `input_reads.inputs` list follows the command
line. Use the zero-based decimal string `input_index` on each sorted observation
to find its entry. The bundle and up to six selected companions report their
read status, byte limit, measured file size, bytes transferred, Win32 error
and SHA-256 when available. The scope excludes the separate clock witness.

An unselected file has a null entry. A requested file skipped after an earlier
stop has status `not_attempted`. A missing file has no measured size. An empty
file has size zero and normally carries the empty-stream hash. A `complete`
transfer can still contain an invalid receipt. Check the corresponding
`*_receipt_status` and the decision before using a time or generation.
If a bundle fails, the query can retain read diagnostics with zero accepted
observations. Keep the option unchanged across pages. A changed read result
can invalidate a cursor even if both versions of the receipt were unusable.
See the [read contract](ARCHITECTURE.md#temporal-input-reads).

`KnLiveDbg.exe --capture-clock-sample <request-id>` echoes a fresh nonzero
32-character lowercase hexadecimal request ID with `source_ms` and the local
boot ID. It exits 0 on a sampled boot, 1 when the boot identity is unavailable,
2 for invalid arguments and 3 on output failure. The requesting controller
measures the surrounding QPC ticks on its own host.

With `/clock-witness`, supply the capture controller's signed clock exchanges and
its independently trusted P-256 public point. `witnessed_capture_order` uses the
controller's QPC bounds for each original capture. Overlapping bounds yield
`unresolved`. A rejected witness returns exit 1 and no pair decisions. Continue
with the same witness bytes and key when using a cursor. [Witness format and timing rules](ARCHITECTURE.md#witnessed-capture-order)

Use `/publication-times <log-root>\case-publication-times` to read local
publication receipts. A bound observation gives the original file rename's
QPC interval and clock domain. Check `publication_receipt_status` when
`publication_time` is null. The query can succeed with missing receipts.
Each pair reports `publication_order` independently of its capture order.
The optional receipt input adds at most 12 KiB per original to the file budget.
[Receipt verification and clock bounds](ARCHITECTURE.md#original-bundle-publication-time)

Use `/arrival-times <log-root>\case-arrival-times` to inspect delivery to the
KMON hunt index. Read `arrival_basis` and `arrival_receipt_status` alongside
the original tick and sequence. For two verified samples, `index_order` and
`sample_time_order` describe the admissions and their QPC intervals. The
option adds up to 12 KiB per input and can accompany the other clock options.
[KMON index arrival time](ARCHITECTURE.md#kmon-index-arrival-time)

Use `/event-times <log-root>\case-event-times` to inspect when an execution
reference was observed, queued and verified. `reference_filetime` preserves
the original reference value even when the receipt is missing. Check
`event_clock_receipt_status` for the verification outcome. A bound
`event_clocks` statement identifies the source of that time. Each decision's
`event_clock_order` gives separate local sample orders and any established
ETW-source-before-verifier relation. The option reads up to 12 KiB per input.
[Reference and verifier clocks](ARCHITECTURE.md#kmon-reference-and-verifier-clocks)

Add `/etw-deliveries` to `/event-times <directory>` to compare the native
ring records that supplied two references. Each decision includes an
`etw_delivery_relation`, and each observation gives its receipt status and
any conflicting use of its delivery key in the selected inputs. This reads
up to 12 KiB more per original. [ETW ring delivery identity](ARCHITECTURE.md#etw-ring-delivery-identity)

`KnLiveDbg.exe --offline !kmon graph <file.kncase|sweep.knsweep> [/node id] [/depth 0..8] [/limit 1..128] [/cursor token] [/budget-ms 0..5000] [/json]`
returns a private `kn.evidence_graph.v1` fact graph for a retained `.kncase` bundle.
The default root is its evidence node, depth is 2, record limit is 64 and
traversal budget is 1,000 ms. Edges retain their direction, while queries follow
both directions. The record limit counts nodes and edges together; endpoints
can be on another page. Continue with the same file, root, depth and limit.
Changing those inputs invalidates the cursor. A zero budget defers the query.
The time budget applies after bounded file loading and graph materialization.
JSON is returned with or without `/json`. Exit 0 means this query succeeded,
including when the retained evidence has gaps; 1 means unavailable input,
invalid cursor/node or deferred/cancelled traversal, and 2 means invalid grammar.
See [retained fact graph](ARCHITECTURE.md#retained-fact-graph).

For `.knsweep`, the same command first replays the original image policies and
returns `kn.image_sweep_graph.v1`. Its assessment connects to exact manifest,
reference, recipe, raw-archive and range-comparison evidence. Inspect the original
intervals and compared/changed/excluded/unreadable bytes; successful pagination
does not establish a complete sweep. It creates no execution, writer or
cross-bundle lifetime edges. Missing/corrupt declared inputs yield exit 1 without
a graph. Materialization is bounded to 256 nodes, 512 edges and 2 MiB of detail
JSON; `/budget-ms` begins after replay. See
[replayed image sweep graph](ARCHITECTURE.md#replayed-image-sweep-graph).

`KnLiveDbg.exe --offline !kmon dump-read <file.dmp> <hex-address> <length> /json`
reads 1..4,096 bytes through the shared observation source. Supported inputs are
AMD64 PAGE/DU64 full-dump physical runs with a qualified four/five-level root.
Addresses are hexadecimal; lengths are decimal unless explicitly prefixed.
`complete`, `partial`, `not_captured`, `not_present`, `read_failed` and
`unsupported` remain distinct. A nonpresent PTE does not prove that the process
has no virtual allocation. Sparse spans contain bytes only where captured.
The command exits 0 for a complete read, 1 for unavailable/partial/failed reads,
and 2 for invalid grammar. It opens no driver or symbol session.

Add `/receipts` (with or without `/json`) to return `kn.dump_read.v1`, containing
the virtual result, each page-table walk/recheck and the original physical
table/payload reads under one shared budget. This private evidence includes
failures and raw Win32 file status. It covers the requested range after source
opening; initialization probes are not included. Unknown dump CPU features leave
paging permissions null, and matching rechecks do not establish mapping lifetime
or execution. The existing command without `/receipts` keeps its original schema.

<a id="dump-physical-links"></a>

In current reports, `physical_links.payload_receipts` has one entry per
translation. A string identifies the payload in `physical_read_set.reads`.
Null means no payload request and `"0"` means a request lacked a saved
receipt. Check `recording_complete`. Each `file_checks` row identifies
its physical receipt and file offset. A missing run has a null offset.
A request denied before the file reader has no such row. Check the
Win32 seek and read statuses separately from both identity queries.
A null status marks an unattempted call. Match the identity booleans
even when the query returned zero. [Scope and stop rules](ARCHITECTURE.md#physical-reads-across-dump-ranges)
also apply to the range nested under `/init-receipts`. Earlier reports
can lack `physical_links`.

Use `/init-receipts` for the evidence used to open the dump. For example, the
four-level fixture from `tools/validate-dump-source.ps1` can be read from its fixture directory:

```text
KnLiveDbg.exe --offline !kmon dump-read probed-4.dmp ffff800000100000 8 /init-receipts /json
```

In `kn.dump_read.v2`, `initialization.decision` explains how the reader accepted
or rejected the dump. The fixture returns `unique_probe` and selects four levels.
Each logical list check identifies its first file-read sequence and count. The
file rows give offsets, requested lengths, SHA-256 of the observed bytes and
native I/O results. A null seek or read status means that call did not run.
If opening fails, `requested_range` is null and the command exits 1. An accepted
source includes the normal `kn.dump_read.v1` range result. Specify one receipt
option per command. The direct v2 command exits 3 if writing the report fails.
When the reader cannot establish that a redirected diagnostic goes to a file
separate from its input, it skips the write and exits 2. Restricted `--mode`
rejects named dump reads and sends its decision to a pipe or console. For a disk
sink it returns the policy or syntax exit code without writing. Both receipt
formats are private evidence.

<a id="dump-image-receipts"></a>

`KnLiveDbg.exe --offline !kmon verify-image <reference> <dump> <hex-base> <hex-rva> <length> <new-directory> [/receipts] [/json]`
captures one 1..4,096-byte executable comparison and its exact reference into a
new case directory using its parent's access controls. The dump must meet
`dump-read` requirements. Supply a trusted local AMD64 reference. Parsing
runs in the controller. Base and RVA are hexadecimal. The comparison uses
the [dump's selected depth](ARCHITECTURE.md#reader-and-decoder-widths).
The result's ownership and coverage determine the byte-comparison outcome;
`status=recorded` means the case was published, including when reads are partial.
New cases atomically retain the recipe and its original claim evaluation in
`kn.image_claim_publication.v1`; `original_claim_recorded=true` confirms publication.

The default returns `kn.image_capture.v1` and retains a v1 recipe.
`/receipts` returns a private [`kn.dump_image_capture.v1`](ARCHITECTURE.md#dump-image-capture-receipts)
report and retains the original virtual read set in a v2 recipe. Save
stdout to a separate private file if you need the page walks, physical
read set and file outcomes. Keep the entire output including the final
newline when computing its SHA-256. `recipe_sha256` identifies the
contained recipe. Neither digest authenticates a collector.

For direct offline invocation, exit 0 indicates publication without
interruption. Check `result` for byte coverage. Exit 1 covers failed
acquisition and `status=interrupted`. An interrupted case can be replayed
when `original_claim_recorded` is true. Exit 2 covers syntax and an unsafe
sink. Exit 3 can indicate failed report delivery after publication. Inspect
the case before retrying in a new directory. Disk aliases of the reference,
dump or case members are rejected. Never redirect over an input. The
calling shell can truncate it before the command starts.

<a id="replay-a-dump-image-report"></a>

**Replay a dump image report**

`KnLiveDbg.exe --offline !kmon replay-image-source <dump-image-report> <report-sha256> <directory> /dump [/json]`

Use a separately retained SHA-256 of the complete `verify-image /receipts`
output and its published case directory. Supply the 64 hexadecimal
digits without a prefix. The command reads the local report, publication
and retained PE. It does not open the original dump or reference. Keep
the private `kn.dump_image_replay.v1` result separate from the inputs.
The `/dump` form excludes the process-image options and the managed
process journal. Without `/dump` the original process-image syntax applies.

Exit 0 with `status=replayed` confirms that the saved observations
reproduced the case. Check `capture_status` and `image_replay.result`
for interruption and actual byte coverage. An unverified comparison
can replay successfully. Inspect the [opening digest counts and
limitations](ARCHITECTURE.md#dump-image-source-replay) before drawing
conclusions about the file. Exit 1 includes an unpublished capture,
a bad digest, a missing case or an inconsistent observation. Exit 2
covers invalid arguments and unsafe output. Exit 3 indicates a delivery
failure. If only the case remains, use `replay-image` to verify its
virtual observations and original claim.

`KnLiveDbg.exe --verify-process-image <pid> <creation-filetime> <reference> <hex-base> <hex-rva> <length> <new-directory> --allow-residency [--trace-loader]`
captures the same direct comparison from a live process into a v3 case. PID,
creation FILETIME and length are decimal; base and RVA are hexadecimal. The
supplied generation must match the opened handle, and the caller needs process
`PROCESS_VM_READ | PROCESS_QUERY_INFORMATION` access. `--allow-residency` is required because reads can affect page
residency. The `kn.image_capture.v3` JSON report records the original read
receipts in order, the caller's consent, the Win32 status and the number of
bytes copied. It supports one AMD64 direct-image range of 1..4,096 bytes,
with a legacy LA48 assumption and the OS user ceiling recorded explicitly.
It has no native fallback or background-monitor capture. Successful publication
may still report an unverified or modified range. The command runs before
driver or symbol initialization.

Use a separate file or a pipe for the report. With an inherited disk handle,
the command checks the writing stream against the reference and the requested
case, including hard links to files inside an existing case. An unsafe or
unverifiable destination returns exit 2 without writing to that stream.
Malformed arguments receive the same check before usage goes to disk. If the
command exceeds its nine-operand limit, usage goes only to a pipe or console.
A restricted launch returns its policy exit code and suppresses the disk
diagnostic. Exit 3 indicates delivery failed on an admitted output. A case
published before a delivery failure remains available for replay. These checks
cover writes made by the executable. A shell that truncates the destination
before launch, or writes pipeline output itself, controls that file separately.

In a console, Ctrl+C or Ctrl+Break requests a cooperative stop. If a read or
mapping query observes the stop and the case is published, the command returns
exit 1 with `status=interrupted` and `original_claim_recorded=true`. The case
retains completed reads, the cancelled observations and the original verdict
for the requested range. `replay-image` reports `capture_interrupted=true`
when it reproduces that case, including from a managed archive. A signal
received after the final observation leaves the completed verdict intact. Capture
stdout also includes the original handle actions. [Replay a process image source receipt](#replay-a-process-image-source-receipt)

The `capture_interrupted` key is present only for an observed stop in
standalone replay. The replay embedded in a v1 approval keeps its
historical encoding without this key. Check `comparison_complete` and
the rule state in the approval. Use the original acquisition or standalone
replay to distinguish a stop from a read failure. The
[loaded-image trial](VALIDATION.md#owned-image-replay-on-2026-12-29)
checks both outcomes after the target exits.

V3 also retains `VirtualQueryEx` calls before and after each read and a final
query of each distinct read range. `result.mapping` separates consistent
observations, unavailable queries and `inconsistent_capture`; conflicts or
unavailable mapping fences leave the requested comparison bytes failed and
withhold reference qualification and approved changes. Stable private/mapped
buffers can still support byte comparisons; `native_image_mapping_observed`
identifies actual `MEM_IMAGE` observations at the declared allocation base.
Matching queries do not exclude unobserved unmap/remap, prove original backing
or establish execution. Both original and `/current` replay use retained query
records, including after target exit. Existing v1/v2 cases remain readable.

With `--trace-loader`, enable the collector provider before starting capture.
The capture adds the inner `recipe_sha256`, Win32 `loader_marker_status` and
`loader_marker_submitted` to its JSON. When the provider is disabled at startup,
the command exits 1 before the first read. If submission fails after publication,
the original case remains available and the command exits 1.

`KnLiveDbg.exe --etl-image-lifetime <local.etl> --sha256 <etl-digest> --capture <case-directory|managed.kncapture> --recipe-sha256 <recipe-digest>`
replays the original case and checks process and loader events against the
recorded read times. Exit 0 covers a bracketed interval or a recorded transition.
Exit 1 covers incomplete evidence or a digest mismatch. Exit 2 covers grammar
and output errors. [Trace configuration and report fields](TRACE_IMPORT.md#native-loader-intervals-for-image-captures)

To verify a saved loader report, add `--check-page <report-sha256>`.
You can also supply `--capture-statement <statement.jws> <capture_controller|archive_witness> <trusted-p256-point>`.
The receipt identifies the replayed recipe, original claim, claim publication,
retained PE and exact report bytes. A matched report with missing process
boundaries still exits 1. [Verify a retained loader report](TRACE_IMPORT.md#verify-a-retained-loader-report)

`KnLiveDbg.exe --etl-image-lifetime --compare <trusted-controller-point>` takes two
`--observation <etl> <etl-sha256> <case> <recipe-sha256> <report-sha256> <controller-statement>`
groups. Exit 0 returns the ordered raw byte comparison for the same process
generation and image range. Exit 1 returns both endpoint results and the
reason a relation could not be established. [Inputs, examples and timing limits](TRACE_IMPORT.md#compare-two-retained-native-image-observations)

Append `--between <etl> <etl-sha256> <case> <recipe-sha256> <report-sha256> <controller-statement>`
to test for an interruption in the image mapping. The v2 report preserves a
successful endpoint comparison even when the third input fails validation.
Exit 0 means the three observations could be compared. The mapping history
records whether an intervening query saw a change. [Check an intervening mapping observation](TRACE_IMPORT.md#check-an-intervening-mapping-observation)

`KnLiveDbg.exe --offline !kmon journal-image <case-directory> <private-store> <collection-id> /json`
archives an existing direct recipe/claim publication and its exact reference into
a store initialized by `init-store`. The collection ID is a canonical decimal
string of 1..20 digits. One collection holds one direct capture operation.
The command returns `kn.image_capture_collection.v1`; `archived` requires the
capture, closure and indexes to succeed. `capture_committed`, `closed`, `indexed`,
`capture_created` and `reference_created` distinguish partial outcomes and reuse.
The returned `capture_path` is relative to the private store. It is a managed
`.kncapture` file that can be passed to `replay-image` after the source case is
removed. `journal <private-store>\collections\<id> /index /json` separately verifies
membership. Replay does not claim that this journal check occurred.

Exact retries reuse the same files and transactions. Different committed input
or a conflicting existing output is rejected; no original is replaced. Exit 0
means archived, 1 means incomplete/unavailable, 2 means invalid arguments, and 3
means JSON delivery failed after any already completed writes. The action also
routes through interactive `!kmon` as a file-writing command without opening a
driver. It preserves the source directory and does not encrypt that old copy.
Root/reference limits are 4 MiB/64 MiB. See
[direct capture collections](ARCHITECTURE.md#direct-image-capture-collections).

Use the ordinary local path to the private store. The private image
publisher now handles an internal `.pending-` suffix that crosses the
usual Windows path limit. The [path test](VALIDATION.md#private-image-member-paths-on-2026-12-29)
covers a 259-unit final capture path in UTF-16. Longer final names,
volume component limits and access checks still depend on the reader
and filesystem. Check the returned issue and committed state before retrying.

`KnLiveDbg.exe --offline !kmon assess-image <directory|managed.kncapture|slice.knslice|sweep.knsweep> <changes.knchange> <policy.knapproval> <policy-sha256> /json`
evaluates authorized changes without new target reads or file writes. The final
argument is the lower-case SHA-256 obtained through the analyst's approval
process, separately from the evidence. Do not derive trust from a digest supplied
by the capture itself. The policy pins the exact manifest bytes, reference image
and issuer at the same epoch. Evaluation requires original replay and validity
at capture and current host time. Scoped input also checks every declared sweep
start and child observation time. There is no `/current` override.

Both input files are UTF-8 JSON (no BOM), at most 64 KiB. Required fields are:

| Document | Fields |
| --- | --- |
| `.knapproval` | `schema="kn.image_approval_policy.v1"`, `policy_id`, `policy_epoch`, `not_before_filetime`, `not_after_filetime`, `approvals` |
| Each approval | `image_sha256`, `manifest_sha256`, `issuer` |
| `.knchange` | `schema="kn.authorized_image_changes.v1"`, `image_sha256`, `issuer`, `policy_epoch`, `not_before_filetime`, `not_after_filetime`, `comparison_policy`, `hash_basis="non_fixup_compared_bytes.v1"`, `changes` |
| Each change | `rva`, `length`, `before_sha256`, `after_sha256` |

Numbers are decimal strings without leading zeros; time values are Windows
[FILETIME](https://learn.microsoft.com/en-us/windows/win32/api/minwinbase/ns-minwinbase-filetime)
ticks (100 ns since 1601-01-01 UTC). Validity windows include the start and exclude the end. Arrays contain
1..128 entries; changes are sorted and disjoint, with lengths 1..4,096. Hashes
are 64 lower-case hex digits. Before/after hashes cover exactly that RVA span
in the comparison; fixup and excluded spans cannot be exceptions in v1. Unknown
or duplicate fields, ambiguous scopes and unsupported policies fail explicitly.
The exact file digests include whitespace; changing formatting requires new pins.

`comparison_policy` must match the original root: `kn.executable_page.direct.v1`
for direct captures, `kn.executable_slice.direct.v1` or
`kn.executable_slice.secondary.v1` for slices, and
`kn.executable_sweep.temporal.v1` for sweeps. Scoped results use
`kn.image_scope_change_assessment.v1` and list each rule's contributing recipe,
RVA and capture time. Cross-slice assembly requires all bytes to qualify;
it does not establish an atomic snapshot. Missing observations and unexplained
changes remain separate. Limits are 2,048 slices, 16,384 pages and 4 MiB output;
an oversized result is unavailable with `replay_output_included=false`.

The result preserves the original replay and distinguishes authorized changes,
unexplained changes, no observed change and incomplete comparison. `R-approved`
is relative to this caller-pinned policy; `issuer_signature_verified=false`
remains explicit. Exit 0 means assessment completed, including unexplained or
incomplete results; 1 means unavailable, 2 invalid grammar, and 3 stdout delivery
failure. Interactive `!kmon` uses the same read-only route and transcript. The
approval collection commands below retain direct and scoped inputs and
assessments for later reproduction. See
[approved image changes](ARCHITECTURE.md#approved-image-changes).

For a policy distributed by a TUF publisher, first install the optional
dependencies in the selected Python environment with
`python -m pip install -r tools/requirements-publisher-truth.txt`.
Set `$python` and `$debugger` to that interpreter and the native executable.
Set `$publisherReference` to the retained TUF envelope, `$sourcePolicy`
to the exact published policy file, `$manifest` to the change manifest and
`$reference` to the whole retained PE file or its `.knblob` (up to 64 MiB).
Use the approval authority's independently configured `$trustedRootSha256`
for the initial root and its case-sensitive `$policyTarget`. A v2 reference
can carry up to 32 successive root revisions. A v3 reference also retains
delegated roles for that path. The receipt records the ordered search, and
every consulted role's expiry limits the native approval window.
[Prepare the publisher reference](BENCHMARK_CORPUS.md#verify-a-file-against-a-publishers-release)

Set `$minimumRootVersion` to
the last trusted root version recorded for this authority, or to `$null`
to leave that check unset. Supply `$verificationTime` as UTC in
`YYYYMMDDTHHMMSSZ` form, `$selectedPolicy` as a new filename in a private
directory and `$capture` as the retained native capture to assess.

For a publisher history file, set `$previousCheckpointSha256` to the
predecessor digest from the independent case record and supply the current
observation's recorded time. Set the variable to `$null` for a first
observation or an ordinary reference.
[Create a publisher history file](BENCHMARK_CORPUS.md#check-a-publisher-update-against-a-previous-observation)

Set `$requireWindowsPublisher` to `$true` to require a v2 source policy, or
`$false` to allow v1. A signed v2 policy always enforces its Windows checks.
Set `$catalog` to the retained catalog file for a catalog row and to `$null`
for an embedded or v1 row. The reference and catalog each have a 64 MiB limit.
Choose a new `$receiptPath` inside an initialized private store. The issuer
emits one line of ASCII JSON followed by LF. PowerShell captures the line
without its delimiter, so the example restores that byte before saving it.
Record the resulting receipt digest in your independent case record.

```powershell
$approvalOptions = @()
if ($previousCheckpointSha256) { $approvalOptions += @('--previous-checkpoint-sha256', $previousCheckpointSha256) }
if ($null -ne $minimumRootVersion) { $approvalOptions += @('--minimum-root-version', $minimumRootVersion) }
if ($requireWindowsPublisher) { $approvalOptions += '--require-windows-publisher' }
if ($catalog) { $approvalOptions += @('--catalog', $catalog) }
$receiptJson = & $python -B tools/provision-image-approval.py --publisher-reference $publisherReference `
    --trusted-root-sha256 $trustedRootSha256 --verification-time $verificationTime --policy-target $policyTarget `
    --policy $sourcePolicy --manifest $manifest --reference $reference --out $selectedPolicy @approvalOptions
if ($LASTEXITCODE -ne 0) { throw 'Image approval provisioning failed' }
$receiptBytes = [Text.Encoding]::ASCII.GetBytes($receiptJson + [char]10)
$file = [IO.File]::Open($receiptPath, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
try { $file.Write($receiptBytes, 0, $receiptBytes.Length) } finally { $file.Dispose() }
$receiptSha256 = (Get-FileHash -LiteralPath $receiptPath -Algorithm SHA256).Hash.ToLowerInvariant()
$receipt = $receiptJson | ConvertFrom-Json
& $debugger --offline '!kmon' assess-image $capture $manifest $selectedPolicy $receipt.native_policy_sha256 /json
if ($LASTEXITCODE -ne 0) { throw 'Image assessment failed' }
```

The TUF target can use `kn.image_approval_policy.v2` with the v1 policy fields
and one additional `reference_signature` object on **every** approval row.

| Field in `reference_signature` | Signed value |
| --- | --- |
| `kind` | `embedded` or `catalog` |
| `signer_certificate_sha256` | Lower-case SHA-256 of the file signer's DER certificate |
| `revocation` | `none` or `cached_chain` |
| `catalog_sha256` | Lower-case whole-file SHA-256, required only for `catalog` |

Provisioning exits 0 after publishing one policy row and writing its private
JSON receipt. A signature, target, document or approval mismatch exits 1 with
a rejection reason and a null policy pin. The v2 receipt includes the Windows
check under `windows_publisher`. A missing catalog, unavailable file lease,
over-limit Windows input or failed WinTrust check also exits 1. The receipt
records the WinTrust status in hexadecimal when Windows performed the check.
Use the top-level `provisioned` status and returned policy digest to continue
to native assessment. Invalid arguments, an occupied destination and ordinary
document I/O errors exit 2. The output file is created
before its receipt is delivered. Keep the signed source policy, reference
envelope, original receipt and any catalog for the
[portable approval archive](#portable-publisher-approval-archives). See the
[approval policy design](ARCHITECTURE.md#publisher-signed-image-approval-policies)
and the [Windows publisher validation results](VALIDATION.md#windows-publisher-verification-for-retained-pe-files-on-2026-11-24).

`KnLiveDbg.exe --offline !kmon journal-image-approval <directory|managed.kncapture|slice.knslice|sweep.knsweep|assessment.knscopeapproval> <changes.knchange> <policy.knapproval> <policy-sha256> <private-store> <collection-id> /json`
archives one assessment and its exact inputs into an `init-store` private
root. The policy digest is a separate trust input as for `assess-image`; the ID
is 1..20 canonical decimal digits. Direct results use
`kn.image_approval_collection.v1`, scoped results
`kn.image_scope_approval_collection.v1`. Both use `archived` only after the
complete input transaction, dependent closure and
indexes succeed. `committed`, `closed`, `indexed` and `historical_root_reused`
distinguish partial outcomes and retries. `approval_path` and `capture_path` are
relative to the private store; `capture_path` applies to direct archives.
Scoped results include logical input counts/bytes and unique input files/bytes.
Their exact root, child recipes and declared raw archives use content-addressed
`.knscopeblob` files and an explicit original-path catalog. A missing input
cannot be recovered from an adjacent file with the old name.

Retry with the same ID and exact inputs to finish an interrupted archive. A
published assessment retains its original evaluation time and result, even if
the policy has expired since publication. Changed input or a conflicting file is
rejected without replacement. This is historical retention, not current approval.
The command leaves source copies unchanged. Direct capture/assessment limits
are 4 MiB; scoped inputs are at most 4,097 files, 2 MiB each and 256 MiB total,
with an 8 MiB approval root. Reference is 64 MiB and policy/manifest 64 KiB each.
Scoped assessment limits remain 2,048 slices, 16,384 pages and 4 MiB. A managed
`.knscopeapproval` supplies retained inputs for retry or a new collection, with
the separately supplied policy and manifest. Exit codes are 0 archived,
1 incomplete/unavailable, 2 invalid grammar, 3 JSON delivery failure after any
completed writes. Interactive `!kmon` treats this as a file-writing command.

`KnLiveDbg.exe --offline !kmon replay-image-approval <assessment.knapprovalcase|assessment.knscopeapproval> <policy-sha256> /json`
reproduces the stored assessment from its exact managed capture or scope input
catalog, reference, policy and manifest at the recorded evaluation time. Supply the independently
trusted digest again; the archive does not establish its own authority. Success
requires exact original-report equality and returns `reproduced` with
`original_assessment_reproduced=true`. Add `/current` to evaluate the retained
policy at current host time; this returns `reanalyzed` and keeps
`recorded_assessment` separate from `assessment`. It does not select a newer
policy, and expired approvals remain unavailable in this mode.

Replay is read-only and does not open a target or establish journal membership.
Use `journal <private-store>\collections\<id> /index /json` for that separate check.
Exit codes are 0 reproduced/reanalyzed, 1 unavailable, 2 invalid grammar and
3 JSON delivery failure. Both modes preserve comparison gaps and unexplained
changes; success is not a clean-image or current-state claim. See
[approved image collections](ARCHITECTURE.md#approved-image-collections) and
[scoped collections](ARCHITECTURE.md#scoped-approved-image-collections).

#### Portable publisher approval archives

After `journal-image-approval` closes a collection, use `pack` to retain it
with the evidence that authorized its native policy. Set `$collection` to
the source store's `collections\<id>` directory. Set `$archivePath` to a
new `.knapprovalarchive` filename directly inside an initialized private
store. For replay, set `$privateWorkspace` to an initialized private store
with at least the protection required by the archive. A store created with
`!kmon init-store` requires EFS by default. Use `/acl-only` when that is
the intended evidence protection.

Use the same publisher, target and UTC instant as at issuance. Supply the
original receipt digest from the case record and `$debuggerSha256` from
the trusted installation. Set `$journalHeadSha256` to a separately recorded
closure head, or `$null` to verify membership using the archived chain.
The optional minimum root version also applies at replay. For a delegated
approval, replay verifies the original search and its per-parent signatures
using the metadata inside the archive.

For a history-backed approval, the independently pinned receipt supplies
the original predecessor checkpoint. Set `$previousCheckpointSha256` to
its independently recorded value to require an additional match, or to
`$null` to use the receipt. Both pack and replay return the verified
transition and checkpoint in `publisher_history`.

```powershell
$archiveOptions = @('--debugger', $debugger, '--debugger-sha256', $debuggerSha256,
    '--trusted-root-sha256', $trustedRootSha256, '--receipt-sha256', $receiptSha256,
    '--policy-target', $policyTarget, '--verification-time', $verificationTime)
if ($null -ne $minimumRootVersion) { $archiveOptions += @('--minimum-root-version', $minimumRootVersion) }
if ($previousCheckpointSha256) { $archiveOptions += @('--previous-checkpoint-sha256', $previousCheckpointSha256) }
if ($requireWindowsPublisher) { $archiveOptions += '--require-windows-publisher' }
if ($journalHeadSha256) { $archiveOptions += @('--journal-head-sha256', $journalHeadSha256) }
$catalogOption = @()
if ($catalog) { $catalogOption += @('--catalog', $catalog) }
$packedJson = & $python -B tools/archive-image-approval.py pack @archiveOptions --collection $collection `
    --publisher-reference $publisherReference --policy $sourcePolicy --receipt $receiptPath --out $archivePath @catalogOption
if ($LASTEXITCODE -ne 0) { throw 'Approval archive publication failed' }
$archiveSha256 = ($packedJson | ConvertFrom-Json).archive_sha256
```

Record `$archiveSha256` independently at publication. On a recovery host,
retrieve it and the other trust inputs from that record, and rebuild
`$archiveOptions` as above. Replay only needs the archive, interpreter,
trusted native executable and private workspace.

```powershell
$replayedJson = & $python -B tools/archive-image-approval.py replay @archiveOptions --archive $archivePath `
    --archive-sha256 $archiveSha256 --private-workspace $privateWorkspace
if ($LASTEXITCODE -ne 0) { throw 'Approval archive replay failed' }
$replayedJson | ConvertFrom-Json | Select-Object status, original_assessment_reproduced,
    original_windows_verification, current_windows_verification
```

Both operations return private JSON. Exit 0 reports `archived` or
`reproduced`, 1 rejects the evidence or an I/O operation, and 2 indicates
invalid arguments or an unsafe or unavailable output. For a Windows-signed
policy, inspect the original and current Windows results individually.
Historical reproduction can succeed when the current host cannot verify
the signer. A failed current check supplies no present-day approval.
See the [archive format and trust inputs](ARCHITECTURE.md#portable-publisher-approval-archives).

`KnLiveDbg.exe --offline !kmon replay-image <directory|managed.kncapture> /json` reruns the recorded
policy against either v1 or v2's retained artifact and ordered raw reads, including
recipes embedded in new claim publication roots. Add `/current` to
perform current reanalysis instead; both policy identifiers and the original
result remain visible. Missing/corrupt artifacts or unsupported original policy
fail explicitly. Loader exclusions, partial reads and conflicting rereads cannot
become completely verified bytes. No live target or original image path is needed.
Exit 0 means successful publication/replay, not that the image is clean; exit 1
means unavailable/failed work and exit 2 means invalid grammar. See
[exact reference replay](ARCHITECTURE.md#exact-image-reference-replay) for limits.
Successful replay also returns a `proof` object with two scoped match/difference
claims, unmet requirements, evidence references and separate coverage ledgers.
Failed replay returns `proof=null`. A supported comparison claim proves neither
execution nor maliciousness; see [image proof](ARCHITECTURE.md#claim-specific-image-proof).

Direct v1/v2 replay also returns `claim_assessment` under
`kn.image_claim_report.v1`: current versioned match/difference policies, exact
original-read references, refutations, missing requirements and seven ledgers.
`original_claim_policy_reproduced=false` separates this derived assessment from
the reproduced comparison. `/current` recomputes comparison normalization and
does not assert that the recorded normalization was reproduced. Failed replay
returns `claim_assessment=null`. See
[direct-image claim policies](ARCHITECTURE.md#common-direct-image-claim-policies).

New direct capture roots also return `original_claim_replay`. Its `reproduced`
status requires the exact recorded registry/policy and complete report equality
after independent replay. Unsupported recorded claim policies or altered reports
fail original replay; `/current` instead reports `not_requested`. Legacy roots
report `not_recorded`. The embedded claim report retains its prepublication
fields; the separate outcome carries the later original-reproduction result and
publication/report hashes. See [original claim publication](ARCHITECTURE.md#original-direct-image-claim-publication).

Successful slice/sweep replay also returns current claim assessments under
`kn.image_claim_policy.slice.v1` or `kn.image_claim_policy.sweep.v1`. They retain
original selected receipts, a stable difference witness, missing requirements
and separate policy/time partitions. A stable local difference survives other
missing or failed ranges; full matching requires the complete scoped evidence.
Slice/sweep `/current` comparison reanalysis remains unsupported. See
[slice and sweep claims](ARCHITECTURE.md#slice-and-sweep-claim-policies).

Eligible new `.knslice`/`.knsweep` files also retain those evaluations in
`kn.image_scope_claim_publication.v1`. `original_claim_replay.status=reproduced`
requires exact recorded policy/report reproduction. Legacy or fallback files
remain `not_recorded`; failed original replay withholds proof and claims. The
2 MiB publication limit includes both the original artifact and report. Publication
events and hunt/session `slice_claims_*` / `sweep_claims_*` counters expose claim
storage failures separately from file and collection outcomes. Journal v3 and later bind
the whole physical file, but replay alone does not check journal membership. See
[slice/sweep publication](ARCHITECTURE.md#original-slice-and-sweep-claim-publication).

`KnLiveDbg.exe --offline !kmon replay-irp <capture.knirp> [/current] [/json]`
replays the original ordered IRP observations. New `kn.irp_claim_publication.v1`
files also require exact original Capture-mode claim reproduction by default.
Unknown claim policies, altered reports or missing original inputs return exit 1
with no matched summary or derived requests/claims. `/current` evaluates current
claims and explicitly leaves original claim reproduction `not_requested`; a
missing reference can then yield bounded, unqualified observations. Bare v2
captures retain their prior behavior and report original claims `not_recorded`.
The JSON separates physical `capture_sha256`, `original_capture_sha256` and
`original_claim_replay` from current `claim_assessment`. Evidence pointers use the
original capture hash. Exit 0 can reproduce negative or inconclusive evidence;
it does not establish execution, lifetime or collection membership. See the
[IRP publication contract](ARCHITECTURE.md#original-irp-claim-publication).

`KnLiveDbg.exe --self-test irp-publication <owned.knirp>` exercises the actual
KMON writer using an existing raw v2 test capture and its fixed sibling reference.
It covers original report publication, capture-budget fallback, unavailable
reference retention, journal closure, counters and temporary-file cleanup. It
does not load a driver. Use a fixture created by `tools/validate-irp-binding.ps1`;
the input files remain unchanged. The command emits JSON and returns 0 on success,
1 on test failure or 2 for invalid argument count.

`KnLiveDbg.exe --self-test capture-scheduler` runs the capture worker using owned
process memory and an absent kernel device. It emits JSON and exits 0 on success
or 1 on failure; extra arguments return 2. No driver is loaded. Runtime
`coverage.pipeline` events expose queue/service distributions through the
`capture_scheduling_json` evidence field. Quantiles are bucket upper bounds,
and urgency thresholds are not latency guarantees. See
[capture scheduling](ARCHITECTURE.md#capture-scheduling-and-latency).

`KnLiveDbg.exe --self-test reference-scheduler` checks execution-reference
admission and the actual drain using owned user memory and an unopened native
backend. It emits JSON and returns 0 on success, 1 on test failure or 2 for extra
arguments. No driver is loaded. `coverage.pipeline.reference_scheduling_json`
reports subject/role quotas, deferred scopes, resident observation debt and
separate successful/failed and normal/shutdown timing. Attempt cooldowns and
failed checks do not count as successful revisits. See
[execution reference scheduling](ARCHITECTURE.md#execution-reference-scheduling)
for retention bounds and unmeasured latency limits.

`KnLiveDbg.exe --self-test image-scheduler` checks production image lookup,
comparison, cursor/debt accounting and scheduling with owned files, synthetic
target bytes and controlled-time cohorts. It emits JSON and returns 0 on
success, 1 on failure or 2 for extra arguments; no driver is loaded. The private
`coverage.pipeline.image_scheduling_json` distinguishes successful slices,
gap-free traversal, failed attempts and pending resident work. Whole-turn and
verifier-stage timing report overruns of the cooperative 25 ms budget, including
minimum page progress and mandatory final checks. See
[image observation scheduling](ARCHITECTURE.md#image-observation-scheduling).

`KnLiveDbg.exe --self-test publication-scheduler` checks the production writer
with owned files and page/bundle reads, synthetic image/IRP inputs, blocked
journal publication and a page byte-budget failure. It emits JSON and returns
0 on success, 1 on failure or 2 for extra arguments; no driver is loaded.
`coverage.pipeline.publication_scheduling_json` reports family rotation, queue
and service timing, explicit local acquisition windows, and separate physical
file/journal outcomes. Per-job `coverage.publication` receipts link those clocks
to the original job ID. Unknown historical acquisition times stay unknown. See
[publication scheduling](ARCHITECTURE.md#publication-scheduling-and-completion-timing).

On development main its `idle_writer` control waits for registration
before each of four admissions and again before stop. A rejected empty
page preserves the current wait. The control uses a 30-second fallback
to expose missed notifications and checks the actual wake counts.
The [normal writer](ARCHITECTURE.md#waking-the-idle-publication-writer)
uses a 10 ms fallback. Run
`python -I -B tools/test-publication-scheduling.py --exe PATH_TO_EXE`
with the matching executable to verify the new control and the existing
completion, recovery and shutdown cases.

The same test also reads 32 distinct pages of its own memory with the writer
started first, then repeats with the writer started after memory release.
It reopens each successful file and compares its bytes. Two-page controls
exercise shutdown, a blocked directory and a depleted writer budget.
`initial_io` and `initial_pages` cover the original mixed workload.
`page_runs` contains each additional run's capture descriptors, raw receipts
and summary. Keep this output private. The independent checks in
[`test-publication-scheduling.py`](../tools/test-publication-scheduling.py)
accept `--exe` with the path to this binary. See
[page clocks and eligibility](ARCHITECTURE.md#page-read-and-publication-timing).

For evidence bundles and image read sets, `artifact_runs` includes a mixed
workload, a blocked journal, surviving auxiliary files and collision,
historical-input and partial-publication controls. The test reopens each
primary file and verifies the original image member against the recovered
journal. `open_artifacts` shows the state after the mixed jobs finish and
before closing the collection. Compare `artifact_io_json` receipts with
`artifact_publication_json` using the
[artifact timing rules](ARCHITECTURE.md#evidence-and-image-publication-timing).

In the same test, `sweep_runs` compares inline and interleaved manifest
publication with two fixed queues and three successive pairs. One queue
has an image, a bundle and a page. The other omits the bundle. Inspect the
actual job order, `sweeps` and the post-join `summary` together. The test
also closes an incomplete sweep and exercises shutdown and collisions on
both the independent file and the manifest. It reopens the journal and
replays the available sweeps after removing the original fixture. See
[image sweep publication turns](ARCHITECTURE.md#image-sweep-publication-turns).

For a separate workload that exercises a full page queue and writer
shutdown during an independent page, see [Measure page backlog](#measure-page-backlog).

`KnLiveDbg.exe --self-test layout-scheduler` checks an owned native layout sweep
and mapping qualification, including a guard page, stale identity, original
expiry, a fresh observation retained for retry, and shutdown separation. Its
JSON places the four initial outcomes in `normal.normal.outcomes` and their
handle calls in `verification_handle_timeline.events`. It runs without a
driver and returns 0 on success, 1 on failure or 2 for extra arguments.
Mapping qualification checks the process identity and region metadata. The
private pipeline fields `layout_collection_scheduling_json`
and `layout_verification_scheduling_json` expose original debt, bounded scopes,
quota deferrals, collection/qualification latency and separate failure samples.
See [layout scheduling](ARCHITECTURE.md#layout-collection-and-verification-scheduling).

`KnLiveDbg.exe --self-test image-preparation` exercises asynchronous PE metadata
and comparison-content workers with owned reference files and synthetic target
bytes. It checks progress beside held workers, replacement and stale results,
native file-lease ownership, original-byte preservation, failure after success,
and queued/running shutdown. It emits JSON and returns 0 on success,
1 on failure or 2 for extra arguments; no driver is loaded. The private pipeline
fields `image_reference_preparation_json` and `image_content_preparation_json`
distinguish metadata/content preparation from actual image verification and
report bounded scopes, backpressure and timing. See
[reference metadata preparation](ARCHITECTURE.md#asynchronous-image-reference-metadata-preparation).
The [content preparation stage](ARCHITECTURE.md#asynchronous-image-reference-content-preparation)
retains the existing final file/content/target checks and closes source handles
before immutable evidence reaches publication.

The `routed_recheck` field in current `main` reports the content queue
for a [file replacement during preparation](VALIDATION.md#routed-reference-recheck-on-2026-12-23).
The first ready lease is discarded before a target read. Only the second
lease contributes a delivery sample. This field is private test output.

Current-main KMON image comparisons preserve original read attempts for clean,
changed and inconclusive slices in private `image-reads/*.knreads` files. Finding/image
coverage fields `read_operation_id` and `read_set_queued_id` link to publication
events (`coverage.image_reads`); a queued ID alone does not mean the file was
written. Hunt JSON `image_read_store` and `coverage.pipeline` report bounded
queue/store loss. Inspect the final `.knreadledger` after stopping. V3 archives
also report exact reference capture and separate publication status in the
shared `image-references/*.knblob` store. A committed raw archive may still have
a failed or missing reference; check both statuses and the reference counters.
V3 also retains original slice/secondary-view inputs. The raw archive itself is
not accepted by `replay-image`. Eligible AMD64/PE64 slices publish a separate
`.knslice`; check recipe publication status and counters independently.

`KnLiveDbg.exe --offline !kmon replay-image ".\evidence\image-reads\reads-COLLECTION-ID.knslice" /json`
replays the original direct or secondary policy from the recorded reads and
shared reference blob. It returns `kn.image_slice_replay.v1` with the actual
policy and an executed-range `kn.image_slice_proof.v1`. Exit 0 includes faithfully
reproduced inconclusive results; it does not mean the whole image is clean.
Missing or contradictory inputs return exit 1 without successful proof. `/current`
is explicitly unavailable for slice recipes. A containing `.knsweep` supports
the graph command above; cross-bundle associations and native loaded-image
lifetime validation remain open. See
[original slice replay](ARCHITECTURE.md#original-kmon-slice-replay).

`KnLiveDbg.exe --offline !kmon replay-image ".\evidence\image-sweeps\sweep-COLLECTION-ID.knsweep" /json`
replays a temporal sweep manifest and its original slice recipes. The
`kn.image_sweep_replay.v1` envelope identifies the manifest separately from recipe
hashes. Inspect membership, comparison and whole-sweep completion independently:
exit 0 can reproduce an incomplete sweep with a missing head or unknown tail.
Missing/corrupt declared artifacts, conflicting target/range/time membership or
failed slice replay return exit 1 without proof. `/current` remains unavailable.
The match claim is limited to scheduled executable ranges and the recorded time
interval. See [sweep manifests](ARCHITECTURE.md#temporal-image-sweep-manifests).

`KnLiveDbg.exe --schema create <image> <pdb> <exact-type> <new-output>` exports a
private `.knschema` package from a matching local AMD64 PE/PDB and the packaged
DIA provider. Names are case-sensitive. It opens no live device and downloads no
symbols. The parent leases and hashes the three artifacts, decodes the bounded
PE identity, and checks the child's result against those exact inputs. The child
reads PE/PDB through approved read-only handles and loads the installed DIA DLL
with its pathname pinned. PDB type parsing runs with a restricted low-integrity
token, private desktop, allowlisted handles/environment, 512 MiB commit limit,
one-process job and 60-second child supervision budget. Parent file hashing has
separate cooperative limits. Unsupported containment or identity mismatch fails
without an in-process fallback. This is not a filesystem or network sandbox.
`KnLiveDbg.exe --schema inspect <package>` verifies the stored checksum and
bounded field relationships without loading DIA or requiring the original files.
Both return canonical `kn.type_schema.v1` JSON on success (exit 0); invalid input,
missing identity, unsafe paths, budget failure or output collisions exit 1.

If symbol startup fails under elevation, compare the same local artifacts
and worker binary in the intended controller context. A worker timeout
or exit before its response leaves the layout unverified. The development
build uses a [detached parser](ARCHITECTURE.md#detached-parser-worker) with
explicit standard handles. See the [comparison procedure](MANUAL_TEST_CHECKLIST.md#parser-startup).

The package hash identifies the canonical payload; it does not authenticate the
publisher. Fields have explicit path arrays, root-relative offsets, storage byte
widths, and separate bit widths. Embedded objects expand to a bounded depth;
pointers and arrays are retained as storage values. Gaps retain unsupported or
unavailable layout portions. No runtime field values or kernel-object validity
are claimed. See [schema contracts and limits](ARCHITECTURE.md#local-type-schema-packages).

Live `dt`/`dtx` layout and scanner field lookups now use the same restricted schema
worker, with parent acquisition from local roots or direct HTTPS SymStore paths.
Exact names take priority; case/leading-underscore aliases and case-insensitive
field paths must be unique. Recursive layout follows embedded members only, up to
the schema's eight-component bound. Unavailable parsing fails without an in-process
fallback. `dt` prints the schema hash, unchecked runtime-invariant status and any
incomplete field coverage. Opaque layout IDs expire when symbol/module state or
the bounded cache changes. See [live layout scope and cache limits](ARCHITECTURE.md#live-type-layout-broker).

Startup symbol preload, `x`, nearest-symbol lookup and wildcard `dt` now query
bounded metadata produced by a restricted symbol-index worker. Exact decorated
names disambiguate overloaded functions; a bare name searches previously indexed
modules. Failed acquisitions remain cached until a symbol-path or module refresh.
`x` and wildcard `dt` report result limits and unavailable modules. Verbose type
lists label `providerTypeId` separately from opaque layout IDs and show the index
hash and unchecked runtime-invariant status. MCP `symbol.search` adds size
availability, index hashes and a coverage note; incomplete results set `truncated`.
See [index scope and limits](ARCHITECTURE.md#live-symbol-and-type-index-broker).

### Measure page backlog

`KnLiveDbg.exe --self-test publication-load` drives the capture and
publication workers on private, owned fixtures without loading a driver.
It emits a single private `kn.publication_load_test.v1` document.
This PowerShell example uses a fresh filename in the current user’s
temporary directory. Run it from the repository root with a Release build.

```powershell
$load = Join-Path $env:TEMP ("kn-load-" + [guid]::NewGuid().ToString('N') + ".json")
& .\x64\Release\KnLiveDbg.exe --self-test publication-load | Set-Content -LiteralPath $load -Encoding utf8
if ($LASTEXITCODE -ne 0) { throw "publication-load failed" }
python tools/analyze-publication-load.py --input $load --require-overlap
if ($LASTEXITCODE -ne 0) { throw "overlap check exited $LASTEXITCODE" }
python tools/test-publication-load.py --input $load
if ($LASTEXITCODE -ne 0) { throw "load controls failed" }
```

On current main the [publication scheduler test](ARCHITECTURE.md#page-read-and-publication-timing)
also checks a name collision, a moved directory and a blocked path
followed by a successful retry. For the time from dispatch to write
and the part of each late page beyond its deadline, use the
[paired backlog reader](BENCHMARK_CORPUS.md#compare-page-setup-and-overruns).
Its limit starts at read entry, while the individual page receipt's
`read_end_to_close_us` starts at read completion.

The two live trials start the writer after observing producer throttling.
Each reads 1,024 pages of the test process. The mixed trial adds an
image and a retained bundle before startup and after observing at least
128, 256 and 384 page completions. The capacity trial queues 512 retained
pages and tries one more. The stop trial requests writer shutdown during
an independent page job while a manifest and a later image are pending.
The test reopens the files after source release and checks the recovered
journal before removing its own fixtures.

For a fresh run with the executable hash in the analysis, use
`python tools/analyze-publication-load.py --exe x64/Release/KnLiveDbg.exe --require-overlap`.
Input replay computes a receipt hash and leaves the binary hash null.
A hash alone cannot authenticate the producer. Keep both the recording
and analysis private. The analyzer returns 1 for an invalid recording.
With `--require-overlap`, exit 3 reports a valid recording in which one
or both live trials lack a positive read and write or flush overlap.
Without that option, inspect `both_loads_overlap` even on exit 0.
The control script runs the interval checks alone when called without
`--input`. See [timing and queue semantics](ARCHITECTURE.md#page-backlog-and-overlapping-calls).

### Measure page reporting

Use a current x64 Release build. Run the following from the repository root
in PowerShell. The private JSON includes per-page timing and content hashes.
The test uses memory from its own process and loads no driver.

```powershell
$report = Join-Path $env:TEMP ("kn-pages-" + [guid]::NewGuid().ToString('N') + ".json")
& .\x64\Release\KnLiveDbg.exe --self-test page-reporting | Set-Content -LiteralPath $report -Encoding utf8
if ($LASTEXITCODE -ne 0) { throw "page-reporting failed" }
python tools/analyze-page-reporting.py --input $report
if ($LASTEXITCODE -ne 0) { throw "page reporting analysis failed" }
python tools/test-page-reporting.py --input $report
if ($LASTEXITCODE -ne 0) { throw "page reporting controls failed" }
```

Each trial reads the same 272 pages, releases the source allocation and
starts the writer. The first consumes events as the writer runs. The other
two hold the consumer until the writer is waiting with 385 events queued.
One resumes consumption. The other requests a global stop and keeps the
consumer idle through all receipt attempts. The latter deliberately loses
17 receipts while retaining all 272 files. The test reopens and compares
each file, then removes its scratch directory.

The analyzer also accepts a fresh [publication-load](#measure-page-backlog)
recording. Use `--exe` in place of `--input` to run the three controlled
trials and hash the executable. Exit 0 means the observed outcomes match
the trial, including intentional loss. With `--require-complete`, missing
receipts still produce the analysis and change the exit code to 3. Invalid
data and older recordings without reporting clocks fail with exit 1.
The [timing definitions](ARCHITECTURE.md#page-reporting-after-file-close)
explain when the pressure sleep is already included.

### Replay diagnostic drains

The current [page-reporting](#measure-page-reporting) and
[publication-load](#measure-page-backlog) self-tests include consumer
batches. The former starts with a zero-budget probe while the request
result is queued. Both retain per-removal times and queue depths only
in the private test data. No driver is needed.

Run this PowerShell example from the repository root with an x64
Release build. Use a fresh private directory for the two recordings.

```powershell
$dir = Join-Path $env:TEMP ("kn-drain-" + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $dir | Out-Null
foreach ($case in 'page-reporting','publication-load') {
    $file = Join-Path $dir "$case.json"
    & .\x64\Release\KnLiveDbg.exe --self-test $case | Set-Content -LiteralPath $file -Encoding utf8
    if ($LASTEXITCODE -ne 0) { throw "$case failed" }
    python tools/analyze-diagnostic-drain.py --input $file
    if ($LASTEXITCODE -ne 0) { throw "drain analysis failed" }
}
python tools/test-diagnostic-drain.py --input "$dir/page-reporting.json" --input "$dir/publication-load.json"
if ($LASTEXITCODE -ne 0) { throw "consumer controls failed" }
```

Use `--exe` instead of `--input` to run the three page-reporting trials
and record the executable hash. Both modes hash the raw input.
`--require-complete` prints the same report but exits 3 for the intentional
loss of 17 page receipts at stop. Complete load recordings exit 0.
Malformed or older input missing consumer observations exits 1 without
an analysis. Older page-reporting recordings remain usable with
`tools/analyze-page-reporting.py`.

Read `drain_metrics` for elapsed time per consumer call and
`wait_decomposition` for resolved page waits. Empty populations have
zero samples and null exact percentiles. The [measurement boundaries](ARCHITECTURE.md#diagnostic-event-consumption)
explain the gap between calls and how a refill changes the relief time.

### Check event ring allocation and recovery

Use an x64 Visual Studio Developer PowerShell at the repository root.
The [standalone test](../tools/kmon-event-ring-selftest.cpp) replaces
allocation functions only in its own process. Keep it separate from
the product and other tests.

```powershell
$dir = Join-Path $env:TEMP ("kn-event-ring-" + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $dir | Out-Null
cl.exe /nologo /std:c++17 /EHsc /W4 /WX /O2 /MD tools\kmon-event-ring-selftest.cpp "/Fo:$dir\ring.obj" "/Fe:$dir\ring.exe"
if ($LASTEXITCODE -ne 0) { throw "ring test build failed" }
& "$dir\ring.exe"
if ($LASTEXITCODE -ne 0) { throw "ring test failed" }
```

The test constructs 2,069 owners before counting allocations.
It compares a deque of individual references with the
[block storage](ARCHITECTURE.md#event-ring-publication), checks
the retained suffix across evictions and swaps, and retries after
each allocation failure. Counts depend on the runtime and build.
The [driverless recording test](#measure-event-recording) also
checks the public query and file paths with a capacity of 257.

For a comparison build, use the following command in the same
developer shell. The default build keeps the deque of individual
references. Setting `KmonEventRingBlocks` to `true` selects the
block layout for this project and separates the build outputs.
The [pressure results](VALIDATION.md#event-ring-blocks-on-2026-12-19)
explain why this remains an experiment.

```powershell
$root = (Get-Location).Path
MSBuild.exe user/KnLiveDbg.vcxproj /nologo /v:minimal /m:2 /p:Configuration=Release /p:Platform=x64 "/p:SolutionDir=$root/" /p:KmonEventRingBlocks=true
if ($LASTEXITCODE -ne 0) { throw "comparison build failed" }
$blocks = Join-Path $root '.build\event-ring-blocks\x64\Release\bin\KnLiveDbg.exe'
& $blocks --self-test record-events | Out-Null
if ($LASTEXITCODE -ne 0) { throw "comparison recording failed" }
```

### Measure event recording

Run these current-main self-tests from the repository root with an x64
Release executable. They need no driver. Keep the raw files, timing
reports, hashes and encoded test rows private.

```powershell
$dir = Join-Path $env:TEMP ("kn-record-" + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $dir | Out-Null
foreach ($case in 'record-events','page-reporting','publication-load') {
    $file = Join-Path $dir "$case.json"
    & .\x64\Release\KnLiveDbg.exe --self-test $case | Set-Content -LiteralPath $file -Encoding utf8
    if ($LASTEXITCODE -ne 0) { throw "$case failed" }
    python tools/analyze-record-events.py --input $file
    if ($LASTEXITCODE -ne 0) { throw "event analysis failed" }
}
python tools/test-record-events.py --input "$dir/record-events.json" --input "$dir/page-reporting.json" --input "$dir/publication-load.json"
if ($LASTEXITCODE -ne 0) { throw "event controls failed" }
```

`record-events` uses one prefilled queue per trial without collector
workers. The test compares the previous and current encoders on each
retained event, alternating which one runs first. It closes and reopens
the log files and compares them with the ordered ring export. Additional
trials exercise shutdown, rotation, open and write failures, display
suppression, throttling, eviction and filtering. Two publishers also
pause before logging. The test evicts one event and clears the ring
before allowing both publishers to finish. The analyzer regenerates
the lines from the first synthetic row and checks hashes and file sizes.

The same native test holds an earlier [file turn](ARCHITECTURE.md#order-of-concurrent-kmon-file-writes)
until two later writers are waiting. It saves both rows, clears the ring,
releases the unused turn and sends 32 more events from two threads.
The closed file must equal the two consecutive exports byte for byte.
These test rows stay outside the 12 timed trials. For a background run,
compare the private file with the ring export after stop, before any
sorting or deduplication. Check ring drops and rotation first.

`page-reporting` and `publication-load` exercise the workers. Their reports
also retain the [drain checks](#replay-diagnostic-drains). Read
`record_stage_metrics` separately for normal and shutdown work. Each
distribution gives sample count, total, maximum and nearest-rank
percentiles in microseconds. Missing intervals have zero samples and
null percentiles. See [recording boundaries](ARCHITECTURE.md#recording-a-diagnostic-event).

With `kn.diagnostic_drain.v3`, the private trace records `pop_check_us`
before each removal and `exit_check_us` for budget and empty exits.
Subtract `drain_start_us` before converting to milliseconds. Use the
decision time for the budget test. A removal can finish late even
when the consumer checked in time. At the 512-item limit there is no
exit check.

With `kn.diagnostic_drain.v2` or v3, inspect `first_budget_check` in each
phase of the recording report. Compare `calls`, `nonempty` and
`first_budget_exits`. The remaining calls found an empty queue.
`from_prepared` covers the time from setup completion to the first
[budget check](ARCHITECTURE.md#first-diagnostic-budget-check).
`to_first_pop` starts at that check and includes only nonempty calls.
`budget_to_return` covers the rest of the measured drain for first-check
budget exits. All three distributions use microseconds. The drain
summary's older `to_first_pop` starts at entry and overlaps these spans.

With `kn.record_cost.v4`, check `watch_snapshot` on each removal.
In the fixed workloads, only the four deliberately filtered events
take a [watch snapshot](ARCHITECTURE.md#watch-lists-during-recording).
Expect zero samples for `watch_lock` and `watch_copy` in the other
trials. Versions 1 through 3 took both measurements on every call.
The native test also holds the watch lock during a coverage recording
and checks PID and name matches, removal of a watched name, active
watch accounting and producer ID precedence.

With versions 3 and 4, inspect `ring_publication` for each phase.
It gives six stage distributions and the two [publication spans](ARCHITECTURE.md#event-ring-publication).
The `evict` trial has 12 insertions into four slots. Its last eight
events each have a detach and a release. The other trials have no
samples for these two stages. Earlier versions retain the original
`ring_lock` and `ring_store` intervals.

For current main, capture and publication events keep the original
[observation context](ARCHITECTURE.md#observation-fields-in-the-event-ring)
in the private ring. The log and saved JSONL still contain the
expanded fields. Compare whole record time as well as `observation`,
`encode` and `output`. In the formatter comparison, the reference
uses the expanded event and the current formatter merges defaults
while writing the line. Both must produce identical UTF-8 bytes.
The additional checks cover producer overrides, optional arrival
and mapping fields, embedded NULs and display after eviction.

With versions 2 through 4, inspect `prepare_part_metrics` and
`longest_prepare` in each phase. The latter identifies the first
longest preparation by removal number. It gives the duration of each
part, the whole call, the time including both CPU queries and the
counter change for that call. An empty phase has no longest event.
`record_cpu_samples` distinguishes unavailable pairs from measured
pairs with no change. Multiply `elapsed_100ns` by 0.1 to express the
sum in microseconds.

For new private trials, inspect [`pop_handoff_metrics`](ARCHITECTURE.md#from-queue-removal-to-record-entry)
in the drain, recording and mixed load reports. `entry_parts` partitions
the time between removal and entry into the recording call. The five
parts can include time off CPU. Check `deferred_crossings` against
`notice_counts`. Several crossings can share one deferred notice.

On current main, `kn.pop_handoff.v2` also records the
[request and acquisition](ARCHITECTURE.md#before-a-diagnostic-removal)
of the diagnostic queue lock. `pop_lock_parts_us` covers successful
attempts and `empty_lock_parts_us` covers empty attempts. Both are
absent on v1. The [backlog example](BENCHMARK_CORPUS.md#inspect-diagnostic-lock-timing)
shows how to match a peak to its drain. The same commands and exit
codes apply.

`writer_handoffs` lists each resolved page wait. `previous_entry_us`
clips the preceding event's five parts to the wait before the next
removal. Add `other_to_first_pop_us` to obtain that wait to first
removal. A null `deferred_notice` means no deferred signal was tied
to the last crossing. If present, compare `resume_position` with
`notice_bracket_us`. Only `after` gives a positive delay from
the end of the bracket. Earlier inputs omit these metrics. See the
[paired replay](VALIDATION.md#deferred-writer-notifications-on-2026-12-17).

The [page backlog report](BENCHMARK_CORPUS.md#compare-producer-progress-with-consumer-cycles)
joins these removals to producer activity. In each observed slot,
`unlock_bounds.post_unlock_intervals` covers only positive lower
bounds. `fill_observations` tracks the first queue fill publication
and the actual decision in the idle window separately. Compare
`writer_overlaps` with the corresponding page waits. A null
`cycle_interval` means the recording lacks a cycle profile.
An `unmeasured` interval has a profile but no qualifying pair.

The record analysis reports `classification_schema` for each marked
trial. Version 1 records eager assignments. In version 2 capture and
publication events discard conflicting producer entries and defer
expansion until output. Keep trials from one executable together. The
reader rejects mixed versions within one input.

On current main, [classification timing](ARCHITECTURE.md#timing-event-classification)
adds `classification_metrics` and `longest_classification` to each
phase. The longest entry gives the first removal with the maximum
classification time, its duration in microseconds and its four parts.
An empty phase has a null entry. Use the removal number to look up
the entire call. The longest preparation can be a different event.

For the [mixed writer workload](#check-page-writer-wakeups), read
`record_preparation` in the load report. Both the load report and
[consumer gap report](#replay-time-between-drains) include
`wait_during_record` for worker trials. It measures the overlap of
each resolved writer wait with each part and with the rest of the
recording call. A wait spanning two calls can include both. See the
[paired results](VALIDATION.md#event-preparation-on-2026-12-16).
Version 1 record costs replay without this detail.

`--exe` runs just `record-events` and hashes the executable. Both input
modes hash the raw recording. A successful analysis exits 0. Adding
`--require-complete` returns 3 with the report if page receipts are
missing, including the deliberate stop case. Inconsistent data and
older recordings without stage clocks exit 1 without a report. The
earlier drain analyzer remains available for recordings with drain
batches alone.

### Replay time between drains

Use an x64 Release build from current main. The [consumer gap
analysis](../tools/analyze-consumer-gaps.py) reads the same private
self-tests as [event recording](#measure-event-recording). All three
run without a driver. Run from the repository root and keep both
recordings and reports private.

```powershell
$dir = Join-Path $env:TEMP ("kn-gaps-" + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $dir | Out-Null
foreach ($case in 'record-events','page-reporting','publication-load') {
    $file = Join-Path $dir "$case.json"
    & .\x64\Release\KnLiveDbg.exe --self-test $case | Set-Content -LiteralPath $file -Encoding utf8
    if ($LASTEXITCODE -ne 0) { throw "$case failed" }
    python tools/analyze-consumer-gaps.py --input $file
    if ($LASTEXITCODE -ne 0) { throw "gap analysis failed" }
}
python tools/test-consumer-gaps.py --input "$dir/record-events.json" --input "$dir/page-reporting.json" --input "$dir/publication-load.json"
if ($LASTEXITCODE -ne 0) { throw "gap controls failed" }
```

Use `--exe` in place of `--input` to run just `publication-load` and
check the executable hash. The analyzer hashes the raw input in both
modes. Exit 0 indicates successful replay. With `--require-complete`,
missing page receipts return 3 with a report. Malformed data or a
recording missing the new clocks returns 1 without a report. Older
recordings remain usable with their original analyzers.

- `gap_metrics` splits the time between consecutive drains. Compare
  normal and shutdown groups separately. `status_costs` includes the
  final call, even when there was only one drain. The prefilled
  `record-events` queue suppresses status publication.
- `caller_metrics` measures work on the calling thread of the two
  worker tests. `wait_outside_stages` clips this work, call entry and
  status intervals to each resolved writer wait. A zero overlap counts
  for that wait. Unassigned time stays in `other_caller`. Stopped waits
  have no resume time. Their count remains separate.
- For fresh page requests, `observation_delays` measures from just before
  submission to the first read and the first file close. The last
  interval starts at the end of that read. Retained input has no new
  source observation and returns null. These delays include thread
  startup and any deliberate fixture barriers.

See the [clock boundaries](ARCHITECTURE.md#time-between-diagnostic-drains)
and [paired measurements](VALIDATION.md#time-between-drains-on-2026-12-16).

### Compare image drain policies

Run the current main x64 Release executable from the repository root.
The driver-free test runs the same four trials as `publication-load`.
Only the mixed trial varies. Keep raw JSON and analysis reports private.

| Mode | Nonempty queue before a later scan | Waiting for progress after writer startup |
| --- | --- | --- |
| `baseline` | Start the scan | Sleep for 1 ms |
| `drain` | One drain, then scan | Sleep for 1 ms |
| `notify` | Start the scan | Wait for depth 32 or 1 ms |
| `both` | One drain, then scan | Wait for depth 32 or 1 ms |

```powershell
$dir = Join-Path $env:TEMP ("kn-image-drain-" + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $dir | Out-Null
$files = @()
foreach ($mode in 'baseline','drain','both','notify') {
    $file = Join-Path $dir "$mode.json"
    & .\x64\Release\KnLiveDbg.exe --self-test image-drain $mode | Set-Content -LiteralPath $file -Encoding utf8
    if ($LASTEXITCODE -ne 0) { throw "$mode failed" }
    $files += $file
}
python tools/analyze-image-drain.py --input $files[0]
if ($LASTEXITCODE -ne 0) { throw "baseline replay failed" }
python tools/test-image-drain.py --input $files
if ($LASTEXITCODE -ne 0) { throw "image drain controls failed" }
```

For one new run, use `--exe` and `--mode` together in place of `--input`.
The [analyzer](../tools/analyze-image-drain.py) checks the executable
digest before and after the run and includes it in the report. Offline
replay hashes the recording only. The native test checks reopened bytes,
image manifests, bundles and journal recovery before removing the
temporary inputs and outputs. Malformed or incomplete trials return 1
without an analysis report. Incorrect command syntax returns 2.

To compare modes, pass the recording paths to `--input` in execution
order. Use all four rows below once or repeat the whole sequence. Give
each recording a unique path. The four-file example above exercises the
controls and covers the first row only.

```text
baseline drain    both     notify
drain    notify   baseline both
notify   both     drain    baseline
both     baseline notify   drain
```

Retain the executable hash, environment and actual launch order separately.
The analyzer checks mode order and rejects repeated mixed page timelines,
including reformatted copies of a recording. It cannot
authenticate the host, binary or chronology from the files. Each mode
summary pools all mixed pages for the close latency percentiles and all
three post-start images per run for `image_delays`. Inspect
`image_drain_runs` for individual runs and `queue_wait_returns` for
observed threshold counts. See the [clock definitions](ARCHITECTURE.md#diagnostic-work-before-an-image-comparison)
and [measured tradeoffs](VALIDATION.md#image-drain-comparison-on-2026-12-16).

### Replay analysis turns

Use a current main x64 Release build from the repository root.
`--self-test analysis-load rotation` schedules diagnostics and the
three later scans in the [mixed publication workload](#compare-image-drain-policies).
`--self-test analysis-load peers` also queues 640 inert timeline records
and 640 empty threat-intelligence records at each of the three page
barriers. A single ingestion call can take at most 512. The first image
precedes writer startup. Both commands run without a driver.
Keep all records and reports private.

```powershell
$dir = Join-Path $env:TEMP ("kn-rotation-" + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $dir | Out-Null
foreach ($mode in 'rotation','peers') {
    $file = Join-Path $dir "$mode.json"
    & .\x64\Release\KnLiveDbg.exe --self-test analysis-load $mode | Set-Content -LiteralPath $file -Encoding utf8
    if ($LASTEXITCODE -ne 0) { throw "$mode failed" }
    python tools/analyze-analysis-load.py --input $file
    if ($LASTEXITCODE -ne 0) { throw "$mode replay failed" }
}
python tools/test-analysis-load.py --input "$dir/rotation.json" "$dir/peers.json"
if ($LASTEXITCODE -ne 0) { throw "analysis load checks failed" }
```

The [analyzer](../tools/analyze-analysis-load.py) returns one report
on success. For a new run replace `--input` and its path with
`--exe` and the executable path plus `--mode rotation` or `--mode peers`.
It checks the executable hash before and after execution in that mode.
Both forms include the input digest. Invalid recordings return 1 without
a report. Argument errors return 2.

Within `stage_opportunities`, `calls` includes attempts with zero
items. `empty_at_selection` counts a status-only selection even if
items arrive during the call. `no_progress` counts calls that actually
handled zero items. These sets can overlap. For pipeline events,
`observed_to_first` runs from first observed nonempty depth to first
removal. `revisit` runs from the last removal of a productive call to
the first of its successor while depth stays nonzero at checks.
`dispatch_to_pop` starts at consumer entry. For other stages the trace
uses entry to the successful call as the progress timestamp. A
non-live timeline input is discarded by the source check. Removing
it exercises queue service without contributing a live event.

`scheduled_images` reports the delay from the page writer's return
to admission, first read and manifest completion. The trace separates
the delay before admission from the subsequent wait to read. Check
`shutdown_pops`, `writer_wait` and `read_end_to_close` alongside the
[stage counters](ARCHITECTURE.md#observed-ready-intervals).
See the [bounded results](VALIDATION.md#analysis-rotation-on-2026-12-16).

### Compare image preparation

Use the same build and working directory as [analysis rotation](#replay-analysis-turns).
The two `preparation-load` modes use its `peers` input and the same
first image before writer startup. Both read only owned test data.
In `blocking`, the test callback waits for both file operations.
In `overlap`, admission queues metadata. A later poll can submit the
content request. A subsequent readiness check must observe prepared
content. Both modes also check that one of the two routine recording
slots is free before offering an image to the scheduler. Other inputs
can run in the meantime. Keep the recordings and reports private.

```powershell
$dir = Join-Path $env:TEMP ("kn-preparation-" + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $dir | Out-Null
foreach ($mode in 'blocking','overlap') {
    $file = Join-Path $dir "$mode.json"
    & .\x64\Release\KnLiveDbg.exe --self-test preparation-load $mode | Set-Content -LiteralPath $file -Encoding utf8
    if ($LASTEXITCODE -ne 0) { throw "$mode failed" }
    python tools/analyze-analysis-load.py --input $file
    if ($LASTEXITCODE -ne 0) { throw "$mode replay failed" }
}
python tools/test-preparation-load.py --input "$dir/blocking.json" "$dir/overlap.json"
if ($LASTEXITCODE -ne 0) { throw "preparation load checks failed" }
```

The analyzer also accepts `--exe` with `--mode blocking` or
`--mode overlap` to start a fresh run. It checks the two queues'
[transfer totals](ARCHITECTURE.md#image-preparation-and-delivery)
including the bootstrap image. The report separates `bootstrap` from
the three scheduled `preparation_waves`. `slot_denials` counts checks
with both slots held. `slot_check_span_us` spans the first check through
the successful one. It includes work on other inputs between checks.
The raw `slot_checks` also show the interval of each probe.
For each wave, compare
`before_compare_us` inside the image callback with `compare_us`
inside the scan. The scan includes final checks, reading, comparison
and queueing the recording. The writer can publish later. Use
`scheduled_images` for the full delay from page return to first read
and manifest completion. See [measurements](VALIDATION.md#image-preparation-on-2026-12-16).

### Check page writer wakeups

Use the current main x64 Release executable. The `pressure` mode adds
a writer notice to the `handoff` workload. Both use the same early file
requests, synthetic inputs and temporary files. No driver is needed.
Keep the output and any saved input files private.

```powershell
python tools/analyze-analysis-load.py --exe .\x64\Release\KnLiveDbg.exe --mode pressure
if ($LASTEXITCODE -ne 0) { throw "pressure analysis failed" }
```

To check [consumer cycle samples](ARCHITECTURE.md#cycle-samples-during-a-late-wake)
on one owned workload, use the following command on current main.

```powershell
python tools/analyze-analysis-load.py --exe .\x64\Release\KnLiveDbg.exe --mode pressure-cycles --writer-waits
```

This runs `--self-test idle-load pressure-cycles`. Under
`consumer_cycle_observations`, check `open_win32`, `samples`,
`failed_samples` and `capacity_reached` before interpreting
`late_wakes` and `last_records`. Each late wake identifies the
one-based window and request. Its `writer_overlaps` refer to page
numbers starting at one. An empty `cycle_increases` list can mean
equal counts or no usable pair. Read `observation` to distinguish
them. Use the [paired procedure](BENCHMARK_CORPUS.md#compare-the-cost-of-cycle-sampling)
to compare timing with and without the observer. Keep raw input and
both reports private.

To add [consumer state observations](ARCHITECTURE.md#consumer-state-samples-during-a-late-wake)
on current main, use the following command on an owned test host.

```powershell
python tools/analyze-analysis-load.py --exe .\x64\Release\KnLiveDbg.exe --mode pressure-state --writer-waits
```

This runs `--self-test idle-load pressure-state`. Each state query reads and
clears a temporary system process snapshot. The private report retains
only the test consumer's state, timing and status for that query.
Under `consumer_cycle_observations`, check `state_queries` for errors,
query time and late wakes without a successful sample. For each late
wake, `state_observations` lists interior samples and boundary query
numbers separately. Repeated values leave gaps between samples.
The mixed recording also captures [dispatch counter reads](ARCHITECTURE.md#context-switches-during-a-queue-wait)
when available. Use the [paired procedure](BENCHMARK_CORPUS.md#compare-cycle-and-state-sampling)
to compare both modes and the [backlog reader](BENCHMARK_CORPUS.md#inspect-context-switches-during-waits)
to check the counter deltas against the recorded waits.

In the same load report, `record_preparation` includes the classification
breakdown for each phase. `wait_during_classification` measures how much
of each resolved writer wait coincides with each part. Their sums must
match the classification entry in `wait_during_record`. Keep the four
parts separate from the parent when adding up wait time. Earlier inputs
omit the breakdown. See the [paired example](VALIDATION.md#event-classification-on-2026-12-17).

On current main, `last_record_dispatch` in a pressure report counts
nonempty extra drains in `eligible_records`. Each contributes once
to `with_switch`, `without_switch` or `unavailable`. A failed profile
start leaves the samples empty and the entire population unavailable.
Earlier recordings omit this section.

In the [per-call report](BENCHMARK_CORPUS.md#inspect-the-last-event-in-an-extra-turn),
`dispatch_status` distinguishes `not_recorded`, `profile_unavailable`,
`read_failed` and `measured`. Only the last supplies a numeric
`switch_delta`. Compare it with the CPU time change in units of
100 ns. Neither count gives the duration of a scheduling delay.

Current main gives the event stage up to 25 ms. Content submission
and the diagnostic queue share the [steady clock](ARCHITECTURE.md#first-diagnostic-budget-check)
inside that allowance. For older drain formats the reader also
recognizes [experimental recordings](VALIDATION.md#diagnostic-time-during-idle-windows-on-2026-12-17)
that declare `diagnostic_idle_budget` in the mixed v11 trial.
For those files, `diagnostic_idle_budget.extended_drains` counts the
verified 50 ms grants. Zero means none qualified. Without that
declaration, the reader omits the field and rejects longer grants.
A late callback alone never qualifies.

Compare `idle_timing.writer_wakeups` with [the file controls](#compare-content-submission-times).

- `writer_wait_us` ends when the writer observes space. The first
  removal below the threshold can occur earlier. `first_crossing_us`
  measures that delay from the start of each wait.
- `wait_in_condition_us` counts the overlap of each writer wait with
  the analysis worker's condition waits. `wait_to_notice_us` and
  `wait_to_claim_us` cover notices that reached a queue check.
- `pressure_turns` counts extra turns with a current writer notice.
  `first_relief_in_turn` counts those that crossed below the threshold
  during that turn. `page_only_relief` excludes turns with a file hint.
- On current main, `early_writer_claims` counts writer hints taken before
  the image sweep tick. `early_writer_relief` counts those followed by
  the first crossing in that extra turn. The removal itself can be
  later than the sweep tick.
- `writer_wait_parts` splits the sum of `wait_in_condition_us` across
  waits for a notice, the sweep tick and the end of the interval.
  Each has `before_us` up to its requested deadline and `late_us` after it.
  See the [paired runs](VALIDATION.md#writer-wakeups-before-the-image-sweep-on-2026-12-16).

To check a single wait, run the owned worker trial. The analyzer
checks the native `writer_idle` record for a consumer already waiting
when the writer reaches the threshold, the first removal and the
final stop. This trial sets the next image sweep beyond the entire wait.

```powershell
python tools/analyze-analysis-idle.py --exe .\x64\Release\KnLiveDbg.exe
if ($LASTEXITCODE -ne 0) { throw "idle worker analysis failed" }
```

Older recordings without writer counts still replay. See the
[queue rules](ARCHITECTURE.md#page-writer-pressure) and
[paired measurements](VALIDATION.md#page-writer-pressure-on-2026-12-16).

### Inspect writer waits by page

For an idle-load recording from version 4 onward, add `--writer-waits`
to the [analysis replay](#inspect-analysis-waits). For example, use
one original private pressure recording. Here `$series` is the
[registered directory](BENCHMARK_CORPUS.md#register-mixed-load-limits).

```powershell
$raw = Join-Path $series 'slot-01.raw.kncampaign'
$result = python tools/analyze-analysis-load.py --input $raw --writer-waits
if ($LASTEXITCODE -ne 0) { throw "writer wait replay failed" }
$detail = ($result | ConvertFrom-Json).writer_intervals
$detail.episodes | Select-Object writer_page, wait_to_resume_us, to_first_relief_us, between_reliefs_us, last_relief_to_resume_us
$detail.episodes | ForEach-Object { $_.condition_intersections }
```

The ordinary report stays intact. `writer_intervals` adds a private
`kn.writer_intervals.v1` report for the mixed run. An unthrottled run
has an empty `episodes` array. `writer_page` counts all page jobs from
one in recording order. The three intervals after `wait_to_resume_us`
in the example sum to that duration. `additional_reliefs` counts
further crossings from 384 to 383 before the writer resumed. Two
crossings can share a timestamp. See [page writer pressure](ARCHITECTURE.md#page-writer-pressure)
for the admission and stop rules.

`condition_intersections` lists only positive overlaps with a consumer
wait. Window and request numbers start at one and include skipped
requests in the numbering. `overlap_begin_us` and `overlap_end_us`
are relative to the start of the writer wait. A positive
`writer_start_minus_deadline_us` means the writer started waiting
after the consumer's deadline. `consumer_return_lag_us` covers the
whole late return. The fields `before_us` and `late_us` split the
overlap at the deadline.
For an end wait, `end_relock_us` is the part after the stop condition
returned, and `end_relock_late_us` is its late portion. These parts
already contribute to the overlap. The clocks cannot identify why
the consumer returned late.

When a notice or due wait has a `notice_handoff`, its five durations
split the **same overlap** by stage. The signed post, notification
and wake offsets are relative to the writer's start. A negative value
places the reading before this writer waited. The post and notification
offsets are null when there was no eligible publication. Use the
[wait breakdown](#inspect-analysis-waits) for the complete request.

### Check one writer wait control

Use [the private recording procedure](BENCHMARK_CORPUS.md#collect-a-writer-wait-control)
and the saved SHA-256 for the exact file. The [reader](../tools/analyze-writer-wait.py)
accepts the ordinary v11 pressure recording or the separately
marked delayed consumer. Select the original mode explicitly.

```powershell
python -I -B tools/analyze-writer-wait.py --input $delayed --sha256 $delayedHash --mode pressure-wait
python -I -B tools/analyze-writer-wait.py --input $ordinary --sha256 $ordinaryHash --mode pressure
```

Inspect each exit code and JSON report separately. Exit 0 requires
all six diagnostic maxima within the inclusive reference limits.
Exit 2 with a report indicates an excess or inconclusive coverage.
Argument errors can also exit 2, without a report. Invalid inputs,
including a mode or digest mismatch, exit 1 without a report.
The ordinary recording can legitimately have a null
`maxima.writer_wait_us` and zero `maxima.run_wait_us`. The delayed
control must show a positive initial wait.

`wait_gate` covers the delay before the first consumer poll.
`waits` lists the actual page waits. Each includes the duration to
the first removal, time from that removal to relief and the remaining
time to resume. Keep these [measurements](ARCHITECTURE.md#writer-wait-control-before-the-first-poll)
separate from the synchronous KMON event log and the results of
registered evaluations.

### Inspect analysis waits

Run the current main x64 Release build on owned test inputs. The
command uses temporary files and synthetic images without a driver.

```powershell
python tools/analyze-analysis-load.py --exe .\x64\Release\KnLiveDbg.exe --mode handoff
if ($LASTEXITCODE -ne 0) { throw "handoff analysis failed" }
```

The [file controls](#compare-content-submission-times) and
[writer mode](#check-page-writer-wakeups) support this report. Keep the
recordings and reports private. Version 2 added `wait_requests` and
`idle_timing.wait_breakdown`. The reader still accepts versions 1 through 8
with their original timing rules.

After [registering mixed load limits](BENCHMARK_CORPUS.md#register-mixed-load-limits),
use `idle_load_campaign.py evaluate` with the saved plan and snapshot
hashes to check the whole series. The [counting rules](ARCHITECTURE.md#registered-pressure-runs)
cover results missing from the individual recordings and runs without
a writer wait. To measure cumulative waits and page read-to-close times
across two builds, use a separate [paired pressure plan](BENCHMARK_CORPUS.md#compare-two-idle-load-builds).
To compare the timing of a fresh queue crossing with the same executable,
use the [single-build procedure](BENCHMARK_CORPUS.md#compare-fill-timing-on-one-build).
The owned control uses `--self-test idle-load pressure`. The alternative
uses `--self-test idle-load pressure-midpoint`. To inspect one alternative
run, use `python tools/analyze-analysis-load.py --exe .\x64\Release\KnLiveDbg.exe --mode pressure-midpoint --writer-waits`.
The live worker keeps its existing policy.

To compare queue depths, register the [early notification trial](BENCHMARK_CORPUS.md#compare-two-queue-depths-on-one-build).
The mixed trial of `--self-test idle-load pressure-early` uses
128 events for both entry and fresh crossings. Inspect one recording
with the [analysis reader](../tools/analyze-analysis-load.py).

```powershell
python tools/analyze-analysis-load.py --exe .\x64\Release\KnLiveDbg.exe --mode pressure-early --writer-waits
```

Check for `diagnostic_fill_depth` equal to 128 in the report.
The default trigger and the shutdown comparison limit stay at 256.

For the [sampled comparison](BENCHMARK_CORPUS.md#compare-queue-depths-with-state-samples),
use `--self-test idle-load pressure-early-state` to record the same
128-event trigger with consumer cycles, states and dispatch readings.
Inspect one run with the following command.

```powershell
python tools/analyze-analysis-load.py --exe .\x64\Release\KnLiveDbg.exe --mode pressure-early-state --writer-waits
```

The control mode is `pressure-state` at 256. To see the phase in
which each [ordinary poll gap](ARCHITECTURE.md#ordinary-poll-gaps-and-wake-times)
crossed the registered limit, use the backlog report for the series.

On a current build the state modes also report the
[time inside each observation](ARCHITECTURE.md#time-inside-a-state-observation).
Look for `observer_timing_us` in `consumer_cycle_observations.state_queries`.
A [v7 comparison](BENCHMARK_CORPUS.md#measure-state-queries-and-sampling-waits)
requires those clocks on both sides.

On current main, [`--observer-cost`](BENCHMARK_CORPUS.md#compare-consumer-sampling-at-depth-128)
on the paired controller registers `pressure-early` followed by
`pressure-early-state` in the first pair. The second pair reverses
their order. Both modes use depth 128 and immediate service. Only
the candidate has a 5 ms sampling period. In the evaluation and
backlog reports, `observer_timing_required_by_side` is false for
the baseline and true for the candidate.

Use `--self-test idle-load pressure-held-state` to reserve the extra
diagnostic turn until the midpoint for either eligible entry backlog
or a fresh fill. The [v8 comparison](BENCHMARK_CORPUS.md#compare-when-to-use-the-extra-turn)
pairs it with `pressure-early-state` at the same depth of 128.
Both modes collect the observer clocks. The live worker keeps its
256-event trigger and immediate service.

```powershell
python tools/analyze-analysis-load.py --exe .\x64\Release\KnLiveDbg.exe --mode pressure-held-state --writer-waits
```

Use [page backlog replay](BENCHMARK_CORPUS.md#explain-a-page-backlog)
to see which earlier jobs occupied the writer before dispatch. For an
observed slot, inspect the extra turns and stop-only waits in
`end_wait_drains`. Several waits can follow one turn.

For image and sweep work, `writer_files.measured_verifications`
counts fresh journal calls that include member checks. The
[backlog example](BENCHMARK_CORPUS.md#compare-a-flush-with-the-pages-waiting-for-it)
compares elapsed time with the part that overlapped the P99 page's
queue wait. Older receipts retain their original timing detail.

For the [ranked page deadline](BENCHMARK_CORPUS.md#inspect-a-late-p99-page),
inspect `writer_files.p99_overrun` in each observed slot. It is null
if the page closed on time. The arm summary lists the late slots in
`writer_files.p99_deadlines.late_p99_slots`.

The [paired backlog reader](BENCHMARK_CORPUS.md#compare-writer-waits-after-extra-turns)
adds `post_turn` to observed slots and their arm summaries. It splits
writer time to the next pop around the first attempted end deadline
and wake. `post_turn_comparison` uses both launch orders. With
insertion clocks, inspect `turn_occupancy` for the depth bounds,
arrivals strictly between deadline and wake, and any return to the
writer threshold [after the last pop](ARCHITECTURE.md#queue-depth-and-writer-waits-after-an-extra-turn).
Missing slots contribute no time or occupancy. Exit codes and the six
registered limits are unchanged.

On current main, `writer_first_pop.page` and `writer_first_pop.run`
separate each clock's excess before the first removal, through the last
downward crossing, and through resume. An observed slot lists only waits
with positive excess on that clock. Each arm sums the durations and groups
pre-removal time by step in `first_pop_steps_us`. The [notification example](BENCHMARK_CORPUS.md#inspect-overruns-before-the-first-removal)
uses the existing backlog output. Neither the limits nor the exit codes change.

On current main, [writer_queue_arrivals](BENCHMARK_CORPUS.md#identify-arrivals-before-a-writer-wait)
identifies which events brought the diagnostic queue to the writer threshold.
In each observed slot, match `writer_page` to the wait timeline. Compare
`first_drain_number` with `relief_drain_number` before interpreting the gap.
Each arm reports the measured runs and the number of waits by threshold source.
The fields use the same backlog command and require no new capture options.

On current main, `writer_progress.writer_wait_timeline` lists each
resolved page wait in order. `run_wait_crossing` identifies the first
page and interval past the cumulative limit, or is null if no limit
was crossed on that clock. The [replay example](BENCHMARK_CORPUS.md#locate-a-writer-wait-limit)
uses the existing backlog command, limits and exit codes.

On current main, [`writer_limit_shutdown`](BENCHMARK_CORPUS.md#trace-shutdown-events-after-a-writer-limit)
in the same backlog report shows which events from the final drain
were already queued at the cumulative wait limit. Each arm groups
observed slots by the two limits. Use `unobserved_slots` alongside
those groups. The command and registered verdict are unchanged.

The [diagnostic budget report](BENCHMARK_CORPUS.md#inspect-diagnostic-budget-expiry)
is part of the same backlog output on current main. In an observed
slot, `diagnostic_budgets` lists the turns that dispatched diagnostics.
Check `exit_reason` before using `budget_expiry`. The arm summary
separates ordinary and extra turns. Inspect `queue_at_expiry` for
work already queued and `overrun_progress` for work during the delay
to the next check. Missing insertion clocks leave those measurements
unavailable. The registered verdict and exit codes are unchanged.

To locate the first event beyond the registered shutdown limit, read
[`shutdown_origin.shutdown_excess`](BENCHMARK_CORPUS.md#compare-queue-depth-with-the-shutdown-limit).
Inspect `turn_occupancy.shutdown_crossing` for each measured end wait.
The private [diagnostic queue report](BENCHMARK_CORPUS.md#measure-diagnostic-queue-time)
also shows time from locked insertion to removal and the wait
requests that overlap the oldest event in each drain class.
Use `shutdown_origin.shutdown_boundaries` to compare the first
over-limit survivor with the deadline, wake and return independently.
To count time behind earlier work once across overlapping overdue
pages, use [`late_queue`](BENCHMARK_CORPUS.md#compare-concurrent-waits-of-overdue-pages).
The original `page_cost` breakdown counts that time per affected page.

On current main, `--self-test idle-load pressure-short-writing-unpaced`
and `--self-test idle-load pressure-short-writing-paced` compare
two 192-page queues on an owned fixture without a driver. The
second mode limits new reads using completed diagnostic drains.
Both write private `kn.page_pacing_test.v1` recordings to stdout.
[Replay one recording or compare blocks of four](BENCHMARK_CORPUS.md#compare-page-pacing)
with `tools/analyze-page-pacing.py`. The report uses `kn.page_pacing.v1`.
The production collector keeps its current queue and wait policy.

On current main, use `--self-test idle-load pressure-short-writing-flush-fixed`
and `--self-test idle-load pressure-short-writing-flush-adaptive`
for the driver-free [flush comparison](BENCHMARK_CORPUS.md#compare-flush-feedback).
Both pace reads after diagnostic drains and record recent flush times.
Only the adaptive mode applies the extra limit. Keep stdout
(`kn.page_pacing_test.v2`) and the `tools/analyze-page-pacing.py`
report (`kn.page_pacing.v2`) private. Use one version per comparison.

On current main, `--self-test idle-load pressure-short-writing-start-192`
and `--self-test idle-load pressure-short-writing-start-128` vary
the first batch of pages in the driver-free [initial fill comparison](BENCHMARK_CORPUS.md#compare-initial-fills).
Both apply adaptive pacing. Keep the `kn.page_pacing_test.v3`
recordings and `kn.page_pacing.v3` report private. Replay with
`tools/analyze-page-pacing.py` using one mode family per comparison.

On current main, `KnLiveDbg.exe --self-test idle-load pressure-short-writing-delays`
records the slowest page and largest analysis wait overrun with
the default 384-page mixed queue. This driver-free run uses the
same owned workload as `pressure-short-writing`. Keep the
`kn.pipeline_delay_test.v1` recording and `kn.pipeline_delay_report.v1`
report private. [Check the status against the recording](BENCHMARK_CORPUS.md#check-pipeline-delays)
with `tools/analyze-pipeline-delays.py`.

On current main, `--self-test idle-load pressure-short-writing-window-32`
and `--self-test idle-load pressure-short-writing-window-dual`
compare [two flush windows](BENCHMARK_CORPUS.md#compare-flush-windows)
after the same initial 128 pages. Both are driver-free owned tests.
Keep `kn.page_pacing_test.v4` recordings and `kn.page_pacing.v4`
reports private. Replay with `tools/analyze-page-pacing.py`.

On current main, `KnLiveDbg.exe --self-test idle-load pressure-short-writing-progress`
adds [the poll following each wait](BENCHMARK_CORPUS.md#check-analysis-progress-after-waits)
to the driver-free delay workload. Keep the `kn.pipeline_delay_test.v2`
recording and `kn.pipeline_delay_report.v2` report private.
`tools/analyze-pipeline-delays.py` verifies these reports automatically.
Use `--progress` to reconstruct the same measurements in earlier recordings.

On current main, use `KnLiveDbg.exe --self-test idle-load` with
`pressure-short-writing-depth-128` or `pressure-short-writing-depth-16`
for the [queue depth comparison](BENCHMARK_CORPUS.md#compare-page-queue-depths).
Both modes use the dual flush limit without a driver. Keep the
`kn.page_pacing_test.v5` recording and `kn.page_pacing.v5` report
private. Use `tools/analyze-page-pacing.py` to verify a recording
or compare complete four-run blocks.


On current main, `python -I -B tools/analyze-page-queue.py`
[checks mixed queue depth and writer waits](BENCHMARK_CORPUS.md#replay-queue-depth-and-writer-waits)
offline. It accepts these two actions.

| Action | Required options |
| --- | --- |
| `development` | `--index INDEX --index-sha256 HASH` and one `--input FILE` per original in index order |
| `registered` | `--directory DIR --plan-sha256 HASH --snapshot-sha256 HASH` and all original `--development INDEX SHA256` pairs |

Keep the `kn.page_queue_evidence.v1` output private. Development
replay returns 0 with a null verdict on successful verification.
Registered replay returns the original verdict and uses 0 for
`within_limits`, 2 for `exceeded` or `inconclusive`. Require
valid JSON with the expected scope and pins. Usage errors can
also return 2. Invalid evidence returns 1 without a report.

On current main, `python -I -B tools/balanced_page_pacing.py`
[alternates the two block orders](BENCHMARK_CORPUS.md#balance-both-read-ceilings-across-positions)
without a driver. All four actions require `--directory DIR`.
Keep the private `kn.balanced_ceiling_plan.v1` and
`kn.balanced_ceiling_evaluation.v1` files with their original
reader versions. The earlier single-order plans use the original
registered reader.

| Action | Additional options |
| --- | --- |
| `register` | `--exe FILE --blocks-per-series B --expected-development-runs N` and each `--development INDEX SHA256` |
| `run` | `--exe FILE --plan-sha256 HASH` and the same development pairs |
| `snapshot` | `--plan-sha256 HASH` for recovery after interruption only |
| `evaluate` | `--plan-sha256 HASH --snapshot-sha256 HASH` and the same development pairs |

Two series are fixed. B is 2, 4, 6 or 8. N counts development
originals across all indexes. Require the JSON result as well
as the exit code. A partial acquisition or a nonpassing evaluation
returns 2 with JSON. Invalid arguments can return 2 without a
report. An integrity failure returns 1.

On current main, `python -I -B tools/analyze-registered-polls.py`
takes the same directory, plan digest, snapshot digest and development
index pairs as the fixed-ceiling `evaluate` action below. It
[replays the original poll intervals](BENCHMARK_CORPUS.md#replay-registered-poll-intervals)
without starting the executable or loading a driver. Keep the
`kn.registered_poll_intervals.v1` report private. Exit codes and
the six-limit verdict follow the registered evaluation.

On current main, `python -I -B tools/page_pacing_exclusions.py`
replays one to 36 private development originals supplied through
repeated `--input RECORDING SHA256` options and creates a new
`--output INDEX`. Use `python -I -B tools/registered_page_pacing.py`
to [register and run the two fixed ceilings](BENCHMARK_CORPUS.md#register-two-fixed-read-ceilings)
on a single host without a driver. Every action takes `--directory DIR`.

| Action | Other required options | Result |
| --- | --- | --- |
| `register` | `--exe FILE --series-count N --blocks-per-series B` and repeatable `--development INDEX SHA256` | New directory and plan digest |
| `run` | `--exe FILE --plan-sha256 HASH` | One acquisition and a sealed snapshot digest |
| `snapshot` | `--plan-sha256 HASH` | Recovery only, seals the remaining gaps after interruption |
| `evaluate` | `--plan-sha256 HASH --snapshot-sha256 HASH` and the same development indexes with their digests | Private series, coverage, pairs and verdict |

`run` returns 2 with a snapshot if any position went unrecorded.
`evaluate` returns 0 for `within_limits` and 2 with a valid report
for `exceeded` or `inconclusive`. Require the expected JSON as well
as the exit code. An invalid command line can also return 2.
An integrity failure returns 1 without a report.

On current main, `KnLiveDbg.exe --self-test idle-load pressure-short-writing-restore-112`
runs the [short request restoration test](BENCHMARK_CORPUS.md#compare-restoration-after-the-short-request)
without a driver. Keep the `kn.page_pacing_test.v9` recording private.
Replay it alone with `tools/analyze-page-pacing.py --input` and its
path and SHA-256 digest, or use `--compare-restoration` with 18 or 36
inputs in the specified order, including both fixed ceilings.
Both produce a private `kn.page_pacing.v10` report. Use
`tools/analyze-pipeline-delays.py --page-closure` on one cycle at a time.

On current main, `KnLiveDbg.exe --self-test idle-load` accepts
`pressure-short-writing-limit-112` and `pressure-short-writing-limit-32`
for the [read ceiling comparison without added waits](BENCHMARK_CORPUS.md#compare-read-ceilings-without-added-waits).
These driver-free modes write private `kn.page_pacing_test.v8`
recordings. Replay one or more complete four-run blocks with
`tools/analyze-page-pacing.py` for a private `kn.page_pacing.v9`
report. A single recording is also valid. For a private
`kn.pipeline_delay_report.v5` report use
`tools/analyze-pipeline-delays.py --page-closure`.

On current main, the [four-ceiling comparison](BENCHMARK_CORPUS.md#compare-four-read-ceilings)
adds `pressure-short-writing-hold-32` and `pressure-short-writing-hold-48`
to the driver-free `KnLiveDbg.exe --self-test idle-load` modes.
Both use the private `kn.page_pacing_test.v7` recording. Replay
one input as before, or use `tools/analyze-page-pacing.py --compare-ceilings`
with 16 or 32 inputs in the specified order for a private
`kn.page_pacing.v8` report. The four-run comparison without
this switch still requires 112, 16, 16 and 112 in that order.

For the [writer pause comparison](BENCHMARK_CORPUS.md#compare-read-ceilings-during-writer-pauses)
on current main, use `KnLiveDbg.exe --self-test idle-load` with
`pressure-short-writing-hold-112` and `pressure-short-writing-hold-16`.
These driver-free modes use the same queue and pause schedule.
Keep the `kn.page_pacing_test.v7` recordings private. Replay with
`tools/analyze-page-pacing.py` for a private `kn.page_pacing.v7`
report or `tools/analyze-pipeline-delays.py --page-closure` for
a private `kn.pipeline_delay_report.v5` report.

For the [writer launch comparison](BENCHMARK_CORPUS.md#compare-writer-launch-order)
on current main, use `KnLiveDbg.exe --self-test idle-load` with
`pressure-short-writing-image-first-128` and
`pressure-short-writing-writer-first-128`. Repeat separately with
`pressure-short-writing-image-first-16` and
`pressure-short-writing-writer-first-16`. These driver-free modes
produce private `kn.page_pacing_test.v6` recordings. Replay one
depth at a time with `tools/analyze-page-pacing.py` and keep the
`kn.page_pacing.v6` report private.

On current main, `KnLiveDbg.exe --self-test idle-load pressure-short-writing-phases`
records [consumer waits and admissions](BENCHMARK_CORPUS.md#check-consumer-deadlines-and-admissions)
without a driver. Keep the `kn.pipeline_delay_test.v4` recording
and `kn.pipeline_delay_report.v4` report private.
`tools/analyze-pipeline-delays.py` checks the new observations
automatically. Use `--phases` on older work inputs to recover
the available intervals without inferring missing timestamps.

Use [`--page-closure`](BENCHMARK_CORPUS.md#compare-page-closure-and-consumer-waits)
with the same inputs to compare overdue intervals in the pages-only
and mixed trials. This option includes `--phases` and checks the
chronology of both trials. Keep the `kn.pipeline_delay_report.v5`
report private. The default report version for each input is unchanged.

On current main, `KnLiveDbg.exe --self-test idle-load pressure-short-writing-work`
records [work after poll entry](BENCHMARK_CORPUS.md#check-work-after-poll-entry)
without a driver. Keep the `kn.pipeline_delay_test.v3` recording
and `kn.pipeline_delay_report.v3` report private.
`tools/analyze-pipeline-delays.py` checks these counters automatically.
Use `--work` to reconstruct the intervals for older recordings.

On current main, `--self-test idle-load pressure-short-writing-normal`
and `--self-test idle-load pressure-short-writing-above` vary the
priority of the owned consumer during the mixed rotation. Each writes
`kn.pressure_wakes_test.v4` to stdout. Any such input selects
`kn.pressure_wakes.v4` in `tools/analyze-pressure-wakes.py`.
Use [`--compare-priority`](BENCHMARK_CORPUS.md#compare-consumer-priority)
for complete groups of four in normal, above, above, normal order.
Omit it to inspect individual recordings. Both modes are private
development fixtures and reject incompatible starting priorities.

On current main, `--self-test idle-load pressure-short-writing-counters`
writes `kn.pressure_wakes_test.v3` with cycle and context switch
readings for the owned consumer. It omits thread state queries.
Use [the counter comparison](BENCHMARK_CORPUS.md#compare-consumer-counter-coverage)
to measure coverage. `tools/analyze-pressure-wakes.py` emits
`kn.pressure_wakes.v3` when there is no v4 input and either a counters
recording or `--counter-coverage` is present. The flag accepts only counters
and resume recordings. Without it, only counters recordings receive
the additional coverage fields.

On current main, `--self-test idle-load pressure-short-writing-unlock`
adds a post-unlock clock to the wake fixture.
`--self-test idle-load pressure-short-writing-resume` also samples
the owned consumer. Both write `kn.pressure_wakes_test.v2` to stdout.
The [wake reader](BENCHMARK_CORPUS.md#compare-wakeups-with-consumer-samples)
returns `kn.pressure_wakes.v2` when a v2 recording is included
without a v3 or v4 input or the coverage flag. It retains input order and
reports sampler observations only on the sampled recordings.
Use these modes only for private development.

On current main, `--self-test idle-load pressure-short-writing-wakes`
adds [wait and stop clocks](ARCHITECTURE.md#observing-the-notification-and-wait-lock)
to the worker delivery fixture. It emits `kn.pressure_wakes_test.v1`.
Use [the private reader](BENCHMARK_CORPUS.md#locate-a-delay-after-notification)
with `python -I -B tools/analyze-pressure-wakes.py --input RECORDING SHA256`.
Repeat the input group up to 32 times. With only v1 or earlier
inputs, exit 0 returns `kn.pressure_wakes.v1` even if a reference
limit was exceeded.
An invalid recording or digest returns 1. Usage errors return 2.

On current main, `--self-test idle-load pressure-short-writing-workers`
adds CPU time and cycle readings for both preparation workers in
each pool to the mixed trial. The [paired comparison](BENCHMARK_CORPUS.md#compare-preparation-worker-activity)
uses the delivery trace as the baseline. It runs without a driver.
Keep the output private. A missing delta means the
[required readings](ARCHITECTURE.md#preparation-worker-activity-during-capture)
were unavailable.

On current main, `--self-test idle-load pressure-short-writing-notify`
traces four metadata and four content requests during the owned mixed
trial. Use [`--during-write-notify`](BENCHMARK_CORPUS.md#compare-preparation-worker-delivery)
to compare queue times with `pressure-short-writing` on one executable.
The [results](VALIDATION.md#preparation-worker-delivery-on-2026-12-20)
separate worker entry from a return through an existing wait.

On current main, `--self-test idle-load pressure-short-writing-runtime`
measures thread CPU time and cycles around file operations in the
owned mixed trial. Use [`--during-write-runtime`](BENCHMARK_CORPUS.md#compare-writer-cpu-time-during-capture)
to pair it with `pressure-short-writing` on one executable. The
[measurements](VALIDATION.md#writer-cpu-time-during-capture-on-2026-12-20)
include unavailable readings, clock resolution and sampling costs.
This test leaves live collection settings unchanged.

On current main, `--self-test idle-load pressure-short-writing-100ms`
uses 100 ms idle windows in the mixed trial. Pair it with
`pressure-short-writing` using
[`--during-write-window`](BENCHMARK_CORPUS.md#compare-idle-windows-during-writing).
The [comparison](VALIDATION.md#idle-windows-during-writing-on-2026-12-20)
keeps both requests and the queue depth fixed.

On current main, `--self-test idle-load pressure-short-writing-192`
uses a 192-page capture threshold in the mixed trial. Pair it
with `pressure-short-writing` using
[`--during-write-depth`](BENCHMARK_CORPUS.md#compare-capture-depth-during-writing)
to hold short submission timing to the same rule. The
[comparison](VALIDATION.md#capture-depth-during-writing-on-2026-12-20)
checks both requests and producer waits.

On current main, `--self-test idle-load pressure-short-writing`
submits the short range after the consumer observes at least
128 saved pages. Use [`--during-write`](BENCHMARK_CORPUS.md#submit-a-short-request-during-writing)
to compare it with `pressure-short-late` on the same executable.
The [results](VALIDATION.md#short-requests-during-writing-on-2026-12-20)
include delays for both requests and the progress seen at submission.

On current main, `--self-test idle-load pressure-short-ready`
submits 960 pages and then 64 pages before starting the worker.
`pressure-short-late` waits until 384 long pages fill the queue
before submitting the short range. Use
[`--short-arrival`](BENCHMARK_CORPUS.md#compare-short-request-arrival)
to register both modes on one build. The
[results](VALIDATION.md#short-request-arrival-on-2026-12-20)
show when each request next received service.

On current main, `--self-test idle-load pressure-requests-4` queues
four 256-page ranges before the mixed trial's worker starts. Use
[`--capture-requests`](BENCHMARK_CORPUS.md#compare-capture-requests)
on paired registration to compare it with `pressure-early` on one
executable. The [measurements](VALIDATION.md#capture-request-service-on-2026-12-20)
include the first read and last file close for each request.

On current main, `--self-test idle-load pressure-pages-192` limits
the mixed trial's producer to 192 queued pages. The pages-only
control still uses 384. Use [`--page-depth`](BENCHMARK_CORPUS.md#compare-capture-queue-limits)
on paired registration to compare it with `pressure-early`. Both
serve diagnostics at 128 events without consumer sampling. The
[results](VALIDATION.md#capture-queue-limits-on-2026-12-20) include
the time from the first read through the final file close.

On current main, the `idle-load` pressure modes include
[page volume readings](BENCHMARK_CORPUS.md#check-space-on-the-page-volume)
in the mixed trial. The single-run, paired, repeat and backlog
readers preserve the available readings for each observed run.
The [two comparisons](VALIDATION.md#page-volume-observations-on-2026-12-20)
show the conditions at the start and end of each workload.

On current `main`, the modes `--self-test idle-load pressure-recheck-direct`
and `--self-test idle-load pressure-recheck-routed` record when the first
poll with metadata opens the cached reference file. Use the same executable
on both sides of a [paired recheck study](BENCHMARK_CORPUS.md#compare-when-the-caller-rechecks-a-reference-file).
The middle request starts content preparation in that poll. A pending
routed lookup defers the open until the later comparison. The
[registered results](VALIDATION.md#reference-rechecks-under-pressure-on-2026-12-23)
cover both the first lookup and the time to finish comparing.

Use `--self-test idle-load pressure-recheck-writer` on current `main`
to [sample the owned writer](BENCHMARK_CORPUS.md#observe-the-writer-during-a-page-flush).
Replay its private output with `python -I -B tools/analyze-flush-observer.py
--input RECORDING`. Exit code 2 with a report indicates partial or absent
coverage. See the [observed counts](VALIDATION.md#writer-observations-on-2026-12-23).

For a [registered pressure comparison](BENCHMARK_CORPUS.md#register-a-pressure-comparison)
on current main, supply `--register-series DIRECTORY PLAN_SHA256`
once per evaluation series before acquisition. Save the roster
digest separately. Use `--series` with the frozen snapshots and
`--roster-sha256` with that digest at replay. Supply the same
development groups on both calls.

On current main, `tools/analyze-pressure-repeats.py` accepts
[development comparisons](BENCHMARK_CORPUS.md#exclude-development-recordings)
with `--development-series DIRECTORY PLAN_SHA256 SNAPSHOT_SHA256`.
Use one group per development series in addition to the evaluation
groups. Reused mixed-run page times stop the comparison.

On current main, `tools/analyze-pressure-shutdown.py` accepts two
or more `--series DIRECTORY PLAN_SHA256 SNAPSHOT_SHA256` groups,
optional `--development-series` groups with the same arguments and
one optional `--roster-sha256 DIGEST`. It [compares the two limits](BENCHMARK_CORPUS.md#compare-writer-waits-and-shutdown-work)
for each observed run and preserves the repeat verdict. The private
`kn.pressure_shutdown.v1` report uses exit 0 for `within_limits`
and 2 for `exceeded` or `inconclusive`. Invalid pins return 1.
A usage error can return 2 without a report. Check for JSON first.

For two-request plans, the backlog reader on current main reports
[overdue queue time by request](BENCHMARK_CORPUS.md#separate-overdue-queues-by-request).
It separates the time each request waited alone from the time
both waited, and identifies which request owned each overlapping
flush. Both the backlog and repeat readers also report
[writer phases during each wait](BENCHMARK_CORPUS.md#identify-work-during-an-overdue-wait).
The registered limits and verdict stay unchanged.

On current main, [`late_page_work`](BENCHMARK_CORPUS.md#trace-earlier-flushes)
counts distinct late pages by phase and lists earlier flushes in
each observed slot. Compare `full_late_wait` with `overdue_wait` to
see which overlaps continued past the deadline. With `--page`, each
view shows the earlier flushes that overlapped the selected page's
queue. See the [two P99 examples](VALIDATION.md#two-individual-waits-in-the-repeat).

In a v11 mixed pressure run, `shutdown_origin` divides the final
removals into [five groups](ARCHITECTURE.md#which-events-remain-at-shutdown).
The optional `kn.diagnostic_admissions.v1` recording also supplies
[per-turn insertion counts](ARCHITECTURE.md#arrivals-before-the-next-deadline).
For each measured turn, `first_end` distinguishes new insertions
before the deadline from the total queue depth at that point.
The clock can be absent on an earlier build. In that case
`refill_timing` is null. See the
[paired example](BENCHMARK_CORPUS.md#trace-events-left-for-shutdown)
for a comparison with earlier runs.

Current main writes `kn.idle_load_test.v11` and reports
`kn.idle_load_analysis.v11`. In the report or an observed campaign
slot, read `metadata_application.applications` in image order.
Each entry identifies the caller that picked up the metadata and
whether a content request ran during application. `ordinary` uses
the usual polling or bootstrap path. The other outcomes are `queued`,
`budget` and `full`. The last two defer a request because time ran out
or the routine recording lane was full.

The sum of `metadata_parts_us` equals `apply_us`. From the locked
pickup mark the parts cover return from the queue, identity and
ticket matching, disposition accounting, installation, any eligibility
check and submission, then the balance through the end mark. The
submission part stops at queue admission. The finish part includes
any remaining return work through that mark. Only a drain reports
`remaining_setup_us`, measured from there through setup completion.
These are wall-clock intervals. See the [worker notification counters](ARCHITECTURE.md#preparation-worker-notifications)
for the separate metadata and content pools.

From version 10 on, `first_budget_check.normal` and
`first_budget_check.shutdown` show the [first check intervals](#measure-event-recording).
Versions before 10 omit them. Read `ring_publication.normal` and
`ring_publication.shutdown` in the report or the campaign slot
for the [event ring timings](#measure-event-recording). The mixed
trial has enough space for every event.

Use `idle_timing.backlog_retry` or the
corresponding `backlog_retry` in each observed campaign slot to
check [diagnostic retries](ARCHITECTURE.md#diagnostic-backlog).
The pressure workload and its midpoint and cycle variants enable
retries. The other owned modes are controls.

- `eligible_windows` counts entries with at least 256 pending events.
  With idle ledger v2 or v3 the ordinary drain must also have run out
  of time. In v4, `backlog_policy` is `ordinary_return`. The reader
  checks each `entry_backlog` flag against the mode and queue depth.
  `entry_without_budget` counts eligible entries without a budget exit.
- `backlog_turns`, `notice_turns` and `expired_windows` divide those
  opportunities by outcome. Each row of `retry_windows` identifies the
  ordinary turn, pending events, service choice, diagnostic calls and
  removals during the extra turn. With ledger v4, `ordinary_drain_exit`
  gives the last diagnostic exit on that ordinary turn, or `null`
  if it skipped diagnostics.
- `retry_pops` sums removals on local turns alone. Compare removals
  with subsequent arrivals when interpreting work left at shutdown.

From version 8 onward, read `idle_timing.queue_refill` or the campaign
slot's `queue_refill` separately. In pressure mode a queue below
half capacity at entry can reach 256 during the same interval.

- `observed_windows` counts intervals where the consumer saw a
  matching insertion. `fill_wakes` counts notice waits that ended
  on that condition. The post can precede the wait entirely.
- `fill_turns`, `notice_turns` and `expired_windows` separate
  service for the crossing, service for a pending notice and expiry.
  `fill_pops` counts removals on turns started by a crossing.
- Each row in `crossings` gives the entry depth, wake and service
  decisions and the elapsed microseconds from insertion to post,
  post to first observation and post to extra poll. The last value
  is null when no extra poll ran. These intervals include time
  when a thread may have been off CPU.

From version 6 onward, inspect `shutdown_timing` for the
[queue samples](ARCHITECTURE.md#diagnostic-events-at-shutdown)
in the mixed trial.

- `queue_depths` gives the number pending at each boundary.
  `last_ordinary_turn` runs from the last poll that started work to
  the sample before the idle interval. `final_idle_window` ends at
  the completion poll and includes any extra turn.
- `through_capture_join`, `through_writer_join` and `final_cleanup`
  continue from sample to sample. Each interval counts arrivals,
  removals and elapsed microseconds. `after_last_callback` overlaps
  these measurements before completion. Use it separately to see
  how much work arrived after the last regular or extra event callback.
- `late_capture_result` and `late_writer_receipt` indicate enqueue
  after the completion sample. `shutdown_pops` counts all removals
  during final cleanup, including these late arrivals.
- `completion_to_status_us` runs from the start of the completion
  poll through recording final status. `capture_join_us` and
  `writer_join_us` measure the two join calls inside that span.

For recordings from version 5 onward, in each scheduled image inspect
`admission_intervals_us`. Its seven entries sum to `page_to_read_us`.

- `prior_bundle_us` covers any time from page return until the preceding
  bundle callback ends. It includes work before that callback.
  `wait_for_admission_us` covers the remaining time to admission.
- `admit_to_metadata_us` ends at the metadata request.
  `metadata_to_pickup_us` ends when the consumer takes the result.
- `pickup_to_request_us`, `request_to_ready_us` and `ready_to_first_read_us`
  separate the delay before requesting content, the file preparation
  interval and the wait for the first image read.

For a frozen paired series, [check the capture producer](BENCHMARK_CORPUS.md#compare-capture-progress)
with `--page 385` to inspect the first read after the initial backlog.
Use `capture_wait_outcomes` to distinguish a return below the depth
threshold from a timeout with the queue still full. The [capture waits](ARCHITECTURE.md#capture-producer-waits)
and writer waits refer to different queues.

[Compare writer waits by removal count](BENCHMARK_CORPUS.md#compare-writer-waits-by-removal-count)
to see what the consumer was doing before its first removal and
how much of the wait remained after 32 removals. The same `--page`
argument selects the page, the gap before its read and any wait
before posting its diagnostic event.

[Compare the page and first-read offsets](BENCHMARK_CORPUS.md#compare-scheduled-image-reads)
to see which endpoint moved. The report separates the wait before the
preceding bundle call from time in the call itself. It also counts the
time shared by multiple pending images.

[Compare preparation delays](BENCHMARK_CORPUS.md#compare-preparation-worker-delays)
to separate queue, worker, publication and pickup time. The scheduled
reads exclude the initial image. The optional `preparation_dispatch`
covers every worker start in the trial, including that first image.
A null value leaves the queue interval undivided.

When `handoff_no_budget` is true, the diagnostic drain took the
metadata and spent its budget before requesting content. A matching
`deferred_metadata_ticket` in a wait check identifies the
[unserved request](ARCHITECTURE.md#deferred-file-requests).
`deferred_metadata_claim` is `extra_poll` when the check led to
an extra poll, `late` when it missed the window, and `unclaimed`
when no check took this ticket. A writer notice can independently
trigger an extra poll. Other images have a null claim.

Compare `claimed_ms` under the idle lock
with `checked_ms` before the queue check. A writer can interrupt a
wait for file eligibility (`writer_interrupts`). The worker retains
`held_file_hints` until a later claim. The replay checks each
`image_check_ms` against the surrounding scheduler samples. A writer
wake alone cannot authorize an early image read.

- `entry_delay_us` covers the time from the decision to the entry
  check. See [wait accounting](ARCHITECTURE.md#accounting-for-analysis-waits)
  for the request counters and clock definitions.
- `wait_overrun_us` sums time past the requested deadlines within each
  interval, excluding calls skipped at entry. The two `post_turn`
  distributions split time from the end of an extra turn to the return
  of the idle routine into time in wait calls and time outside them.
- On current main, `idle_timing.wait_breakdown.notice_handoffs` covers
  attempted notice and due waits with [publication readings](ARCHITECTURE.md#notice-publication-and-return).
  Each sample identifies the window by `after_turn` and the request by
  its one-based position. When `observed_at_wake` is true, add
  `before_post_us`, `post_to_notify_us` and `notify_to_wake_us`
  for time through the condition return. Otherwise that interval is
  `timeout_wait_us`. Add `notice_relock_us` once in either case.
  `posts_during_relock` counts first notifications seen only after
  timeout, including tied clock readings. The `notify_to_wake_us`
  distribution includes only posts observed at wake. Earlier recordings
  without `wait_handoff_schema` omit this report.
- For each [stop-only wait](ARCHITECTURE.md#stop-only-waits), version 4
  records `end_wake_us` before the worker reacquires the shared lock.
  Skipped requests have no such endpoint. Compare `end_wait_us` with
  `end_relock_us`. Only the former includes time before the deadline
  in this mixed workload, which runs to timeout without a stop.
  `end_wait_late_us` is the part of the first interval past the deadline.
- `idle_timing.writer_wakeups.writer_end_parts` totals the overlap of
  each part with actual writer waits. The two `late` fields are subsets
  of those totals. See the [paired measurements](VALIDATION.md#stop-only-analysis-waits-on-2026-12-16).
- `longest` describes the first longest ordinary poll gap. Add
  `before_window_us`, `blocked_us`, `outside_waits_us` and
  `after_window_us` to recover `gap_us`. The overrun is already
  included in blocked time. The [paired runs](VALIDATION.md#analysis-wait-deadlines-on-2026-12-16)
  also compare events left for the final drain.

### Compare content submission times

Use the current main x64 Release executable. The owned workload uses
temporary files, synthetic image input and local page capture. It
does not load a driver. Keep the raw files and reports private.

```powershell
$dir = Join-Path $env:TEMP ("kn-handoff-" + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $dir | Out-Null
$files = @()
foreach ($mode in 'timer','signal','handoff') {
    $file = Join-Path $dir "$mode.json"
    & .\x64\Release\KnLiveDbg.exe --self-test idle-load $mode | Set-Content -LiteralPath $file -Encoding utf8
    if ($LASTEXITCODE -ne 0) { throw "$mode failed" }
    python tools/analyze-analysis-load.py --input $file
    if ($LASTEXITCODE -ne 0) { throw "$mode replay failed" }
    $files += $file
}
python tools/test-idle-load.py --input $files
if ($LASTEXITCODE -ne 0) { throw "idle load controls failed" }
```

Both `signal` and `handoff` use file notifications. After admission
the signal control clears the request for early content preparation.
The handoff condition leaves the [normal drain policy](ARCHITECTURE.md#requesting-file-content-during-a-diagnostic-drain)
in effect. The timer control also disconnects notifications. These
controls apply only to the self-test.

In `idle_timing.content_handoff`, `content_origins` follows the three
scheduled images in order. `same_poll` puts both transfers in one
poll. `later_poll` and `drain` mean that a diagnostic call took the
metadata. The content request then came in a subsequent poll or in
that diagnostic call, respectively. `drain_to_request_us` covers
only the last two cases. See the [measurements and limitations](VALIDATION.md#content-requests-during-drains-on-2026-12-16).

### Compare notifications under load

Use the current main x64 Release executable from the repository root.
Both conditions use owned pages and files and run without a driver.
Keep the recordings and reports in a private directory.

```powershell
$dir = Join-Path $env:TEMP ("kn-idle-load-" + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $dir | Out-Null
$files = @()
foreach ($mode in 'timer','signal') {
    $file = Join-Path $dir "$mode.json"
    & .\x64\Release\KnLiveDbg.exe --self-test idle-load $mode | Set-Content -LiteralPath $file -Encoding utf8
    if ($LASTEXITCODE -ne 0) { throw "$mode failed" }
    python tools/analyze-analysis-load.py --input $file
    if ($LASTEXITCODE -ne 0) { throw "$mode replay failed" }
    $files += $file
}
python tools/test-idle-load.py --input $files
if ($LASTEXITCODE -ne 0) { throw "idle load controls failed" }
```

For repeated comparisons use a fresh directory for each pair and
alternate which mode runs first. The analyzer can also run one fresh
trial using `--exe` and `--mode timer` or `--mode signal`. Review
`scheduled_images` and `preparation_waves` together with
[regular polling intervals](ARCHITECTURE.md#file-notifications-under-mixed-load),
event removals and the final drain. A turn alone does not imply an image
read. See the [paired results](VALIDATION.md#file-notifications-under-load-on-2026-12-16).

### Check analysis idle wakeups

Run the current main x64 Release build from the repository root. The
[self-test](../user/KmonImageReadSelfTest.cpp) uses a temporary file,
an owned synthetic page and an unbound worker. It loads no driver.
Keep recordings and reports private.

```powershell
$dir = Join-Path $env:TEMP ("kn-idle-" + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $dir | Out-Null
$files = @()
foreach ($i in 1..4) {
    $file = Join-Path $dir "idle-$i.json"
    & .\x64\Release\KnLiveDbg.exe --self-test analysis-idle | Set-Content -LiteralPath $file -Encoding utf8
    if ($LASTEXITCODE -ne 0) { throw "idle trial failed" }
    $files += $file
}
python tools/analyze-analysis-idle.py --input $files
if ($LASTEXITCODE -ne 0) { throw "idle replay failed" }
python tools/test-analysis-idle.py --input $files
if ($LASTEXITCODE -ne 0) { throw "idle controls failed" }
```

The [analyzer](../tools/analyze-analysis-idle.py) can also run one
fresh pair with `--exe` and the path of the executable. It checks the
executable hash on both sides of that call. File replay accepts
multiple private records and rejects repeated first-read and queue
timestamps even when JSON formatting changes.

Current main writes `kn.analysis_idle_test.v4`. Its `entry_backlog_idle`
array covers an ordinary turn with no events and another that removes
one event. After each, the test admits 255, 256 or 257 events before
entering the wait. Check for zero, one and one extra turn respectively,
no claims and the original count in removals plus remaining events.
[The six cases](VALIDATION.md#idle-entry-backlog-on-2026-12-17)
use the worker's own wait and stop path.

Version 3 introduced the separate `fill_idle` control. It starts a
waiting consumer with 255 events, admits one more and refills the
queue after service. Only the first crossing can start a turn.
The worker then stops during the remaining wait.

Version 2 introduced the separate `backlog_idle` control.
This control starts with 256 pending events and no producer
notifications. Check that one [local turn](ARCHITECTURE.md#diagnostic-backlog)
made progress, that the remaining count plus removals equals 256
and that the worker stopped in the remaining wait. The control
runs separately from the two first-read measurements. The reader
also accepts v1 pairs without this control.

The real worker checks that a notification can interrupt its wait
without granting access to a live source. A separate controlled wait
exercises the diagnostic consumer, a second publication and shutdown.
The timed pair then substitutes one synthetic image at the normal
analysis boundary. Both comparisons start with file content ready.
The timer runs first. It has no content notification. The second trial
has one. Both use a 200 ms interval and a 50 ms due time.

Read `from_wait_us` as the interval from entering the test wait to the
first source read. `after_ready_us` also includes the time before that
wait. `ordinary_turns` counts comparisons left to the ordinary turn,
including any missed opportunities in the notified condition. Use
`wait_to_return_us` to check when the ordinary loop could resume.
The [scheduler counters](ARCHITECTURE.md#analysis-work-during-idle-waits)
use a separate clock. See the [bounded comparison](VALIDATION.md#analysis-idle-on-2026-12-16).

### Archive and restore case inventories

Use [archive-case-inventory.py](../tools/archive-case-inventory.py) on
current main with Windows, Python 3.11 or later and a stopped local source.
Keep all paths on fixed local volumes. Use the installed offline executable
in `$exe` with its independently trusted lowercase SHA-256 in `$readerPin`.
For each original directory `$cases`, use a completed v1 index directory
`$index` and the retained `snapshot_digest` in `$snapshot`. A snapshot
includes only the listed `.kncase` and `.knledger` files. Later additions
and inventory build checkpoints stay outside the package. To select
`recipe.knverify` files with or without snapshots, see
[direct images](#include-direct-images-in-a-case-archive). To keep capture
attempts, including failures, see [acquisition reports](#keep-acquisition-reports-in-a-case-archive).

Set `$archive` to a new `.kncasepack` directly inside a separate private
root created by `init-store`. Set `$copy` to a new directory in an existing
parent outside that root. Run these PowerShell commands individually.
Use the second line that runs `pack` only for a retry. Before restoring,
set `$packPin` to the `case_pack_sha256` you retained from the completed
pack in a separate trusted location. The executable pin must match the
original pack even when verifying without the sources.

```powershell
$tool = 'tools/archive-case-inventory.py'
$common = @('--debugger', $exe, '--debugger-sha256', $readerPin, '--archive', $archive)
$inputs = @('--snapshot', $cases, $index, $snapshot)
python -B $tool @common pack @inputs
python -B $tool @common pack @inputs --resume
python -B $tool @common restore --archive-sha256 $packPin --to $copy
python -B $tool @common verify --archive-sha256 $packPin --to $copy
```

Repeat `--snapshot CASES INDEX SHA256` in order for up to four distinct
snapshots. Keep each source and index stopped through publication.
The packer compares the entire private `.kncasepart` against those inputs
on retry. It can continue a matching prefix or confirm an existing complete
package. A mismatch, two competing files, a changed or missing member or
an invalid original prevents confirmation. Leave failed work private for
inspection. No command deletes originals or replaces an occupied destination.

For snapshots, restore creates `cases` and a fresh `inventory` under a
private sibling named `.kncase-recovery-*`. The verified directory is
renamed as a unit and checked again at `$copy`. To continue after an
interruption, [create a restore plan](#restart-a-case-archive-restore)
before copying. If a one-step restore stops before that rename, inspect
the private stage and use a fresh destination for another attempt.
If the destination exists after a lost response, use `verify` against it.
Recovery requires the sealed file and no original directories.
Keep the EFS account keys available. Restore defaults to EFS and accepts
`--acl-only` only for an ACL-only package. Encrypted inputs require an
encrypted archive.

Read private JSON via a console or pipe. Check both exit status and
`case_pack_state` (`packed`, `restored` or `verified`). Exit 0 means
all source and combined publication counts and bytes reconcile. Exit 1
with `partial_inventory` and a completed state preserves gaps or conflicts.
Even a reconciled union can have incomplete individual sources. For
publication totals use `/closure`. In an ordinary paged query a second
ledger for one collection counts as an invalid file even when its bytes
are identical. Global closure counts that copy once. Exit 1 with
`unavailable` gives no verified result. Exit 2 covers argument and output
errors. A lost response cannot establish whether publication occurred.
See [case archive limits](ARCHITECTURE.md#case-inventory-archives) and
[recovery trials](VALIDATION.md#case-inventory-archive-recovery).

### Include direct images in a case archive

Use the [case archive setup](#archive-and-restore-case-inventories) with
a fresh `$archive` and `$copy`. Prepare `$tool`, `$common` and `$inputs`
before running any pack command. Each image directory must contain the
original `recipe.knverify` and its hash-named `.knblob`. For `$firstImage`
and `$secondImage`, supply the previously retained lowercase SHA-256 of
each entire `recipe.knverify` file in `$firstPin` and `$secondPin`.
The inner recipe and reference have separate hashes.

Run the commands individually. For images alone omit `@inputs` from
both pack commands. Use `--resume` only for a retry with the same ordered
selections. Keep the completed `case_pack_sha256` separately as `$packPin`
for restore and verify.

```powershell
$direct = @('--recipe', $firstImage, $firstPin, '--recipe', $secondImage, $secondPin)
python -B $tool @common pack @inputs @direct
python -B $tool @common pack @inputs @direct --resume
python -B $tool @common restore --archive-sha256 $packPin --to $copy
python -B $tool @common verify --archive-sha256 $packPin --to $copy
```

Each `--recipe DIRECTORY SHA256` selects one direct image. The limit is
64 per package. Selection order assigns new collection IDs starting at
1. The helper checks the original comparison policy and any recorded
claim before sealing the package. A successful replay can reproduce a
difference or a partial observation. A missing reference, incorrect
physical hash or unreproducible recorded claim stops the operation.
There is no fallback to current-policy evaluation.

Image packages without acquisition reports use `kn.case_inventory_transfer.v2`
for completed reports.
Each `case_pack_images` entry gives the new collection ID, file and
reference digests, original replay report digest and claim status.
A bare recipe keeps `not_recorded`. A wrapper requires `reproduced`.
The total member and named byte counts include one recipe and one
reference per selection. Repeated bytes contribute once to object
storage. With no snapshot, `case_merged_closure` and the restored
snapshot digest are null. With snapshots, existing gaps still produce
`partial_inventory` and exit 1.

Restored images are [direct capture collections](ARCHITECTURE.md#direct-image-capture-collections)
under `$copy`. Find each exact root in `image-captures` by its collection
ID and physical file hash. The native command `replay-image` accepts the
resulting `.kncapture` file. Package verification also checks ledgers,
shared references and indexes without recreating missing files.
[Format and limits](ARCHITECTURE.md#direct-images-in-case-packages) ·
[Recovery tests](VALIDATION.md#direct-images-in-case-archives)

### Keep acquisition reports in a case archive

On current main, prepare `$tool` and `$common` as in the
[archive setup](#archive-and-restore-case-inventories). Use a fresh archive
under a separate private root. Stop writers before taking any input.
Use either the original UTF-8 capture output or the exact `.knsource`
file. Preserve the original bytes including any final newline.

* For a recorded or interrupted acquisition, pass
  `--acquisition REPORT SHA256 CASE CLAIM_SHA256`. The case is the
  direct image directory or its managed `.kncapture` file in
  `image-captures`. Supply the lowercase SHA-256 of the entire
  `recipe.knverify` or `.kncapture` file. The tool also checks the
  reference named in the claim and replays the original operation.
* For a failed capture, pass just `--acquisition REPORT SHA256`.
  Initialization can have succeeded even if the capture failed.
  Attaching a claim to a failure or omitting a published claim stops packing.

For this example, `$report` and `$failed` are the two reports, `$case`
is the case for the first, and `$reportPin`, `$claimPin` and `$failedPin`
are independently retained lowercase file digests. Run each command
separately. Retry packing with `--resume` only for the same inputs.
Keep the completed `case_pack_sha256` separately as `$packPin` before
restoring to a new `$copy`.

```powershell
$attempts = @('--acquisition', $report, $reportPin, $case, $claimPin,
              '--acquisition', $failed, $failedPin)
python -B $tool @common pack @attempts
python -B $tool @common pack @attempts --resume
python -B $tool @common restore --archive-sha256 $packPin --to $copy
python -B $tool @common verify --archive-sha256 $packPin --to $copy
```

The 64 selections per package include direct recipes and acquisitions
together. You can add snapshots. Collection IDs start at one, first
for `--recipe` entries and then for `--acquisition` entries in their
respective orders. Each acquisition produces a new source journal.
[Planned restore](#restart-a-case-archive-restore) and
[combined archives](#combine-sealed-case-archives) accept these packages.

A completed transfer containing acquisition reports uses
`kn.case_inventory_transfer.v4`. Check `case_acquisition_outcomes` for
the number of recorded, interrupted and failed selections. Compare
`case_acquisition_distinct_outcomes` to count each report digest once.
`case_acquisition_claims` counts selected reports with a matching
publication, including interruptions. Status `ok` describes the transfer
and any case inventory closure. Check each report's original
`case_acquisition_status` separately. Unrecorded attempts are unknown.
[Format](ARCHITECTURE.md#acquisition-reports-in-case-packages) ·
[Windows tests](VALIDATION.md#case-archive-acquisition-recovery)

### Limit routine bytes during case recovery

On current main, use the [case archive setup](#archive-and-restore-case-inventories)
and the completed archive digest in `$packPin`. With writers stopped,
check what a full restore would retain. For a single input of a combined
archive, add the same `--input-number` to every command, including the
assessment. The selected input may have different protected copies.

```powershell
python -B $tool @common assess-retention --archive-sha256 $packPin
```

Read `case_retention.case_routine_bytes` and the separate class and ledger
totals. An assessment checks the pinned archive without creating a
destination. Its `case_retention_verified` is false until you check an
installed copy. The estimate covers named evidence files. It excludes
indexes, journal metadata other than the closure ledgers, scratch space
and filesystem overhead.

Choose an independent allowance. This example permits up to 1 MiB of
routine observations in a new EFS copy. Use a new plan and destination.
Run each command separately. Save the returned `case_restore_plan_sha256`
outside the plan as `$planPin` after `restore_planned`.

```powershell
$ceiling = 1048576
$record = Join-Path (Split-Path -Parent $archive) 'budget.kncaseplan'
$selection = @('--archive-sha256', $packPin, '--to', $copy, '--max-routine-bytes', $ceiling)
python -B $tool @common plan-restore @selection --plan $record
python -B $tool @common restore @selection --plan $record --plan-sha256 $planPin
python -B $tool @common verify @selection
```

* For one destination, `--max-routine-bytes` accepts 0 through
  8,589,934,592, inclusive.
  It includes `--retention`. With a zero allowance, all protected
  originals and ledgers can still be restored if no routine bytes are
  required. An excess returns `case_routine_budget_exceeded` before
  staging. The helper never drops an input to meet a limit.
* One-step `restore` accepts the same option. For observation without
  a ceiling, use `--retention` alone on `plan-restore`, `restore` or
  `verify`. A [planned retry](#restart-a-case-archive-restore) requires
  the original retention settings even after publication. The optional
  `--copy-bytes` separately limits new payload writes on each retry.
* Check `case_retention_verified` on a completed restore or verification.
  It stays false for a planned or paused copy. Compare the
  `case_retention_sha256` with the assessment for the same archive
  and selection. Check `status` independently for partial inventory
  closure. Keep the report and plan private.

[Accounting rules](ARCHITECTURE.md#case-restore-retention-budget) ·
[Recovery tests](VALIDATION.md#case-restore-retention-checks)

### Share a case restore allowance with existing stores

On current main, add `--budget-store ROOT` once for each of one to three
existing evidence stores. Use [the archive setup](#archive-and-restore-case-inventories).
Stop writers in all participating stores. Each must be a distinct local
directory with an existing `store.knstorelock`, a complete inventory and
no open or unresolved collection. Keep the archive and plan roots and the
restore destination outside every participant. The helper also checks
access to the complete directory trees. Keep these reports private.

Set `$first` and `$second` to the stores that must share this allowance.
Use these same paths in the same order for the whole job.

```powershell
$peers = @('--budget-store', $first, '--budget-store', $second)
python -B $tool @common assess-retention --archive-sha256 $packPin @peers
```

Under `case_retention`, check the new copy's `case_routine_bytes`,
the ordered `case_budget_stores` entries and `case_pool_routine_bytes`.
The last figure adds the new charge and the active routine bytes in
all listed stores. Identical content in different stores counts in each.
A shared file within one store counts once at its strongest active
priority. Closure ledgers and paths with no active owner do not consume
this allowance. The assessment neither retires a collection nor deletes
a file.

This example sets a combined limit of 1 MiB. Use new plan and destination
names and run each command separately. After `restore_planned`, retain
`case_restore_plan_sha256` independently as `$planPin`.

```powershell
$record = Join-Path (Split-Path -Parent $archive) 'shared.kncaseplan'
$job = @('--archive-sha256', $packPin, '--to', $copy, '--max-routine-bytes', 1048576) + $peers
python -B $tool @common plan-restore @job --plan $record
python -B $tool @common inspect-restore @job --plan $record --plan-sha256 $planPin
python -B $tool @common restore @job --plan $record --plan-sha256 $planPin
python -B $tool @common verify @job
```

* With peers, the upper bound for `--max-routine-bytes` is 8 GiB times
  the number of stores including the destination. A one-step restore
  uses the same limit. Omit the ceiling to check the combined figures
  without enforcing a target.
* The [plan](#restart-a-case-archive-restore) also binds the participating
  inventories. If a peer changes or goes offline, keep the stage and
  the plan for inspection. Do not drop a peer to continue. A standalone
  `verify` recomputes the current amounts. Use `inspect-restore` with the
  pinned plan to check the original participants after publication.
* Check `status` separately for partial inventories. Successful verification
  covers the named stores at that time. It reserves no space between
  calls and cannot account for a store you left out.

[Budget checks](ARCHITECTURE.md#case-recovery-across-stopped-stores) ·
[Windows tests](VALIDATION.md#shared-case-restore-allowance)

### Restart a case archive restore

To keep verified work across interruptions, start with `plan-restore`
instead of a one-step restore. Use the [archive setup](#archive-and-restore-case-inventories)
and a new `$copy`. The sealed archive and the reader with their independent
digests are required on every attempt. The original source directories
can be offline. Keep the archive, plan and staging area private and
stop other writers.

Use a new `.kncaseplan` directly under an initialized private root outside
the destination tree. The example keeps it beside an EFS archive. For an
ACL-only archive and an ACL-only plan, add `--acl-only` to `$job` before
creating the plan. The default EFS restore requires an EFS plan directory.

```powershell
$record = Join-Path (Split-Path -Parent $archive) 'restore.kncaseplan'
$job = @('--archive-sha256', $packPin, '--to', $copy, '--plan', $record)
python -B $tool @common plan-restore @job
```

Require `restore_planned`. Save `case_restore_plan_sha256` separately
as `$planPin` before copying. Keep the record and the private sibling
`.kncase-recovery-*` in place. The plan binds both paths, the archive
digest, reader and protection settings. Run each command separately.

```powershell
python -B $tool @common restore @job --plan-sha256 $planPin --copy-bytes 65536
python -B $tool @common restore @job --plan-sha256 $planPin
python -B $tool @common verify --archive-sha256 $packPin --to $copy
```

* `restore_paused` means more bytes are needed. Repeat the first command
  with the same plan or omit the limit to finish. Only one process can
  use that plan at a time. A small package may finish on the first call.
* `restored` confirms the published directory. A retry after publication
  returns `verified` only if the final directory is the one bound to this
  plan and the complete verification passes. The last command independently
  checks the copy against the archive without using the plan.
* Check `case_pack_state` even on exit 1. The plan and each retry preserve
  `partial_inventory` if the package has gaps. An `unavailable` result
  provides no verified progress. Preserve conflicting files for review.

`--copy-bytes` accepts 1 through 8,589,934,592. It caps new case, ledger,
report, capture and reference bytes for the call. Compare `case_restore_written_bytes`
and `case_restore_reused_bytes` with `case_restore_total_bytes`. Duplicate
case names occupy separate files. Each shared image reference counts once.
`case_restore_completed_files` includes newly sealed files and the
`case_restore_reused_files` already complete on entry. The counters exclude
archive reads, private scratch space, generated indexes and journal metadata.

An abrupt stop may leave a private scratch directory beside the plan.
A retry ignores scratch directories and never adopts an unplanned stage.
Unexpected native pending files in the stage require inspection. Keep
the plan and archive digests until verification succeeds. See the
[restart checks](ARCHITECTURE.md#planned-case-archive-restore) and
[Windows trials](VALIDATION.md#planned-case-archive-restore).

### Inspect an interrupted case restore

Use this command on current main after an interruption, a lost reply or
an I/O error. Stop writers first. Use the same [archive setup](#archive-and-restore-case-inventories),
`$job` and independently saved `$planPin` from
[the planned restore](#restart-a-case-archive-restore). Include the
original input selection, ACL mode and [retention options](#limit-routine-bytes-during-case-recovery)
in `$job` if you used them. Omit `--copy-bytes`.

```powershell
python -B $tool @common inspect-restore @job --plan-sha256 $planPin
```

Read `case_pack_state` and `case_restore_phase` together.

| State | Phase | What was checked |
| --- | --- | --- |
| `restore_inspected` | `payload` | All completed originals and any prefix of the next file match. At least one name still needs to be sealed. |
| `restore_inspected` | `inventory` | Originals match. The case index is absent or incomplete. Any retained index bytes match a fresh build. |
| `restore_inspected` | `journals` | Originals and any required case index match. At least one journal lacks a required file. |
| `restore_inspected` | `staged` | Full verification passed in the staging directory. The destination is still absent. |
| `verified` | `published` | The directory bound to the plan is at the destination and passed full verification. |

`case_restore_reused_bytes` includes a checked prefix. Even a full prefix
awaiting its final name is excluded from `case_restore_completed_files`.
Compare that count with `case_restore_total_files`. The
`case_restore_complete_journals` count covers complete sets of expected
files out of `case_restore_total_journals`. The helper checks native
closure and replay once the whole tree is available.

Inspection writes zero payload bytes. It leaves the copy in place
and can use temporary private storage beside the plan to check the
index. It takes exclusive access to the plan. For a staged copy, use
the original `restore` command to continue. Only a published copy can
return `case_retention_verified` as true.

A `partial_inventory` still exits 1 with the original gaps. An
`unavailable` reply has no verified progress. Preserve the plan, archive
and both directory names for review. A later inspection describes the
files it can check now. It cannot identify the cause of an earlier I/O
error. See the [inspection tests](VALIDATION.md#inspecting-interrupted-case-restores).

### Combine sealed case archives

On current main, use the [archive setup](#archive-and-restore-case-inventories)
with a new `.kncasepack` path in `$archive`. For `$firstPack` and
`$secondPack`, supply each original package and its independently retained
`case_pack_sha256`. Keep the two files stopped and in their initialized
private directories. Both packages must use the same pinned reader.
Use an EFS destination if any input requires EFS.

```powershell
$parts = @('--input', $firstPack, $firstPin, '--input', $secondPack, $secondPin)
python -B $tool @common combine @parts
python -B $tool @common combine @parts --resume
```

Use the second command only to retry with identical inputs in the same
order. Repeat `--input PACKAGE SHA256` for two to four distinct v1, v2 or v4
files. Identical content in separate files retains both positions. A v3
combination cannot itself be an input. Compaction leaves the inputs intact.
Keep their digests and the new `case_pack_sha256` separately.

Use the new digest in `$packPin`. The ordinary restore and verify commands
cover the full combination. To recover only the second input, choose a new
destination in `$copy` and run the following commands separately.

```powershell
$one = @('--archive-sha256', $packPin, '--to', $copy, '--input-number', 2)
python -B $tool @common restore @one
python -B $tool @common verify @one
```

The input number starts at one. Use the same number on `plan-restore`
and every retry of a [planned restore](#restart-a-case-archive-restore).
The reader checks every input before copying any files. The selected
report uses the original local source and image numbers and gives the
original digest in `case_selected_input_sha256`. Its status covers only
the selected input. Whole-package reports retain each original status
in `case_pack_inputs`. An incomplete input keeps the overall status
`partial_inventory` even when the combined ledger counts agree. Check
`case_pack_state` on exit 1.

[Storage counts and limits](ARCHITECTURE.md#combined-case-archives) ·
[Recovery checks](VALIDATION.md#combined-case-archives)

### Collection retirement impact

`KnLiveDbg.exe --offline !kmon store <artifact-root> /impact <collection-id> [/scan-receipt token] [/file-receipt token] [/limit 1..4096] [/cursor token] [/json]`

On current main, stop the writers and select an active closed collection.
For example, set `$exe` and `$root` to the executable and the private store.
This PowerShell command inspects collection 7.

```powershell
& $exe --offline '!kmon' store $root /impact 7 /limit 100 /json
```

Read the private `kn.evidence_retirement_impact.v1` result before preparing a
retirement policy. Each row describes a distinct present path. The totals
count named bytes once per path. A failure ledger, another owner, an outside
referrer, an unreadable catalog or a chain from a retained file keeps
`declaration_depth` null. Zero means no observed declaration names this file.
A positive depth measures the longest chain of internal declarations.
A sweep can still name a read after retirement, and that read can still
name a reference file. No depth grants permission to remove a file.

To identify a referrer, fetch `/artifacts` separately. Require matching
`catalog_sha256` and `artifacts_sha256`. Interpret `artifact_row`,
`matched_referrer_rows` and `mismatched_referrer_rows` as zero-based positions
in the complete artifact list, including earlier pages. Preserve both
receipts if used. Pass a nonempty `next_impact_cursor` to `/cursor` with
the same selection until empty. The default limit is 4,096 rows. Each page
rechecks the store and repeats the totals and `impact_rows_sha256` for the
whole selection. Restart after a mismatch. Keep tokens and output private.

Exit 0 means `evaluated` for the [observed declarations](ARCHITECTURE.md#dependencies-of-one-closed-collection).
Exit 1 with `partial` preserves rows with uncertainty, a mismatching input
or a cycle. Check `unknown_referrer_possible` even when a stronger reason
applies. Exit 1 with `unavailable` withholds rows and totals, including for
an ineligible collection, a changed receipt, a busy store or an invalid
cursor. Exit 2 indicates invalid syntax. Exit 3 indicates an output failure.

### Share a routine budget across stopped stores

On current main, use a comparison and one `/retention` inventory per store
to select one closed routine collection across two to four stores. Stop
publication in all of them. Run from the repository root. Set `$exe` to the current executable,
`$first` and `$second` to stopped stores, and `$records` to a new, empty
private directory outside both stores. Set `$targetBytes` to the combined
target in bytes, for example `134217728` for 128 MiB. The default minimum
age is 24 hours. Keep these reports, the policy and receipts private.

```powershell
$stores = @($first, $second)
$report = & $exe --offline '!kmon' store $first /compare $second /limit 1 /json
if ($LASTEXITCODE) { throw 'comparison failed' }
$report | Set-Content -Encoding utf8 "$records\comparison.json"
for ($i = 0; $i -lt $stores.Count; $i++) {
    $report = & $exe --offline '!kmon' store $stores[$i] /retention /json
    if ($LASTEXITCODE) { throw 'inventory failed' }
    $report | Set-Content -Encoding utf8 "$records\store-$i.json"
}
python tools/new-evidence-gc-policy.py --inventory "$records\store-0.json" --pool-stores "$records\comparison.json" --pool-inventory "$records\store-1.json" --retire-excess-routine $targetBytes --reason 'shared routine budget' --output "$records\pool.json"
if ($LASTEXITCODE) { throw 'no policy created' }
```

The helper prints the selected store's position, counting from one.
For three or four stores, repeat `/compare` and `--pool-inventory` in the
same order. The first inventory always corresponds to the comparison root.
Each store contributes its own named routine bytes, even for identical
content elsewhere. Shared paths within a store count once. The oldest
eligible closure wins, then the lowest numeric ID and then the lowest
directory digest. `--byte-limit` caps the exclusive bytes released by one
retirement. The helper returns 1 without creating a policy if usage is at
or below target, no collection qualifies or the inputs disagree.

Use the selected store as the target. Pass every other store with `/pool`
in the original relative order. If position two was selected in this pair, preflight as follows.

```powershell
& $exe --offline '!kmon' retire-collection $second "$records\pool.json" /pool $first /json
if ($LASTEXITCODE) { throw 'preflight failed' }
```

Review the record, then add `/apply` to publish one retirement receipt.
The command checks the live inventories and the winner again while holding
all stores. A change in any closure time, priority or inventory requires a
fresh policy. After publication, the same policy and directories can return
the original receipt even if a peer has since changed. To select another
collection, repeat the comparison and all inventories.

The v3 receipt records the combined before and after totals. Earlier builds
cannot read this receipt. Check reader compatibility before applying.
Retirement deletes no files. To use the [routine file selector](#select-files-after-routine-retirement)
with a pooled receipt, supply `--guard-stores` with a **new** comparison in
policy order, selected store first. Use [peer protection](#protect-inputs-in-other-stores)
for file GC preflight and application.

### Select files after routine retirement

On current main, use `--gc-retired-routine` after a successful
`--retire-excess-routine` retirement. It creates one private file policy.
It has no apply mode. The receipt must be the original
`collections/<id>/retirement.knretirement` in the stopped store.

Save a fresh `store <artifact-root> /artifacts` result after retirement.
If the result spans several pages, follow each `next_artifact_cursor` and
save each page separately. Pass the first as `--inventory` and append
`--inventory-page <file>` for every later page in order. Use the same
scan receipts throughout. A partial page set cannot establish the batch.

For a [pooled retirement](#share-a-routine-budget-across-stopped-stores),
add `--guard-stores` with a fresh target-first comparison in policy order.
Supply every other directory via `/peer` in that order when running GC.

For a local retirement with one page, set `$inventory` to the saved file, `$policy` to a new
private filename, `$exe` to the current executable and `$root` to the store.
From the repository root, prepare and preflight a policy for collection 7.

```powershell
python tools/new-evidence-gc-policy.py --inventory $inventory --gc-retired-routine "$root\collections\7\retirement.knretirement" --reason "routine archive budget" --output $policy
if ($LASTEXITCODE -ne 0) { throw "No new routine file policy" }
& $exe --offline '!kmon' gc $root $policy
```

Repeat `--gc-retired-routine <receipt>` to review several collections.
A shared path needs a matching routine receipt for every former owner.
The [selection rules](ARCHITECTURE.md#routine-file-selection) choose one
receipt and up to 128 files. The default `--byte-limit` is 128 MiB and
`--minimum-age-seconds` defaults to 86,400. The native preflight checks
file age. A recent file can cause it to deny the entire batch.

Review the exact paths and hashes in the policy before any separate apply.
After a completed operation, refresh the inventory and use a new policy
filename. An input can become eligible only after its last referrer has
gone. Exit 1 from the helper includes no eligible files, inconsistent
inputs and output collisions. Never reuse a policy left at the output
path after a failed call. For a manual retirement, continue to use
`--from-retired-collection` and explicit `--path` arguments.

### Compare stopped stores

`KnLiveDbg.exe --offline !kmon store <artifact-root> /compare <other-root> [/compare <third-root> [/compare <fourth-root>]] [/gaps] [/limit 1..4096] [/cursor token] [/json]`

On current main, stop writers in all selected stores. Set `$exe` to the
executable and `$root` and `$other` to two distinct local store directories.

```powershell
& $exe --offline '!kmon' store $root /compare $other /limit 100 /json
```

The private `kn.evidence_store_comparison.v1` report counts named files in
the image and IRP inventory. `distinct_bytes` counts each file digest once.
`repeated_within_store_bytes` counts additional paths for the same content
in each store. `repeated_across_stores_bytes` counts one copy in each
additional store. The three figures sum to `named_bytes`. For example, if
one store has two names for a five-byte file and another has one, the
three contributions are five bytes each.

Each row groups one content digest. `store_index` starts at zero in command
order. To look up `artifact_rows`, run `store <root> /artifacts /retention`
on that store. Match both `catalog_sha256` and `artifacts_sha256` against
the corresponding entry in `comparison_sources`. Use zero-based positions
across the complete artifact list. Check missing inputs and unreadable
catalogs separately. A match in another store cannot restore a missing
local reference or grant permission to retire or delete a file.

Pass a nonempty `next_comparison_cursor` to `/cursor` with the same roots
in the same order until it is empty. Each call verifies every store again
and repeats the totals. The default page holds up to 4,096 digests. Keep
the report and cursors private. Run other store modes separately.

Exit 1 with `unavailable` withholds all rows and totals. Check for repeated
or busy roots, missing or damaged originals and stale cursors. Restart
paging after a change. Invalid options return 2. See the
[accounting rules](ARCHITECTURE.md#content-shared-across-stores) and
[comparison checks](VALIDATION.md#stopped-store-comparison).

### Find missing inputs in other stores

On current main, add `/gaps` to a [stopped store comparison](#compare-stopped-stores).
For example, after stopping writers in both stores, run this in PowerShell.

```powershell
& $exe --offline '!kmon' store $root /compare $other /gaps /limit 100 /json
```

The private `kn.evidence_store_gaps.v1` report examines all selected stores
in both directions. A missing input has no file at its declared local path.
A mismatched input has a file that fails the recorded conditions. For each
known input, check `gap_peers` for the result at that path in every other
store. A peer may hold a matching file with unresolved inputs of its own.
Check `peer_has_input_gap` and the peer's local retention label before
reviewing a policy.

Use `store_index` to select the store in command order. Look up
`publication_row`, `local_input_row` and peer `artifact_row` values as
zero-based positions in that store's complete `/artifacts` list. Verify
both hashes in `comparison_sources` before using positions. A null
`declared_input` means the catalog could not be read or an IRP reference
was explicitly uncaptured. Neither case supplies a lookup key.

Exit 0 with `verified` means no gaps in the checked declarations. Exit 1
with `partial` means a local gap remains, even with a matching peer.
Continue a partial report using `/cursor` and `next_gap_cursor` until
empty. Preserve the same roots, order and `/gaps`. The totals and
`gap_rows_sha256` cover the whole selection. Exit 1 with `unavailable`
withholds the rows and totals. Resolve the reported issue and restart.
Invalid syntax returns 2. Keep the report and tokens private.

The command does not copy files, repair a store or change policy.
[Matching rules](ARCHITECTURE.md#declared-input-gaps) and
[validation](VALIDATION.md#store-input-gaps) describe its limits.

### Compare retention before and after recovery

On current `main`, add `--retention` to a
[rehearsal](#rehearse-recovery-across-stores) or an
[installation](#install-and-verify-a-recovered-store) to check collection
priorities, protected bytes and the last write time of each closing
journal segment. Repeat the option through planning, preparation, reply
recovery, publication and verification. Leave it off for earlier plans,
checkpoints and snapshot digests.

For a two-step installation, follow the
[checkpoint prerequisites](#resume-a-prepared-store-installation).
Use two to four stopped sources in a fixed order. Keep the checkpoint,
all results and all digests private. This example uses EFS and no
selected replays.

```powershell
python -B tools/restore-evidence-store.py --debugger $exe --debugger-sha256 $pin --store $root --store $other --prepare-to $new --checkpoint $record --retention
```

Require exit 0 and `prepared`. Compare the following fields in the report.

* `source_retention` has one entry per source in command order. Match
  `directory_sha256` to the corresponding entry of `comparison_sources`.
* `recovered_retention` describes the combined copy. Find the same
  `collection_id` and `head_sha256` in each set of `retention_roots`.
  Compare `retention_priority` and `closure_last_write_filetime` for each
  origin separately. The latter is a decimal Windows FILETIME.
* `retention_classes` counts owned paths and named bytes once per path,
  at the strongest active priority. Add `retention_failure_ledgers`
  separately. For the copy, the combined byte count must equal
  `recovered_counts.unique_path_bytes`. Loose files are outside this sum.

Save the report and retain its `install_checkpoint_sha256` independently
as `$recordPin`. Publish with the same executable, target and record.

```powershell
python -B tools/restore-evidence-store.py --debugger $exe --debugger-sha256 $pin --resume-to $new --checkpoint $record --checkpoint-sha256 $recordPin --retention
```

On `installed` or `verified`, the original observations come from the
pinned checkpoint. Only the copy is read again. Save
`installed_snapshot_sha256` separately as `$snapshot`. To check just
the copy without the checkpoint or the originals, run the following.

```powershell
python -B tools/restore-evidence-store.py --debugger $exe --debugger-sha256 $pin --verify-installed $new --snapshot-sha256 $snapshot --retention
```

Expect exit 0 and `verified` with `recovered_retention` only. A changed
closing time can invalidate verification even when file contents match.
Preserve the files and investigate a mismatch. A recorded write time
does not prove event time, authorize deletion or shorten a minimum age.
See [retention checks](ARCHITECTURE.md#retention-during-store-recovery)
and [Windows trials](VALIDATION.md#retention-during-store-recovery).

### Count IRP observations after recovery

On current main, [rehearsal](#rehearse-recovery-across-stores) and
[installation](#install-and-verify-a-recovered-store) can report how many
typed IRP originals were replayed. Stop all writers and cleanup jobs.
Use the reader, source directories and separate private workspace from
the rehearsal procedure. Set `$packet` to an exact `.knirp` path from
the artifact table. Keep the JSON replies private.

```powershell
$reader = @('--debugger', $exe, '--debugger-sha256', $pin)
$stores = @('--store', $root, '--store', $other)
python -B tools/rehearse-store-recovery.py @reader @stores --private-workspace $private --irp-coverage selected --replay $packet
python -B tools/rehearse-store-recovery.py @reader @stores --private-workspace $private --irp-coverage all
```

With `selected`, supply at least one IRP path. With `all`, any explicit
`--replay` paths run first, then all remaining IRP paths in ordinal name
order. At least one IRP must exist. The combined limit is 128 paths
including any image selections. No automatic truncation occurs. If
the limit is exceeded, use separate selections and retain their lists.
Shared originals can recur across selections.

For a new destination, set `$new` to an unused directory under an
existing parent outside the inputs and private workspace. Use EFS.
Save `installed_snapshot_sha256` from a successful installation as
`$snapshot` before running the verification command.

```powershell
python -B tools/restore-evidence-store.py @reader @stores --install-to $new --irp-coverage all
python -B tools/restore-evidence-store.py @reader --verify-installed $new --snapshot-sha256 $snapshot --irp-coverage all
```

Read `recovered_irp_coverage` alongside `recovered_replays`.

* `recovered_irp_paths` counts every IRP path in the union, including
  loose files. `recovered_irp_selected` plus `recovered_irp_unselected`
  equals that count. `recovered_irp_distinct_files` counts unique file
  contents among the selections. `recovered_irp_distinct` counts unique
  captures after opening any claim publications.
* `recovered_irp_path_totals` counts observations per selected path.
  `recovered_irp_capture_totals` counts each original capture once.
  Both retain unqualified records, incomplete enumeration, cancelled
  scans, unstable observations and omitted current claims. A cancelled
  scan leaves the request outcome open. Even a qualified request adds
  to `recovered_irp_unknown_outcomes`. Repeated packet addresses across
  different captures may refer to different requests.
* Per-path results identify original and current reports separately.
  An unrecorded original claim stays unrecorded. The lists of capture
  and reference owners can differ. A successful replay requires the
  verified reference even when another store supplied it.

For a [copy plan](#restart-an-evidence-store-copy), specify the mode
on the plan and repeat it on inspection, preparation, lost-reply
recovery and resume. Supply explicit paths only at planning. The v4
records bind the mode and resolved order. Partial copies have no IRP
totals. For independent snapshot verification, repeat the mode and any
explicit paths in their original order. Omitting the option preserves
the earlier replay and record formats. A failed selected replay gives
no coverage results. A private staging directory may remain.

See [IRP recovery checks](VALIDATION.md#irp-observations-after-recovery)
for the tested scope.

### Limit routine bytes in a recovered store

On current main, use `--max-routine-bytes` to limit repeated observations
in the verified journal union. Both [rehearsal](#rehearse-recovery-across-stores)
and [installation](#install-and-verify-a-recovered-store) support it.
The limit includes `--retention`. Use `--budget-store ROOT` once per
additional store you will keep, in a fixed order. Listing peers alone
enables accounting without a ceiling.

Use the reader, source, private workspace and [copy plan settings](#restart-an-evidence-store-copy)
from those procedures. Stop writers and cleanup jobs. This example
merges two inputs, keeps the first under the same 1 MiB allowance and
uses EFS. Run each step separately and keep all replies private.

```powershell
$reader = @('--debugger', $exe, '--debugger-sha256', $pin)
$stores = @('--store', $root, '--store', $other)
$allowance = @('--max-routine-bytes', 1048576, '--budget-store', $root)
python -B tools/rehearse-store-recovery.py @reader @stores @allowance --private-workspace $private
```

After a successful rehearsal, check `recovery_budget_verified` and
compare `recovery_pool_routine_bytes` with `recovery_max_routine_bytes`.
The pool total includes the new copy's `recovery_routine_bytes` and
each entry in `recovery_budget_stores`. A shared path in the merged
store counts once at its strongest active priority. A separate retained
copy counts again. Source observations alone cannot predict this total.

```powershell
python -B tools/restore-evidence-store.py @reader @stores @allowance --plan-to $new --checkpoint $record
```

Save `copy_plan_sha256` independently as `$planPin` after `copy_planned`.
Use the same allowance for [inspection](#inspect-an-interrupted-evidence-store-copy),
preparation and any [lost preparation reply](#recover-a-lost-preparation-reply).

```powershell
python -B tools/restore-evidence-store.py @reader @stores @allowance --prepare-to $new --checkpoint $record --copy-plan-sha256 $planPin
```

After `prepared`, retain `install_checkpoint_sha256` separately as
`$recordPin`. After publication, retain `installed_snapshot_sha256` as
`$snapshot` for later verification.

```powershell
python -B tools/restore-evidence-store.py @reader @allowance --resume-to $new --checkpoint $record --checkpoint-sha256 $recordPin
python -B tools/restore-evidence-store.py @reader @allowance --verify-installed $new --snapshot-sha256 $snapshot
```

* The limit ranges from zero through 8 GiB times the number of budgeted
  stores, including the destination. Name up to three distinct local
  peers with complete inventories and existing coordinators. Keep them
  separate from the destination, staging, checkpoint and workspace.
  Only an explicitly listed input remains a required peer after preparation.
* The same checks apply to `--install-to`. Peers alone can exceed the
  ceiling before staging. The merged charge requires a full rebuild.
  `recovery_routine_budget_exceeded` blocks a new checkpoint or publication.
  A private staging directory can remain. Preserve it and any plan for
  inspection. Use a fresh plan to change the allowance.
* `copy_planned`, `copy_paused` and `copy_inspected` leave
  `recovery_budget_verified` false. The allowance excludes failure ledgers,
  protected classes, loose files and indexes. It does not limit temporary
  writes, reserve disk space or authorize retirement or deletion.

[Accounting and publication](ARCHITECTURE.md#journal-recovery-allowances) ·
[Windows tests](VALIDATION.md#journal-recovery-allowances)

### Restart an evidence store copy

On current `main`, use [restore-evidence-store.py](../tools/restore-evidence-store.py)
with a copy plan if initial reconstruction could be interrupted. The
original inputs must stay available and unchanged until preparation
finishes. To include [closure times and class totals](#compare-retention-before-and-after-recovery),
use `--retention` starting with the plan. The [publication checkpoint](#resume-a-prepared-store-installation)
takes over after that.

Use the [installation settings](#install-and-verify-a-recovered-store)
for `$exe`, `$pin`, `$root`, `$other`, `$new` and `$member`. Stop
publishers and cleanup jobs. Set `$record` to an unused filename ending
in `.knstorecheckpoint` under an independent private root initialized
with `!kmon init-store`. For example, choosing `job.knstorecheckpoint`
also reserves the sibling `job.knstoreplan`. Both names must be free.
Use EFS by default. For eligible unencrypted inputs, specify
`--acl-only` on both the plan and preparation commands if appropriate.

```powershell
python -B tools/restore-evidence-store.py --debugger $exe --debugger-sha256 $pin --store $root --store $other --plan-to $new --checkpoint $record --replay $member
```

On exit 0 with `copy_planned`, save `copy_plan_sha256` independently
and set `$planPin` to it. This step creates a protected staging directory
and the plan. It does not copy the originals. List the same two to four
stores in the same order on each preparation call. Repeat the exact
destination, record name and executable. The plan supplies all replay
selections. Keep the plan, staged files and command output private.

```powershell
python -B tools/restore-evidence-store.py --debugger $exe --debugger-sha256 $pin --store $root --store $other --prepare-to $new --checkpoint $record --copy-plan-sha256 $planPin --copy-bytes 1048576
```

This allows up to 1 MiB of new original data. Choose a limit from 1
through 8,589,934,592 bytes or omit `--copy-bytes` to finish the remaining
work in one run. Each call still reads and verifies the source inventory
and earlier bytes. Index and verification work is outside this write limit.

* On exit 0 with `copy_paused`, repeat preparation with the same plan.
  After a process exit, repeat the same command if the publication
  checkpoint has not been written. No final directory is published yet.
* On exit 0 with `prepared`, save `install_checkpoint_sha256` separately.
  Use it as `$recordPin` with [the publication command](#resume-a-prepared-store-installation).
  Publication no longer needs the plan or the sources, except for
  inputs explicitly counted as [retained stores](#limit-routine-bytes-in-a-recovered-store).
* On `unavailable`, preserve the files for diagnosis. A changed source,
  different prefix, competing worker or invalid digest prevents success.
  If the record exists but its digest was lost, keep the originals and
  [recover the preparation reply](#recover-a-lost-preparation-reply).

`copy_written_bytes` counts new original bytes in this call.
`copy_reused_bytes` includes verified partial prefixes. The completed
file count includes artifacts, sessions and segments. The reused file
count covers those already sealed before this call, including files
beyond a gap. To check progress without writing, [inspect the copy](#inspect-an-interrupted-evidence-store-copy).
See [copy verification](ARCHITECTURE.md#restartable-store-copy) and
[interruption trials](VALIDATION.md#restartable-store-copy).

### Inspect an interrupted evidence store copy

On current main, use this command with the [original copy plan](#restart-an-evidence-store-copy)
while the sources and staging directory are still available. Stop writers
and cleanup jobs. Keep the same reader, destination, checkpoint name,
ordered stores and independently saved plan digest. Repeat `--acl-only`
and `--retention` if used for planning. Leave out `--copy-bytes` and
`--replay`. Keep the report private.

```powershell
python -B tools/restore-evidence-store.py --debugger $exe --debugger-sha256 $pin --store $root --store $other --inspect-copy-to $new --checkpoint $record --copy-plan-sha256 $planPin
```

On exit 0 with `copy_inspected`, use `copy_phase` to see what remains.

| Phase | What the helper checked |
|---|---|
| `originals` | At least one artifact, session or segment is missing or still has a temporary name. |
| `indexes` | All originals are sealed. One or more index chunks or heads are missing. |
| `verification` | All expected originals and derived index entries match. Preparation must still verify the store and write the checkpoint. |

* Compare `copy_completed_files` with `copy_total_files` and
  `copy_reused_bytes` with `copy_total_bytes`. Reused bytes include
  `copy_partial_bytes` in `copy_partial_files` provisional files.
  A full-length prefix can still need sealing. Inspection reports zero
  `copy_written_bytes`. It counts each sealed file in `copy_reused_files`.
* Compare `copy_index_entries` with `copy_total_index_entries`. Counts
  include verified entries after a gap. Indexes have a separate count
  and do not consume the original byte allowance.
* Use `--prepare-to` with the same plan to continue from any phase.
  Inspection never fills a gap, runs selected replays or publishes.
  If a checkpoint exists, use its [saved digest](#resume-a-prepared-store-installation)
  or [recover the lost preparation reply](#recover-a-lost-preparation-reply).
  On a mismatch preserve the inputs, plan and stage for review.

[How the copy is checked](ARCHITECTURE.md#checking-an-interrupted-store-copy) ·
[Windows trials](VALIDATION.md#interrupted-store-copy-inspection)

### Recover a lost preparation reply

Use this command on current `main` if a [planned copy](#restart-an-evidence-store-copy)
wrote its checkpoint but stopped before you received the preparation
report. It also works if you lost that report before publication. Keep
all source stores, the staging directory and both record files stopped
and unchanged. The final destination must still be absent.

Set `$planPin` to the copy plan digest you retained independently when
planning. Use the original executable and digest, store order, destination
spelling, checkpoint path and protection choice. Repeat `--acl-only` only
if you selected it for the plan. The plan supplies the replay list.

```powershell
python -B tools/restore-evidence-store.py --debugger $exe --debugger-sha256 $pin --store $root --store $other --recover-prepared-to $new --checkpoint $record --copy-plan-sha256 $planPin
```

Require exit 0, `status` equal to `prepared` and
`install_checkpoint_recovered` equal to `true`. Save the private report
and keep its `install_checkpoint_sha256` separately as `$recordPin` for
[publication](#resume-a-prepared-store-installation). The reported
`recovery_copy_bytes` is the size of the original data checked. This
command writes no original bytes. It leaves the staged files, indexes
and checkpoint in place.

If the checkpoint was never written, continue the planned copy.
If the independent plan digest or an original is unavailable, or any
check fails, preserve the files for review. Hashing the found checkpoint
cannot establish that preparation succeeded. A preparation without
a plan still requires its independently retained checkpoint digest.
See [the verification procedure](ARCHITECTURE.md#recovering-a-preparation-reply)
and [interruption tests](VALIDATION.md#lost-preparation-reply).

### Resume a prepared store installation

On current `main`, use [restore-evidence-store.py](../tools/restore-evidence-store.py)
in two steps when you need to retry publication after a process stops or
a reply is lost. The checkpoint covers a fully reconstructed store.
An interrupted initial copy requires the originals. To keep completed
work from that phase, [start with a copy plan](#restart-an-evidence-store-copy).

Use the [installation prerequisites](#install-and-verify-a-recovered-store)
for `$exe`, `$pin`, `$root`, `$other`, `$new` and `$member`. Keep the
stores stopped and the originals safe. Set `$record` to a new file such
as `plan.knstorecheckpoint` directly inside a separate private root
created with `!kmon init-store`. Keep that root outside the source and
destination trees. Choose an EFS root for the default installation mode.
For unencrypted inputs, `--acl-only` can be selected during preparation.

```powershell
python -B tools/restore-evidence-store.py --debugger $exe --debugger-sha256 $pin --store $root --store $other --prepare-to $new --checkpoint $record --replay $member
```

Exit 0 with `prepared` leaves the verified directory under a private
staging name beside `$new`. Save the private preparation report, including
the source mapping, counts and ordered replay selections. Store its
`install_checkpoint_sha256` separately from the checkpoint. A file found
after a lost preparation response has no independently trusted digest.
If you started with a copy plan, you can [recheck the preparation](#recover-a-lost-preparation-reply)
while the originals are available.

To publish, set `$recordPin` to that retained digest. Use the same
absolute destination spelling, parent directory and executable. Omit
source paths and replay options. The checkpoint supplies the selections.

```powershell
python -B tools/restore-evidence-store.py --debugger $exe --debugger-sha256 $pin --resume-to $new --checkpoint $record --checkpoint-sha256 $recordPin
```

Repeat the second command after an interruption. Exit 0 with `installed`
means this invocation renamed and verified the store. Exit 0 with
`verified` means the expected store was already at the destination and
passed the checks. Both return `installed_snapshot_sha256` for later
[verification](#install-and-verify-a-recovered-store).

If both names exist, neither exists, or any binding differs, preserve
the remaining files for review. No command removes a previous attempt,
chooses a winner or repairs an index during resumption. Keep the record,
reports and digests private. See the [checkpoint format](ARCHITECTURE.md#store-publication-checkpoint)
and [interruption tests](VALIDATION.md#store-publication-checkpoint).

### Install and verify a recovered store

On current `main`, [restore-evidence-store.py](../tools/restore-evidence-store.py)
can keep the result of a [cross-store recovery](#rehearse-recovery-across-stores)
in a new private Windows directory. Keep the originals and stop all
publishers and cleanup jobs. Only the native image and IRP collection
namespace is eligible. Leave the destination unchanged for subsequent
verification.

Run from the checkout. Set `$exe` to the installed CLI and `$pin` to its
independently retained lowercase SHA-256. Set `$root` and `$other` to
distinct stopped local stores. Set `$new` to an unused directory name
under an existing local parent outside the source trees. Choose a parent
that does not contain the CLI anywhere below it. The debugger lease can
block publication there (`output_parent_holds_debugger`).
Set `$member` to the exact relative path of an IRP capture, managed
direct image, image source report, slice or sweep from `/artifacts`. See the
[rehearsal](#rehearse-recovery-across-stores) for accepted file types
and the meaning of the replay fields.

```powershell
python -B tools/restore-evidence-store.py --debugger $exe --debugger-sha256 $pin --store $root --store $other --install-to $new --replay $member
```

EFS is required by default. Use `--acl-only` during installation only if
the inputs permit it and the current-principal ACL alone is appropriate.
Repeat `--store` for up to four sources. The rehearsal limits and
`--page-size` apply. Both commands require a console or pipe for stdout
and stderr. Keep every `kn.evidence_store_install.v1` result private.

On exit 0 with `installed`, save `installed_snapshot_sha256` independently
of the directory. Keep the CLI digest and ordered `--replay` selections
with it. To check the directory later, set `$snapshot` to that saved
digest. Use the same CLI and selections. Omit `--replay` from both
commands for journal recovery alone.

```powershell
python -B tools/restore-evidence-store.py --debugger $exe --debugger-sha256 $pin --verify-installed $new --snapshot-sha256 $snapshot --replay $member
```

Exit 0 with `verified` confirms the installed root, files, index bytes
and requested replay results still match. No source directories are
required. Check each original claim and any incomplete sweep separately.
Retain the installation report for the source mapping and counts.

Exit 1 with `unavailable` withholds a verified digest. Exit 2 indicates
usage or output failure. A conflict, crash or lost response can leave
a private staging directory or a published directory without a trusted
result. Preserve it for review. Retrying a one-step installation needs
a fresh destination and the originals. To enable a source-independent
retry, [prepare a checkpoint](#resume-a-prepared-store-installation)
before publication.
See the [snapshot definition](ARCHITECTURE.md#installed-store-verification)
and [validation limits](VALIDATION.md#installed-store-verification).

### Rehearse recovery across stores

On current `main`, use [rehearse-store-recovery.py](../tools/rehearse-store-recovery.py)
to check a combined copy of two to four stopped local stores. This is a
temporary recovery exercise. Keep all originals. Stop publishers and
cleanup jobs for the entire run.

Set `$exe` to the installed CLI and `$pin` to its independently retained
lowercase SHA-256. Set `$root` and `$other` to the source directories and
`$private` to a separate private root initialized with `!kmon init-store`.
Each directory must be outside the others. Choose a workspace with EFS
when a source requires it. Use an empty private workspace so that its
audit covers only the intended material.

Run from the checkout. The first example verifies every closed journal,
rebuilds its index and reconciles the combined inventory.

```powershell
python -B tools/rehearse-store-recovery.py --debugger $exe --debugger-sha256 $pin --private-workspace $private --store $root --store $other
```

To verify a recorded observation as well, set `$member` to an exact
relative path from `/artifacts`, including the forward slash if present.
The file and its inputs may be in different stores.

```powershell
python -B tools/rehearse-store-recovery.py --debugger $exe --debugger-sha256 $pin --private-workspace $private --store $root --store $other --replay $member
```

Repeat `--store` for additional participants. Repeat `--replay` for up to
128 distinct paths ending in `.knirp`, `.kncapture`, `.knsource`, `.knslice`
or `.knsweep`. See [source reports](#verify-recovered-image-source-reports)
for success, interruption and failure counts.
For a direct image, select the managed `.kncapture` under `image-captures/`.
The tool resolves its hash-named `.knblob` under `image-references/`.
A standalone `recipe.knverify` is outside the store inventory. The default
artifact page size is 4,096. Use `--page-size` from 1 through 4,096 to reduce it.
Use a console or a pipe for both output streams. Direct file redirection
is refused because a file could also be an original. Keep the
`kn.evidence_store_recovery.v1` result private.

* Exit 0 with `journals_recovered` confirms the restored journals,
  indexes, ownership, counts and local input chains. No observation
  replay was requested.
* Exit 0 with `replayed` also confirms all selected native replays.
  Compare each `recovered_replay_sha256` with the SHA-256 of raw
  redirected native JSON stdout for the same input. Check journal
  membership, original claim status, sweep completion or IRP qualification
  separately. A replay can reproduce incomplete evidence.
* Exit 1 with `unavailable` withholds success records. Resolve the
  reported issue before retrying from the original stores. Exit 2
  indicates usage or output failure.

For a direct image, compare `recovered_file_sha256` with the physical
capture file and `recovered_recipe_sha256` with the enclosed recipe digest.
`recovered_reference_sha256` identifies the verified reference bytes.
A reproduced publication includes `recovered_publication_sha256` and
`recovered_assessment_sha256`. Both are null for a bare recipe with
`recovered_claim_status` equal to `not_recorded`. A saved assessment
that cannot be reproduced fails the requested replay even if journal
recovery succeeds.

Read `recovered_capture_collections` and `recovered_reference_collections`
separately. Each lists the collection IDs that recorded that exact path
in numeric order. An empty capture list means the capture is outside the
journals, even if the reference lists several collections. These checks
do not authenticate the collector.

A [path check](#check-shared-paths-across-stores) can succeed while
two different journal histories use the same collection ID. Review
both histories on `collection_history_conflict`. This tool also refuses
variants at one path, open or retired collections, pending segments,
unresolved inputs and sets with no closed journal. It can fill local
gaps from peers without changing the source files.

The temporary copy is removed before success. A forced process or
machine stop may leave a private `.knstore-recovery-*` directory.
A retry uses a new directory. See [recovery boundaries](ARCHITECTURE.md#cross-store-recovery)
and [tests](VALIDATION.md#cross-store-recovery).

### Verify recovered image source reports

Use the [rehearsal](#rehearse-recovery-across-stores) or
[installation](#install-and-verify-a-recovered-store) commands above.
Set `$member` to an exact `.knsource` path under `image-captures/`
from the artifact inventory. Keep the same ordered selections for
verification. A copy plan or publication checkpoint retains that order.
Select the report to verify the acquisition outcome and its dependencies.
Selecting only a `.kncapture` checks the image without verifying the
acquisition report.

* Compare `recovered_file_sha256` with the original report digest and
  `recovered_replay_sha256` with native `replay-image-source` stdout.
  `recovered_source_status` describes initialization. Even with `ready`,
  the later capture can fail. `recovered_source_open_status` gives the
  original process-open result.
* `recovered_capture_status` preserves `recorded`, `interrupted` or
  `failed`. A recorded or interrupted capture must reproduce its original
  claim. `recovered_claim_file_sha256` identifies the separate claim file
  and `recovered_claim_replay_sha256` identifies `replay-image` stdout.
  An interrupted capture still has incomplete observations. A failed one
  has `not_recorded`, no claim or reference digests and a false
  `recovered_original_claim_matched`.
* `recovered_source_coverage` counts all report paths in the recovered
  inventory and separates selected from unselected paths. Compare
  `recovered_source_outcomes` for selected paths with
  `recovered_distinct_outcomes` for their distinct physical report hashes.
  Two copies can share a digest. Selecting an additional direct claim
  never adds another report.
* `recovered_archived_attempts` and `recovered_archived_claims` count
  selected **journaled** reports and their publications. Each includes
  the source collection ID and `recovered_source_ledger_sha256`. A
  loose report contributes to `recovered_source_unattributed` and has
  no ledger digest. Selecting no source reports omits the coverage block.

[Recovery checks](VALIDATION.md#image-source-replay-during-store-recovery)
use private disposable inputs. Keep all output private.

### Check shared paths across stores

On current `main`, use `/paths` to check whether a single file at each
relative path can satisfy all known requirements for that name. Two
[complete chains](#trace-input-chains-across-stores) can still require
different files at the same path. Set `$exe` to the executable and
`$root` and `$other` to stopped local stores.

```powershell
& $exe --offline '!kmon' store $root /compare $other /paths /limit 100 /json
```

Repeat `/compare` for up to three peers. Run `/paths`, `/gaps` and
`/chains` separately. Keep the `kn.evidence_store_paths.v1` report,
including its relative names and cursors, private.

| Path state | What to check |
| --- | --- |
| `covered` | At least one observed copy satisfies all requirements. Find it in `path_file_matches` using `covers_path_requirements`. |
| `conflict` | Two requirements disagree on the same field. Inspect each pair in `path_conflicts`. |
| `no_common_file` | No observed file satisfies the full set. Check the individual match counts even if each declaration has a match somewhere. |
| `unconstrained` | No recognized input or active journal requires this path. Review any variants separately. |

Store numbers follow command order. Each `artifact_row` is a zero-based
position in that store's complete `/artifacts` list. For a conflict it
identifies the file declaring the input or the original required by the
journal. For a match it identifies the candidate itself. Compare the
inventory hashes in `comparison_sources` before joining reports.

Exit 0 means the checked requirements are covered locally with no
divergent file versions. Exit 1 with `partial` reports the first applicable
issue in this order. Review the full totals for other issues.

1. `conflicting_path_requirements` identifies contradictory constraints.
2. `unresolved_path_inputs` covers missing common files, unreadable
   catalogs and explicitly uncaptured references.
3. `local_input_gaps` means at least one local input needs another store.
4. `multiple_file_variants` means the bytes differ at a shared path.

For the last two cases, `input_paths_covered` can still be true. Follow
`next_store_path_cursor` with `/cursor` in the same store order until
empty, including on partial pages. Exit 1 with `unavailable` withholds
rows and totals. Invalid usage returns 2 and output failure returns 3.

This check leaves evidence and policies unchanged. It cannot authorize
deletion or establish replay. See the [matching rules](ARCHITECTURE.md#shared-path-requirements)
and [validation](VALIDATION.md#shared-path-requirements).

### Trace input chains across stores

On current `main`, use `/chains` on a [stopped store comparison](#compare-stopped-stores)
to check the inputs of matching files too. Set `$exe` to the executable
and `$root` and `$other` to two stopped local stores.

```powershell
& $exe --offline '!kmon' store $root /compare $other /chains /limit 100 /json
```

Repeat `/compare` for up to three peers. Use `/chains`, [`/paths`](#check-shared-paths-across-stores) and `/gaps` in
separate calls. The private `kn.evidence_store_chains.v1` report includes
locally satisfied links alongside missing, mismatched and unknown inputs.

1. Find the declaring file using `store_index` and `publication_row`.
   Store numbers follow command order. File positions refer to the full
   `/artifacts` list. All positions start at zero.
2. For a non-null `chain_gap_row`, look up that position in the full
   [gap report](#find-missing-inputs-in-other-stores) to see the expected
   input. Match the ordered `comparison_sources` and inventory hashes
   before joining reports.
3. Follow `chain_choice` into `chain_candidates`. Look up the candidate's
   store and artifact position as a declaring file to continue. A complete
   leaf has depth zero. A null choice means the input remains unresolved.
4. Review **every** input of the publication. A null `publication_chain_depth`
   means at least one branch could not be completed, even when this row
   has a choice.

An input can be `local`, `via_peers`, `no_match`, `blocked`,
`unreadable_catalog` or `not_captured`. A blocked input has a matching
file but no complete chain through it. Even a local match can depend
on another store further down its chain.

Exit 0 means the checked declarations resolve locally. Exit 1 with
`partial` and `local_input_gaps` means the selected stores together
cover the declarations but local gaps remain. With `unresolved_input_chains`,
one or more declaring files still lack a complete branch. Keep following
`next_input_chain_cursor` with `/cursor` in the same store order until empty,
including on partial pages. The totals and digest cover the entire row set.
Exit 1 with `unavailable` withholds the rows and totals. Invalid syntax
returns 2. Keep reports and tokens private.

The query leaves files and policies unchanged. It cannot authorize
recovery or deletion. See [selection rules](ARCHITECTURE.md#input-chains-across-stores)
and [validation](VALIDATION.md#input-chains-across-stores).

### Protect inputs in other stores

On current `main`, stop publication in the target and one to three peers.
Review the [input gaps](#find-missing-inputs-in-other-stores) first.
Choose a private `/artifacts` page containing the explicit selection and
a verified ordinary `/compare` page with the target first. Every comparison
page includes all participating directory identities. The helper checks
the target's catalog hash, artifact hash and file count against the inventory.
Use the same store order throughout.

Run from the checkout. Set `$exe`, `$root` and `$other` to the executable,
target and peer. Set `$inventory` and `$comparison` to the saved reports,
`$member` to the relative path under review and `$policy` to a new private
file. This example prepares a policy and runs preflight only.

```powershell
python tools/new-evidence-gc-policy.py --inventory $inventory --guard-stores $comparison --path $member --reason "Preserve peer inputs" --output $policy
if ($LASTEXITCODE -ne 0) { throw "Policy creation failed" }
& $exe --offline '!kmon' gc $root $policy /peer $other /json
```

Repeat `/peer <root>` once per peer in comparison order on every preflight,
`/apply` and retry. The guard also works with `--from-retired-collection`
and `--gc-retired-routine`. Local v1 and v2 policies and collection retirement
do not accept peers. Scan and file receipts refer to the target.

The v3 policy binds the directory identities, including the target. The
collector reopens all stores. A changed identity, unavailable peer or
unreadable peer catalog blocks the request. A file matching a missing or
mismatched peer input gets `gc_peer_input_protected`. One denied entry
stops the whole pending batch. Refresh the inventories and review the
reported gap before retrying. An earlier completed deletion stays recorded.

Exit 0 indicates a successful plan or completed operation. Exit 1 indicates
a denied, unavailable or incomplete result, including unresolved outcomes.
Invalid command syntax returns 2. Keep policies, reports, audit records
and the ordered `gc_peer_inventories` private. See the
[scope of protection](ARCHITECTURE.md#peer-input-protection) and
[validation](VALIDATION.md#peer-input-protection).

### Read platform evidence from a saved ETL

On current `main`, the saved ETL capability probe can read the trace header
and the Windows SystemConfig CPU, processor, code integrity, virtualization
and boot events. The first command below reads the original file. The second
checks the same source evidence on a later read, including on another PC.

```powershell
$exe = '.\x64\Release\KnLiveDbg.exe'
$etl = (Get-Item -LiteralPath .\case.etl).FullName
$pin = (Get-Content -LiteralPath .\case.etl.sha256 -Raw).Trim()
$report = & $exe --capabilities --probe-etl $etl --sha256 $pin --platform | ConvertFrom-Json
$p = $report.probe.platform
$p.source.header.values
$p.source.cpu.values
$p.reader
$receipt = $p.source_evidence_sha256
& $exe --capabilities --probe-etl $etl --sha256 $pin --platform --check-platform $receipt
```

`platform.source` identifies the supplied ETL by SHA-256. Its header carries
the producer's OS major version, minor version, build, pointer width and
processor count. The reader compares the original header row with Windows
`OpenTrace` metadata. CPU architecture comes from a separate CPU event.
Each processor index retains its recorded feature mask. Boot and virtualization
events supply Secure Boot, VBS, HVCI and hypervisor flags. Code integrity
retains the original option mask and any unrecognized bits. These values
describe the recorded configuration. Use the CPU vendor option below to read
the identifier in each processor record. The installed servicing revision,
active paging mode and VTL visibility require additional sources.

Each observed family gives the first one-based row, its provider and descriptor,
logger ID, payload length and payload SHA-256. An unsupported layout or
contradictory row suppresses the family value and identifies the first issue.
A missing family has a null value and `not_observed` status. Values need one
matching file header and logger. Processing stops attributing platform values
after 8,192 matching rows. Processor indices 0 through 255 are supported.
Reported loss and rotating-file coverage keep the overall result partial.

`platform.reader` identifies the Windows build, registry servicing revision
and native machine type of the PC reading the file. The source evidence
digest covers only the compact UTF-8 JSON bytes of `platform.source`, in
emitted field order, without a BOM or newline. Keep both the file pin and the
receipt for replay. A match on a partial file keeps its partial status.
Exit 0 requires the recorded families, matching processor coverage, complete
file accounting and a match for any requested receipt. Exit 1 covers partial
or unavailable evidence and receipt mismatches. Exit 2 covers syntax and
output errors. Omitting `--platform` selects the existing v1 probe. The compiled
support matrix has its own scope. [Support matrix](SUPPORT_MATRIX.md)

### Verify the embedded signature of a driver reference

On current `main`, add `--driver-signature` after the reference PE's
`--driver-sha256` argument to request a v8 platform report. Use the ETL
pin, reference pin and selected loader record from your case manifest.
The two statuses show whether the reference matches the recorded build and
whether its embedded signatures verify against the supplied file.

```powershell
$exe = '.\x64\Release\KnLiveDbg.exe'
$etl = (Get-Item -LiteralPath .\case.etl).FullName
$pe = (Get-Item -LiteralPath .\driver.pe).FullName
$tracePin = (Get-Content -LiteralPath .\case.etl.sha256 -Raw).Trim()
$filePin = (Get-Content -LiteralPath .\driver.pe.sha256 -Raw).Trim()
$record = [uint32](Get-Content -LiteralPath .\driver.record -Raw)
$request = @('--capabilities', '--probe-etl', $etl, '--sha256', $tracePin, '--platform',
    '--driver-name', 'disk.sys', '--driver-record', [string]$record,
    '--driver-file', $pe, '--driver-sha256', $filePin, '--driver-signature')
$p = (& $exe @request | ConvertFrom-Json).probe.platform
$driver = $p.source.driver_metadata
$signature = $driver.driver_reference.embedded_signature
$driver.status
$signature.status
foreach ($entry in $signature.entries) {
    $entry.message | Select-Object image_digest_oid, image_digest_matches
    $entry.message.signers | Select-Object signer_subject_common_name, signer_certificate_sha256, cms_signature_valid
}
if ($p.source_evidence_sha256) {
    (& $exe @request --check-platform $p.source_evidence_sha256 | ConvertFrom-Json).probe.platform.verification
}
```

The SHA-256 pin covers the whole supplied PE. Windows calculates the
Authenticode image digest through the same open file handle. The reader
also verifies the signed indirect data through the Windows PE subject interface.
Each message reports its algorithm, signed digest and computed digest. For
each signer the reader matches the identifier to an embedded certificate,
preserves its SHA-256 and common name, checks the signed attributes and
asks Windows to verify the CMS signature. A common name is a label that
multiple certificates can share. Nested file signatures appear under
their parent signer. [Windows PE digest calculation](https://learn.microsoft.com/en-us/windows/win32/api/mssip/nf-mssip-cryptsipcreateindirectdata) · [Windows signed-message verification](https://learn.microsoft.com/en-us/windows/win32/api/wincrypt/nf-wincrypt-cryptmsgcontrol)

`verified_embedded_signatures` requires every examined file signature
and image digest to verify, with complete enumeration. A reference with
a valid signature can still differ from the original ETL record. A
missing signature, digest mismatch, undecodable entry or verification
limit makes the platform report partial (exit 1). A stable, correctly
pinned input can still produce a replayable receipt. A failed input pin
leaves the receipt unavailable. The certificate chain, trusted timestamp,
catalog membership and capture-time signer remain unknown.

Full verification requires a terminal, eight-byte-aligned certificate table
after the image sections. A readable table followed by additional bytes
retains its entries with partial status. The limits are 8 MiB and 64
entries. The reader checks PKCS #7 entries
with revision 2, up to 32 messages, 64 file signers, 128 embedded
certificates per message and four nested levels below the outer message.
SHA-1, SHA-256, SHA-384 and SHA-512 identify digest algorithms in the
report. The recorded algorithm carries no certificate policy decision.
[Validation](VALIDATION.md#embedded-signatures-of-supplied-driver-files)

### Verify a driver against a supplied catalog

On current `main`, add `--driver-catalog <file> --catalog-sha256 <pin>`
after the driver file and its SHA-256 to request a v9 platform report.
Add `--driver-signature` immediately before the catalog option if you also
want an embedded PE signature check. A catalog-only driver can have a
verified catalog membership and an empty PE certificate table. Requesting
both checks makes that combination partial.

Use the ETL, loader record, driver PE, catalog and their whole-file SHA-256
values from the case. The following example reads the name, ordinal and
pins from text files in the case directory.

```powershell
$exe = '.\x64\Release\KnLiveDbg.exe'
$etl = (Get-Item -LiteralPath .\case.etl).FullName
$pe = (Get-Item -LiteralPath .\driver.pe).FullName
$cat = (Get-Item -LiteralPath .\driver.cat).FullName
$name = (Get-Content -LiteralPath .\driver.name -Raw).Trim()
$record = [uint32](Get-Content -LiteralPath .\driver.record -Raw)
$request = @('--capabilities', '--probe-etl', $etl,
    '--sha256', (Get-Content -LiteralPath .\case.etl.sha256 -Raw).Trim(), '--platform',
    '--driver-name', $name, '--driver-record', [string]$record,
    '--driver-file', $pe, '--driver-sha256', (Get-Content -LiteralPath .\driver.pe.sha256 -Raw).Trim(),
    '--driver-catalog', $cat, '--catalog-sha256', (Get-Content -LiteralPath .\driver.cat.sha256 -Raw).Trim())
$p = (& $exe @request | ConvertFrom-Json).probe.platform
$driver = $p.source.driver_metadata
$membership = $driver.driver_reference.catalog_reference.membership
$driver.status
$membership.status
$membership.member_witnesses | Select-Object ordinal, status, identifier_digest_oid, identifier_matches_image
if ($p.source_evidence_sha256) {
    (& $exe @request --check-platform $p.source_evidence_sha256 | ConvertFrom-Json).probe.platform.verification
}
```

The reader decodes the supplied catalog's signed certificate trust list
(CTL) from its pinned bytes. It checks each CMS signer against an embedded
certificate. A nested signer must cover the same CTL. Each matching member
records its original zero-based ordinal, subject GUID, and the SHA-256 of
its identifier and member metadata. For digest identifiers, the Windows
catalog and PE subject interfaces both calculate the digest from the same
open PE. Signed indirect data, when present, must identify a PE and verify
against that file. Distinct digest algorithms can identify separate rows
for the same file. [Windows CTL reader](https://learn.microsoft.com/en-us/windows/win32/api/wincrypt/nf-wincrypt-certcreatectlcontext) · [Windows catalog file digest](https://learn.microsoft.com/en-us/windows/win32/api/mscat/nf-mscat-cryptcatadmincalchashfromfilehandle2)

`verified_catalog_member` means the supplied catalog authenticates a
matching member. A complete signed list with no match yields
`no_matching_catalog_member`. An invalid catalog signature, conflicting
member fields or an incomplete examination leaves membership unknown.
The reader accepts catalog input up to 64 MiB and decodes signed messages
up to 16 MiB. It examines up to 65,536 members and retains up to eight
candidate rows. Failed input pins withhold the combined receipt. A stable
partial report can be replayed. The report carries separate evidence for
ETL build correlation, supplied-file membership and signer identity.
Chain trust, trusted timestamps and the capture-time signing decision need
their own evidence. [Validation](VALIDATION.md#membership-in-supplied-driver-catalogs)

### Read a recorded Code Integrity file evaluation

On current `main`, use a saved ETL and an export of the Windows
`Microsoft-Windows-CodeIntegrity/Operational` channel. Supply the whole-file
SHA-256 of each input and the EventRecordID from the export. Select a file
evaluation (3004, 3033, 3034, 3076 or 3077) or a signature detail (3089).
Place the three `--ci-evaluation-*` options after any boot, kernel or driver
selections. This produces `kn.etl_platform.v10` when used as shown.

```powershell
$exe = '.\x64\Release\KnLiveDbg.exe'
$etl = (Get-Item -LiteralPath .\case.etl).FullName
$archive = (Get-Item -LiteralPath .\ci.evtx).FullName
$request = @('--capabilities', '--probe-etl', $etl,
    '--sha256', (Get-Content -LiteralPath .\case.etl.sha256 -Raw).Trim(), '--platform',
    '--ci-evaluation-evtx', $archive,
    '--ci-evaluation-sha256', (Get-Content -LiteralPath .\ci.evtx.sha256 -Raw).Trim(),
    '--ci-evaluation-record-id', (Get-Content -LiteralPath .\ci.record -Raw).Trim())
$p = (& $exe @request | ConvertFrom-Json).probe.platform
$event = $p.source.ci_evaluation
$event.status
$event.recorded_time_relation
$event.recorded_activity.records | Select-Object event_record_id, event_id, version, recorded_file_kind
if ($p.source_evidence_sha256) {
    (& $exe @request --check-platform $p.source_evidence_sha256 | ConvertFrom-Json).probe.platform.verification
}
```

Each retained record carries its original ID, FILETIME, activity ID and
SHA-256 of the UTF-16LE XML rendered by Windows. The reader checks manifest
field names, order, types, lengths and values against the XML. It records
publisher and issuer names, certificate TBS hashes, signature type, validated
level and verification error when the template supplies them. File and
process paths are represented by hashes of their exact UTF-16LE text. The
file kind comes from the recorded extension. [Microsoft event IDs](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/operations/event-id-explanations) · [Microsoft signing and verification fields](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/operations/event-tag-explanations)

`complete_recorded_activity` requires a file evaluation and every declared
signature index for the same activity, provider, channel and computer in the
export. An unsigned report has count zero and a single detail at index zero.
A partial archive preserves the available rows and identifies the missing
side. Conflicting paths, hashes, counts or indices also leave the conclusion
open. An unclassified event from the same source and activity withholds a
complete result and retains its record and event IDs. The scan examines at
most 128 activity records within a 15-second budget and accepts up to 64
declared signatures.

The ETL comparison checks the original computer and the times of all
retained records against the interval from boot to trace end. The selected
record's time relation distinguishes an event during capture from one
between boot and capture start. With `--driver-name`, the report also
compares the requested basename. With a separately pinned, readable driver
PE, a version 5 event 3076 or 3077 can corroborate its bytes through the
recorded `SHA256 Flat Hash`. Successful driver load and signer at load time
remain unknown. [Validation](VALIDATION.md#recorded-code-integrity-file-evaluations)

### Read Credential Guard configuration and startup records

On current `main`, supply a saved ETL, an exported Windows System EVTX
and their whole-file SHA-256 values. Put one positive decimal EventRecordID
per line in `wininit.records`. The command accepts up to 64 distinct IDs.
Place the Wininit options after any other platform selections. The example
uses `kn.etl_platform.v11`. Adding a VBS boot policy also selects v12.

```powershell
$exe = '.\x64\Release\KnLiveDbg.exe'
$etl = (Get-Item -LiteralPath .\case.etl).FullName
$archive = (Get-Item -LiteralPath .\wininit.evtx).FullName
$request = @('--capabilities', '--probe-etl', $etl,
    '--sha256', (Get-Content -LiteralPath .\case.etl.sha256 -Raw).Trim(), '--platform',
    '--wininit-evtx', $archive,
    '--wininit-sha256', (Get-Content -LiteralPath .\wininit.evtx.sha256 -Raw).Trim())
foreach ($id in (Get-Content -LiteralPath .\wininit.records)) {
    $request += @('--wininit-record-id', $id.Trim())
}
$p = (& $exe @request | ConvertFrom-Json).probe.platform
$guard = $p.source.credential_guard
$guard.records | Select-Object event_record_id, status, recorded_time_relation, recorded_event
$guard.trace_window_reports
if ($p.source_evidence_sha256) {
    (& $exe @request --check-platform $p.source_evidence_sha256 | ConvertFrom-Json).probe.platform.verification
}
```

Each Windows Wininit record describes one event. A configuration and a
startup result can both be selected from the same export.

| Event ID | What the record establishes |
| --- | --- |
| 13 | The Credential Guard isolated process started. |
| 14 | Windows reported its Credential Guard configuration. Config 0 means disabled. Values 1 and 2 mean configured to run. The test-mode flag and, when present, the automatic-enablement flag are reported separately. |
| 15 | Windows reported that the secure kernel was not running at this event. |
| 16 | The isolated process failed to launch. The report retains the recorded error value. |
| 17 | Reading the Credential Guard UEFI configuration failed. The report retains the recorded error value. |

The reader checks the original provider, channel, version, computer, time
and record ID against Windows Event Log, then compares named XML fields with
native values. It preserves the SHA-256 of each rendered UTF-16LE record.
Older version-zero templates can omit the automatic-enablement flag on 14
or include a raw `Level` field on 13 or 15. An unfamiliar configuration
value is retained and its meaning stays unknown. [Microsoft's Wininit event descriptions](https://learn.microsoft.com/en-us/windows/security/identity-protection/credential-guard/configure)

Records are returned in numeric ID order. For each record, `status` and
`recorded_time_relation` show how its original computer and timestamp
compare with the ETL. Only records from the same computer between the
recorded boot and trace end, with adequate ETL coverage, contribute to
`trace_window_reports`. A stable partial selection, including a missing
record or a different computer, can be replayed. A failed file pin or an
interrupted record read withholds the source receipt. Running state at
trace end and VTL visibility remain unknown. [Validation](VALIDATION.md#recorded-credential-guard-configuration-and-startup)

### Read a driver version from a saved ETL

On current `main`, use `--driver-name` to list the original record numbers
for a driver in a saved trace. Supply a Windows filename ending in `.sys`.
The comparison uses a case-insensitive basename and the loader payload's
process ID of zero. The loader's event-header process ID can differ.
Place these options after the boot, kernel, CPU and signing-policy selections.
Pick a record from the inventory and keep its one-based number with the ETL pin in the case
manifest. The example also compares a separately pinned reference file.

```powershell
$exe = '.\x64\Release\KnLiveDbg.exe'
$etl = (Get-Item -LiteralPath .\case.etl).FullName
$etlPin = (Get-Content -LiteralPath .\case.etl.sha256 -Raw).Trim()
$request = @('--capabilities', '--probe-etl', $etl, '--sha256', $etlPin, '--platform',
    '--driver-name', 'disk.sys')
$inventory = (& $exe @request | ConvertFrom-Json).probe.platform.source.driver_metadata
$inventory.candidate_loader_records
$ordinal = [uint32](Get-Content -LiteralPath .\driver.record -Raw)
if ($ordinal -notin $inventory.candidate_loader_records) { throw 'Driver record absent from this ETL' }
$record = $request + @('--driver-record', [string]$ordinal)
$source = (& $exe @record | ConvertFrom-Json).probe.platform.source.driver_metadata
$source.selected_loader | Select-Object recorded_signature_level, recorded_signature_type
$source.merge_version | Select-Object status, recorded_binary_version
$reference = (Get-Item -LiteralPath .\driver.pe).FullName
$filePin = (Get-Content -LiteralPath .\driver.pe.sha256 -Raw).Trim()
$compare = $record + @('--driver-file', $reference, '--driver-sha256', $filePin)
$p = (& $exe @compare | ConvertFrom-Json).probe.platform
$p.source.driver_metadata.driver_reference.pe_fields | Select-Object fixed_file_version
$p.source.driver_metadata.driver_reference.compared_fields
if ($p.source_evidence_sha256) {
    (& $exe @compare --check-platform $p.source_evidence_sha256 | ConvertFrom-Json).probe.platform.verification
}
```

The v7 report preserves the selected loader's ordinal, payload SHA-256,
raw timestamp, size, COFF timestamp and PE checksum. Loader layout v3 also
records two numeric signing fields. Those fields are `null` for layout v2.
The binary version comes from an ImageID/FileVersion event written during
trace merging. It has no image base. Attribution requires one loader and
one compatible version record at the same raw tick, logger and process ID,
with matching pointer width, original filename, image size and COFF stamp.
A closing rundown record can retain its own loader evidence while lacking
a version event. Duplicates and incomplete coverage keep the attributed
version unknown. The report preserves up to two candidate version rows.
[Microsoft TraceEvent merge records](https://github.com/microsoft/perfview/blob/ea4e78e0e363a0838c963338619221f3e211ddb5/src/TraceEvent/Parsers/SymbolTraceEventParser.cs)

`matched_build_and_version` requires agreement on the architecture, image
size, COFF stamp, nonzero loader checksum, unique CodeView RSDS GUID and
age, and four-part fixed file version. The reader checks every language of
the reference PE's numeric `RT_VERSION/#1` resource through the pinned
file handle. Disagreement within that resource leaves the reference
version unknown. In `compared_fields`, `false` identifies a disagreement
and `null` identifies a field that could not be compared. A verified
partial report can be replayed with exit 1. A failed input pin leaves the
combined receipt unavailable. The capture-time file SHA-256 and signer
remain unknown even when all six comparisons agree.
[Windows version resource](https://learn.microsoft.com/en-us/windows/win32/menurc/vs-versioninfo) · [Validation](VALIDATION.md#individual-driver-versions-in-saved-etls)

### Read the WHQL driver signing requirement for a recorded boot

On current `main`, `--whql-evtx` reads the driver signing requirement that
Windows recorded at boot. Event 3084 means Windows was enforcing WHQL driver
signing for this boot. Event 3085 means enforcement was off. Select an
original record from a local CodeIntegrity/Operational archive. Place the
selection after any boot-event, kernel-build, CPU-vendor and policy-load
options. Use the two digests from the case manifest. [Microsoft App Control event IDs](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/operations/event-id-explanations)

```powershell
$exe = '.\x64\Release\KnLiveDbg.exe'
$etl = (Get-Item -LiteralPath .\case.etl).FullName
$archive = (Get-Item -LiteralPath .\whql.evtx).FullName
$etlPin = (Get-Content -LiteralPath .\case.etl.sha256 -Raw).Trim()
$whqlPin = (Get-Content -LiteralPath .\whql.evtx.sha256 -Raw).Trim()
$event = Get-WinEvent -Path $archive -FilterXPath "*[System[Provider[@Name='Microsoft-Windows-CodeIntegrity'] and (EventID=3084 or EventID=3085)]]" -MaxEvents 1
$request = @('--capabilities', '--probe-etl', $etl, '--sha256', $etlPin, '--platform',
    '--whql-evtx', $archive, '--whql-sha256', $whqlPin, '--whql-record-id', [string]$event.RecordId)
$p = (& $exe @request | ConvertFrom-Json).probe.platform
$p.source.whql_boot | Select-Object status, event_record_id, whql_enforced_for_trace_boot
$p.source.whql_boot.recorded_event | Select-Object event_id, settings, exemption
if ($p.source_evidence_sha256) { & $exe @request --check-platform $p.source_evidence_sha256 }
```

The v6 report keeps the selected event's UTC FILETIME, unsigned 32-bit
`settings` and one-byte `exemption`. The event ID supplies its reported state.
The reader checks the Windows event's typed properties against its XML.
Attribution to the trace requires a matching original computer name, an
event time from the recorded boot through the end of the trace (inclusive),
consistent header and CPU rows, and complete trace coverage.
`recorded_time_relation` distinguishes a report before capture from one
during capture. Raw computer names stay private.

The reader examines both event IDs in the supplied archive. It returns
`whql_enforced_for_trace_boot` as `true` or `false` only when it sees the
selected record again and every relevant saved report agrees. A contradiction,
ambiguous record, or incomplete scan leaves that value `null`. The report
retains counts, the first opposing event and the first unresolved record
when available. Enumeration stops after 4,096 candidates or a 15-second
deadline. A verified archive can produce a replayable partial result (exit
1). A failed input digest leaves the combined receipt unavailable.

The comparison covers records retained in the supplied archive. Gaps in the
archive, clock changes and reused computer names limit what can be attributed
to a boot. Establishing an individual driver's signature, signer or file
version requires separate evidence. [WHQL boot report validation](VALIDATION.md#archived-whql-boot-signing-requirements)

### Compare an archived Code Integrity policy load with a saved ETL

On current `main`, `--ci-policy-evtx` selects one App Control event by its
original record ID in a local CodeIntegrity/Operational archive. Supply the
ETL and EVTX digests from the case manifest. Place the policy selection after
any boot-event, kernel-build or CPU-vendor options and before an optional
WHQL event selection or `--check-platform`.

```powershell
$exe = '.\x64\Release\KnLiveDbg.exe'
$etl = (Get-Item -LiteralPath .\case.etl).FullName
$archive = (Get-Item -LiteralPath .\policy.evtx).FullName
$etlPin = (Get-Content -LiteralPath .\case.etl.sha256 -Raw).Trim()
$policyPin = (Get-Content -LiteralPath .\policy.evtx.sha256 -Raw).Trim()
$event = Get-WinEvent -Path $archive -FilterXPath "*[System[Provider[@Name='Microsoft-Windows-CodeIntegrity'] and EventID=3099]]" -MaxEvents 1
$request = @('--capabilities', '--probe-etl', $etl, '--sha256', $etlPin, '--platform',
    '--ci-policy-evtx', $archive, '--policy-sha256', $policyPin, '--policy-record-id', [string]$event.RecordId)
$p = (& $exe @request | ConvertFrom-Json).probe.platform
$p.source.ci_policy_load | Select-Object status, event_record_id, recorded_time_relation
$p.source.ci_policy_load.recorded_event | Select-Object version, status_code, policy_guid, type_of_policy, options, options_v2, policy_hash_bytes
if ($p.source_evidence_sha256) { & $exe @request --check-platform $p.source_evidence_sha256 }
```

Event 3099 records one policy load at its Windows event timestamp. The reader
cross-checks the provider GUID, channel, record identity, timestamp and payload
against the typed Event Log values and rendered XML. Version 0 reports a
numeric policy type. Versions 1 and 2 report a policy GUID. Version 2 adds a
second option word. The report preserves both 32-bit option masks as unsigned
integers and the policy hash as the exact bytes in the event. The separate
EVTX SHA-256 identifies the archive. Computer names and free-form policy
strings stay private. [Microsoft App Control event IDs](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/operations/event-id-explanations)

The v5 report returns `matched_recorded_computer_and_time` for a zero-status
load when an original CPU record supplies the same computer name and the
event falls between the ETL's recorded boot time and trace end, inclusive.
The original header must agree with the opened trace, the CPU rows must agree
on their source, and the file must have complete coverage. The
`recorded_time_relation` field distinguishes a load before capture from one
within capture. These comparisons use the clocks and names in the two files.
Clock changes or reused computer names can affect attribution. Establishing
which policies remained active later requires further evidence.

When the archive record is readable but the ETL lacks a computer row, its
policy fields remain available and the combined report is partial (exit 1).
A replay can match that partial result. A missing or mismatched input digest
leaves verification unavailable. Earlier requests retain their existing
schemas and receipts. [Policy load validation](VALIDATION.md#archived-code-integrity-policy-loads)

### Read CPU vendor identifiers from a saved ETL

On current `main`, append `--cpu-vendor` after `--platform` and any boot-event
or kernel-build options. The v4 report reads the vendor identifier that
Windows recorded for each logical processor. This is the recorded operating
system's view of the processor, including in a virtual machine.

```powershell
$exe = '.\x64\Release\KnLiveDbg.exe'
$etl = (Get-Item -LiteralPath .\case.etl).FullName
$pin = (Get-Content -LiteralPath .\case.etl.sha256 -Raw).Trim()
$request = @('--capabilities', '--probe-etl', $etl, '--sha256', $pin, '--platform', '--cpu-vendor')
$p = (& $exe @request | ConvertFrom-Json).probe.platform
$p.source.cpu_vendor | Select-Object status, common_vendor_id
$p.source.cpu_vendor.processors | Select-Object processor_index, @{Name='Vendor'; Expression={$_.vendor_evidence.values}}
& $exe @request --check-platform $p.source_evidence_sha256
```

Each index carries its original row number, logger, payload hash and reported
identifier. The reader accepts a nonempty, null-terminated identifier in the
final 16 UTF-16 code units of a v2 processor row. It withholds ill-formed text
and control characters. A common identifier requires a matching original header and CPU
count, a record for every expected index, consistent producer widths and logger,
and complete file coverage. Different identifiers across fully covered indices
produce `multiple_recorded_ids`. Contradictory records for one index retain the
first observation and the first conflict, and withhold the value for that index.
Both cases leave `common_vendor_id` null. A partial receipt can still replay.
If a processor row cannot be assigned to an index, the report keeps the row
evidence and withholds all per-index identifiers. A loss or rotation keeps
the common identifier unknown even when individual rows can be attributed.
Omitting `--cpu-vendor` preserves the earlier platform reports and their receipts.
[CPU vendor validation](VALIDATION.md#cpu-vendor-identifiers-in-saved-etls)

### Match a saved ETL to kernel image and PDB files

On current `main`, append `--kernel-build` to the saved ETL platform probe to
read the kernel image loader records and their merge-time ImageID and native
RSDS records. The command selects Windows kernel image names in PID-zero
loader records. A DOS or device path must resolve to the system directory
recorded in the same logger, using its original volume mapping when needed.
The literal `\SystemRoot\System32` can identify the role when the trace
has no system-directory record. Conflicting directory or volume records
withhold the match. The command counts same-name images mapped in other
processes separately. Each witness gives the record
ordinal and a SHA-256 digest of its payload. The report includes the first
and last kernel observations and the first conflicting observation when present.

Supply the expected file digests from acquisition to compare a PE, a PDB or
both. The example uses all three files. The PE and PDB can be renamed.

```powershell
$exe = '.\x64\Release\KnLiveDbg.exe'
$etl = (Get-Item -LiteralPath .\case.etl).FullName
$pe = (Get-Item -LiteralPath .\ntoskrnl.exe).FullName
$pdb = (Get-Item -LiteralPath .\ntkrnlmp.pdb).FullName
$tracePin = (Get-Content -LiteralPath .\case.etl.sha256 -Raw).Trim()
$imagePin = (Get-Content -LiteralPath .\ntoskrnl.exe.sha256 -Raw).Trim()
$pdbPin = (Get-Content -LiteralPath .\ntkrnlmp.pdb.sha256 -Raw).Trim()
$request = @('--capabilities', '--probe-etl', $etl, '--sha256', $tracePin,
             '--platform', '--kernel-build', '--kernel-image', $pe, '--image-sha256', $imagePin,
             '--kernel-pdb', $pdb, '--pdb-sha256', $pdbPin)
$p = (& $exe @request | ConvertFrom-Json).probe.platform
$p.source.kernel_build
& $exe @request --check-platform $p.source_evidence_sha256
```

Each loader observation must have one ImageID and one native RSDS record at
the same timestamp, base, PID and logger. All selected observations must agree
on the build. The PE comparison checks its mapped image size, available COFF
stamp and checksum, pointer width, and the GUID and age in its CodeView entry.
The PDB comparison reads its Info GUID, Info age, DBI link age and target
machine from the supplied MSF 7.0 file. The DBI age must equal the recorded
RSDS age. A public PDB's Info age can be higher after a rewrite. The machine
is checked against the source CPU when available. [Microsoft PDB age checks](https://github.com/microsoft/microsoft-pdb/blob/805655a28bd8198004be2ac27e6e0290121a5e89/PDB/dbi/pdb.cpp#L783-L816)

`image_reference.supplied_sha256` and `pdb_reference.supplied_sha256`
identify the complete files supplied for this comparison. Loader and merge
records establish the recorded build identity. The capture-time file hashes
stay unknown. A different supplied file with the same build identifiers has
its own digest and receipt. A conflicting row, incomplete coverage or missing
marker leaves the trace identity unqualified. A mismatched input pin withholds
the combined receipt. Use the optional boot-event arguments before
`--kernel-build` to include both comparisons. [Kernel build validation](VALIDATION.md#kernel-builds-and-symbol-files-in-saved-etls)

### Match a saved ETL to a Windows boot event

On current `main`, the platform probe can also read a pinned System EVTX
archive. Select the original Microsoft-Windows-Kernel-General event 12 by
event record ID. Its version-zero template records the Windows build and
`QfeVersion` at operating-system start. Supply the ETL and archive pins
recorded with the two files.

```powershell
$exe = '.\x64\Release\KnLiveDbg.exe'
$etl = (Get-Item -LiteralPath .\case.etl).FullName
$evtx = (Get-Item -LiteralPath .\system.evtx).FullName
$tracePin = (Get-Content -LiteralPath .\case.etl.sha256 -Raw).Trim()
$logPin = (Get-Content -LiteralPath .\system.evtx.sha256 -Raw).Trim()
$id = (Get-WinEvent -FilterHashtable @{Path=$evtx; ProviderName='Microsoft-Windows-Kernel-General'; Id=12} -MaxEvents 1).RecordId
$request = @('--capabilities', '--probe-etl', $etl, '--sha256', $tracePin, '--platform',
             '--boot-evtx', $evtx, '--event-sha256', $logPin, '--record-id', $id)
$p = (& $exe @request | ConvertFrom-Json).probe.platform
$p.source.boot_revision
& $exe @request --check-platform $p.source_evidence_sha256
```

The example selects the latest boot in the archive. For an older trace,
supply the record ID of the boot under investigation. `reported_boot_event`
shows the EVTX record's own version fields after the typed properties and
rendered XML agree. `servicing_revision_at_boot` attaches that QFE to the ETL
only after three observations agree.

- The OS major version, minor version and build in the original ETL header
  match the boot event.
- The header's boot FILETIME matches the event's start FILETIME at the
  recorded 100 ns precision. Windows `OpenTrace` must confirm the original
  header and its capture start.
- The computer name recorded in the SystemConfig v3 CPU row matches the
  event's computer name, ignoring case. Both ETL rows must refer to the
  same logger. The report gives their positions and payload hashes.

The comparison requires a single qualified v0 or v2 ETL header and complete
file accounting. A missing computer row, a changed name, a timing mismatch,
loss or an ambiguous row leaves the attributed revision null. The result
describes the boot-time version. Establishing the installed revision later
in the session requires evidence from that time. Producer authentication
and physical-machine identity require independent evidence.

The v2 platform receipt covers the ETL, EVTX and selected record. A pin
failure withholds the combined receipt. A reproducible partial observation
can match its receipt and still exit 1. Keep both files with the report for
replay. The one-file `--platform` command continues to produce v1 platform
receipts.

### Read the VBS policy reported during Windows boot

On current `main`, add `--vbs-boot-record-id` immediately after the
Kernel-General 12 boot selection. Choose the EventRecordID of a
Microsoft-Windows-Kernel-Boot 153 or 156 record in the same System archive.
Keep both endpoint IDs and the intervening System records when exporting
the case. The ETL and the archive each have a whole-file SHA-256.

```powershell
$exe = '.\x64\Release\KnLiveDbg.exe'
$etl = (Get-Item -LiteralPath .\case.etl).FullName
$log = (Get-Item -LiteralPath .\system.evtx).FullName
$request = @('--capabilities', '--probe-etl', $etl,
    '--sha256', (Get-Content -LiteralPath .\case.etl.sha256 -Raw).Trim(), '--platform',
    '--boot-evtx', $log, '--event-sha256', (Get-Content -LiteralPath .\system.evtx.sha256 -Raw).Trim(),
    '--record-id', (Get-Content -LiteralPath .\system.boot.record -Raw).Trim(),
    '--vbs-boot-record-id', (Get-Content -LiteralPath .\system.vbs.record -Raw).Trim())
$p = (& $exe @request | ConvertFrom-Json).probe.platform
$vbs = $p.source.vbs_boot_policy
$vbs.recorded_event | Select-Object boot_status_value, enable_disable_reason, vsm_policy_flags, unknown_vsm_policy_bits
$vbs.system_record_interval
$vbs.linked_to_etl_boot
$vbs.vbs_enabled_as_reported_at_boot
if ($p.source_evidence_sha256) {
    (& $exe @request --check-platform $p.source_evidence_sha256 | ConvertFrom-Json).probe.platform.verification
}
```

The v12 report retains the original status, enable/disable reason, VSM
policy word and SHA-256 of the rendered XML. The reader compares all three
words with typed Windows Event Log values. Each known policy bit has a name.
Additional bits remain in `unknown_vsm_policy_bits`. A policy can request
HVCI even when the recorded reason describes disabled VBS. Event 156 is a
warning and carries its own status.

The policy record may follow the boot anchor by up to 64 record IDs. A continuous
interval requires both endpoints and every intermediate number on the
same recorded computer and System channel. Another boot, shutdown,
unexpected restart, clock-change event or VBS report in that interval
withholds the association. Ordinary boot clock initialization can appear
between the endpoints. A gap identifies the first missing number.

Attribution to the ETL also requires agreement on boot time, computer and
OS build, qualified trace coverage, and a policy timestamp between boot
and trace end. A linked event 153 with status zero and a known reason
reports whether Windows enabled VBS at boot. An unfamiliar reason, warning
or nonzero status leaves that decision unknown. A stable partial report
still has a reproducible source receipt. A failed input pin or interrupted
native read withholds it. Running state at trace end and VTL visibility
require separate observations. Wininit evidence can be selected in the same
command to inspect the Credential Guard configuration and startup records.
[Validation](VALIDATION.md#vbs-policy-in-the-recorded-windows-boot)

### Read boot configuration settings from a Security audit

On current `main`, select Windows Security event 4826 version 0 by its
original EventRecordID. Supply the ETL and Security EVTX with their
whole-file SHA-256 values. When combining platform sources, place the
three `--bcd-` options after Wininit selections and before a Sysmon driver
load selection or `--check-platform`.

```powershell
$exe = '.\x64\Release\KnLiveDbg.exe'
$etl = (Get-Item -LiteralPath .\case.etl).FullName
$audit = (Get-Item -LiteralPath .\security.evtx).FullName
$request = @('--capabilities', '--probe-etl', $etl,
    '--sha256', (Get-Content -LiteralPath .\case.etl.sha256 -Raw).Trim(), '--platform',
    '--bcd-evtx', $audit, '--bcd-sha256', (Get-Content -LiteralPath .\security.evtx.sha256 -Raw).Trim(),
    '--bcd-record-id', (Get-Content -LiteralPath .\security.bcd.record -Raw).Trim())
$platform = (& $exe @request | ConvertFrom-Json).probe.platform
$bcd = $platform.source.boot_configuration_audit
$bcd.recorded_event.settings | Select-Object KernelDebug, TestSigning, VsmLaunchType, HypervisorLaunchType
$bcd.matched_to_trace_window
if ($platform.source_evidence_sha256) {
    (& $exe @request --check-platform $platform.source_evidence_sha256 | ConvertFrom-Json).probe.platform.verification
}
```

The v13 report gives the original XML digest and ten settings under
`boot_configuration_audit.recorded_event.settings`. Each setting keeps
the Windows message number and its decoded value. For example, the
`KernelDebug` switch uses 1842 for yes and 1843 for no. The VSM and
hypervisor launch settings use 1848 for off and 1849 for automatic.
An unfamiliar number stays visible with a null value. Text outside the
canonical `%%` plus decimal form has a null message ID and value.
The XML digest also covers the subject and free-form load options.

`matched_to_trace_window` requires a matching original computer and an
audit timestamp between the ETL's boot and trace end, with consistent
headers, CPU records and trace coverage. The report retains a decoded
audit when those checks fail. System and Security use separate record
numbers. A selected Kernel-General or Kernel-Boot record keeps its own
source and attribution. Event 4826 describes the configuration loaded
during startup. Debugger attachment at the event or trace end needs a
separate observation. [Microsoft event 4826](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4826) · [Validation](VALIDATION.md#boot-configuration-settings-in-security-audits)

### Read a recorded Sysmon driver load

On current `main`, supply the ETL, the Sysmon Operational EVTX and the
original EventRecordID for event 6. The optional driver file is compared
with the whole-file SHA-256 recorded by Sysmon. Place the load selection
after other platform sources and before `--check-platform`.

```powershell
$exe = '.\x64\Release\KnLiveDbg.exe'
$request = @('--capabilities', '--probe-etl', (Get-Item -LiteralPath .\case.etl).FullName,
    '--sha256', (Get-Content -LiteralPath .\case.etl.sha256 -Raw).Trim(), '--platform',
    '--driver-load-evtx', (Get-Item -LiteralPath .\sysmon.evtx).FullName,
    '--driver-load-sha256', (Get-Content -LiteralPath .\sysmon.evtx.sha256 -Raw).Trim(),
    '--driver-load-record-id', (Get-Content -LiteralPath .\sysmon.load.record -Raw).Trim(),
    '--driver-file', (Get-Item -LiteralPath .\reference.sys).FullName,
    '--driver-sha256', (Get-Content -LiteralPath .\reference.sys.sha256 -Raw).Trim())
$platform = (& $exe @request | ConvertFrom-Json).probe.platform
$load = $platform.source.driver_load_audit
$load.recorded_event | Select-Object loaded_image_leaf, reported_image_hashes, reported_signed, reported_signature, reported_signature_status
$load | Select-Object matched_to_trace_window, reported_sha256_matches_reference
if ($platform.source_evidence_sha256) {
    (& $exe @request --check-platform $platform.source_evidence_sha256 | ConvertFrom-Json).probe.platform.verification
}
```

The v14 report checks the original XML against native Windows Event Log
properties for the documented layouts of event versions 2 through 4.
Some older records omit the signature status. The report retains the
publisher text and its reported status. Sysmon processes signatures
asynchronously. Trust at load time, a specific ETL loader instance and
residency at trace end each need additional evidence. [Microsoft Sysmon event 6](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon#event-id-6-driver-loaded)

To associate a record with the capture, the reader checks the recorded
computer, the event header timestamp and the entire millisecond printed
in the payload's `UtcTime` against the ETL's boot-to-end interval. A time
that straddles either endpoint leaves the association unresolved. An
unrelated ETL still allows inspection of the original record and file
digest comparison. The original XML digest covers the full image path
and rule name. The projection shows the image's leaf name.

If an earlier `--driver-name` selection includes a pinned `--driver-file`,
the load comparison uses that reference. Supply the file once. The report
records filename agreement and flat SHA-256 agreement independently.
Missing, unlabelled or ambiguous hashes leave the file comparison
unresolved. A changed input pin makes replay unavailable. Other
reproducible partial results can replay with `matched`. [Validation](VALIDATION.md#driver-loads-recorded-by-sysmon)

### Redirected diagnostics for saved artifacts

`!kmon dump-image-iat`, `!kmon replay-image-source` and
`!kmon journal-image-source` check a redirected file handle before writing
to it. If the command cannot establish that the file is separate from its
inputs, the one-shot CLI returns exit 2 and leaves the stream untouched.
In an interactive command transcript, invalid syntax still produces the
command's usage line. A valid command whose output was withheld records the
reason in the transcript's error field. This also applies when the output
handle was opened through a hard link to an input.

### Replay a process image source receipt

Save the capture command's UTF-8 stdout as a separate file, including on
exit 1. Its `source_initialization` object records the requested PID and
creation FILETIME, each process handle acquisition and close, their Win32
results and the identities returned by the acquired handles. A failed
`OpenProcess` has one attempt. A generation mismatch retains the creation
time observed on the duplicate. A later reference failure can therefore
have a ready source and an unsuccessful image capture. Read counts for a
ready source come from the published read set.

Supply the SHA-256 of the saved report. For a published image also supply
its direct directory or managed `.kncapture` file. The command checks the
recorded handle sequence and reproduces the original image claim before
matching the source, operation, recipe digest and result.

```powershell
$pin = (Get-FileHash -LiteralPath $report -Algorithm SHA256).Hash
& $exe --offline '!kmon' replay-image-source $report $pin $case /json
```

Omit `$case` for a failed capture. Exit 0 then means the acquisition
receipt reproduced, and `capture_status` still reports `failed`. A
published capture with a missing or mismatched case returns exit 1.
Older capture reports return `source_receipt_missing`. Keep the report and
its pin alongside an archived case, or archive the acquisition together.

To check whether the captured code at a named AMD64 export referenced an import
address table (IAT) slot, pass `/iat:export-name` before `/json`. Export names
are case-sensitive. For example, a capture covering the export in `version.dll`
can be queried after the process exits.

```powershell
$page = & $exe --offline '!kmon' replay-image-source $report $pin $case '/iat:GetFileVersionInfoSizeW' /json | ConvertFrom-Json
if ($LASTEXITCODE -ne 0) { throw $page.status }
$page.iat_reference
```

For a managed source report, omit `$case`. An observed result gives the original
instruction bytes and read sequences, the slot RVA, and the imported DLL and
name or ordinal declared in the retained PE. `instruction_reread` records
whether two or more complete reads covered the instruction. The loaded slot
value, execution and mapping lifetime remain unverified. A reproduced claim
can return `iat_reference.status=unavailable` with a reason. A source without
a reproduced image claim returns `iat_reference=null`.

#### Identify the file used to create the process

On current `main`, a completed `--verify-process-image` capture also compares its leased reference file with the executable file Windows used to create the selected process. It saves the comparison in `primary_image_file`. The `replay-image-source` command above checks the pinned report, reproduces the case and verifies the locally protected statement on the issuing Windows account and machine. A managed image-source archive carries the same evidence. [Archive a process image acquisition](#archive-a-process-image-acquisition)

When `primary_image_file.status` is `bound`, its `mapped_from` edge connects the process creation image to the observed file. The statement records the volume serial number and 128-bit file ID in `original_file_identity`, the PID and process creation FILETIME, the available boot ID and the native call result. The edge points to the statement in the pinned report. This comparison applies to the process executable even when the captured address is in another module. A claim about the backing of that address needs its own mapping evidence. [Windows file identifiers](https://learn.microsoft.com/en-us/windows/win32/api/winbase/ns-winbase-file_id_info)

`not_established` retains the native return code. Windows can give the same failure when the files differ or the original backing file is unavailable. `query_unavailable` identifies the failed preparatory step. An interrupted capture can report `not_measured`. A changed or foreign receipt leaves the edge empty. Earlier reports without this field still replay their original image claim. [Native process image comparison](https://github.com/m417z/ntdoc/blob/main/descriptions/processinfoclass.md#processimagefilemapping-44)

#### Identify the process behind a KMON allocation query

On current `main`, add `/kmon-query` with one published KMON case and the directory containing that case's `.knmapping` and `.knallocation` receipts. Save the image report's SHA-256 at acquisition and use that digest for replay. The command checks the image report, the original KMON bytes, the catalog assignment and the allocation query from the process handle. A managed image-source report can supply its image case automatically.

```powershell
# At acquisition
$pin = (Get-FileHash -LiteralPath $report -Algorithm SHA256).Hash
# At replay
$page = & $exe --offline '!kmon' replay-image-source $report $pin $case /kmon-query $bundle $receipts /json | ConvertFrom-Json
if ($LASTEXITCODE -ne 0) { throw $page.status }
$page.kmon_process_context | Select-Object status, reason, query, edge
```

A `supported` comparison means that the query and the executable-file observation identified the same local Windows boot, PID and process creation time. The edge links the allocation receipt to the image node in `primary_image_file.edge.from`. Its SHA-256 values and JSON pointers lead back to the originals. The query may describe free, reserved or committed memory. Its state does not identify a file backing the queried page. Different boots or process generations produce `contradicted`. Missing evidence produces `unfulfilled`. The exit code still describes the image-source replay. Inspect `kmon_process_context.status` for the comparison result. [Process and file evidence](ARCHITECTURE.md#process-creation-image-file-identity)

#### Check which KMON input files the reader could read

Use `/kmon-query-inputs` in place of `/kmon-query` to record the read of the KMON bundle, mapping receipt and allocation receipt. The three entries in `input_reads` follow the reader's dependency order. Inspect these when a comparison returns `unfulfilled`.

```powershell
$result = & $exe --offline '!kmon' replay-image-source $report $pin $case /kmon-query-inputs $bundle $receipts /json | ConvertFrom-Json
if ($LASTEXITCODE -ne 0) { throw $result.status }
$result.kmon_process_context.input_reads | Select-Object bundle, mapping, allocation
```

Each entry gives the read limit, the size measured on the opened handle, bytes transferred, and any Win32 error returned by the failing operation. A completed physical read has a SHA-256 even when the parser later rejects the bytes. `empty_file` has a measured size of zero and the SHA-256 of the empty stream. A missing file can report `attributes_failed` with Windows error 2. A sharing conflict can report `open_failed` with error 32. `size_limit_exceeded` records the measured size and zero transferred bytes. `not_attempted` means an earlier dependency prevented that read. The existing `/kmon-query` output remains available for replaying older comparisons.

#### Archive and replay a KMON process comparison

Keep the original native UTF-8 output of `replay-image-source /kmon-query`, including its final newline. This PowerShell example writes a new file without changing the native encoding. Here `$imagePin` is the SHA-256 recorded for the image acquisition report, and `$case` is its image case.

```powershell
$save = @'
import subprocess, sys
with open(sys.argv[1], 'xb') as output:
    result = subprocess.run(sys.argv[2:], stdout=output)
raise SystemExit(result.returncode)
'@
python -B -c $save $comparison $exe --offline '!kmon' replay-image-source $report $imagePin $case /kmon-query $bundle $receipts /json
if ($LASTEXITCODE -ne 0) { throw 'Image-source replay failed' }
$comparisonPin = (Get-FileHash -LiteralPath $comparison -Algorithm SHA256).Hash
```

From the repository root, supply a trusted reader and its independently checked digest. For a published image, use the original `recipe.knverify` or managed `.kncapture` and its reference `.knblob`. The image report identifies the recipe payload. If you recorded the SHA-256 of the complete recipe file, add `--recipe-sha256 $recipePin` to check its wrapper as well. The example uses a comparison that cites both KMON receipts. Omit any KMON file whose digest is empty in the original result. A failed image acquisition without a recipe takes just its source report on the image side.

```powershell
$archive = Join-Path $privateStore 'query.knqueryarchive'
$leaf = [IO.Path]::GetFileName($bundle)
$inputs = @('--comparison', $comparison, '--source', $report, '--recipe', $recipe, '--reference', $reference,
    '--bundle', $bundle, '--mapping', (Join-Path $receipts ($leaf + '.knmapping')),
    '--allocation', (Join-Path $receipts ($leaf + '.knallocation')))
$checks = @('--debugger', $exe, '--debugger-sha256', $readerPin, '--comparison-sha256', $comparisonPin)
$saved = python -B tools/archive-kmon-process-query.py pack @checks @inputs --out $archive | ConvertFrom-Json
if ($LASTEXITCODE -ne 0) { throw $saved.reason }
$read = python -B tools/archive-kmon-process-query.py replay @checks --archive $archive --archive-sha256 $saved.archive_sha256 --private-workspace $privateStore | ConvertFrom-Json
if ($LASTEXITCODE -ne 0) { throw $read.reason }
$read.observation.kmon_process_context | Select-Object status, reason, page_backing_established
```

Keep the archive and comparison digests separately. By default, replay requires byte-identical native output from the archived evidence, including any named IAT comparison. An unnamed, null IAT result cannot identify the separate export selector. A KMON outcome of `contradicted` or `unfulfilled` can reproduce successfully. A missing receipt digest records a gap in what the original reader could verify. If native output differs, exit 1 reports the historical KMON status and the current status and reason when available. Successful verification of locally protected statements requires the issuing Windows account and machine. [Archive format](ARCHITECTURE.md#private-kmon-comparison-archives)

For a `/kmon-query-inputs` comparison, capture the raw stdout with that same option in the first example. Supply a cited empty file as an input. For a `size_limit_exceeded` entry, supply the file and its independently recorded physical digest using `--bundle-sha256`, `--mapping-sha256` or `--allocation-sha256`. The archive can hold up to 8 MiB for such a bundle and 64 KiB for each receipt. Its `retained_unread_sha256` identifies these separately supplied bytes. Replay still records zero native bytes read for that role. An input above the retention limit or a historical sharing conflict prevents exact replay. A differing input observation appears in `different_input_reads` when the reader reports both sets of inputs. [Native input observations](#check-which-kmon-input-files-the-reader-could-read)

If packing stops before publication, select its `.knqueryarchive.pending-<32 hex digits>` file in the destination store and record its SHA-256 after the writer exits. Run `recover` with the same checks, `--pending $pending --pending-sha256 $pendingPin --out $archive` and the original files for incomplete members. Fully retained members can be recovered after their source files disappear. A partial header needs all cited inputs. If the recovery reader differs from the packing reader, also pass the original `--packing-reader-sha256`. Recovery checks the existing prefix and reproduces the comparison before appending any bytes. [Windows validation](VALIDATION.md#private-kmon-comparison-archives)

If the archiver stopped while the native reader was using a `.knquery-replay-<32 hex digits>` directory, select that directory as `$stoppedReplay`. Once you have a verified archive, run `python -B tools/archive-kmon-process-query.py discard-replay @checks --archive $archive --archive-sha256 $saved.archive_sha256 --private-workspace $privateStore --scratch $stoppedReplay`. This reproduces the archived comparison before removing its temporary copies. It accepts an incomplete copy only if its bytes match the start of the archived member. A live reader, another comparison, an unexpected entry or a changed copy prevents cleanup. The response gives the number of copies and bytes removed.

#### Preserve a historical KMON read failure

Use `--retain-read-gap` when a `/kmon-query-inputs` comparison stopped before reading any bytes from one KMON file. The supported observations are `open_failed` with error 32, `read_failed` with error 33, `directory_rejected`, `parent_unavailable` with error 2 or 3, and `size_limit_exceeded`. Choose the role shown in the original receipt. Supply the image sources and each KMON file the reader successfully read before it stopped. Omit the unread file, its digest and the later inputs. Keep the independently recorded SHA-256 of the original stdout.

In this example the bundle was read successfully and a sharing conflict prevented the mapping receipt from opening. `$comparison` holds the original native stdout from that attempt. Use an initialized private store and the same `$checks` as above with this comparison's digest.

```powershell
$gapArchive = Join-Path $privateStore 'mapping-read-gap.knqueryarchive'
$gap = @('--retain-read-gap', 'mapping')
$members = @('--comparison', $comparison, '--source', $report, '--recipe', $recipe, '--reference', $reference, '--bundle', $bundle)
$saved = python -B tools/archive-kmon-process-query.py pack @checks @gap @members --out $gapArchive | ConvertFrom-Json
if ($LASTEXITCODE -ne 0) { throw $saved.reason }
$read = python -B tools/archive-kmon-process-query.py replay @checks @gap --archive $gapArchive --archive-sha256 $saved.archive_sha256 --private-workspace $privateStore | ConvertFrom-Json
if ($LASTEXITCODE -ne 0) { throw $read.reason }
$read | Select-Object status, read_gap
```

`pack` returns `archived_with_gap`. `replay` returns `partially_reproduced`. The original stdout is stored verbatim and its decoded report is in `historical_observation`. Under `read_gap`, `historical_read` identifies the original failure and `replay_read` records the fresh reader's file-missing result. `replay_stdout_sha256` identifies the fresh native output. Every byte outside that one receipt must match, including both other input receipts and the image and IAT results. The original file's contents remain unknown. Pass the same role to `recover` and `discard-replay` for this archive. [Archive validation](VALIDATION.md#historical-kmon-read-failures)

### Read a loaded import slot from a user minidump

Supply one saved AMD64 user-mode minidump, the importing PE, the SHA-256
recorded for each file and the case-sensitive export name. Both files must
be resident local files. The reader accepts up to 8 GiB per dump and 64 MiB
per PE, with up to 256 streams, 4,096 modules and 262,144 memory descriptors.
The export in the reference PE must begin with a supported RIP-relative jump
to an ordinary import slot. The reader requires a matching RSDS build identity
and the complete captured instruction, descriptor and eight-byte slot.

```powershell
$slot = & $exe --offline '!kmon' dump-image-iat $dump $dumpPin $reference $pePin $exportName /json | ConvertFrom-Json
if ($LASTEXITCODE -ne 0) { throw $slot.reason }
$slot | Select-Object import_module, import_name, import_ordinal, owner_status, target_module
```

The three import fields describe the ordinary import declared by the reference
PE. The target module identifies the module-list entry containing the value
saved in that cell. Windows can resolve an import into a different DLL.
The report records offsets into the pinned dump for the instruction and
slot, and a SHA-256 of the eight slot bytes. Keep the report with the private
dump. A null slot or a value outside the module list yields an observed slot
with an empty target. Missing bytes, ambiguous records or an identity mismatch
return exit code 1 and a reason. Invalid arguments return 2.

Add `/declaration` before `/json` to check the import declaration in the dump.
The nested `declaration_check` compares the descriptor, the terminated DLL
name and the lookup cell with the pinned PE. A named import also includes
the two-byte hint and the terminated function name. An ordinal is encoded
in the lookup cell. All locations come from the reference PE.

```powershell
$page = & $exe --offline '!kmon' dump-image-iat $dump $dumpPin $reference $pePin $exportName /declaration /json | ConvertFrom-Json
$page.declaration_check | Select-Object status, reason, coverage
```

`supported` means every requested declaration byte matched. A captured
difference yields `contradicted` even if other bytes are missing. Unreadable
or missing bytes and a lookup cell reused for the loaded IAT can leave the
check `unfulfilled`. Each field includes its PE file offset and digest. The
dump spans identify the exact matching, differing and missing portions.
The command's exit code still describes the slot observation. Inspect
`declaration_check.status` even when the slot could not be read. A complete
declaration can survive that gap, and a readable slot can coexist with a
contradictory declaration.

### Archive a user-minidump import observation

To replay an observation after the standalone files are removed, keep the
original UTF-8 stdout of `dump-image-iat`, including its final newline. Supply
that file, its SHA-256, the original dump and the reference PE to
`tools/archive-minidump-iat.py pack`. The tool checks the two input digests
recorded in the report and runs the named offline reader. Publication requires
the same exit status and identical report bytes. The archive contains the
entire supplied dump, including data outside the selected import.

Run from the repository root with an initialized private store and a new
archive filename. Use a trusted installed reader and its independently verified
digest. In this example `$reportPin` is the digest recorded for the original
stdout file. Retain it and the returned archive digest for replay.

```powershell
$archive = Join-Path $privateStore 'import.kniatarchive'
$readerOptions = @('--debugger', $exe, '--debugger-sha256', $readerPin, '--report-sha256', $reportPin)
$sealed = python -B tools/archive-minidump-iat.py pack @readerOptions --report $report --dump $dump --reference $reference --out $archive | ConvertFrom-Json
if ($LASTEXITCODE -ne 0) { throw $sealed.reason }
$restored = python -B tools/archive-minidump-iat.py replay @readerOptions --archive $archive --archive-sha256 $sealed.archive_sha256 --private-workspace $privateStore | ConvertFrom-Json
if ($LASTEXITCODE -ne 0) { throw $restored.reason }
$restored.observation | Select-Object status, slot_value_observed, declaration_check
```

Archive exit 0 means the recorded native outcome reproduced. A native gap
retains `native_exit_code=1` and its original reason. `/declaration` is
reapplied when the original report contains that check. Encrypted originals
require an EFS private store. An EFS archive requires an EFS replay workspace.
The scratch copies are removed after replay.
[Validation](VALIDATION.md#portable-user-minidump-observations)

### Recover an interrupted minidump archive

If the publisher exits before the final rename, select its
`.kniatarchive.pending-<32 hex digits>` file in the private store. Record its
current SHA-256 after the writer exits. Supply the original report digest and a
trusted reader as for `pack`. Recovery verifies the existing prefix and
reproduces the original native report before appending to the same file.

For example, when the header, report and PE survived and the dump stopped
partway through, supply just the original dump. Here `$pending` is the exact
file selected for this operation and `$archive` is a new name in the same store.

```powershell
$fingerprint = python -B tools/archive-minidump-iat.py hash --input $pending | ConvertFrom-Json
if ($LASTEXITCODE -ne 0) { throw $fingerprint.reason }
$pendingPin = $fingerprint.sha256
$readerOptions = @('--debugger', $exe, '--debugger-sha256', $readerPin, '--report-sha256', $reportPin)
$resumed = python -B tools/archive-minidump-iat.py recover @readerOptions --pending $pending --pending-sha256 $pendingPin --out $archive --dump $dump | ConvertFrom-Json
if ($LASTEXITCODE -ne 0) { throw $resumed.reason }
$resumed | Select-Object status, retained_prefix_bytes, appended_bytes, archive_sha256, native_exit_code
```

The `hash` command holds the selected local file and reports its logical byte
count and SHA-256. It accepts a stopped checkpoint, a finished archive or a
member up to the maximum archive extent. On a sparse file it includes every
zero in the digest and reads the ranges Windows marks as allocated. Compare
the result with an independently retained digest when one is available.
An I/O failure includes the available operating-system error codes.

Supply each incomplete member with `--report`, `--reference` or `--dump`.
A complete pending file needs only the pins. If the 64-byte header is
incomplete, use its original reader and supply all three originals. With a
complete header, a compatible reader can replay the report when
`--packing-reader-sha256` identifies the original verifier. Its digest
defaults to the digest of the reader performing recovery.

After another interruption, inspect the pending file again. A longer prefix
has a new digest. Keep any conflicting destination and choose a fresh name.
If the final name already exists and the reply was lost, use `replay` with
the expected archive digest to verify the published result. A successful
recovery returns exit 0 and carries forward the original native exit code.
If recovery runs out of space, its JSON includes the system error number
when available. Free space in the same private store and hash the surviving
pending file before retrying.
[Recovery tests](VALIDATION.md#interrupted-minidump-publication)

### Archive a process image acquisition

Use an initialized private store and a new collection ID. Supply the
collector's original UTF-8 stdout and its SHA-256. For a recorded or
interrupted capture, include the direct case directory or managed
`.kncapture` file. A failed capture needs only its report.

```powershell
$pin = (Get-FileHash -LiteralPath $report -Algorithm SHA256).Hash
$saved = & $exe --offline '!kmon' journal-image-source $report $pin $store 7 $case /json | ConvertFrom-Json
if ($LASTEXITCODE -ne 0 -or !$saved.closed) { throw $saved.issue }
$savedReport = Join-Path $store $saved.report_path
& $exe --offline '!kmon' journal (Join-Path $store 'collections/7') /index /json
& $exe --offline '!kmon' replay-image-source $savedReport $pin /json
```

Exit 0 and `closed=true` confirm publication. The archived report retains
its exact bytes. Managed replay locates the case from the collection ID and
the report digest. Replay returns the original failed or interrupted
outcome as recorded. Keep the external pin when transferring the archive.
The journal command independently verifies the file membership and closure.
If delivery of the command result fails, an exact retry uses the same
collection ID and files. A committed ID rejects a different report.
Use `store <artifact-root> /retention /json` to find active copies of the
same acquisition and the collection that protects their original files.

## Trace an I/O request through completion

`KnLiveDbg.exe --io-lifecycle <wait-ms> <local-directory> [directories...]`
issues one asynchronous directory notification per argument. Supply 1–8
existing directories on fixed local volumes and 1–30000 ms of observation
time. Each request watches file and directory name changes in the selected
directory itself. The collector checks non-reparse ancestors with its current
credentials. Unavailable paths have their own admission result. The controller
records counts and Win32 results. Directory
contents, names of changed files and kernel addresses are omitted.

This PowerShell example watches the current directory and saves the original
private JSON Lines journal. Keep the argument order with the SHA-256 to map
each request generation back to its directory.

```powershell
$directory = (Get-Item -LiteralPath .).FullName
$records = & .\x64\Release\KnLiveDbg.exe --io-lifecycle 250 $directory
if ($LASTEXITCODE -ne 0) { throw 'I/O lifecycle capture failed' }
$file = [IO.Path]::GetTempFileName()
[IO.File]::WriteAllLines($file, [string[]]$records, [Text.Encoding]::ASCII)
$pin = python -c "import hashlib, pathlib, sys; print(hashlib.sha256(pathlib.Path(sys.argv[1]).read_bytes()).hexdigest())" $file
python tools/replay-io-lifecycle.py $file --sha256 $pin
```

A quiet directory normally produces a pending observation, a wait timeout,
a cancellation attempt and a final aborted result. A change can complete
the request while cancellation is in progress. Read `native_final_result`
and `observed_completion` for the outcome of each generation. The wait
budget starts after submissions. Windows controls how long final
cancellation and cleanup take.
[Windows cancellation semantics](https://learn.microsoft.com/en-us/windows/win32/api/ioapiset/nf-ioapiset-cancelioex)

Replay returns a private `kn.io_lifetime_assessment.v1` report. Its
`evidence_lines` refer to one-based physical lines in the hashed journal.
A final line cut before its newline remains uncommitted. A missing sequence
ends the qualified prefix. Later records remain visible under
`unjoined_records`. The original plan supplies the denominator even when
a directory was unavailable or a request's final outcome is unknown.
[Request identity and state transitions](ARCHITECTURE.md#directory-io-request-lifetimes)

### Check claims about a saved directory request

Use the original `$file` and `$pin` from the [capture example](#trace-an-io-request-through-completion).
Select a one-based generation in argument order. A directory that failed
admission still occupies its place. For a journal collected with
`--completion-port`, append that flag to `$replay`. Event and wait-all
journals select their own rules. Use `--timing` in a separate invocation.

```powershell
$replay = @('-I', '-B', 'tools/replay-io-lifecycle.py', $file, '--sha256', $pin, '--generation', '1')
$text = python @replay --investigate --max-lines 128
if ($LASTEXITCODE -ne 0) { throw 'Review the replay status and coverage before proceeding' }
$review = $text | ConvertFrom-Json
$review.hypotheses | Format-Table claim, verdict
```

A quiet directory usually produces a successful cancellation call and
an aborted I/O result. The following proposal asks about the final
result. It needs a separate citation for admission, submission and the
confirmed result. A completion-port journal also requires a packet.

```powershell
$claim = $review.hypotheses | Where-Object claim -eq 'final_io_aborted'
if ($claim.verdict -ne 'supported') { throw 'This capture did not establish an aborted result' }
$ids = @(foreach ($group in $claim.required_evidence_groups) { $group[0] })
$proposal = [ordered]@{
    schema = 'kn.io_lifetime_claim_proposal.v1'
    policy = $review.policy
    receipt_sha256 = $review.receipt_sha256
    issuer = $review.issuer
    generation = $review.generation
    claims = @(@{ claim = $claim.claim; verdict = 'supported'; evidence_ids = $ids })
}
$checked = $proposal | ConvertTo-Json -Depth 8 -Compress | python @replay --check-claims
if ($LASTEXITCODE -ne 0) { throw 'Inspect the proposal checks and replay coverage' }
($checked | ConvertFrom-Json).proposal_checks | Format-Table claim, proposed_verdict, result
```

Submit one UTF-8 object of at most 32 KiB on standard input. Each
claim can appear once with a `supported` or `refuted` verdict and 1–32
distinct lowercase SHA-256 IDs. Cite every required group and omit
unrelated IDs. The checker reads the original journal again. Keep the
proposal, journal and `kn.io_lifetime_investigation.v1` output private.
Use separate output destinations. Shell redirection can truncate a
file before Python starts.

The line budget is 0–128, default 128. It counts all committed records,
including any beyond a sequence gap. Exit 0 means a complete replay
with every submitted claim verified. Other hypotheses can still be
inconclusive. Exit 1 returns JSON for partial coverage, a rejected
proposal or a deferred investigation. A verified observation can coexist
with partial coverage. Exit 2 indicates invalid input or an I/O error.
[Claim rules](ARCHITECTURE.md#claims-about-a-directory-request) ·
[Validation](VALIDATION.md#directory-request-claim-checks)

If the file ends early or has missing records, inspect
`plan.next_observation`. A [restored journal review](#check-a-restored-journal)
can check a complete copy of the same run.

### Review a local model proposal for a directory request

On Windows, use `tools/propose-io-claim.py` with a
[saved notification journal](#check-claims-about-a-saved-directory-request).
Select one of the [claims for that mode](ARCHITECTURE.md#claims-about-a-directory-request)
and its one-based request number. Two requests for the same directory
can have different results. The tool reads the saved file locally and
never opens the watched directory.

Use the original `$file` and its approved lowercase SHA-256 `$pin`.
Set `$exe` to the development `KnLiveDbg.exe` with `KnOfflineModel.exe`
beside it and `$modelPath` to the local GGUF. Supply independently
approved lowercase SHA-256 values for the three files. Keep both output
streams on a private console or pipes. Run from the repository root.

```powershell
$tool = 'tools/propose-io-claim.py'
$inputs = @('--exe', $exe, '--exe-sha256', $exeSha256, '--worker-sha256', $workerSha256,
            '--model', $modelPath, '--model-sha256', $modelSha256)
$source = @('--journal', $file, '--sha256', $pin, '--generation', '1')
$question = @('--claim', 'final_io_aborted', '--max-lines', '128')
$review = python -I -B $tool preview @inputs @source @question | ConvertFrom-Json
if ($LASTEXITCODE -ne 0) { throw 'No review available' }
$review | ConvertTo-Json -Depth 12
```

For a completion-port journal, add `$source += '--completion-port'`
before `preview` and keep it for `run`. Inspect the exact question,
source, file identities and line budget. A and B propose support and
refutation with fixed citations. C abstains. If you approve this request,
pass its digest in a separate invocation.

```powershell
$assessment = python -I -B $tool run @inputs @source @question --approve $review.review_sha256 | ConvertFrom-Json
if ($LASTEXITCODE -gt 1) { throw 'Assessment unavailable' }
$assessment | Select-Object claim, outcome, model_claims_verified, reason
$assessment.investigation.proposal_checks
```

`preview` exits 0 when a review is available. `run` exits 0 only for
`verified` with complete replay. Exit 1 can indicate `not_verified`,
`abstained` or `incomplete`. In the last case the individual claim passed
on a partial journal. Either action can defer with exit 1 and zero model
calls if the committed line count exceeds the budget (0–128, default 128)
or there are no relevant observations. Exit 2 covers invalid input, a
review mismatch or unavailable inference. Exit 3 covers an unsuitable
output stream or failed delivery. Keep the review, proposal and assessment
private. [How verification works](ARCHITECTURE.md#checking-a-local-choice-against-a-directory-journal)
and [Windows tests](VALIDATION.md#local-model-proposals-for-directory-requests)

### Wait for all directory notifications

Use `KnLiveDbg.exe --io-lifecycle --wait-all <wait-ms> <local-directory> [directories...]`
on current main to wait for all successfully submitted requests. The default
command waits for any one event. This PowerShell example watches the same
directory twice. Each submission has a separate event and request generation.

```powershell
$directory = (Get-Item -LiteralPath .).FullName
$records = & .\x64\Release\KnLiveDbg.exe --io-lifecycle --wait-all 250 $directory $directory
if ($LASTEXITCODE -ne 0) { throw 'Wait-all capture failed' }
$journal = [IO.Path]::GetTempFileName()
[IO.File]::WriteAllLines($journal, [string[]]$records, [Text.Encoding]::ASCII)
$pin = python -c "import hashlib, pathlib, sys; print(hashlib.sha256(pathlib.Path(sys.argv[1]).read_bytes()).hexdigest())" $journal
$json = python -I -B tools/replay-io-lifecycle.py $journal --sha256 $pin
if ($LASTEXITCODE -ne 0) { throw 'Wait-all replay failed' }
$report = $json | ConvertFrom-Json
$report.wait_all | Select-Object relation, qualified_signaled_generations, possible_unsignaled_generations
$report.requests | Select-Object generation, outcome, post_wait_probe
```

`all_signaled` records a successful group return. On `set_timed_out`,
`possible_unsignaled_generations` lists the members the earlier event checks
could not rule out. Inspect `post_wait_probe` for each request's result before
cancellation and `native_final_result` for its final result. A null
`post_wait_probe` means the qualified journal has no such check. An empty
`qualified_signaled_generations` can accompany a disputed successful return.
`--timing` replays the same journal. To sample the issuing thread as well,
add `--wait-all` to the `capture` command in the thread-state example below.
Keep the journal and both reports in the private case.
[Wait evidence and signal bounds](ARCHITECTURE.md#waiting-for-all-directory-request-events)

### Follow requests through an I/O completion port

Use the completion-port mode to determine which outstanding directory request
supplied each packet Windows returned to the issuing thread. The port is
private to one collector run. The journal contains process and thread
creation times, directory IDs and the original user-mode operation addresses.
Keep it with the ordered directory arguments in the private case.

`KnLiveDbg.exe --io-lifecycle --completion-port <wait-ms> <local-directory> [directories...]`

This example observes a quiet directory and replays both the timeout and the
subsequent packet returned while draining cancelled I/O.

```powershell
$directory = (Get-Item -LiteralPath .).FullName
$records = & .\x64\Release\KnLiveDbg.exe --io-lifecycle --completion-port 250 $directory
if ($LASTEXITCODE -ne 0) { throw 'Completion port acquisition failed' }
$journal = [IO.Path]::GetTempFileName()
[IO.File]::WriteAllLines($journal, [string[]]$records, [Text.Encoding]::ASCII)
$pin = (Get-FileHash -Algorithm SHA256 -LiteralPath $journal).Hash.ToLowerInvariant()
$json = python tools/replay-io-lifecycle.py $journal --sha256 $pin --completion-port
if ($LASTEXITCODE -ne 0) { throw 'Completion port replay failed' }
$case = $json | ConvertFrom-Json
$case.waits | Format-Table phase, relation, joined_generation, evidence_line
$case.requests | Format-Table generation, correspondence, packet_outcome
```

Each wait lists the outstanding generations and the original dequeue return.
`timeout_without_packet` leaves those requests outstanding. A later drain
packet can report success if a change completed during cancellation.
`packet_and_result_agree` requires the returned completion key and operation
address to identify one live request and the separate handle result to agree.
Check the case's **status** for coverage, even on replay exit 0. The collector
returns exit 1 if Windows cannot create its port and still writes the native
error when its output stream is available.
[Packet matching and release](ARCHITECTURE.md#completion-port-request-lifetimes)

### Replay directory wait conditions as a graph

Use `--graph` with a pinned `--io-lifecycle` journal. For an event wait,
record `--event-witness` or a change witness to preserve the handle
comparisons. For a private queue, use `--completion-port` during both
capture and replay. These examples submit two requests to the same
quiet directory. Keep the journals and reports private.

```powershell
$reader = (Resolve-Path .\x64\Release\KnLiveDbg.exe).Path
$root = [IO.Directory]::CreateDirectory([IO.Path]::Combine([IO.Path]::GetTempPath(), [guid]::NewGuid().ToString('N'))).FullName
$watched = [IO.Directory]::CreateDirectory((Join-Path $root 'watched')).FullName
$tool = 'tools/replay-io-lifecycle.py'
$eventFile = Join-Path $root 'events.jsonl'
$records = & $reader --io-lifecycle --event-witness --wait-all 250 $watched $watched
if ($LASTEXITCODE -ne 0) { throw 'Event acquisition failed' }
[IO.File]::WriteAllLines($eventFile, [string[]]$records, [Text.Encoding]::ASCII)
$pin = (Get-FileHash -Algorithm SHA256 -LiteralPath $eventFile).Hash.ToLowerInvariant()
$events = python -I -B $tool $eventFile --sha256 $pin --graph --generation 2 | ConvertFrom-Json
$events.conditions | Select-Object mode, member_generations, required_count, native_result
$events.focus
```

The timeout applies to the entire wait-all condition. Check the two
request nodes for their separate cancellation attempts and final
results. A timeout cannot tell you which requests were still pending.

```powershell
$queueFile = Join-Path $root 'queue.jsonl'
$records = & $reader --io-lifecycle --completion-port 250 $watched $watched
if ($LASTEXITCODE -ne 0) { throw 'Queue acquisition failed' }
[IO.File]::WriteAllLines($queueFile, [string[]]$records, [Text.Encoding]::ASCII)
$queuePin = (Get-FileHash -Algorithm SHA256 -LiteralPath $queueFile).Hash.ToLowerInvariant()
$queue = python -I -B $tool $queueFile --sha256 $queuePin --completion-port --graph --generation 2 | ConvertFrom-Json
$queue.conditions | Select-Object wait_line, phase, native_result, qualified_generations
$queue.edges | Where-Object relation -eq 'returns_completion_for' | Select-Object generation, packet_outcome
```

Look for a monitor timeout followed by drain packets. `--generation`
uses the one-based request number. Its `focus` lists the conditions that
included the request and the original lines that confirmed its selection
or packet return. The complete graph stays available. Resolve each
evidence ID in `source_records` against the pinned journal.

Add `--check-graph` with a lowercase SHA-256 of the exact graph bytes
emitted by Python, including the final LF before conversion by a shell.
Use the same generation option. The receipt distinguishes `matched`
from the graph's coverage. Exit 0 means evaluated with a match if
requested. Exit 1 means partial evidence or a mismatch. Exit 2 covers
invalid inputs and I/O errors. [Graph semantics](ARCHITECTURE.md#directory-wait-conditions-and-request-edges)

### Measure directory notification timing

Use the journal and SHA-256 from the capture above.

```powershell
python -I -B tools/replay-io-lifecycle.py $file --sha256 $pin --timing
```

In the private `kn.io_lifetime_timing.v1` report, `signal_window` cites
the original lines for an accepted request and `submission_to_signal_ms`
gives the elapsed range. A null maximum means the recorded prefix ended
without a qualified signal observation. Conflicting records carry
`identity_conflict` with the source lines and leave both timing fields
null. Read `outcome` for the I/O result. A request can have a bounded
signal and an unknown outcome.

`monitor.wait_call_ms` counts each shared wait once across its listed
requests. `signal_order.possible_latest_generations` lists the candidates
that the observed windows allow. The list is null if the journal is
incomplete or any accepted request lacks a qualified signal. An empty
list means the complete journal had no accepted requests. Replay exits
with code 2 for an invalid journal or pin. Use a separate file when
saving the report.
[Timing bounds and clock resolution](ARCHITECTURE.md#directory-notification-timing)

### Observe the issuing thread during an I/O wait

On Windows x64, launch the directory notification collector with an
independent thread-state sampler. This example uses a quiet directory.
A timeout still contains an observation of the issuing thread if Windows
reported its state during the wait.

```powershell
$out = '.\.build\io-thread-wait-example'
New-Item -ItemType Directory -Path $out -ErrorAction Stop | Out-Null
$watched = (New-Item -ItemType Directory -Path "$out\watched").FullName
$exe = (Get-Item .\x64\Release\KnLiveDbg.exe).FullName
$exePin = (Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash
$tool = 'tools/measure-io-waits.py'
$capture = python -B $tool capture --exe $exe --exe-sha256 $exePin --wait-ms 750 --interval-ms 20 --output "$out\capture.json" $watched | ConvertFrom-Json
$query = @('replay', '--capture', "$out\capture.json", '--sha256', $capture.capture_sha256)
$receipt = python -B $tool @query --output "$out\report.json" | ConvertFrom-Json
$report = Get-Content -Raw -LiteralPath "$out\report.json" | ConvertFrom-Json
$report.wait_sets | Select-Object wait_line, wait_result, qualified_selected_generation, scheduler_evidence
python -B $tool @query --check-report $receipt.report_sha256
```

Pass 1–8 directory arguments in handle order. Each wait set lists its
request generations and the original admission, submission, pending probe
and final result lines when present. `waiting_samples` identifies the
Windows state queries strictly inside that call. The capture keeps the
original journal, thread field bytes and native query statuses for offline
replay. `sources_status` describes the two inputs. A complete report
also requires an interior state sample in every recorded wait call.
Exit 1 preserves partial evidence or signals a report digest mismatch.
Exit 2 indicates an invalid input or output operation.
[How the observations are joined](ARCHITECTURE.md#thread-state-evidence-during-directory-io)

### Observe the issuing thread during a completion-port dequeue

On Windows x64, use a fresh output directory and the Release collector.
This example watches one quiet directory. The monitoring call can time out
while Windows still reports pending I/O. The subsequent drain can return
that request's cancellation packet.

```powershell
$out = '.\.build\io-port-thread-example'
New-Item -ItemType Directory -Path $out -ErrorAction Stop | Out-Null
$watched = (New-Item -ItemType Directory -Path "$out\watched").FullName
$exe = (Resolve-Path .\x64\Release\KnLiveDbg.exe).Path
$pin = (Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash
$tool = 'tools/measure-io-waits.py'
$capture = python -B $tool capture --completion-port --exe $exe --exe-sha256 $pin --wait-ms 750 --interval-ms 12 --output "$out\capture.json" $watched | ConvertFrom-Json
$query = @('replay', '--capture', "$out\capture.json", '--sha256', $capture.capture_sha256)
$receipt = python -B $tool @query --output "$out\report.json" | ConvertFrom-Json
$report = Get-Content -Raw -LiteralPath "$out\report.json" | ConvertFrom-Json
$report.dequeues | Select-Object phase, dequeue_relation, corroborated_return_generation, @{Name='waiting_with_io';Expression={$_.waiting_with_pending_samples.Count}}
python -B $tool @query --check-report $receipt.report_sha256
```

Pass 1–8 directories. A repeated directory opens a separate handle and
submits a separate request. For each call, `members` lists the outstanding
requests. `corroborated_return_generation` identifies a packet confirmed by
the request's own result. `waiting_then_returned_generation` also requires a
Waiting sample inside that call. Read `sample_links` and `journal_lines` to
trace these observations back to the captured bytes.

Calls that return on the same clock reading remain in the report. For
`complete`, the sources must be complete and at least one call must leave
room for an integer millisecond strictly between its recorded endpoints.
Every call meeting that criterion needs an interior thread-state sample
with both I/O flag readings. Exit 1 preserves a partial report or indicates
a digest mismatch. Exit 2 indicates an invalid input or output operation.
[Observation and packet matching](ARCHITECTURE.md#issuing-thread-observations-during-completion-port-dequeues)

### Identify the request events in a directory wait

Use the x64 Release collector and a new local output directory. This example
waits on a quiet directory and replays the saved bytes. To observe a completion,
create or rename a file in the watched directory from a second process while
the collector is waiting.

```powershell
$out = '.\.build\io-event-witness-example'
New-Item -ItemType Directory -Path $out -ErrorAction Stop | Out-Null
$watched = (New-Item -ItemType Directory -Path "$out\watched").FullName
$exe = (Resolve-Path .\x64\Release\KnLiveDbg.exe).Path
$pin = (Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash
$tool = 'tools/measure-io-waits.py'
$capture = python -B $tool capture --event-witness --exe $exe --exe-sha256 $pin --wait-ms 1500 --interval-ms 15 --output "$out\capture.json" $watched | ConvertFrom-Json
$query = @('replay', '--capture', "$out\capture.json", '--sha256', $capture.capture_sha256)
$receipt = python -B $tool @query --output "$out\report.json" | ConvertFrom-Json
$report = Get-Content -Raw -LiteralPath "$out\report.json" | ConvertFrom-Json
$report.wait_sets | Select-Object wait_result, waiting_with_sole_signaled_generation, waiting_with_last_signal_generation
python -B $tool @query --check-report $receipt.report_sha256
```

Pass one to eight directories. Add `--wait-all` to wait for every submitted
event. Each generation has its own event even when two arguments name the same
directory. For the native journal alone, use
`KnLiveDbg.exe --io-lifecycle --event-witness [--wait-all] <wait-ms> <directories...>`.
`replay-io-lifecycle.py --timing` reads that journal with its SHA-256.

`journal_timing.event_waits` retains each native return, slot comparison and
timed probe. Its `members` cite the request lines and `event_lines` gives
their original byte offsets, lengths and hashes. A null exclusive or last
generation leaves that ordering unresolved. Check
`issues` for incomplete or conflicting evidence. A value in a
`waiting_with_*` field also requires a Waiting sample from the issuing thread
strictly inside the same call's millisecond brackets. [Event identity and ordering](ARCHITECTURE.md#completion-events-in-directory-waits)

### Identify an NTFS rename in a waiting request

Use a new local NTFS output directory on Windows x64. The capture creates
two temporary watched directories. After the observer finds both request
events clear and the sampler observes the collector's thread Waiting
twice, the launcher renames its own new file in the selected
directory. Slot 1 selects the first directory and slot 2 the second. The
private capture includes normalized names, original notification bytes and
process-local handle values.

```powershell
$out = '.\.build\io-rename-example'
New-Item -ItemType Directory -Path $out -ErrorAction Stop | Out-Null
$exe = (Resolve-Path .\x64\Release\KnLiveDbg.exe).Path
$pin = (Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash
$tool = 'tools/measure-directory-rename.py'
$capture = python -B $tool capture --exe $exe --exe-sha256 $pin --slot 2 --wait-ms 1200 --output "$out\capture.json" | ConvertFrom-Json
$query = @('replay', '--capture', "$out\capture.json", '--sha256', $capture.capture_sha256)
$receipt = python -B $tool @query --output "$out\report.json" | ConvertFrom-Json
$report = Get-Content -Raw -LiteralPath "$out\report.json" | ConvertFrom-Json
$report | Select-Object relation, request_generation, native_wait_line
python -B $tool @query --check-report $receipt.report_sha256
```

`matched_rename` identifies the changing thread and the request. The report
gives the byte locations and SHA-256 values of the supporting journal
records and the two entries in the returned buffer. Exit 0 means the
comparison qualified, exit 1 means incomplete evidence or a report mismatch
and exit 2 means invalid input or an I/O error. Replay can verify the exact
report of an incomplete capture and still return 1.

For observations of existing directories, use `measure-io-waits.py capture
--change-witness` with the same executable, digest, output and directory
arguments as the event study above. Add `--wait-all` to wait for all request
events. Inspect `journal_timing.notification_results` for the action, IDs
and name bytes returned to each request. The generic capture observes external
changes without collecting the modifying thread. The extended Windows API
supports NTFS on Windows 10 version 1709 and later, and Windows Server 2019
and later. [Windows API requirements](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-readdirectorychangesexw)

### Capture a kernel trace of an NTFS rename

On Windows x64 with permission to start a system ETW session, run the
controlled two-directory workload in a new directory on local NTFS.
The directory holds the original rename capture, ETL and session receipt.
Use the current Release reader for replay.

```powershell
$case = '.\.build\rename-kernel-example'
$exe = (Resolve-Path .\x64\Release\KnLiveDbg.exe).Path
$pin = (Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash
$tool = 'tools/measure-directory-rename-trace.py'
$common = @('--directory', $case, '--exe', $exe, '--exe-sha256', $pin)
$session = python -I -B $tool capture @common --slot 2 --wait-ms 1600 | ConvertFrom-Json
$query = @('replay') + $common + @('--session-sha256', $session.session_sha256)
$saved = python -I -B $tool @query --output "$case\comparison.json" | ConvertFrom-Json
python -I -B $tool @query --check-report $saved.report_sha256
```

The report includes the two file opens that bracket the run, the scheduler
transitions inside the native wait and each candidate directory notification.
`kernel_rename` records whether the kernel file provider reported a rename
path matching the held file during the caller's rename. `kernel_request`
records the evidence for the notification itself. Replay returns 0 when the
request's terminal packet and the wait are both qualified. Exit 1 preserves
a partial comparison or reports a digest mismatch. A failed session start
preserves the Win32 error and the independently collected rename. An
interrupted recording can be retired
with `cleanup --directory <case> --owner-sha256 <SHA-256 of owner.json>`.
Recovery checks the original session GUID, file, flags and handle.

Pass `--notification-api basic` to either rename capture command to issue
`ReadDirectoryChangesW` on the two watched directory handles. The default
`extended` uses `ReadDirectoryChangesExW`. Basic notifications retain the
old and new UTF-16 names, actions and exact returned bytes. The file ID
and parent ID come from retained handles. Basic replay reports
`matched_rename_names` when these sources and the waited event agree.
Its kernel comparison checks each provider's notifications against the
issuing thread and the QPC interval of each individual submission. It
reports the raw count, the unique matching record when available, and
whether that record stays unique across the clock uncertainty measured by
the two file opens. An unavailable provider has a null count.
When both kernel lifetimes are available, the comparison also checks the
opened directory and the original success or cancellation for each
generation. The private report identifies the basis of the assignment.
When a submission contains one notification from each provider, replay
also checks the manifest IRP through its own terminal event. Inspect
`kernel_manifest_request` for that result and `kernel_request` for the
classic FileIo history.
[Basic buffer layout](https://learn.microsoft.com/en-us/windows/win32/api/winnt/ns-winnt-file_notify_information)

For a basic capture, add `--ready-stack` to request a call stack for
ReadyThread events on the owned session. Replay selects the issuing
thread's switch-out, ready event and switch-in inside the recorded wait.
`wait_stack` gives the matching StackWalk records and the selected
manifest completion's order relative to ReadyThread. A positive
`ready_minus_completion_qpc` means the completion has an earlier QPC. Check
`ready_stack_win32` for the collection result and `wait_stack_reader`
for the reader receipt. In this mode exit 0 requires both a qualified
manifest request and one attributed inline stack. A QPC tie leaves their
order undetermined. Multiple stack candidates or a conflict between
record order and QPC remain in the private comparison with exit 1.
[ReadyThread stack fields](TRACE_IMPORT.md#recorded-stack-at-a-readythread-event)

Use `capture --driver-notify` with either notification API to enable the
Windows driver I/O and disk I/O flags during this workload. The session
records the two watched directories' file identities and path forms before
the requests are issued. The collector times each call and requests a
StackWalk for driver dispatch. The closing marker binds the directory
identities, the chosen API, the stack setup result and the application journal.
Replay compares the original call and return on each packet with the two
submission intervals. It reports the stack or header identity and the
adjacent CPU switches when available. A successful driver replay requires
two distinct packets, paired dispatch returns in both native calls and a
stack or event-header match to the issuer on each packet. If one nested
call has only scheduler evidence, its entry in the report says so. Driver
completion events carry no terminal status or byte count.
[Driver records in a saved trace](TRACE_IMPORT.md#directory-requests-in-a-saved-trace)

Add `--driver-terminals` to `replay` on a driver notification capture to
look for classic FileIo OpEnd and manifest OperationEnd on those same IRPs.
The comparison retains candidates and checks their position in the driver
completion call. A matching basic manifest request history supplies a second
way to identify its OperationEnd. The replay reports an incomplete result
if the evidence cannot identify both terminal states.

For a new two-directory capture, add `--terminal-source event` to
`capture --driver-notify` to retain the two system-written result words
from each original `OVERLAPPED`. The collector reads them after
`GetOverlappedResult` and a signaled event, before releasing the request.
With `--terminal-source port`, it also associates both watched directories
with a private I/O completion port. A second thread removes packets while
the issuer waits on its original events. Replay checks the association
key, submitted operation, result status and information for each directory.
The port changes the completion setup, so the mode is recorded in the
closing ETL marker.

In either mode plain `replay` requires both terminal result blocks, both
corresponding driver completion returns, and any requested port receipts.
Two dispatch returns can share one QPC tick. For this capture mode, replay
can still pair them when the two calls have different match IDs and
their returns appear in order on the same CPU and logger. The report
identifies the tie and assigns no elapsed time between those returns.
Adding `--driver-terminals` also requires both ETW file-provider terminals.
The report retains the native results even when a kernel session could
not start. Only a successful request has a confirmed transferred byte count.
[Windows OVERLAPPED](https://learn.microsoft.com/en-us/windows/win32/api/minwinbase/ns-minwinbase-overlapped)
[Native completion packet fields](https://learn.microsoft.com/en-us/windows/win32/devnotes/ntremoveiocompletion)

#### Identify the event selected by a directory wait

In the capture example above, add `--wait-objects` to the `capture` command
and choose a new case directory. Either notification API and either slot are
supported. The default reads the original event results. Add
`--terminal-source port` to also verify delivery to the private completion port.
Use the same `replay` and `--check-report` commands.

While the issuer is waiting, the rename process retains read-only copies
of its two original wait handles and the observer's two aliases. Windows
compares all four alias-to-original pairs. The observer checks both manual-reset
events before the rename, after the rename and after issuer exit. The middle
sample must observe only the selected event signaled, before the sibling times out.
[Windows handle comparison](https://learn.microsoft.com/en-us/windows/win32/api/handleapi/nf-handleapi-compareobjecthandles)

Plain replay returns 0 when the selected object, original result and driver
dispatch agree with one scheduler wait in the same loss-free ETL. If Windows
denies the system session, replay retains the direct state observations, leaves
`kernel_dispatcher_object` empty and returns 1. The signal routine and its
arguments require a separate observation. For just the two-process measurement,
use `tools/measure-directory-rename.py capture --wait-objects` with `--exe`,
`--exe-sha256` and a new `--output` file. [Validation](VALIDATION.md#retained-events-in-controlled-directory-waits)

#### Trace the thread that readied the directory issuer

Add `--ready-stack --wait-objects` to the same capture command. Either
notification API and either terminal source can be used. Windows receives one
stack configuration containing both ReadyThread and driver dispatch. A second
configuration call would replace the first list. [Windows stack configuration](https://learn.microsoft.com/en-us/windows/win32/api/evntrace/nf-evntrace-tracesetinformation)

Replay locates one inline stack at the ReadyThread record for the selected
event and reports where it falls relative to the matching driver's completion
entry and return. The rename caller is identified as the readying thread only
when its retained lifetime, stack identity, CPU switches, thread boundaries
and ReadyThread flags agree. A matching stack in DPC context leaves this thread
field empty. Plain replay returns 1 if the event or stack cannot be linked.
[ReadyThread fields](https://learn.microsoft.com/en-us/windows/win32/etw/readythread)

On an input or I/O error, exit 2 can include a repository source filename,
line number and numeric Windows error on stderr. The test log identifies
the capture, replay or cleanup operation that failed.

Use the image-ID merge and reference options below to name the sampled functions
for that event. A merge must reproduce the original driver records for both
request generations. The comparison reports any verified `KeSetEvent` frame
and leaves its event argument unassigned. [Windows stack record fields](https://learn.microsoft.com/en-us/windows/win32/etw/stackwalk-event)

#### Measure blocked and ready time for a retained directory event

Replay a saved `--wait-objects` capture with the packaged Microsoft TraceProcessor
CPU reader. Either notification API, either terminal source and captures with
`--ready-stack` are supported. Use the `$case`, `$tool` and `$query` from that
capture. In a Visual Studio developer shell, build the adapter and pin the ZIP
you intend to execute.

```powershell
MSBuild tools/TraceProcessorReadyTest/TraceProcessorReadyTest.csproj /restore /t:PackageAdapter /p:Configuration=Release /p:RestoreLockedMode=true
$cpuAdapter = (Get-Item .build/traceprocessor-ready-test/TraceProcessorCpu.zip).FullName
$cpuPin = (Get-FileHash -LiteralPath $cpuAdapter -Algorithm SHA256).Hash
$latency = @('--wait-latency', $cpuAdapter, $cpuPin)
$receipt = python -I -B $tool @query @latency --output "$case/wait-latency.json" | ConvertFrom-Json
python -I -B $tool @query @latency --check-report $receipt.report_sha256
```

In the private report, `wait_latency.interval` gives the issuing thread's
elapsed QPC ticks from its Waiting switch-out to ReadyThread, and from
ReadyThread to its next switch-in. Divide each count by `qpc_frequency` for
seconds. Replay requires one retained event, a loss-free original ETL and
matching ready-event and thread-activity rows in TraceProcessor. It uses the
original ETL even when a separate image-ID merge is supplied to name stack
frames. [Windows wait analysis](https://learn.microsoft.com/en-us/windows-hardware/test/wpt/optimizing-performance-and-responsiveness-exercise-3)

The two durations sum to the selected off-CPU interval on the ETL clock.
The retained event must have been observed clear inside both that interval
and the native wait call for every offset allowed by the two clock markers.
If an interval endpoint could cross a call boundary, the report gives a range
for the rest of the call in `outside_selected_span_tick_bounds`. It supplies
`outside_selected_span_ticks` only when that range has one value. The remaining
time can include execution and other waits. When the rename start lies inside
the blocked interval at every permitted offset, the report also splits blocked
time at the rename. Pair the lower bound of one part with the upper bound of
the other to recover the total.
If the event, scheduler interval or SDK rows cannot be matched, replay leaves
the interval empty and returns 1. A requested stack comparison
can also return 1 after the interval was measured. A bad input digest returns
2. The report and its reader receipts contain private capture data.
[Validation](VALIDATION.md#blocked-and-ready-time-for-a-retained-directory-event)

#### Compare paired directory waits across recordings

Use `compare` to measure how much a second run of the same directory workload
changed. It replays each original session with the pinned native reader and
Microsoft CPU adapter. Give each `--pair` a baseline directory and its original
session receipt hash, followed by the candidate directory and its receipt hash.
The command accepts 1–32 pairs.

For two new runs, use the `$exe`, `$pin`, `$tool` and `$latency` from the
preceding examples. Choose new capture directories and a new private output.

```powershell
$before = '.\.build\rename-pair-baseline'
$after = '.\.build\rename-pair-candidate'
$readerArgs = @('--exe', $exe, '--exe-sha256', $pin)
$settings = @('--wait-objects', '--notification-api', 'extended', '--slot', '2', '--wait-ms', '1600')
$b = python -I -B $tool capture @readerArgs @settings --directory $before | ConvertFrom-Json
$c = python -I -B $tool capture @readerArgs @settings --directory $after | ConvertFrom-Json
$pair = @('--pair', $before, $b.session_sha256, $after, $c.session_sha256)
$diff = python -I -B $tool compare @readerArgs @latency @pair --output .\.build\directory-wait-pair.json | ConvertFrom-Json
python -I -B $tool compare @readerArgs @latency @pair --check-report $diff.report_sha256
```

Differences are candidate minus baseline in exact rational nanoseconds. Each
run uses its own QPC frequency. For a bounded duration, the smallest possible
change compares the candidate lower bound with the baseline upper bound. The
largest compares their opposite ends. An undetermined rename split stays
empty for that metric. A side's replay hash can be checked separately using
the single-session `replay --wait-latency` command.

Additional `--pair` arguments retain their input order. Results group by
recorded workload and completion outcomes, including the capture executable,
Windows build and architecture, watched volumes, sample and wait settings,
notification API, slot, terminal mode and requested stack configuration. Each
group lists its pair numbers and counts the usable pairs for each metric.
Median bounds and direction counts describe those recorded differences.
The saved settings do not identify physical hardware, background load or a
cause for a change.

A reused recording disqualifies every pairing that uses it. The report
retains missing originals, denied measurements and mismatched settings.
Exit 0 means every pair supplied the core timings. Exit 1 retains an
incomplete comparison or reports a changed comparison digest. After verifying
the session and owner, the command checks any declared ETL even when the
native capture is missing. Exit 2 reports invalid inputs such as a bad
source pin. [Validation](VALIDATION.md#paired-comparisons-of-retained-directory-waits)

#### Compare NTFS waits from two product builds

Use `--issuer-build-pair` when different KnLiveDbg executables issued the
directory requests. Keep each executable's SHA-256 before capture. Each
arm checks the image of the launched process and binds its lifetime to the
native wait journal. Use one pinned reader and one Microsoft CPU adapter
to replay both recordings.

The example uses the capture tool and `$latency` adapter arguments from
the [single-wait procedure](#measure-blocked-and-ready-time-for-a-retained-directory-event).

```powershell
$baseline = '.build/issuer-baseline/x64/Release/KnLiveDbg.exe'
$candidate = 'x64/Release/KnLiveDbg.exe'
$basePin = (Get-FileHash -LiteralPath $baseline).Hash
$candPin = (Get-FileHash -LiteralPath $candidate).Hash
$trial = Join-Path '.build' ('issuer-waits-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $trial | Out-Null
$before = Join-Path $trial 'baseline'
$after = Join-Path $trial 'candidate'
$settings = @('--wait-objects', '--notification-api', 'basic', '--terminal-source', 'event', '--slot', '1', '--wait-ms', '4000')
$b = python -I -B $tool capture --exe $baseline --exe-sha256 $basePin @settings --directory $before | ConvertFrom-Json
if ($LASTEXITCODE -gt 1) { throw 'Baseline capture failed' }
$c = python -I -B $tool capture --exe $candidate --exe-sha256 $candPin @settings --directory $after | ConvertFrom-Json
if ($LASTEXITCODE -gt 1) { throw 'Candidate capture failed' }
$pairArgs = @('--pair', $before, $b.session_sha256, $after, $c.session_sha256, '--issuer-build-pair', $basePin, $candPin)
$readerArgs = @('--exe', $candidate, '--exe-sha256', $candPin)
$diff = python -I -B $tool compare @readerArgs @latency @pairArgs --output (Join-Path $trial 'comparison.json') | ConvertFrom-Json
if ($LASTEXITCODE -gt 1) { throw 'Build comparison failed' }
python -I -B $tool compare @readerArgs @latency @pairArgs --check-report $diff.report_sha256
```

The two roles require different image hashes. Workload controls, including
any marked rename delay, and both completion outcomes must still match.
A swapped or unexpected issuer yields `issuer_build_mismatch`. An
unavailable kernel trace leaves that pair in `planned_pairs` with empty
differences. Each eligible pair retains both source digests, the common
reader digest, SDK row identities and signed timing bounds. For repeated
pairs, alternate the launch order and keep every original session receipt.
The build hashes identify executable bytes. Retain the corresponding
source revisions, build configurations and toolchain with the measurements.
[Windows validation](VALIDATION.md#comparing-two-live-directory-issuers)

#### Register live NTFS wait pairs before capture

`campaign create` registers each pair's notification API, completion source,
request slot and stack setting. Repeat `--condition` once per planned pair.
The plan also pins both issuers, the common replay reader, the TraceProcessor
CPU adapter, the wait budget and the optional common rename delay. Odd pairs
start with the baseline and even pairs start with the candidate.

This example uses the paths and hashes from the two-build procedure above.
It registers two pairs and runs the first. The frozen report will therefore
show both arms of the second pair as `unissued`.

```powershell
$campaign = Join-Path '.build' ('live-waits-' + [guid]::NewGuid().ToString('N'))
$plan = python -I -B $tool campaign create --directory $campaign --issuer-build-pair $basePin $candPin --reader-sha256 $candPin --adapter-sha256 $cpuPin --condition basic event 1 off --condition extended port 2 on --wait-ms 4000 | ConvertFrom-Json
if ($LASTEXITCODE) { throw 'Registration failed' }
$registered = @('--directory', $campaign, '--plan-sha256', $plan.plan_sha256)
python -I -B $tool campaign run @registered --pair-number 1 --baseline-exe $baseline --candidate-exe $candidate
if ($LASTEXITCODE -gt 1) { throw 'Pair admission failed' }
$snapshot = Join-Path $campaign 'after-first.knruns'
$frozen = python -I -B $tool campaign snapshot @registered --output $snapshot | ConvertFrom-Json
if ($LASTEXITCODE) { throw 'Snapshot failed' }
$replay = @('--snapshot', $snapshot, '--snapshot-sha256', $frozen.snapshot_sha256, '--exe', $candidate, '--adapter', $cpuAdapter)
$result = python -I -B $tool campaign compare @registered @replay --output (Join-Path $campaign 'comparison.json') | ConvertFrom-Json
if ($LASTEXITCODE -gt 1) { throw 'Campaign replay failed' }
python -I -B $tool campaign compare @registered @replay --check-report $result.report_sha256
```

Each role receives a new session ID before the capture starts. Its completion
receipt pins the original session. A second role names the first role's
completion receipt. If the supervisor exits between the two roles, repeat
`campaign run` for that pair to issue the remaining role. An admission without
a completion receipt stays `admitted`, including when a session file is
already present. A damaged receipt stays visible in the snapshot. A source
directory without either receipt is `unaccounted_source`.

If a terminated supervisor left an ETW logger running, use the regular
`cleanup` command with the matching role's capture directory (for example
`pair-01-baseline`) and the `owner_sha256` from its sibling
`pair-01-baseline.admitted.json`. Recovery verifies the original session's
ownership before stopping it. The admission remains in the denominator.

A snapshot pins the roster and the receipts observed at that time. Keep the
session directories beside the plan for replay. Later admissions do not
change an earlier snapshot. A missing original leaves its peer available
for inspection. The report gives the planned pair numbers and the number
measured for each registered workload, including wholly unissued settings.
Exit code 1 from `campaign compare` covers incomplete
coverage or a mismatched report hash. The receipt gives the digest status,
planned and comparable pair counts, and acquisition states for all arms.
[Windows validation](VALIDATION.md#registered-live-ntfs-wait-pairs)

#### Measure a controlled delay before a directory rename

With `capture --wait-objects`, add `--rename-delay-ms MS` to mark a pause
on the thread that will rename the file. The range is 0–30000 ms. The
zero setting records the same two file markers and clock reads. The recorder
opens both markers outside the watched directories, after sampling the
retained events and before renaming the file. Its user-mode sampling loop
pauses during the call. The independent kernel trace continues recording.

Use the reader, workload settings and pinned CPU adapter from the preceding
example. Choose fresh case directories and a new private report.

```powershell
$baseDir = '.\.build\rename-delay-baseline'
$candidateDir = '.\.build\rename-delay-candidate'
$b = python -I -B $tool capture @readerArgs @settings --directory $baseDir --rename-delay-ms 0 | ConvertFrom-Json
$c = python -I -B $tool capture @readerArgs @settings --directory $candidateDir --rename-delay-ms 200 | ConvertFrom-Json
$pair = @('--pair', $baseDir, $b.session_sha256, $candidateDir, $c.session_sha256)
$treatment = @('--rename-delay-pair', '0', '200')
$diff = python -I -B $tool compare @readerArgs @latency @pair @treatment --output .\.build\rename-delay-difference.json | ConvertFrom-Json
python -I -B $tool compare @readerArgs @latency @pair @treatment --check-report $diff.report_sha256
```

`replay --wait-latency` also checks a single marked capture. Its result
preserves the requested delay, the two observed call timestamps and both
file-open records. A measured delay must fit between the issuer's switch-out
and ReadyThread at every clock offset allowed by all four file markers.
The comparison reports changes in the actual delay, the time between the
marker opens and the blocked time outside the delay. Scheduling can extend
the observed pause. If the issuer times out first, its wait cannot supply
this attribution. Ordinary comparisons require equal delay settings. The
explicit pair requires both recorded settings in the stated role order.
[Validation](VALIDATION.md#controlled-delay-before-a-directory-rename)

#### Identify functions on the recorded directory wait stack

On the capture computer, collect the basic notification with ReadyThread
stacks in a fresh directory. The commands below use the reader and tool
variables from the previous example and the built TraceEvent test reader
used by the Windows comparison. The reader merges just this ETL and adds
image IDs. Keep the original recording and session receipt.
[Windows trace merge](https://learn.microsoft.com/en-us/windows-hardware/test/wpt/merge)

```powershell
$case = '.\.build\rename-stack-example'
$common = @('--directory', $case, '--exe', $exe, '--exe-sha256', $pin)
$session = python -I -B $tool capture @common --notification-api basic --ready-stack --slot 2 --wait-ms 1600 | ConvertFrom-Json
$query = @('replay') + $common + @('--session-sha256', $session.session_sha256)
$source = Get-Item "$case/scheduler-*.etl"
$traceEvent = '.\.build\traceevent-switch-test\bin\TraceEventSwitchTest.exe'
& $traceEvent $source.FullName --merge-image-ids "$case/image-ids.etl" | Out-Null
if ($LASTEXITCODE) { throw 'Could not write the merged ETL' }
```

Place the capture host's kernel image and matching public PDB under
`references` in the case directory, then replay both recordings.

```powershell
$merged = Get-Item "$case/image-ids.etl"
$kernel = Get-Item "$case/references/ntoskrnl.exe"
$pdb = Get-Item "$case/references/ntkrnlmp.pdb"
$build = @('--stack-build-etl', $merged.FullName, (Get-FileHash $merged.FullName).Hash)
$build += @('--stack-image', $kernel.FullName, (Get-FileHash $kernel.FullName).Hash)
$build += @('--stack-pdb', $pdb.FullName, (Get-FileHash $pdb.FullName).Hash)
$names = python -I -B $tool @query @build --output "$case/functions.json" | ConvertFrom-Json
python -I -B $tool @query @build --check-report $names.report_sha256
```

Repeat the image and PDB options for `ntfs.sys` and `ntfs.pdb`.
Supplying only an image checks its named exports. Supplying only the
merged ETL checks the recorded build IDs. Replay uses local files.
The receipt's `stack_function_status` gives the outcome for this comparison.
`stack_functions` contains the original and merged ordinals, per-frame
results and the source of each qualified name. Exit 1 preserves partial
evidence, including a different wait, missing build records or unresolved
functions for a requested image.

To find original records directly, use `KnLiveDbg.exe --etl-file-lifetime
<trace.etl> --sha256 <digest> --directory-threads <issuer-tid> <actor-tid>`.
File opens carry path digests. Pass a notification's record ordinal to
`--directory-record` to examine its file object and terminal packet.
[Directory request fields](TRACE_IMPORT.md#directory-requests-in-a-saved-trace)

## Capture a cooperative kernel I/O trace

On an elevated Windows test host, build the Release fixture and run the
collector from a checkout on `C:`. Give it a new output directory. The runner
loads its own minifilter, admits two concurrent READs through one file handle,
cancels one, then repeats the batch with the upper instance detached. It
checks the child results and the final unload ledgers. The status-only port
and a separate trace connection are also exercised. The runner records the
SHA-256 of each original page stream in `journal.jsonl`.

```powershell
python tools/run-pending-io-trace-e2e.py --output .build/pending-trace-current
```

The following offline example replays the retired batch using the pin the
collector saved. Use `pending.kniotrace` for the earlier two-pending capture
or `drained.kniotrace` for the re-armed batch after upper detach.

```powershell
$folder = '.build/pending-trace-current'
$name = 'retired.kniotrace'
$entries = Get-Content -LiteralPath (Join-Path $folder 'journal.jsonl') | ForEach-Object { $_ | ConvertFrom-Json }
$capture = @($entries | Where-Object { $_.kind -eq 'capture' -and $_.file -eq $name })
if ($capture.Count -ne 1) { throw 'Expected one recorded capture pin' }
python tools/replay-pending-io-trace.py (Join-Path $folder $name) --sha256 $capture[0].sha256
```

The private `kn.pending_io_trace.v1` report identifies the provider, capture
epoch, observed sequence range and overwritten intervals. Each event includes
its byte offset in the original file. `upper_status` is available only for a
qualified, retired upper observation. Layer records preserve their own statuses
and pending intervals in QPC ticks. A hash mismatch, mixed capture or broken
page cursor fails the command. Run `tools/validate-pending-io-trace.ps1`
to test the user-mode protocol, replay and scheduler comparison together. [Evidence and identity rules](ARCHITECTURE.md#cooperative-kernel-io-request-lifetimes)

Use a separate file for redirected reports and diagnostics. When a named
input and either output stream refer to the same file, the replayer exits
2 silently. This also covers hard links, help and argument errors. A shell
can truncate a destination with `>` before Python starts. A disconnected
report pipe returns exit 1.

### Replay successive kernel I/O traces

Use the journal from one trace connection. Pass the last file as the
positional argument and repeat `--earlier PAGES SHA256` for one to fifteen
earlier files, oldest first. The first command compares pending and retired
requests. The second also includes the batch captured after upper detach.

```powershell
$folder = '.build/pending-trace-current'
$entries = Get-Content -LiteralPath (Join-Path $folder 'journal.jsonl') | ForEach-Object { $_ | ConvertFrom-Json }
$captures = @($entries | Where-Object { $_.kind -eq 'capture' })
$pending = @($captures | Where-Object { $_.file -eq 'pending.kniotrace' })
$retired = @($captures | Where-Object { $_.file -eq 'retired.kniotrace' })
if ($pending.Count -ne 1 -or $retired.Count -ne 1) { throw 'Expected one pin each for pending and retired' }
python tools/replay-pending-io-trace.py (Join-Path $folder 'retired.kniotrace') --sha256 $retired[0].sha256 --earlier (Join-Path $folder 'pending.kniotrace') $pending[0].sha256
if ($LASTEXITCODE -ne 0) { throw 'Pending and retired replay failed' }

$drained = @($captures | Where-Object { $_.file -eq 'drained.kniotrace' })
if ($drained.Count -ne 1) { throw 'Expected one drained pin' }
python tools/replay-pending-io-trace.py (Join-Path $folder 'drained.kniotrace') --sha256 $drained[0].sha256 --earlier (Join-Path $folder 'pending.kniotrace') $pending[0].sha256 --earlier (Join-Path $folder 'retired.kniotrace') $retired[0].sha256
if ($LASTEXITCODE -ne 0) { throw 'Three-file replay failed' }
```

The private `kn.pending_io_trace.v2` report lists files in chronological
order under `trace_files`. Follow each event's `trace_origins` to the
zero-based file index and byte offset. Compare `trace_observations` for
each request with its combined result. A request appears only in views
that retained an event for it. `trace_earlier_only_events` counts unique
events absent from the final file. `trace_duplicate_events` counts extra
copies. `trace_missing_events` counts sequence numbers still missing.

`trace_pending_outcomes` counts requests with a recorded pending stage
followed by a later upper fixture result and retirement. Each qualifying
`trace_pending_to_outcome` cites the earliest qualifying file, pending
layers, upper outcome sequence and final retirement sequence. A pending
post callback can already have an upper status. Retirement alone cannot
turn that status into a later outcome. Windows completion and the result
seen by the caller remain outside this report.

Replay rejects mismatched pins, different epochs or QPC frequencies,
non-increasing cuts, regressing page counters, cleared loss flags and
conflicting copies of an event. Keep redirected output separate from
every input. [How the history is assembled](ARCHITECTURE.md#cooperative-kernel-io-request-lifetimes)
and [overwrite tests](VALIDATION.md#replaying-successive-kernel-io-traces).

### Compare pending READ results with the caller

Use a new capture directory from the [cooperative trace runner](#capture-a-cooperative-kernel-io-trace).
Keep the original journal and its hashes with the private artifacts. For
each pair of reads the current runner saves the first pending request, both
pending requests, the final pages and a caller record. The cancellation
batch uses `first`, `pending` and `retired`. The detach batch uses
`drain-first`, `drain-pending` and `drained`. Older captures without these
inputs still support single-file and history replay.

```powershell
$folder = '.build/pending-trace-current'
$entries = Get-Content -LiteralPath (Join-Path $folder 'journal.jsonl') | ForEach-Object { $_ | ConvertFrom-Json }
$pins = @{}
foreach ($row in $entries) {
    if ($row.kind -in 'capture', 'caller-record') {
        if ($pins.ContainsKey($row.file)) { throw 'Duplicate capture or caller pin' }
        $pins[$row.file] = $row.sha256
    }
}
foreach ($batch in 'retired', 'drained') {
    $prefix = if ($batch -eq 'retired') { '' } else { 'drain-' }
    $first = $prefix + 'first.kniotrace'
    $both = $prefix + 'pending.kniotrace'
    $last = $batch + '.kniotrace'
    $caller = $batch + '.kniocaller'
    foreach ($file in $first, $both, $last, $caller) {
        if ($pins[$file] -notmatch '^[a-fA-F0-9]{64}$') { throw "Missing or invalid pin for $file" }
    }
    $operands = @((Join-Path $folder $last), '--sha256', $pins[$last],
                  '--earlier', (Join-Path $folder $first), $pins[$first],
                  '--earlier', (Join-Path $folder $both), $pins[$both],
                  '--callers', (Join-Path $folder $caller), $pins[$caller])
    python tools/replay-pending-io-trace.py @operands
    if ($LASTEXITCODE -ne 0) { throw "Caller comparison failed for $batch" }
}
```

With default capture settings each invocation prints a private
`kn.pending_io_trace.v3` report. [Timed captures](#measure-time-inside-pending-reads)
add API intervals in v4. [Worker captures](#observe-workers-during-pending-reads)
include observations in v6. [Lower wait captures](#inspect-the-lower-read-wait)
use v7. [Queue captures](#inspect-the-read-queue) use v8 and
[first notification captures](#inspect-the-first-read-notification) use v9.
[Completion event captures](#check-read-completion-events) use v10 on all
four wire versions.
In `trace_caller_bindings`, follow the slot, thread ID and zero-based reply
index into `trace_caller_record`. Admission and pending sequence numbers
identify the corresponding events and original file offsets. Check
`trace_caller_upper` and `trace_caller_lower` separately. Exit zero means
the comparison ran. A valid comparison can report `differs`.

| Comparison | Interpretation |
| --- | --- |
| `agrees` | Both sides recorded success with the same transfer length or the fixture cancellation status and a cancelled caller with zero bytes. |
| `differs` | The mapped statuses or transfer lengths disagree. Inspect the cited event and the original reply. |
| `unknown` | The layer had no observed result, the successful transfer length was unavailable, or the status pair falls outside this fixture's mapping. |

The caller's buffer check and cancellation acknowledgement remain separate
observations. A successful read after the upper instance drained cannot
supply its missing status. Replay rejects ambiguous admissions, inconsistent
clocks, missing or changed inputs and mismatched pins. Keep all inputs and
outputs separate. [Evidence rules](ARCHITECTURE.md#binding-pending-reads-to-caller-replies)
and [validation limits](VALIDATION.md#comparing-caller-replies-with-pending-reads).

### Measure time inside pending reads

On the elevated Windows fixture host, add `--read-timing` to the trace
runner's capture command. Use a new output directory. Then use the same
[caller replay commands](#compare-pending-read-results-with-the-caller)
with that directory. The reader recognizes a timed
`kn.pending_io_callers.v2` record automatically. Older records cannot
supply the individual API boundaries.

The private `kn.pending_io_trace.v4` report retains the original outcomes.
In `trace_read_timing`, use the slot and request in `trace_timed_reads`
to find the caller reply and the cited events. Durations below are QPC ticks.
Divide by the report's `qpc_frequency` for seconds.

| Field | Interpretation |
| --- | --- |
| `trace_api_phase_ticks` | Elapsed time in `ReadFile`, between the calls and in `GetOverlappedResult`. An immediate result has only the first phase. |
| `trace_pending_phase_ticks` | How much of each phase overlapped the lower instance's recorded pre-operation hold. |
| `trace_event_state` | The completion event was signaled or nonsignaled at one probe, the sample was unavailable, or the worker made no probe. |
| `trace_probe_inside_pending` | Whether the whole probe was strictly inside the recorded hold. A tied endpoint is insufficient. |
| `trace_disposition_vs_resume` | Where the lower disposition fell relative to the controller's resume call. An overlap or tie cannot establish order. |
| `trace_pending_pair` | The two holds' shared time, their union and the overlap of the two caller spans. Use the union for total time with at least one request held. |

A missing `trace_latency` has a `trace_read_clock_issue`. Check both rows
before interpreting the pair. Replay preserves status comparisons when a
clock fails qualification and omits the combined timing. The timed collection
check requires a qualified pair. Malformed records and mismatched originals
fail replay. A nonsignaled event sample cannot establish how long a thread
was off CPU. That requires scheduler evidence.
[Clock checks](ARCHITECTURE.md#timing-pending-reads) and
[measured controls](VALIDATION.md#timing-pending-reads-on-windows).

### Explain a pending read

For either saved batch, use the [pinned caller loop](#compare-pending-read-results-with-the-caller)
above. Inside the loop, add `--diagnose` to the Python invocation
(`python tools/replay-pending-io-trace.py @operands --diagnose`).
Keep the existing pin and exit checks. With wire v1 the first two caller versions
produce v5 with this option and retain v3 or v4 without it.
[Worker samples](#observe-workers-during-pending-reads) produce v6 with
an optional sixth candidate.

In the private report, open `trace_read_diagnosis`
and select a request in `trace_read_explanations`. Each entry in
`trace_alternatives` lists supporting conditions, counterevidence,
unobserved conditions, limits and a suggested next observation.
Follow each `trace_source` JSON pointer from the report root. Event
origins identify the file index and byte offset. Exit zero means the
comparison ran, including when the findings conflict.

| Candidate | Question |
| --- | --- |
| `lower_cancelled_before_forwarding` | Did the lower instance choose local cancellation, with cancellation also visible at the upper instance and caller? |
| `forwarded_full_read` | Did the lower instance forward the read, both layers record 4,096 successful bytes and the caller receive the expected contents? |
| `upper_drained_before_lower_choice` | Does the upper draining event precede the lower decision in the retained sequence? |
| `caller_cancel_started_before_first_observation` | Had the acknowledged cancellation call for this slot started before the first recorded lower cancellation sample? |
| `lower_choice_after_resume` | Was the lower decision strictly later than the controller's resume interval? |

A `consistent` candidate satisfies all its conditions. A `contradicted`
candidate has at least one failed condition. A remaining gap gives
`unresolved`. Several candidates can fit the same request. For example,
a cancelled read can have a decision recorded after resume. Identifying
what woke the wait requires a separate wake observation.

Check `trace_schedule_issue` before using the time comparisons. With
compatible timed evidence, `trace_cancel_qpc_bounds` gives inclusive
ranges for the start and return of the targeted cancellation call.
Compare the lower samples and decision in `trace_cancel_comparisons`.
Bounds are absent for a drain batch. Missing clocks or contradictory
controller order withhold the new ordering checks. Status and buffer
checks remain available. See the [clock and evidence rules](ARCHITECTURE.md#explaining-pending-reads)
and [Windows controls](VALIDATION.md#pending-read-explanations-on-windows).

### Inspect the lower read wait

On a fixture host with the matching driver, add `--lower-waits` to the
[trace capture command](#capture-a-cooperative-kernel-io-trace). Choose a
fresh private output directory. This enables `--read-timing` and requests
wire v2. It combines with `--read-waits` or `--scheduler-witness`. The
default remains wire v1. A version mismatch fails the capture.

Run the [pinned caller loop](#compare-pending-read-results-with-the-caller)
with that directory. Use `python tools/replay-pending-io-trace.py @operands --diagnose`
inside the loop to include both new hypotheses. Single-file, history
and caller replay all recognize v2 automatically and produce private
`kn.pending_io_trace.v7` reports.

For each request with `trace_lower_wait`, follow `trace_wait_sequences`
to the pending, entry, return and disposition events. The three durations
sum to the lower pending interval in QPC ticks.

| Field | Interval |
| --- | --- |
| `trace_pending_to_wait_ticks` | Queue publication to entry, including any test delay or earlier work |
| `trace_pre_wait_ticks` | Entry to return, including polling and time off CPU |
| `trace_wait_to_decision_ticks` | Return to disposition, including lock acquisition and recording |

Read `trace_wait_result` alongside `trace_decision_wake` and
`trace_decision_guards`. For example, `deadline_elapsed` can coexist
with `resume`. In that case `effective_wait_deadline` is consistent and
`event_return_with_resume_state` is contradicted. When caller timing is
available, compare `trace_wait_entry_vs_resume` and `trace_wait_return_vs_resume`
in the slot's `trace_latency`. Overlaps and ties leave order open.

A still-pending or inline request has no completed wait to report.
Gaps and loss flags suppress the derived wait details. Mixed versions,
inconsistent publications and mismatched decisions fail replay. See the
[recording rules](ARCHITECTURE.md#lower-read-wait-results) and
[validation limits](VALIDATION.md#lower-read-wait-replay).

### Observe workers during pending reads

On an elevated Windows x64 fixture host, add `--read-waits` to the
[cooperative capture command](#capture-a-cooperative-kernel-io-trace).
Use a fresh directory. This includes `--read-timing` and adds six
observations per batch. Each query adds work while the fixture is
running. Keep that setting fixed in timing comparisons.

Use the same [pinned caller loop](#compare-pending-read-results-with-the-caller)
to replay the private `kn.pending_io_callers.v3` record. In the
`kn.pending_io_trace.v6` report, start with `trace_wait_evidence`.
Each `trace_sample_index` addresses the zero-based entry under
`trace_caller_record.trace_wait_capture.trace_worker_samples`. Match
the slot to the corresponding `trace_worker_bindings` entry and the
request to its events and original page offsets.

| Cut | Slot 0 | Slot 1 |
| --- | --- | --- |
| First pending snapshot | Check the first hold | Before the second submission |
| Both pending snapshot | Check the first hold | Check the second hold |
| Final snapshot | After the first reply | After the second reply |

The live check requires three samples inside their own holds, both
middle samples inside the shared hold and three qualified controls.
A missing thread observation or a failed clock check can leave a private
partial result. Inspect `trace_wait_clock_issue` and each
`trace_sample_relation`. Missing state or flags do not mean the worker
was running or had no I/O pending.

Use `trace_sample_api` for the enclosing call and `trace_observed_state`
for the sampled thread state. Only Waiting (5) exposes a
`trace_wait_reason`. Each `trace_io_flags` pair records the thread's
pending indication before and after the state query. A flag can reflect
other I/O. With `--diagnose`, the sixth candidate tests whether the
middle sample was inside both holds and the result call, with Waiting
observed and both flags set. It cannot identify what woke the worker.
See the [binding rules](ARCHITECTURE.md#worker-observations-during-pending-reads)
and [Windows checks](VALIDATION.md#worker-samples-during-pending-reads).

### Check READ completion events

Add `--read-events` to the [fixture command](#capture-a-cooperative-kernel-io-trace)
on the elevated Windows x64 test host. This includes `--read-waits`.
For queue and scheduler comparisons, also use `--signal-timing` and
`--scheduler-witness`. Keep these options fixed when comparing timings.
The controller exchanges one extra message while both READs are held.

Replay both private `kn.pending_io_callers.v4` files with the
[pinned caller loop](#compare-pending-read-results-with-the-caller).
In each `kn.pending_io_trace.v10` report, inspect the two entries in
`trace_event_evidence.reads`. Each entry has three pointers into
`trace_caller_record`. Follow the pointers in this order.

| Observation | Expected state |
| --- | --- |
| After resetting the event and before calling ReadFile | Nonsignaled |
| While both lower READs are held | Nonsignaled |
| After the last API returns, including cancellation | Signaled |

A qualified row has `trace_event_states` equal to `[false, false, true]`.
A null state means the query did not establish a manual-reset event state.
`trace_event_change_qpc` bounds a change between observations. A gap
leaves it null and makes the v10 comparison partial with exit 1.
A malformed record or a contradictory object comparison fails replay.
The signaled state alone cannot distinguish success from cancellation.

With [the queue commands](#inspect-the-read-queue), graph v4 links the READ
to its completion event during the lower hold. This event is separate
from the fixture's lower resume event. With the
[saved scheduler comparison](#compare-pending-reads-with-a-saved-scheduler-trace),
v24 includes `pending_read_events` even if no scheduler episode matched.
`trace_ready_minus_event_ticks` bounds Ready time minus the event change.
If the interval crosses zero, the order is uncertain. The receipt counts
local changes in `trace_event_changes` and scheduler comparisons in
`trace_event_comparisons`. The latter is null without a clock alignment.
See [identity checks](ARCHITECTURE.md#completion-events-for-pending-reads)
and [Windows validation](VALIDATION.md#read-completion-event-checks).

### Check cancellation on a Windows pipe

Use [the pipe control](../tools/run-pipe-read-control.py) on Windows x64
with Python 3.11 or later. It runs as a regular user, starts one child and
uses a local outbound pipe. It needs no fixture driver or ETW session.
From the repository root, set `$private` to an existing private directory
on a fixed local drive. Use a new file on every run.

```powershell
$control = Join-Path $private 'reads.knpipecontrol'
$json = python -I -B tools/run-pipe-read-control.py --capture $control
if ($LASTEXITCODE -gt 1) { throw 'Pipe capture failed' }
$receipt = $json | ConvertFrom-Json
$pin = $receipt.trace_pipe_sha256
$receipt
python -I -B tools/run-pipe-read-control.py --replay $control $pin --details
```

Keep the file, receipts and report private. Save the original digest
separately. Replay checks a single file of at most 128 KiB and works after
the child exits. Without `--details` the same recording produces the same
receipt. Compare `trace_pipe_report_sha256` to verify the analysis.
Exit 0 means both rounds qualified. Exit 1 retains the observations and
reports gaps. Exit 2 covers a failed capture, an existing destination,
a wrong digest or an inconsistent recording.

The controller cancels slot 0 in the first round and slot 1 in the second.
It waits for the cancellation acknowledgement and the cancelled reply
before writing the remaining READ's 4,096 bytes. In each round inspect
`trace_pipe_results` and follow each sample index into the corresponding
`trace_pipe_rounds` entry in the recording.

| Sample indices | Observed phase | Expected pending flags for slots 0 and 1 |
| --- | --- | --- |
| 0, 1 | Only slot 0 submitted | Set, clear |
| 2, 3 | Both submitted | Set, set |
| 4, 5 | Cancelled reply received, before the write | Clear, set in round 1. Set, clear in round 2 |
| 6, 7 | Both replies received | Clear, clear |

The two flags per sample bracket a thread query. A thread can be Ready
with I/O pending. The two workers are queried in sequence. The four
`trace_event_states` positions are reset, both pending, after cancellation
and at the slot's own return. The cancelled slot returns before the third
observation. Its event and the surviving slot's event must then be set and
clear respectively. The final API status distinguishes the two outcomes.

For an optional scheduler comparison use a separate original ETL covering
the same launch, with the [required scheduler records](#compare-pending-reads-with-a-saved-scheduler-trace).
Supply the local reader and ETL paths, their saved SHA-256 values and
a fresh private report path.

```powershell
$compare = @(
    '-I', '-B', 'tools/measure-scheduler-waits.py'
    '--exe', $reader, '--exe-sha256', $readerPin
    '--etl', $etl, '--etl-sha256', $etlPin
    '--pipe-reads', $control, $pin
)
python @compare --output $report
```

The selector includes `--phases`. Use it alone as the source of both
thread identities. In v25, `pipe_read_comparison` keeps the local result
even if the scheduler join fails. Check `trace_pipe_across_cancel` for the
surviving slot. True means the same Waiting interval covered both samples
around cancellation. False means two distinct intervals matched. Null
means the evidence did not resolve continuity. The receipt counts up to
six matched samples over two rounds, the number of surviving waits that
could be compared and the number that were continuous. The last count
is null if neither wait could be compared. Use
`python @compare --check-report $reportPin` with the saved report hash
to repeat the comparison. See [scope](ARCHITECTURE.md#pipe-read-controls)
and [validation](VALIDATION.md#pipe-read-cancellation-controls).

### Observe both pipe completion events

On Windows x64, use the same private directory as the
[pipe control](#check-cancellation-on-a-windows-pipe). The optional
observer waits on the two manual-reset events in the issuing process.
It checks for the cancelled slot first and then waits for both events.
The controller writes only after verifying the cancelled reply and
receiving the second acknowledgement.

```powershell
$control = Join-Path $private 'event-waits.knpipecontrol'
$raw = python -I -B tools/run-pipe-read-control.py --capture $control --event-waits
if ($LASTEXITCODE -gt 1) { throw 'Pipe capture failed' }
$receipt = $raw | ConvertFrom-Json
$pin = $receipt.trace_pipe_sha256
$receipt | Select-Object status, trace_pipe_waits_verified, trace_pipe_waiting_samples | Format-List
$raw = python -I -B tools/run-pipe-read-control.py --replay $control $pin --details
if ($LASTEXITCODE -gt 1) { throw 'Pipe replay failed' }
$result = $raw | ConvertFrom-Json
$result.trace_pipe_results.trace_pipe_waits | Select-Object trace_event_round, trace_caller_slot, trace_watch_action, trace_watch_return_delta_ticks | Format-Table
```

`--event-waits` applies to capture only. Replay recognizes the v2
recording automatically. A complete receipt has four verified waits.
`trace_pipe_waiting_samples` counts how many times the controller
observed the auxiliary thread in Waiting strictly inside its call.
This count can be smaller than four even when all four waits succeed.
A negative `trace_watch_return_delta_ticks` means the observer returned
before the corresponding CancelIoEx or WriteFile call returned.

Exit 1 retains incomplete observations. Exit 2 covers input, identity,
ordering and publication errors. Keep the recording and output private.
The paired cost study accepts the original v1 control only.

For a same-run ETL, add `--event-waits` to the
[scheduler capture](#record-the-pipe-control-and-scheduler-together)
and use the same comparison and replay commands. V29 uses the launch
bounds. V30 adds the clock markers. In each `trace_pipe_intervals` row,
`trace_pipe_wait_alignment` points to the issuer's sample and switch
records. Signed ranges compare ReadyThread with the action and with
the observed event change. A range containing zero leaves order open.
A null `trace_pipe_aligned_waits` means no common clock was established.
[Evidence and limits](ARCHITECTURE.md#independent-pipe-event-waits) · [Validation](VALIDATION.md#independent-pipe-event-waits)

### Record the pipe control and scheduler together

On an isolated Windows x64 test host, run [the collector](../tools/capture-pipe-read-scheduler.py)
from an elevated PowerShell session. Use Python 3.11 or later. The system
logger can record unrelated process and thread activity. Set `$private`
to a private directory on a fixed local drive. Keep the entire recording
and receipts there. Send the collector's output to a console or pipe.
The collector requires a new subdirectory.

```powershell
$folder = Join-Path $private ('pipe-' + [guid]::NewGuid().ToString('N'))
$raw = python -I -B tools/capture-pipe-read-scheduler.py --directory $folder
$code = $LASTEXITCODE
$capture = $raw | ConvertFrom-Json
$capture
if ($code -ne 0) { throw 'Check the recording and logger cleanup before replay' }
```

Save the receipt separately. Exit 0 means the controller captured the
two rounds, wrote the clock markers and verified logger cleanup. Exit 1
indicates a partial capture. Exit 2 indicates an error. If interrupted,
preserve the directory and use the SHA-256 of the original `owner.json`
as `$ownerPin` after verifying that the directory belongs to this run.

```powershell
python -I -B tools/capture-pipe-read-scheduler.py --directory $folder --stop $ownerPin
```

The recovery command verifies ownership before stopping the logger. A
query result of 4201 with no cleanup means it was already absent. If a
stop was needed, check `cleanup.final_query_win32` for 4201. Recovery
does not complete an interrupted recording.

Replay a successful capture without elevation. Set `$reader` and
`$readerPin` to the x64 reader path and its saved SHA-256. Use the
original receipt in `$capture` and the same private directory.

```powershell
$compare = @(
    '-I', '-B', 'tools/measure-scheduler-waits.py'
    '--exe', $reader, '--exe-sha256', $readerPin
    '--etl', (Join-Path $folder $capture.etl_file), '--etl-sha256', $capture.etl_sha256
    '--pipe-reads', (Join-Path $folder 'reads.knpipecontrol'), $capture.trace_pipe_sha256
    '--pipe-clock', (Join-Path $folder 'session.knioschedule'), $capture.session_sha256
)
$report = Join-Path $folder 'comparison.json'
$raw = python @compare --output $report
if ($LASTEXITCODE -gt 1) { throw 'Scheduler comparison failed' }
$result = $raw | ConvertFrom-Json
$result
python @compare --check-report $result.report_sha256
```

`--pipe-clock` requires `--pipe-reads`. In v26, `trace_pipe_clock_matched`
means every marker agrees with the launch and the original ETL.
Check the three [wait counts](#check-cancellation-on-a-windows-pipe)
separately. A partial report can reproduce exactly. When the clock
cannot be verified, all three counts remain null. Omit `--pipe-clock`
for the v25 comparison using only the launch bounds.
[Windows results](VALIDATION.md#pipe-reads-and-scheduler-markers)

### Compare the pipe observer and reader waits

Use a [scheduler recording](#record-the-pipe-control-and-scheduler-together)
made with `--event-waits`. Keep the private files and the `$compare`
arguments from the replay example above. Choose a new report name.

```powershell
$shared = Join-Path $folder 'observer-comparison.json'
$raw = python @compare --pipe-observer --output $shared
if ($LASTEXITCODE -gt 1) { throw 'Check the pipe recording and its pins' }
$verified = $raw | ConvertFrom-Json
$verified
python @compare --pipe-observer --check-report $verified.report_sha256
```

The [comparison](../tools/scheduler_pipe_observer.py) reads up to two
additional thread histories. V32 uses the recorded clock markers. V31
omits `--pipe-clock` and relies on the launch bounds. Existing commands
without `--pipe-observer` retain their report versions.

| Receipt field | What it counts |
| --- | --- |
| `trace_watch_matched_waits` | Observer samples matched to a complete scheduler wait, out of four |
| `trace_watch_compared_waits` | Matched samples with all required issuer waits |
| `trace_watch_shared_waits` | Comparisons with a positive lower bound on time spent Waiting together |
| `trace_watch_shared_total_ticks` | Sum of those lower bounds in ETL QPC ticks |

All four fields are null without a common clock. The last two are null
when no comparison was possible. Zero shared ticks means the records
establish no positive lower bound. Exit 1 can indicate partial evidence
even when `matched` is true. Exit 2 includes a v1 recording, duplicate
option, invalid input or occupied output path.

In `pipe_observer_comparison.trace_watch_rounds`, follow each
`trace_watch_view` to the lifetime and switch pages in `trace_watch_views`.
The first row of `trace_watch_matches` compares the observer with both
readers. The second uses the surviving reader's later sample. For each
row, `trace_watch_ready_delta_ticks` and `trace_watch_dispatch_delta_ticks`
subtract the selected reader's Ready and dispatch timestamps from
the observer's corresponding timestamps.
A negative delta means the observer's timestamp was earlier.
[How the intervals are checked](ARCHITECTURE.md#concurrent-pipe-waits) · [Validation](VALIDATION.md#replaying-concurrent-pipe-waits)

### Measure pipe scheduler collection cost

Use [the cost tool](../tools/measure-pipe-scheduler-cost.py) on Windows
x64 with Python 3.11 or later. Set `$private` to an existing private
directory on a fixed local drive. Start without elevation to measure
the variation between two runs with tracing off. Each pair runs two new
controllers. Each controller runs both cancellation orders.

```powershell
$folder = Join-Path $private ('control-' + [guid]::NewGuid().ToString('N'))
$json = python -I -B tools/measure-pipe-scheduler-cost.py --capture $folder --pairs 4 --control
if ($LASTEXITCODE -gt 1) { throw 'Pipe control failed' }
$result = $json | ConvertFrom-Json
$result.overall
python -I -B tools/measure-pipe-scheduler-cost.py --replay $folder $result.trace_pipe_study_sha256 --check-report $result.trace_pipe_cost_sha256
```

To compare tracing off and on, use an elevated shell on an isolated test
host. Set `$reader` to the x64 reader and `$readerPin` to its saved SHA-256.
The [system logger](#record-the-pipe-control-and-scheduler-together)
can record activity from other processes. One ETL per candidate can take
up to 64 MiB. Keep the directory and all output private. Use a console
or pipe for stdout and stderr.

```powershell
$folder = Join-Path $private ('cost-' + [guid]::NewGuid().ToString('N'))
$tool = @('-I', '-B', 'tools/measure-pipe-scheduler-cost.py', '--exe', $reader, '--exe-sha256', $readerPin)
$json = python @tool --capture $folder --pairs 4
if ($LASTEXITCODE -gt 1) { throw 'Pipe cost capture failed' }
$result = $json | ConvertFrom-Json
$result.overall
$check = python @tool --replay $folder $result.trace_pipe_study_sha256 --check-report $result.trace_pipe_cost_sha256 --details
if ($LASTEXITCODE -gt 1) { throw 'Pipe cost replay failed' }
$checked = $check | ConvertFrom-Json
$checked.matched
$checked.report.by_first
```

Save the original receipt separately. Replay uses the plan, study and
numbered directories and needs no elevation. A study accepts 2, 4, 6 or
8 pairs and defaults to 4. A new study chooses the first arm at random
and alternates the order across pairs. See
[how the measurements are paired](ARCHITECTURE.md#paired-pipe-measurements).

For each metric, divide `median_twice` by two to get the median of
candidate minus baseline. Divide tick values by `trace_control_hz` for
seconds. A positive value means the candidate used more. Check
`compared` against `planned` and inspect `report.trace_pipe_cost_pairs`
for gaps. No eligible pairs gives a null comparison. Exit 0 means all
pairs qualified and any requested digest matched. Exit 1 covers a partial
study or a report mismatch. Exit 2 indicates invalid input or an error.

If an attempt fails, inspect its numbered directory before repeating the
study. For an interrupted logger, use the [recovery command](#record-the-pipe-control-and-scheduler-together)
on that subdirectory with the original owner digest. Preserve the other
directories. [Windows measurements](VALIDATION.md#paired-pipe-collection-cost)

### Record the scheduler with pending reads

On the [elevated fixture test host](#capture-a-cooperative-kernel-io-trace),
`--scheduler-trace` includes `--scheduler-witness` and starts a private
file-mode ETW session after fixture load. It records system-wide process
and thread lifetimes, context switches and dispatcher events around the
two batches. Use a new private directory on C: and keep it off shared
storage. The ETL can contain command lines from other processes.
This mode does not request ReadyThread stacks.

```powershell
$run = Join-Path $PWD '.build/pending-scheduler-current'
python -B tools/run-pending-io-trace-e2e.py --output $run --scheduler-trace --signal-timing --read-events
if ($LASTEXITCODE) { throw 'Check the fixture and scheduler cleanup records' }
```

For the [full run check](#verify-a-pending-read-run-after-teardown), save
the printed result digest. To inspect the clock and scheduling separately,
check `result.json` after the controller exits. A captured session
can predate a failed fixture unload. Use the scheduler check in
`checks.json` for the pins. Retain the complete output tree. With
`$reader` and `$readerPin` set to the local reader and its trusted
SHA-256, run the comparison in the same checkout.

```powershell
$status = Get-Content -LiteralPath (Join-Path $run 'result.json') -Raw | ConvertFrom-Json
$checks = Get-Content -LiteralPath (Join-Path $run 'checks.json') -Raw | ConvertFrom-Json
$captured = @($checks | Where-Object { $_.name -eq 'scheduler-capture' -and $_.passed })
if (-not $status.passed -or $status.cleanup_errors.Count -or $captured.Count -ne 1) {
    throw 'Incomplete fixture run'
}
$session = $captured[0].receipt
$folder = Join-Path $run 'scheduler'
$measure = @(
    '-I', '-B', 'tools/measure-scheduler-waits.py'
    '--exe', $reader, '--exe-sha256', $readerPin
    '--etl', (Join-Path $folder $session.etl_file), '--etl-sha256', $session.etl_sha256
    '--pending-reads', (Join-Path $run 'launch.knioschedule'), $session.trace_launch_sha256
    '--read-clock', (Join-Path $folder 'session.knioschedule'), $session.session_sha256
    '--read-queue', '--read-resumption'
)
python @measure --output (Join-Path $run 'comparison.json')
```

The v27 receipt's `trace_read_clock_matched` indicates that the two
worker lifetimes and all 16 markers admit a common offset. Check the
episode counts and gaps separately. The report retains the marker
query and both input ranges under `pending_read_comparison.trace_read_clock`.
When identity or timing cannot be confirmed, the dependent measurements
stay null. Omit `--read-clock` to repeat the earlier lifetime-only
comparison. [Validation](VALIDATION.md#pending-read-clock-controls)

After interruption, use the original SHA-256 of the private
`scheduler/owner.json` as `$ownerPin` and the same scheduler directory.
This command only checks and stops the recorded ETW session. Check
fixture and service cleanup separately.

```powershell
python -I -B tools/capture-pipe-read-scheduler.py --directory $folder --stop-read $ownerPin
```

### Verify a pending READ run after teardown

For a new [scheduler recording](#record-the-scheduler-with-pending-reads),
save the SHA-256 printed for `result.json` after the controller finishes.
The `scheduler-run` entry in its private journal records the same digest.
Keep the original launch, both caller records, six page streams and the
`scheduler` subdirectory together. The result can record a cleanup
failure even if ETW stopped cleanly.

Use the captured `$run` directory, the trusted result digest `$runPin`,
the original ETL path and SHA-256 (`$etl`, `$etlPin`), and a pinned reader
(`$reader`, `$readerPin`). Use a new private report path. This example
assumes the recording included signal timing.

```powershell
$measureRun = @(
    '-I', '-B', 'tools/measure-scheduler-waits.py'
    '--exe', $reader, '--exe-sha256', $readerPin
    '--etl', $etl, '--etl-sha256', $etlPin
    '--read-run', (Join-Path $run 'result.json'), $runPin
    '--read-queue', '--read-resumption'
)
python @measureRun --output (Join-Path $run 'run-report.json')
```

Save the receipt's `report_sha256` as `$reportPin`. Repeat with
`python @measureRun --check-report $reportPin`. A matching digest
can reproduce a partial result. In v28 check the overall status and
the following evidence separately.

| Field | What to check |
| --- | --- |
| `trace_run_ledger_verified` | The terminal observations and both ledgers agree with the recorded workload. |
| `trace_read_clock_matched` | The ETL contains the expected issuer lifetimes and markers with a common clock range. |
| `matched_read_episodes` | How many of the four READ samples have corresponding scheduler intervals. |
| `pending_read_final.gaps` in the report | What was missing or inconsistent at teardown. |

Exit 0 means the requested comparisons completed. Exit 1 preserves partial
evidence or signals a report mismatch. Invalid inputs, a missing recording
and pin conflicts return 2. The selector derives both the launch and clock.
Use `--pending-reads` with `--read-clock` separately for earlier recordings
without a final run record. [Teardown checks](VALIDATION.md#pending-read-teardown-replay)

### Verify individual page requests after unload

Use a current approved fixture build on the [isolated test host](#record-the-scheduler-with-pending-reads).
For a new recording add `--page-audit` once alongside `--scheduler-trace`.
Keep the private output tree and the printed `result.json` digest. A v2
result includes the raw page ledger and the peer capture epoch. The
controller checks that all three final registry values are absent before
load and present after unload. An older fixture cannot supply the third one.

Use the [same replay command](#verify-a-pending-read-run-after-teardown).
With a v2 result, `--read-run` selects v33 automatically. With a v1 result
it keeps v28. Check these v33 fields alongside the clock and cleanup checks.

| Field | Meaning |
| --- | --- |
| `trace_page_audit_verified` | Every expected outcome, both counts and the unused slots match. |
| `trace_page_replies_matched` | Matching saved page headers plus the two discovery replies and the idle reply when they match. |
| `trace_page_rejections_matched` | Matching access denials, wire version rejections and the foreign epoch rejection. |

Inspect `pending_read_final.trace_page_audit.trace_page_entries` in the
private report. Each row gives a one-based callback ordinal, a byte offset
in the decoded ledger when present and a probe name or zero-based
`[stream, page]` pair. The stream order is `first`, `pending`, `retired`,
`drain-first`, `drain-pending`, `drained`. The hash refers to the 72-byte
reply header. Missing evidence, overflow or a changed outcome keeps the
run partial even when both totals balance. [Test coverage](VALIDATION.md#pending-read-page-receipt-checks)

For a [cost series](#compare-scheduler-costs-on-the-read-fixture), add
`--page-audit` to `--plan` for either off/off or off/on. A v2 plan requires
it in both arms. Omit the flag on `--cost-slot` and `--replay`. The plan
selects the mode. A v1 result in a v2 series is an input error. An
unconfirmed page outcome excludes the affected pair from the comparison.

### Compare scheduler costs on the READ fixture

Use the [isolated fixture host](#capture-a-cooperative-kernel-io-trace)
and an approved fixture image. Both arms load the same filter and exercise
the cancellation and detach batches with signal timing and completion events.
The baseline leaves the recorder off. The candidate also collects the
[private scheduler ETL](#record-the-scheduler-with-pending-reads).
Keep all files and console receipts private. The recorder captures other
processes' command lines. Use console or pipe output for these commands.

First plan the order on that host. Planning reads the fixture image and
starts no service. Use a fresh directory on C: and the trusted reader digest
`$readerPin`. Choose 2, 4, 6 or 8 pairs. The first arm changes after each pair.

```powershell
$series = Join-Path $PWD '.build/pending-read-cost'
$order = python -I -B tools/measure-pending-read-cost.py --plan $series --pairs 2 --exe-sha256 $readerPin | ConvertFrom-Json
if ($LASTEXITCODE) { throw 'Check the plan and recording environment' }
$order.order
$previous = $order.trace_cost_prefix_sha256
$index = 0
```

Verify the returned `fixture_sha256` against the approved build. Record the
plan digest separately. In an elevated test console, request one slot at
a time. Each invocation owns one new fixture service and directory. The
controller selects the recording flags from the plan.

```powershell
python -I -B tools/run-pending-io-trace-e2e.py --cost-slot $series $index $previous
if ($LASTEXITCODE) { throw 'Stop the series and inspect fixture and scheduler cleanup' }
```

Save both printed digests. For the next slot, set `$previous` to the printed
`cost.knioschedule` digest and increment `$index` by one. Keep the same boot,
Windows build, interpreter, acquisition scripts and filter image. A failed
or interrupted slot ends the series. Check the existing [session recovery
procedure](#record-the-scheduler-with-pending-reads) and the fixture cleanup
records before starting any new series. Leave the original directory intact.

Replay without elevation using the trusted reader path `$reader` and the last
published slot digest `$last`, including a failed slot if it was published.
Use the plan digest when no slot was published.

```powershell
$compare = @(
    '-I', '-B', 'tools/measure-pending-read-cost.py'
    '--replay', $series, $last, '--exe', $reader, '--exe-sha256', $readerPin
)
$result = python @compare --details | ConvertFrom-Json
if ($LASTEXITCODE -gt 1) { throw 'Check the saved series and reader pins' }
$result.overall
$result.report.trace_cost_pairs
python @compare --check-report $result.trace_cost_sha256
```

For a separate off/off control use `--control` in place of `--exe-sha256`
and its value when planning. Omit both reader options on replay. Each
control slot still requires the filter. The [pipe study](#measure-pipe-scheduler-collection-cost)
has a different workload.

The report gives candidate minus baseline per pair, overall and by first
arm. Divide `median_twice` by two for the median in the named unit. Use
`trace_control_hz` to convert ticks to seconds. The capture covers the
workload, evidence writes and any ETW startup, stop and ETL hashing. It
excludes fixture setup, unload, final audit and offline replay. Each batch
spans the first send through the last worker sample. The job measures
controller and child CPU and I/O, plus peak job memory. Kernel logger work
outside the job and other system activity are unmeasured. The report also
counts trace messages, status queries and ETL bytes.

Exit 0 requires every pair to qualify and any requested hash to match.
Exit 1 retains partial coverage or a hash mismatch. Check the per-slot
gaps and `trace_cost_loss`. An unavailable stop counter stays unknown.
Invalid inputs or pin conflicts return 2. See the [controlled checks](VALIDATION.md#pending-read-cost-controls)
for the limits of this comparison.

### Compare pending reads with a saved scheduler trace

Add `--scheduler-witness` to the [fixture capture](#capture-a-cooperative-kernel-io-trace)
on the elevated Windows x64 test host. This includes `--read-waits`.
A separate original system logger ETL must cover the issuer from before
launch through process exit. The comparison needs QPC timestamps,
process start command lines, process and thread boundaries, context
switches and ReadyThread records. The witness alone leaves ETW collection
to the caller. To record both together, use [the optional scheduler
recorder](#record-the-scheduler-with-pending-reads).

Keep `launch.knioschedule` with `retired.kniocaller`, `drained.kniocaller`
and the six original `.kniotrace` files. Use the SHA-256 from the
`scheduler-launch` entry in the capture journal. Keep the originals,
journal and reports private. Confirm the fixture's cleanup result
separately. A launch record only covers the issuer.

From the repository root on Windows, supply the three local input paths
and their previously recorded SHA-256 values. Use a new report path.

```powershell
$measure = @(
    '-I', '-B', 'tools/measure-scheduler-waits.py'
    '--exe', $reader, '--exe-sha256', $readerPin
    '--etl', $etl, '--etl-sha256', $etlPin
    '--pending-reads', $launch, $launchPin
)
python @measure --output $report
```

This selector supplies the two PID and TID pairs and includes
`--phases`. Omit `--capture`, `--left` and `--right`. Save the receipt's
`report_sha256` as `$reportPin`. To repeat the measurement without
publishing another file, run `python @measure --check-report $reportPin`.

In `kn.scheduler_wait_overlap.v19`, follow `pending_read_comparison`
to the cancellation and drain batches in that order. Sample indices 2
and 3 select the queries taken while both requests were held. Each
matching episode gives the actor's episode index and three ETL record
ordinals. The original caller pin and the pending and disposition
sequences identify the corresponding READ. Use `offset_ticks` for the
feasible clock range. Each `held_waiting_ticks` or `held_ready_ticks`
pair gives the minimum and maximum within the call and lower hold.
`shared_held_waiting_ticks` counts simultaneous Waiting once per batch.

The v19 receipt counts matched episodes and measured pairs. An evaluated
zero has two zero bounds. A missing pair has no bounds. Check the gaps
even when the report hash matches. Exit 0 indicates a complete requested
measurement, 1 indicates a partial result or report mismatch, and 2
indicates invalid input or an operational error. Whole-trace phase counts
can cover other generations of the selected IDs. Use only the
[launch-bound comparison](ARCHITECTURE.md#scheduler-evidence-for-pending-reads)
for this run. See [validation limits](VALIDATION.md#pending-reads-and-scheduler-episodes).

### Check ReadyThread stacks for pending reads

Use the [saved scheduler comparison](#compare-pending-reads-with-a-saved-scheduler-trace)
and an original ETL that also recorded inline StackWalk events for
ReadyThread. Set `$stackReport` to a new private path. The reader makes
at most four extra queries, one per matched READ.

```powershell
python @measure --read-ready-stack --output $stackReport
```

Save the receipt's `report_sha256` as `$stackPin`. Repeat with
`python @measure --read-ready-stack --check-report $stackPin`.
Use the same options on both commands if you add `--read-queue` or
`--read-resumption`. This check needs no disk adapter or symbol lookup.

In `kn.scheduler_wait_overlap.v23`, find the READ in
`pending_read_comparison.batches[trace_stack_batch].reads[actor]`.
Each row of `pending_read_stacks.episodes` gives those two zero-based
indices and the pending and disposition sequences. Follow `wake_query`
into `pending_read_stacks.wake_queries` to inspect the original page.
A non-null `stack_record` selects the inline stack. `trace_stack_frames`
counts its recorded frames. Missing or ambiguous stacks leave both fields
null and the report partial, even when the report hash matches.

The v23 receipt counts attempted queries in `trace_read_stack_queries`
and matched stacks in `trace_read_stacks`. Both are null if the issuer
comparison could not select the batches. Check each READ's gap as well.
The [matching rules](ARCHITECTURE.md#readythread-stacks-for-pending-reads)
and [test results](VALIDATION.md#pending-read-stack-checks) explain why
a recorded call path alone cannot identify the object that ended a wait.

### Inspect the first READ notification

On a test host with the matching driver, add `--signal-timing --read-waits`
to the [fixture command](#capture-a-cooperative-kernel-io-trace). For a
scheduler comparison, use `--signal-timing --scheduler-witness` with
the [saved ETL workflow](#compare-pending-reads-with-a-saved-scheduler-trace).
`--signal-timing` includes `--queue-timing`, `--lower-waits` and
`--read-timing`. It requests wire v4 and rejects a downgrade.

Run the [caller loop](#compare-pending-read-results-with-the-caller)
on the original directory. Each private `kn.pending_io_trace.v9`
report records the first notification under `requests[].trace_first_signal`.
The field is absent until replay can verify a complete queued wait. Null
means no notification was seen by the decision. Inline outcomes and
incomplete histories cannot supply this evidence.

| Field | Interpretation |
| --- | --- |
| `trace_signal_sequences` | Original entry and return record numbers |
| `trace_signal_source` | First call site. Compare with `trace_lower_wait.trace_decision_wake` |
| `trace_signal_span` | QPC before and after the call to set the event |
| `trace_signal_vs_wait` | Before entry, inside the wait, after return, or unresolved at a boundary |
| `trace_dequeue_vs_signal` | Removal time relative to the signal call |
| `trace_return_minus_signal_ticks` | Signed bounds for wait return minus the instant of signaling |
| `trace_wake_escalated` | A higher wake level was present at decision time |

For example, bounds of −6 to −5 mean the wait had already returned
at least five ticks before the event was set. Run the loop with
`--diagnose` to test `resume_during_lower_wait`. A positive assessment
requires a consistent controller clock, a first resume call strictly
inside the wait and a signaled wait result. It cannot establish a
scheduler wake cause.

Use the [queue commands](#inspect-the-read-queue) unchanged. On wire v4,
`--wait-graph` produces `kn.pending_io_graph.v3` with a `signal_call`
node and a `sets_event` edge to the condition. A call with equal endpoints
keeps the node and has no positive interval. `--check-graph` returns a
`kn.pending_io_graph_check.v3` receipt.

With `--read-queue`, the v22 scheduler report adds `trace_signal_timing`
to each batch in slot order. Check `trace_signal_vs_episode` and the signed
bounds in `trace_ready_minus_signal_ticks` and `trace_dispatch_minus_signal_ticks`.
They use every permitted clock offset and both ends of the signal call.
A negative upper bound places that scheduler event before the call.
A range containing zero leaves order unresolved. Without a matching
episode those fields remain null. The receipt counts `trace_signal_calls`
and `trace_signal_comparisons`. The latter is null without a clock match.
[Publication and timing rules](ARCHITECTURE.md#first-notification-on-a-lower-read)
and [tests](VALIDATION.md#first-notification-replay).

### Inspect the READ queue

On a test host with a matching fixture, add `--queue-timing --read-waits`
to the [capture command](#capture-a-cooperative-kernel-io-trace). For
scheduler comparison use `--queue-timing --scheduler-witness` and retain
the [original ETL and launch files](#compare-pending-reads-with-a-saved-scheduler-trace).
`--queue-timing` includes [wait and API timing](#inspect-the-lower-read-wait)
and selects wire v3 for the connection. The runner rejects a version
mismatch. The default stays v1.

Single-file, history and caller replay of v3 pages produce private
`kn.pending_io_trace.v8` reports. Look at `trace_queue` on the request
or in its observations at each cut. In the two-READ test, the first
snapshot shows the first request dequeued. The next shows the second
request still queued. The lower stage remains `pre_pending` in both
cases. Follow `trace_enqueue_sequence` and `trace_dequeue_sequence`
to the original events.

| Field | Meaning in QPC ticks |
| --- | --- |
| `trace_queue_span` | Pending and removal marks for this READ |
| `trace_queue_residence_ticks` | Time between those marks |
| `trace_dequeue_to_wait_ticks` | Time from removal to entry into the worker wait |

The last two durations sum to `trace_pending_to_wait_ticks`. An
unobserved endpoint leaves the corresponding duration null. Inline
decisions have no queue record. Use `--diagnose` to check
`still_queued_through_resume`. This requires the pending mark before
the controller call and removal after its return. Ties and missing
clocks leave the ordering unresolved.

For saved data, replace the Python invocation in the
[pinned caller loop](#compare-pending-read-results-with-the-caller)
with the following lines. Keep the repository root as the working directory. Each
iteration saves one graph next to the originals without overwriting an
existing file. Keep the loop's exit check.

```powershell
$body = python tools/replay-pending-io-trace.py @operands --wait-graph
if ($LASTEXITCODE -ne 0) { throw "Inspect the graph in memory and stderr for $batch" }
$path = Join-Path (Resolve-Path -LiteralPath $folder).ProviderPath "$batch.graph.json"
$bytes = [Text.Encoding]::ASCII.GetBytes($body)
$stream = [IO.File]::Open($path, 'CreateNew', 'Write', 'None')
try { $stream.Write($bytes, 0, $bytes.Length) } finally { $stream.Dispose() }
$hasher = [Security.Cryptography.SHA256]::Create()
try {
    $hash = $hasher.ComputeHash([IO.File]::ReadAllBytes($path))
    $graphPin = [BitConverter]::ToString($hash).Replace('-', '')
} finally {
    $hasher.Dispose()
}
python tools/replay-pending-io-trace.py @operands --wait-graph --check-graph $graphPin
```

Wire v3 produces `kn.pending_io_graph.v2` and a `kn.pending_io_graph_check.v2`
receipt. Wires v1 and v2 retain v1 graphs and receipts. Wire v4 uses
[graph and receipt v3](#inspect-the-first-read-notification). Each private graph
is one ASCII JSON value without a trailing newline. The check recomputes
the graph from the pinned originals. To inspect one tick, add
`--at-qpc $tick` to both invocations and choose another output name.
Use a decimal fixture QPC tick. Follow `point.active_edge_ids` into
`edges`. Use `--diagnose` separately. A partial graph or mismatched
hash gives exit 1. On errors check stderr and the exit code before
reading the output. Older or incomplete inputs may still bound queue
time while leaving thread or wait edges absent.

Under `trace_queue_path`, read `trace_queue_ticks` as the minimum and
maximum time the second READ spent queued. Divide by `qpc_frequency`
for seconds. `trace_queue_majority` tests whether queue residence exceeds
half the lower hold. A minimum above half supports the hypothesis, a
maximum at or below half contradicts it, and other bounds leave it open.
The `trace_fifo_qpc` interval ends at the first disposition. With
wire v3 the two bounds are equal and `trace_queue_span` extends to
the second removal. `trace_choice_to_dequeue_qpc` covers the time
between those endpoints. At the removal tick, `queued_on` ends and
`servicing` starts. Zero-length edges are omitted. `trace_chain_qpc`
also requires the second result call and the first worker wait to overlap.

For ETL evidence reuse `$measure` from the scheduler comparison. Supply
a new private `$queueReport` path.

```powershell
python @measure --read-queue --output $queueReport
```

Save `report_sha256` as `$queuePin` and run
`python @measure --read-queue --check-report $queuePin`. The optional
`--read-resumption` flag can accompany both commands. In v21 and v22,
`pending_read_graphs.batches` contains both local graphs and their
hashes in cancellation then drain order.

| Field | QPC ticks in the selected scheduler episodes |
| --- | --- |
| `trace_queue_waiting_ticks` | Second issuer Waiting during queue residence |
| `trace_queue_ready_ticks` | Second issuer Ready during queue residence |
| `trace_queue_off_cpu_ticks` | Second issuer from switch-out through Ready to dispatch, bounded as a single interval |
| `trace_queue_joint_ticks` | Both issuers Waiting during queue residence |
| `trace_chain_waiting_ticks` | Both issuers Waiting during the four-edge chain |

Use the combined off-CPU bounds instead of adding separate maxima.
A pair of zeros means measured zero. Null means insufficient evidence.
The receipt counts positive lower bounds in `trace_fifo_pairs` and
available joint comparisons in `trace_queue_comparisons`. If the launch
cannot be matched, the latter is null. Inspect the local graphs and
gaps even when scheduler matching fails. See the [interval rules](ARCHITECTURE.md#queue-residence-for-paired-reads)
and [validation](VALIDATION.md#paired-read-queue-graphs).

### Explain the gap between two read returns

Use the same `$measure` arguments as in the [saved scheduler comparison](#compare-pending-reads-with-a-saved-scheduler-trace).
Set `$returnReport` to a fresh private path. The optional analysis
requires `--pending-reads`.

```powershell
python @measure --read-resumption --output $returnReport
```

Save the v20 receipt's `report_sha256` as `$returnPin`. Recheck with
`python @measure --read-resumption --check-report $returnPin`.
Omitting the new option keeps the v19 contract.

In `kn.scheduler_wait_overlap.v20`, examine `read_resumption.batches`
in cancellation then drain order. Values are in QPC ticks. The first
and second entries of each bound are the minimum and maximum.

| Question | Evidence |
| --- | --- |
| Which worker returned later? | Compare each `trace_api_end_qpc`. A tie leaves `trace_later_slot` empty and `trace_return_gap_ticks` zero. |
| What was recorded by then? | In `trace_layer_marks`, use each event's `trace_origins` index into the batch's `trace_caller_pages` and its byte offset. Check the upper result separately from draining. |
| Was the thread already Ready? | A negative upper bound for `trace_ready_minus_event_ticks` places Ready before that event. A positive lower bound places it after. A range containing zero leaves the order open. The same rule applies to dispatch. |
| What remained after the first return? | Follow `trace_remaining_intervals` on the later worker. Each stage has a time range and a scheduler breakdown where available. |
| What accounts for the difference? | Add `trace_observed_status_shift_ticks` and `trace_post_status_shift_ticks`. The signed `trace_return_contributions` split the second term by scheduler state when both episodes qualify. |

For example, in the [controlled test](VALIDATION.md#read-return-comparison),
one worker's upper result was recorded 50 ticks later. It also took
3 more ticks to reach its API end mark after that result. The two returns
were 53 ticks apart. The Ready contribution ranged from −4 to −3 ticks,
so it reduced the gap.

Review `trace_alternatives` for evidence supporting or contradicting
each timing explanation and follow the source paths in the same report.
Use `trace_strictly_largest` to check whether a component leads under
every feasible translation. The [calculation](ARCHITECTURE.md#return-order-for-two-pending-reads)
keeps time outside the selected episode unclassified.

The receipt counts classified post-status paths and pairs with signed
contributions. If the scheduler cannot bind the launch, both counts
are null. The partial report still gives the provider and caller times
from the validated READ records. Exit codes follow the scheduler comparison.

## Capture a Windows wait chain

Use `--wait-chain <pid> <process-creation-filetime> <tid> <thread-creation-filetime>`
to investigate a particular thread in a live process. All four arguments are
decimal. The controller opens query and synchronize handles, checks both
creation times, and calls Windows Wait Chain Traversal (WCT) with flags zero.
The first traversal discovers same-process threads to pin. The second supplies
the graph. Both calls are synchronous and can block until Windows returns.
The controller uses its existing privileges. Windows may deny the traversal
or return a partial chain. [Windows WCT](https://learn.microsoft.com/en-us/windows/win32/debug/wait-chain-traversal)
and [query results and access limits](https://learn.microsoft.com/en-us/windows/win32/api/wct/nf-wct-getthreadwaitchain).

This PowerShell example captures a thread in the current shell and saves the
ASCII receipt in a new temporary file. Choose the process and thread of
interest when investigating a hang.

```powershell
$target = Get-Process -Id $PID
$thread = $target.Threads | Sort-Object Id | Select-Object -First 1
$pc = $target.StartTime.ToUniversalTime().ToFileTimeUtc()
$tc = $thread.StartTime.ToUniversalTime().ToFileTimeUtc()
$receipt = & .\x64\Release\KnLiveDbg.exe --wait-chain $target.Id $pc $thread.Id $tc
if ($LASTEXITCODE -ne 0) { throw 'Wait-chain capture failed' }
$file = [IO.Path]::GetTempFileName()
Set-Content -LiteralPath $file -Value $receipt -Encoding ascii
$pin = python -c "import hashlib, pathlib, sys; print(hashlib.sha256(pathlib.Path(sys.argv[1]).read_bytes()).hexdigest())" $file
python tools/replay-wait-chain.py $file --sha256 $pin
```

A successful command writes one receipt, including when access fails or a
generation changes. Inspect `session`, `discovery`, `query` and the handle
witnesses for the original result and Win32 errors. A syntax error exits 2.
The receipt keeps native node types, statuses and thread counters. It omits
object names. Store the private receipt, assessment and pin together to
repeat the analysis on the same bytes after process exit.

Replay derives `waits_for` and `owned_by` edges for mutexes and critical
sections. A `waits_for_thread_termination` edge cites the blocked thread,
the WCT thread-wait object and a distinct target thread with its own
creation time. Both handle checks bracket the query. The capture pin
identifies the original nodes and handle witnesses. Lock identities are
local to that traversal. A `waits_for_message_receiver` edge identifies
the sender and receiver generations in a synchronous window-message wait.
Its `reply_status` remains `unobserved`. A `potential_wait_cycle` requires a Windows cycle flag and a
closed chain of at least two distinct threads whose handles bracket the
query. The report stops interpreting the chain at a foreign or unqualified
thread. A single returned thread can also mean Windows could not observe
the wait. A live traversal leaves simultaneity, duration, timeout,
cancellation and a whole-host diagnosis unresolved. WCT reserves its lock
timeout and alertable fields. [WCT node fields](https://learn.microsoft.com/en-us/windows/win32/api/wct/ns-wct-waitchain_node_info)

### Repeat a wait chain from two threads

Choose two thread generations in the same process and append
`--corroborate <peer-tid> <peer-creation-filetime> <rounds> <pause-ms>`.
Request 2–8 rounds and a pause of 1–5000 ms between rounds. This PowerShell
example uses the current shell. Save every output line together as one
private `kn.wait_series.v1` document and hash the file you will replay.

```powershell
$target = Get-Process -Id $PID
$roots = @($target.Threads | Sort-Object Id | Select-Object -First 2)
if ($roots.Count -ne 2) { throw 'Two target threads are required' }
$pc = $target.StartTime.ToUniversalTime().ToFileTimeUtc()
$left, $right = $roots
$lc = $left.StartTime.ToUniversalTime().ToFileTimeUtc()
$rc = $right.StartTime.ToUniversalTime().ToFileTimeUtc()
$receipt = & .\x64\Release\KnLiveDbg.exe --wait-chain $target.Id $pc $left.Id $lc --corroborate $right.Id $rc 4 100
if ($LASTEXITCODE -ne 0) { throw 'Paired wait-chain capture failed' }
$file = [IO.Path]::GetTempFileName()
[IO.File]::WriteAllLines($file, [string[]]$receipt, [Text.Encoding]::ASCII)
$pin = python -c "import hashlib, pathlib, sys; print(hashlib.sha256(pathlib.Path(sys.argv[1]).read_bytes()).hexdigest())" $file
python tools/replay-wait-chain.py $file --sha256 $pin
```

Each root has a separate WCT session and one discovery pass. The controller
retains the opened handles, samples them before and after each round, and
queries each eligible root once. A newly seen thread without a retained
identity ends that view's qualified chain. A single eligible root still
produces a view. If both roots become unavailable, capture ends after that
round. `coverage` in the replay counts issued queries and recorded rounds
against the original plan, including the unissued slots. The largest plan
makes two discovery calls and up to 16 measured queries. Windows controls
the duration of each synchronous call.

For each round, inspect `views` for the two findings and their paths to
the original nodes and handles. `timing` describes the intervals sampled
immediately around the Windows calls. The measured overlap must exceed
two QPC ticks and agree with the millisecond witnesses.
This margin accounts for cross-thread clock ordering. A serial fallback
preserves the setup error and both traversal results.
[Windows high-resolution timestamps](https://learn.microsoft.com/en-us/windows/win32/sysinfo/acquiring-high-resolution-time-stamps)

A corroborated round requires both views to close the same directed cycle
through both chosen roots, with matching thread generations and dependency
types. In a mixed cycle, each arc identifies its target as a lock owner,
message receiver or thread whose termination is awaited. `repeated_groups`
lists consecutive corroborated rounds with the same cycle. Each interval between rounds must have a recorded wait
timeout and a measured gap of at least the requested pause. Separate partial
chains cannot close a cycle. `repeated_potential_wait_cycle` describes
repeated observations of that configuration during the series. Earlier
observations stay in the report after a target exits. Inspect the last
recorded round for the evidence available at the end. WCT leaves the instant of
provider execution, the lifetime of each lock and the duration of each
thread's wait unknown. A deadlock diagnosis still requires evidence of the
waits, lock lifetimes and possible exits from the cycle.

### Trace a wait between two processes

Use `--corroborate-process <peer-pid> <peer-process-creation-filetime> <peer-tid> <peer-thread-creation-filetime> <rounds> <pause-ms>`
after the four primary arguments. Select one thread from each of two known
processes. The collector holds their process and thread handles across the
rounds. Windows can return the first foreign thread with the default WCT
flags. Replay checks whether that thread is the selected peer.
[GetThreadWaitChain](https://learn.microsoft.com/en-us/windows/win32/api/wct/nf-wct-getthreadwaitchain)

In PowerShell, `$primary` and `$peer` are the two `Get-Process` results.
Choose `$primaryThread` and `$peerThread` from their respective `.Threads`
collections. This example takes four rounds with a 100 ms pause.

```powershell
$firstRoot = @($primary.Id, $primary.StartTime.ToFileTimeUtc(), $primaryThread.Id, $primaryThread.StartTime.ToFileTimeUtc())
$peerRoot = @($peer.Id, $peer.StartTime.ToFileTimeUtc(), $peerThread.Id, $peerThread.StartTime.ToFileTimeUtc())
$receipt = & .\x64\Release\KnLiveDbg.exe --wait-chain @firstRoot --corroborate-process @peerRoot 4 100
if ($LASTEXITCODE -ne 0) { throw 'Two-process wait capture failed' }
$file = [IO.Path]::GetTempFileName()
[IO.File]::WriteAllLines($file, [string[]]$receipt, [Text.Encoding]::ASCII)
$pin = python -I -B -c "import hashlib, pathlib, sys; print(hashlib.sha256(pathlib.Path(sys.argv[1]).read_bytes()).hexdigest())" $file
python -I -B tools/replay-wait-chain.py $file --sha256 $pin --investigate
```

The private `kn.wait_process_series.v1` receipt preserves both original root
queries. Replay without options to inspect each view's `peer_path`. Each step
identifies the waiter, the lock owner, awaited thread or message receiver,
and the original nodes and handle checks. Its interval uses
`GetTickCount64` milliseconds. The round's `overlap_qpc` uses performance
counter ticks. An empty path has a
`peer_path_reason`. A stale creation time or an unexpected endpoint can
leave one direction unresolved.

`--diagnose` compares a primary dependency, reciprocal paths in overlapping
calls and repetition across rounds. `--investigate` and `--check-claims`
use `kn.wait_process_claim_policy.v1` for this receipt. A repeated observation
can still end in a timeout, a reply or an ordinary release. Inspect the
application's wait result to determine what happened next.

### Observe a wait on an existing named mutex

Set `$mutexName` to the Win32 name the application uses. Append
`--retain-mutex` once per name, up to 16 times, to a single-root,
same-process or two-process WCT command. The collector needs permission
to open each mutex with `SYNCHRONIZE`. It holds the object alive until
sampling ends. The application can continue acquiring and releasing it.

This PowerShell example uses the two root argument arrays from the
preceding section. The private file contains selected names and thread
identities. Keep its hash with the original capture.

```powershell
$receipt = & .\x64\Release\KnLiveDbg.exe --wait-chain @firstRoot --corroborate-process @peerRoot 3 100 --retain-mutex $mutexName
if ($LASTEXITCODE -ne 0) { throw 'Named mutex capture failed' }
$file = [IO.Path]::GetTempFileName()
[IO.File]::WriteAllLines($file, [string[]]$receipt, [Text.Encoding]::ASCII)
$pin = python -I -B -c "import hashlib, pathlib, sys; print(hashlib.sha256(pathlib.Path(sys.argv[1]).read_bytes()).hexdigest())" $file
python -I -B tools/replay-wait-chain.py $file --sha256 $pin
```

Read `objects` for each requested handle's status. In `sightings`, look
up the waiter, `observed_owner`, matching selection slots and query times.
A null owner means the waiter and mutex were identified but the owner's
generation could not be verified. `unqualified_nodes` gives the reason
for each unbound WCT mutex node. `coverage` counts all observed mutex
nodes, including those without a complete selected name. Use
`--diagnose` to include the WCT diagnosis or `--investigate` to check
the original wait claims. A repeat sighting cannot determine who owned
the mutex between queries. [Windows validation](VALIDATION.md#observing-an-existing-named-mutex-on-windows)

### Sample mutex owners around a wait query

Use `--sample-mutex-owners` before the selections to record ownership
before and after each WCT query or paired round. For a named mutex, use
the Win32 name and the two root arrays defined above. This example keeps
the original receipt and prints the replayed ownership coverage.

```powershell
$receipt = & .\x64\Release\KnLiveDbg.exe --wait-chain @firstRoot --corroborate-process @peerRoot 3 100 --sample-mutex-owners --retain-mutex $mutexName
if ($LASTEXITCODE -ne 0) { throw 'Mutex owner sampling failed' }
$file = [IO.Path]::GetTempFileName()
[IO.File]::WriteAllLines($file, [string[]]$receipt, [Text.Encoding]::ASCII)
$pin = python -I -B -c "import hashlib, pathlib, sys; print(hashlib.sha256(pathlib.Path(sys.argv[1]).read_bytes()).hexdigest())" $file
$result = python -I -B tools/replay-wait-chain.py $file --sha256 $pin | ConvertFrom-Json
$result.owner_history.coverage
```

A parent program can also pass `--inherited-mutex <decimal-child-handle>`.
Launch the controller with an explicit inherited handle list containing
that mutex. The operand identifies the handle in the child. The parent
can keep its handle open while replay runs or close it after launch.
Up to 16 named and inherited selections may be mixed. For a named
mutex, denial of the second handle's access preserves the nodes WCT
actually returned. Windows can also omit the mutex node under that
access policy. An inherited handle with insufficient
rights can yield a slot with unavailable mutex details.

In `owner_history.samples`, `owned` identifies the verified process and
thread generations. `no_owner_reported` and `abandoned_reported` preserve
the two Windows states. `changes` cites the earlier and later samples
and bounds the change in QPC ticks. `wct_comparisons` records how the
named WCT sighting compares with the surrounding samples. The same owner
on both sides can release and reacquire between samples. [Windows validation](VALIDATION.md#mutex-ownership-changes-on-windows)

### Observe events and semaphore counts

For a restricted launch with an explicit budget, use
[collect mode](#collect-approved-event-and-semaphore-samples). The following
commands run outside the restricted launch modes.

On current main, `--wait-objects sample <samples 1..8> <spacing-ms 0..5000>`
reads the selected objects without consuming a signal or a semaphore permit.
Append 1–16 selections in order. Use `--event <name>` or `--semaphore <name>`
for existing named objects. A parent that explicitly passes an inheritable
handle can use `--inherited-event <decimal child handle>` or
`--inherited-semaphore <decimal child handle>`, including for unnamed objects.
Each sample reports an event's reset mode and signal state or a semaphore's
current and maximum counts.

Use `--wait-objects any <timeout-ms>` or `--wait-objects all <timeout-ms>`
with the same selectors to make the collector itself wait. The timeout is
0–30000 ms. A successful wait consumes one permit from each satisfied
semaphore and resets each satisfied auto-reset event. A manual-reset event
stays signaled until a participant resets it. Each selected handle must have
query and synchronization access and refer to a distinct object.
[Windows wait semantics](https://learn.microsoft.com/en-us/windows/win32/api/synchapi/nf-synchapi-waitformultipleobjects)

This PowerShell example creates two objects for the command, waits for both,
then replays the saved journal after closing the objects.

```powershell
$name = 'Local\KnWait-' + [guid]::NewGuid().ToString('N')
$sem = [Threading.Semaphore]::new(2, 4, "$name-S")
$evt = [Threading.EventWaitHandle]::new($true, [Threading.EventResetMode]::AutoReset, "$name-E")
try {
    $rows = & .\x64\Release\KnLiveDbg.exe --wait-objects all 0 --event "$name-E" --semaphore "$name-S"
    if ($LASTEXITCODE -ne 0) { throw 'Wait object capture failed' }
} finally {
    $evt.Dispose()
    $sem.Dispose()
}
$file = [IO.Path]::GetTempFileName()
[IO.File]::WriteAllLines($file, [string[]]$rows, [Text.Encoding]::ASCII)
$pin = python -c "import hashlib, pathlib, sys; print(hashlib.sha256(pathlib.Path(sys.argv[1]).read_bytes()).hexdigest())" $file
$json = python -B tools/replay-wait-objects.py $file --sha256 $pin
if ($LASTEXITCODE -ne 0) { throw 'Wait object replay incomplete' }
$report = $json | ConvertFrom-Json
$report.wait.effects | Select-Object slot, action, evidence_lines
```

The example reports `auto_event_reset` for slot 0 and `semaphore_decrement`
for slot 1. An ordinary timeout is a recorded outcome. Exit 1 indicates a
partial capture or replay. Exit 2 indicates invalid arguments or replay
input. Keep the journal and report private. They contain the selected
object names and issuing thread identity.
[Object identity and evidence lines](ARCHITECTURE.md#selected-event-and-semaphore-waits)

### Verify one slot in a saved wait

Use the journal and SHA-256 from the preceding example. Slot 1 is the
semaphore. This saves its replay report as the exact bytes emitted by Python
and checks the file's digest against a fresh replay.

```powershell
$slotFile = [IO.Path]::GetTempFileName()
@'
import subprocess, sys
journal, pin, output = sys.argv[1:]
with open(output, "wb") as saved:
    subprocess.run([sys.executable, "-B", "tools/replay-wait-objects.py", journal,
                    "--sha256", pin, "--slot", "1"], stdout=saved, check=True)
'@ | python - $file $pin $slotFile
if ($LASTEXITCODE -ne 0) { throw 'Slot replay incomplete' }
$slotReport = Get-Content -LiteralPath $slotFile -Raw | ConvertFrom-Json
$slotReport.sources | Where-Object kind -eq 'wait_return' | Select-Object line, byte_offset, byte_length, line_sha256, json_pointer
$slotPin = (Get-FileHash -LiteralPath $slotFile -Algorithm SHA256).Hash
python -B tools/replay-wait-objects.py $file --sha256 $pin --slot 1 --check-report $slotPin
```

Each byte offset starts at zero in the original journal. Hash the indicated
length, including the line ending, then resolve the JSON Pointer inside
that record. The native return is at `/result`. A successful wait-any can
leave a ready slot unselected. A group timeout leaves `selected_by_wait`
null for every slot. A matching partial report returns exit 1 with
`matched` set to true. A digest mismatch also returns 1 and sets it to false.

### Replay a saved object wait graph

On development main, use the private journal `$file` and independently
saved SHA-256 `$pin` from [event and semaphore capture](#observe-events-and-semaphore-counts).
The graph includes the entire operand list. For the two-object `all`
example, both edges share the same condition and both are selected.

```powershell
$graph = python -B tools/replay-wait-objects.py $file --sha256 $pin --graph | ConvertFrom-Json
if ($LASTEXITCODE -gt 1) { throw 'Graph unavailable' }
$graph.condition
$graph.edges | Select-Object relation, slot, selected_by_wait, observed_effect
$graph.source_records | Where-Object kind -eq 'wait_return'
```

For an [approved local operation](#signal-one-object-during-a-lab-wait),
use the private store, operation ID and the head saved after the last
checkpoint. This command only reads the store. It can add the parent's
verified signal to the child graph.

```powershell
$head = $status.head_sha256
$owned = python -I -B $tool graph --store $store --operation $id --head $head | ConvertFrom-Json
if ($LASTEXITCODE -gt 1) { throw 'Operation graph unavailable' }
$owned.operation
$owned.edges | Select-Object relation, slot, call_interval
```

Keep both outputs private. To verify a later replay, append
`--check-graph <sha256>` to either graph command using the digest of
the original Python stdout bytes, including the final newline, before
PowerShell conversion. Compare `matched` and `status` separately. Use
a pipe for the operation command. A pin for the child graph cannot
verify the augmented graph.

Exit 0 requires complete evidence and any supplied digest to match.
Exit 1 preserves a partial graph or a digest mismatch. Exit 2 covers
invalid input, a stale operation head or a missing journal. A failed
write returns 2 for the journal command and 3 for the operation tool.
A passive capture has no wait edges. For ordering and lifetime limits
see [graph evidence](ARCHITECTURE.md#a-graph-of-one-recorded-object-wait).

### Verify event and semaphore claims

On current `main`, use `--slot N --investigate` to check one event or
semaphore after the collector has exited. Use the [original journal and
pin](#observe-events-and-semaphore-counts). In that example slot 1 is the
semaphore. The output is a private `kn.wait_object_investigation.v1` report.

```powershell
$slot = 1
$replay = @('-B', 'tools/replay-wait-objects.py', $file, '--sha256', $pin, '--slot', $slot)
$result = python @replay --investigate --max-lines 32
if ($LASTEXITCODE -ne 0) { throw 'Expected a complete journal for this example' }
$review = $result | ConvertFrom-Json
$review.hypotheses | Select-Object claim, verdict
$review.wait_only_prediction
```

A passive journal supports three questions about the sampled values.
A wait journal adds four about the native result and its effect.
A [lab journal](#approve-one-lab-wait) adds `lab_wait_approved` for the
recorded approval decision. A missing decision leaves approval inconclusive.
A `wait_only_prediction` of `matches` means the two samples are consistent
with the wait acting alone on that slot. Other actions could have cancelled
out between samples. [Witness rules](ARCHITECTURE.md#claims-about-a-recorded-event-or-semaphore)

To recheck the semaphore result, send a UTF-8 proposal on standard input.
The example asks whether the wait consumed a permit. It uses the earlier
sample and the return record as independent requirements.

```powershell
$claim = $review.hypotheses | Where-Object claim -eq 'wait_consumed_signal_or_permit'
if ($claim.verdict -ne 'supported') { throw 'The expected evidence is missing' }
$ids = @(foreach ($group in $claim.required_evidence_groups) { $group[0] })
$proposal = [ordered]@{
    schema = 'kn.wait_object_claim_proposal.v1'
    policy = 'kn.wait_object_claim_policy.v1'
    receipt_sha256 = $review.receipt_sha256
    issuer = $review.issuer
    slot = $slot
    claims = @(@{ claim = $claim.claim; verdict = 'supported'; evidence_ids = $ids })
}
$checked = $proposal | ConvertTo-Json -Compress -Depth 8 | python @replay --check-claims
if ($LASTEXITCODE -ne 0) { throw 'The proposed wait effect did not verify' }
($checked | ConvertFrom-Json).proposal_checks
```

Each proposal can be up to 32 KiB. Submit each claim once with a
`supported` or `refuted` verdict and 1–32 distinct IDs. Include at
least one ID per required group and no unrelated IDs. The checker
replays the original bytes and validates the issuer, slot and citations.

`--max-lines` accepts 0–32 and defaults to 32. The budget counts all
newline-terminated records, including those beyond a gap. When the count
exceeds the budget, the report says `deferred` and contains no facts or
decisions. Otherwise, only the consecutive prefix contributes evidence.
Exit 0 requires complete replay and successful checks of all submitted
claims. Exit 1 covers deferral, a rejected claim or partial replay.
Check `replay_status` even when individual claims verify. Exit 2 covers
invalid inputs, output collisions and write failures. Keep the journal,
report and proposal private. [Validation](VALIDATION.md#event-and-semaphore-claim-checks)

### Review a local model proposal for a wait

The Windows tool `tools/propose-wait-claim.py` asks the
[isolated local worker](AI_ASSISTED_WORKFLOWS.md#run-a-local-model)
about one recorded slot. You can use it on a sample, a wait or a lab
wait. It never opens the recorded object. For a check without a model,
use [the standalone reader](#verify-event-and-semaphore-claims).

From the repository root, set `$exe` to the development `KnLiveDbg.exe`
with `KnOfflineModel.exe` beside it. Set `$modelPath` to the local GGUF.
Use independently approved lowercase SHA-256 values for `$exeSha256`,
`$workerSha256` and `$modelSha256`. Use a private console or pipes for
both output streams. Keep the review and assessment private.

For the preceding semaphore example, use `$file` and `$pin` for the
original journal and its SHA-256. Preview one of the
[available hypotheses](ARCHITECTURE.md#claims-about-a-recorded-event-or-semaphore)
for zero-based slot 1.

```powershell
$tool = 'tools/propose-wait-claim.py'
$inputs = @('--exe', $exe, '--exe-sha256', $exeSha256, '--worker-sha256', $workerSha256,
            '--model', $modelPath, '--model-sha256', $modelSha256)
$source = @('--journal', $file, '--sha256', $pin)
$question = @('--slot', '1', '--claim', 'wait_consumed_signal_or_permit', '--max-lines', '32')
$review = python -I -B $tool preview @inputs @source @question | ConvertFrom-Json
if ($LASTEXITCODE -ne 0) { throw 'No review available' }
$review | ConvertTo-Json -Depth 12
```

Alternatively, to review a [retained lab operation](#recover-a-local-lab-wait-operation),
replace the `$source` assignment with
`$source = @('--store', $store, '--operation', $id, '--head', $status.head_sha256)`
and select a slot and claim available in that operation. A new checkpoint
requires a fresh review. The question concerns the native observation.
Check `status` separately for the parent's independent effect checks.

Inspect `request.prompt`, both proposed verdicts and their citations,
the input identities and the budget. Only after approving the review,
pass its digest to a separate invocation.

```powershell
$assessment = python -I -B $tool run @inputs @source @question --approve $review.review_sha256 | ConvertFrom-Json
if ($LASTEXITCODE -gt 1) { throw 'Assessment unavailable' }
$assessment | Select-Object claim, outcome, model_claims_verified
$assessment.investigation.proposal_checks
```

`preview` requires no inference. An exceeded line budget (0–32, default
32) or absent relevant observations give exit 1 with zero model calls.
A and B select the fixed support and refutation proposals. C abstains.
Exit 0 from `run` requires a verified proposal and complete replay.
For exit 1, distinguish `not_verified`, `abstained` and `incomplete`
(a verified claim on a partial replay) from a deferred request. Exit 2
covers invalid inputs, changed approvals and unavailable worker results.
Exit 3 covers an unsuitable output destination or failed delivery.
[Review binding](ARCHITECTURE.md#checking-a-local-choice-against-a-wait-journal)
and [Windows validation](VALIDATION.md#local-model-proposals-for-waits)

### Check a restored journal

Use `tools/follow-journal-claims.py` when an investigation or proposal
check suggests `restore_same_journal`. Supply the incomplete original,
its SHA-256 and a complete copy of that same recording. For a saved
proposal, include `--proposal <private-file>` on every invocation.
Keep the proposal's exact bytes, including any final newline.

Use `--slot N` for an event or semaphore and `--generation N` for a
directory request. Include `--completion-port` for a directory
completion-port journal. The tool takes no new samples. Keep the
inputs, review, receipt and proposals in private local storage.

This exercise uses the quiet-directory `$file` from the
[capture example](#trace-an-io-request-through-completion). It makes
a separate one-line copy to simulate an interrupted recording. For
an actual case use the original incomplete file and its retained pin.

```powershell
$caseDir = Join-Path ([IO.Path]::GetTempPath()) ('kn-review-' + [guid]::NewGuid().ToString('N'))
$null = New-Item -ItemType Directory -Path $caseDir
$short = Join-Path $caseDir 'first-line.jsonl'
$receipt = Join-Path $caseDir 'receipt.json'
$bytes = [IO.File]::ReadAllBytes($file)
$lf = [Array]::IndexOf($bytes, [byte]10)
if ($lf -lt 0) { throw 'No committed plan' }
[IO.File]::WriteAllBytes($short, [byte[]]$bytes[0..$lf])
$pinShort = (Get-FileHash -LiteralPath $short -Algorithm SHA256).Hash.ToLowerInvariant()
$tool = @('-I', '-B', 'tools/follow-journal-claims.py')
$sources = @('--original', $short, '--sha256', $pinShort, '--restored', $file, '--generation', '1')
$text = python @tool preview @sources
if ($LASTEXITCODE -ne 0) { throw 'Review unavailable' }
$review = $text | ConvertFrom-Json
$review.request | ConvertTo-Json -Depth 8
$review.review_sha256
```

Check the issuer, generation, affected claims, both file hashes and
the sequence numbers the copy adds. Retain the review hash separately.
Preview checks correspondence without deciding the restored claims.
Run the next block only after accepting that review.

```powershell
$approval = Read-Host 'Enter the independently retained review SHA-256'
$approved = $sources + @('--approval', $approval, '--receipt', $receipt)
python @tool run @approved
if ($LASTEXITCODE -ne 0) { throw 'Check whether a receipt was written before retrying' }
python @tool verify @approved
if ($LASTEXITCODE -ne 0) { throw 'Receipt did not verify' }
$text = python @tool resolve @approved
if ($LASTEXITCODE -eq 2) { throw 'Resolution failed' }
$resolution = $text | ConvertFrom-Json
if (-not $resolution.receipt_verified) { throw 'Receipt mismatch' }
$resolution.updates | Format-Table claim, previous_verdict, verdict, agrees_with_update
$resolution.changed_prior_verdicts
```

`run` requires a new receipt path. If output fails after publication,
use `verify` on the existing receipt. Both `verify` and `resolve` repeat
the approved replay and compare the entire receipt. Check
`changed_prior_verdicts` for changes to earlier decisions, for example
when another wait becomes the last call in the restored history.

To check a revised claim, cite one restored ID from every required
group. This example expects an aborted request in the quiet directory.

```powershell
$updated = $resolution.updates | Where-Object claim -eq 'final_io_aborted'
if ($updated.verdict -ne 'supported') { throw 'No confirmed abort in this example' }
$ids = @(foreach ($group in $updated.required_evidence_groups) { $group[0] })
$proposal = [ordered]@{
    schema = 'kn.journal_followup_claim_proposal.v1'
    review_sha256 = $resolution.review_sha256
    receipt_sha256 = $resolution.receipt_sha256
    claims = @(@{ claim = $updated.claim; verdict = 'supported'; evidence_ids = $ids })
}
$revision = Join-Path $caseDir 'revision.json'
$proposal | ConvertTo-Json -Depth 8 -Compress | Set-Content -LiteralPath $revision -Encoding utf8 -NoNewline
$text = python @tool resolve @approved --revision $revision
if ($LASTEXITCODE -ne 0) { throw 'Check remaining gaps and proposal results' }
($text | ConvertFrom-Json).proposal_checks | Format-Table claim, proposed_verdict, result
```

Each proposal is limited to 32 KiB of UTF-8. A revision can address only
the claims listed in `updates`. Use a claim once, with a decisive verdict
and 1–32 distinct IDs. Exit 0 means the requested stage succeeded.
`verify` can succeed even when the receipt contains inconclusive claims.
Exit 1 indicates a receipt mismatch or, for a verified resolution, an
unresolved update or rejected revision. Exit 2 covers invalid inputs,
ineligible requests, approval mismatches and I/O failures.
[Review and receipt rules](ARCHITECTURE.md#recovering-missing-journal-records) ·
[Validation](VALIDATION.md#restored-journal-claim-checks)

### Measure overlapping mutex waits and their outcomes

Use `tools/measure-mutex-waits.py` to compare an original WCT series with
the participating applications' handle, wait and release records. The
Windows capture command starts two owned processes and the pinned controller.
Choose `one-way`, `reciprocal`, `retry`, `abandoned` or `interrupted`.
The ordinary `capture` command also accepts `serial`.
Each acquisition needs a new private output file.

```powershell
$reader = (Resolve-Path .\x64\Release\KnLiveDbg.exe).Path
$readerPin = python -I -B -c "import hashlib, pathlib, sys; print(hashlib.sha256(pathlib.Path(sys.argv[1]).read_bytes()).hexdigest())" $reader
$directory = [IO.Directory]::CreateDirectory([IO.Path]::Combine([IO.Path]::GetTempPath(), [guid]::NewGuid().ToString('N'))).FullName
$file = Join-Path $directory 'retry.json'
$receipt = python -I -B tools/measure-mutex-waits.py capture --exe $reader --exe-sha256 $readerPin --scenario retry --output $file | ConvertFrom-Json
if ($LASTEXITCODE -ne 0) { throw 'Retry capture did not finish' }
$pin = $receipt.capture_sha256
$report = python -I -B tools/measure-mutex-waits.py replay --capture $file --sha256 $pin | ConvertFrom-Json
$report.intersections | Select-Object attempts, qpc, lower_bound_ticks
$report.actors | ForEach-Object { $_.waits | Select-Object attempt, outcome, return_line }
```

`attempts` identifies the two individual calls. Each common interval is
inside repeated sightings of the same waiter on the same retained mutex.
Divide `lower_bound_ticks` by `qpc_hz` for seconds. The report cites the
original WCT nodes, name comparisons and participant lines. A timeout ends
that instance even when the next call waits on the same handle. If WCT
samples an attempt only once, the call and its return still appear in the
report and the attempt contributes no measured interval. An abandoned
wait result means Windows granted ownership after the prior owner's thread
terminated. [WaitForSingleObject results](https://learn.microsoft.com/en-us/windows/win32/api/synchapi/nf-synchapi-waitforsingleobject)

Separate WCT and cooperative application records can also be compared.
`--corroborate-process` accepts `--witness-id <run-id>` after the pause.
Supply a fresh, nonzero, 32-digit lowercase hexadecimal ID shared with the
participants. The collector records the Windows boot and session and retains
the UTF-16 bytes of matching WCT names. These commands extract both original
byte streams and repeat the comparison.

```powershell
$wct = Join-Path $directory 'wct.json'
$journal = Join-Path $directory 'lifetimes.json'
$w = python -I -B tools/measure-mutex-waits.py extract --capture $file --sha256 $pin --source wct --output $wct | ConvertFrom-Json
$j = python -I -B tools/measure-mutex-waits.py extract --capture $file --sha256 $pin --source journal --output $journal | ConvertFrom-Json
python -I -B tools/measure-mutex-waits.py compare --wct $wct --wct-sha256 $w.source_sha256 --journal $journal --journal-sha256 $j.source_sha256
```

Exit 0 indicates the comparison was evaluated, including cases with zero
common intervals. Exit 1 retains partial evidence and reports the missing
sources. Exit 2 covers invalid inputs, conflicting identities and output
collisions. [Cooperative journal and timing contract](ARCHITECTURE.md#cooperative-mutex-lifetimes)

### Replay mutex ownership and wait cycles

Use `--graph` with either `replay` or `compare`. Both read the original
WCT and participant records offline. Keep the report private. With the
retry capture and variables from the preceding example, inspect the first
tick of the first potential cycle and compare it with a serial run.

```powershell
$tool = 'tools/measure-mutex-waits.py'
$graph = python -I -B $tool replay --capture $file --sha256 $pin --graph | ConvertFrom-Json
$graph.cycles | Select-Object attempts, valid_qpc, lower_bound_ticks
if ($graph.cycles.Count) {
    $tick = $graph.cycles[0].valid_qpc[0]
    $focus = python -I -B $tool replay --capture $file --sha256 $pin --graph --at-qpc $tick | ConvertFrom-Json
    $focus.point | Select-Object qpc, active_edge_ids, cycle_id
}
$serialFile = Join-Path $directory 'serial.json'
$serial = python -I -B $tool capture --exe $reader --exe-sha256 $readerPin --scenario serial --output $serialFile | ConvertFrom-Json
if ($LASTEXITCODE -ne 0) { throw 'Check the serial capture and its coverage' }
$control = python -I -B $tool replay --capture $serialFile --sha256 $serial.capture_sha256 --graph | ConvertFrom-Json
$control.attempt_pairs | Select-Object attempts, relation, cycle_id
```

A serial run waits for the first recorded timeout before it issues the
reverse wait. Look for `left_returned_before_right_begin` and no cycle.
A retry can show two potential cycles. Each needs two wait edges and two
owner edges that overlap for the same four nodes. Check `scope_gaps` and
`calls` before interpreting an empty result. [Timing rules](ARCHITECTURE.md#time-bounded-mutex-graphs)

`--at-qpc` selects a positive decimal tick on the recording's clock.
Each interval includes its first tick and excludes its end. The full
graph remains available alongside `point`. To check a prior graph, add
`--check-graph` with the SHA-256 of the exact Python stdout bytes,
including the final LF, before any shell conversion. Use the same point
selection. This returns a receipt with the computed digest and `matched`.

Exit 0 means evaluated, with a matching digest when requested. Exit 1
indicates partial coverage, a point outside the supported intervals or a
digest mismatch. Exit 2 covers invalid inputs and I/O errors. Give each
source path, pin and graph option once.

### Measure shared and recursive lock waits

Use `tools/measure-lock-waits.py` on Windows x64 to run a private workload
in a new child process. Its threads share one slim reader/writer (SRW)
lock and one unnamed mutex. No target selector is required. Keep the
journal and report private. Record each run in a new local file.

| Scenario | What to check |
| --- | --- |
| `shared` | Two readers hold the lock together. A writer waits for both, then for the remaining reader. A later reader waits for that writer. |
| `recursive` | The mutex owner acquires twice. The waiter still observes contention after the first release. |
| `cycle` | A reader waits for the writer's mutex while the writer waits for exclusive access. |
| `fan-in` | Two readers wait for the same mutex. Their two potential cycles share the writer. |
| `serial` | The first mutex wait times out before the reverse wait begins. |

```powershell
$tool = 'tools/measure-lock-waits.py'
$folder = [IO.Directory]::CreateDirectory([IO.Path]::Combine([IO.Path]::GetTempPath(), [guid]::NewGuid().ToString('N'))).FullName
$file = Join-Path $folder 'readers.jsonl'
$receipt = python -I -B $tool capture --scenario fan-in --output $file | ConvertFrom-Json
if ($LASTEXITCODE -ne 0) { throw 'Review the capture and its coverage' }
$replay = @('-I', '-B', $tool, 'replay', '--journal', $file, '--sha256', $receipt.journal_sha256)
$graph = python @replay | ConvertFrom-Json
$graph.cycles | Select-Object actors, valid_qpc, lower_bound_ticks
$tick = $graph.cycles | ForEach-Object { [long]$_.valid_qpc[0] } | Sort-Object -Descending | Select-Object -First 1
$focus = python @replay --at-qpc $tick | ConvertFrom-Json
$focus.point
python @replay --check-graph $receipt.graph_sha256
```

Replay reads the original bytes offline. The receipt's graph hash covers
the full report without a point selection. For a point-specific check
use the SHA-256 of Python's exact output including the final LF for that
same tick. The check returns a receipt. `matched` tests byte identity.
Read `status` separately for coverage. Each `valid_qpc` interval includes
its first tick and excludes its end. Follow `blocking_owner_ids` to the
owner mode and recursion depth at the selected tick.

Exit 0 indicates evaluated evidence and a matching digest when requested.
Exit 1 indicates partial evidence, an unsupported tick or a digest
mismatch. Exit 2 covers invalid records, recorder failure and I/O errors.
A potential cycle measures overlapping calls. The two-second mutex waits
let these workloads finish. [How the graph is derived](ARCHITECTURE.md#shared-and-recursive-lock-intervals)

### Measure worker queue waits

On Windows x64, use the queue scenarios in `tools/measure-lock-waits.py`
to check when a fixed worker pool can run a completion request.
The child owns the queue, event and workers. Use a fresh local path and
keep the journal, receipts and graphs private.

| Scenario | Expected observation |
| --- | --- |
| `queue-one` | The sole worker times out before it can run the completion. |
| `queue-all` | Both workers wait for the same queued request. One collective cycle is possible. |
| `queue-spare` | Another worker takes the job before the client begins waiting. |
| `queue-busy` | Both slots are occupied. An independent job finishes and frees a worker. |
| `queue-cancel` | The controller removes the queued job and wakes the client. No worker runs that job. |

```powershell
$tool = 'tools/measure-lock-waits.py'
$folder = [IO.Directory]::CreateDirectory([IO.Path]::Combine([IO.Path]::GetTempPath(), [guid]::NewGuid().ToString('N'))).FullName
$file = Join-Path $folder 'workers.jsonl'
$receipt = python -I -B $tool capture --scenario queue-all --output $file | ConvertFrom-Json
if ($LASTEXITCODE -ne 0) { throw 'Review worker capture coverage' }
$replay = @('-I', '-B', $tool, 'replay', '--journal', $file, '--sha256', $receipt.journal_sha256)
$graph = python @replay | ConvertFrom-Json
if ($LASTEXITCODE -ne 0 -or $graph.cycles.Count -ne 1) { throw 'Check the worker evidence' }
$graph.resolution
$tick = $graph.cycles[0].valid_qpc[0]
$focus = python @replay --at-qpc $tick | ConvertFrom-Json
$focus.point
python @replay --check-graph $receipt.graph_sha256
```

Replay selects the reader from the original journal. At the chosen
tick, follow all six active edges in the two-worker case. Check
`required_workers` together and compare the event's notification with
the decision to dispatch or cancel. A wait result of zero can occur
after either decision. The full graph hash in the capture receipt
covers the exact output bytes, including the final LF, without a tick
selection. A focused graph needs its own digest.

Exit 0 indicates an evaluated result and a digest match when requested.
Exit 1 reports partial coverage, an unsupported tick or a digest
mismatch. Exit 2 covers invalid data, failed capture or I/O errors.
Each interval includes its first tick and excludes its end.
[How worker capacity affects the graph](ARCHITECTURE.md#fixed-worker-queue-waits)

### Measure simultaneous scheduler waits

Use an original Windows kernel ETL to find when two selected threads were
both in the Waiting state. Each interval ends at a recorded ready event.
Time spent ready for a CPU appears after that boundary. To attribute a
wait to a named mutex, capture the application journal in the same run.
[Scheduler evidence contract](ARCHITECTURE.md#simultaneous-scheduler-waits)

The following PowerShell example starts a uniquely named system logger
for process, thread, context switch and dispatcher events. Windows must
allow the current account to start that logger. The directory must be new.

```powershell
$reader = (Resolve-Path .\x64\Release\KnLiveDbg.exe).Path
function Get-WaitFilePin([string]$File) {
    python -I -B -c "import hashlib, pathlib, sys; print(hashlib.sha256(pathlib.Path(sys.argv[1]).read_bytes()).hexdigest())" $File
}
$readerPin = Get-WaitFilePin $reader
$folder = Join-Path ([IO.Path]::GetTempPath()) ([guid]::NewGuid().ToString('N'))
$r = python -I -B tools/measure-mutex-waits.py capture-scheduler --exe $reader --exe-sha256 $readerPin --scenario retry --directory $folder | ConvertFrom-Json
if ($r.etl_sha256) {
    $etl = Join-Path $folder $r.etl_file
    $waits = Join-Path $folder 'waits.json'
    python -I -B tools/measure-scheduler-waits.py --exe $reader --exe-sha256 $readerPin --etl $etl --etl-sha256 $r.etl_sha256 --capture $waits --capture-sha256 $r.capture_sha256
} else {
    Get-Content -Raw (Join-Path $folder 'session.json') | ConvertFrom-Json | Select-Object start_win32, wait_status, status
}
```

`waits.json` retains the WCT and participant records even when the logger
start returns access denied. `session.json` records the Windows result,
session cleanup and any completed ETL digest. After an interruption, use
`stop-scheduler --directory <folder> --owner-sha256 <SHA-256 of owner.json>`
with the receipt from that acquisition. Recovery checks the live session
identity, file and flags before stopping it. When collecting a system ETL
externally, add `--scheduler-witness` to the ordinary mutex `capture` command.
[Windows system-logger configuration](https://learn.microsoft.com/en-us/windows/win32/etw/configuring-and-starting-a-systemtraceprovider-session)

For a saved ETL, use the following function with its path and the two
PID/TID pairs from the recording. It uses `$reader` and `$readerPin` above.

```powershell
function Measure-SavedSchedulerWaits([string]$Trace, [uint32]$LeftProcess, [uint32]$LeftThread, [uint32]$RightProcess, [uint32]$RightThread) {
    $tracePin = Get-WaitFilePin $Trace
    python -I -B tools/measure-scheduler-waits.py --exe $reader --exe-sha256 $readerPin --etl $Trace --etl-sha256 $tracePin --left $LeftProcess $LeftThread --right $RightProcess $RightThread
}
```

`waiting_overlaps` cites the two scheduler spans by index. Each span
identifies the switch-out, ready event, subsequent dispatch, and the
thread lifetime records. `mutex_comparison.overlaps` additionally cites
the application wait attempts and the WCT observations inside each
scheduler span. `--output <new-file>` saves the full private report and
prints its digest. Exit 0 means evaluated, exit 1 means partial evidence,
and exit 2 marks an invalid input or output collision. [Windows validation](VALIDATION.md#simultaneous-waiting-in-a-recorded-kernel-trace)

### Separate simultaneous Waiting and Ready phases

Use `--phases` to measure how long two threads were off CPU together
and how much of that interval each spent Ready. From the repository
root on Windows, set `$trace` to the local path of the original
[TaskbarLatency ETL](https://github.com/randomascii/blogstuff/blob/138aae8b20e78183894612a1a7e98e2c8f293b29/TaskbarLatency/2019-09-08_22-34-56%20explorer%20jumplist%20delays.etl),
`$reader` to a trusted current x64 KnLiveDbg executable and `$cpuAdapter`
to the local TraceProcessorCpu.zip used for the
[CPU comparison](TRACE_IMPORT.md#waits-across-one-activity).
Verify the local builds before using their hashes. This example replays
a saved file and creates a private report in a fresh temporary directory.

```powershell
$tracePin = '8a59fa63479e49d68fc9bf878f1960313ce2ee179f30ee14655973a5bd7ec3d5'
$readerPin = (Get-FileHash -LiteralPath $reader -Algorithm SHA256).Hash
$adapterPin = (Get-FileHash -LiteralPath $cpuAdapter -Algorithm SHA256).Hash
$folder = [IO.Directory]::CreateDirectory((Join-Path ([IO.Path]::GetTempPath()) ([guid]::NewGuid().ToString('N')))).FullName
$reportPath = Join-Path $folder 'phases.json'
$selection = @('--etl', $trace, '--etl-sha256', $tracePin, '--exe', $reader, '--exe-sha256', $readerPin,
               '--left', '10784', '8828', '--right', '39424', '34248', '--phases',
               '--traceprocessor', $cpuAdapter, $adapterPin)
$receipt = python -I -B tools/measure-scheduler-waits.py @selection --output $reportPath | ConvertFrom-Json
if ($LASTEXITCODE -ne 0) { throw 'Check the saved trace and any partial report' }
$report = Get-Content -LiteralPath $reportPath -Raw | ConvertFrom-Json
$report.scheduler_phases.totals.phase_ticks
python -I -B tools/measure-scheduler-waits.py @selection --check-report $receipt.report_sha256
```

Read the two states in left/right order. The example gives 69 ticks
with the left thread Waiting and the right Ready, and 690 ticks in
the reverse combination. The 38 uncertain ticks contribute to neither.
Each window points into the two actors' `episodes` lists. Follow
`page_after` to the native receipt and `sdk_batch` and `sdk_index` to
the independent correspondence. Indices start at zero.

Add `--at-qpc T` with a positive decimal raw QPC tick to locate one
half-open window. `point.phase_window` can select an uncertain boundary.
A null index means the tick lacks support and returns exit 1. Omit
`--traceprocessor` and its two arguments for native measurement alone.
With that adapter, `--sdk-batches N` allows 1 to 512 queries of up to
128 events each, default 32. Distinguish `not_queried` from
`query_unavailable` and check `scheduler_phases.scope_gaps` before using
a subtotal.

Without `--phases` the original v1 format remains available.
`--check-report SHA256` recomputes either format and checks the exact
bytes without writing a file. Use the original options, including
paging and point selection. A mismatch or partial evidence returns
exit 1. Invalid input and an existing output path return exit 2.
Keep the report and receipts private.
[Interval rules](ARCHITECTURE.md#overlapping-scheduler-phases) ·
[Measured examples](VALIDATION.md#waiting-and-ready-in-a-recorded-trace)

### Check system memory during scheduler waits

Use the original TaskbarLatency trace, reader and CPU adapter from
[the phase example](#separate-simultaneous-waiting-and-ready-phases).
Build the [memory adapter](../tools/TraceProcessorPool/TraceProcessorPool.csproj)
with `msbuild tools/TraceProcessorPool/TraceProcessorPool.csproj /restore /t:PackageAdapter /p:Configuration=Release /p:RestoreLockedMode=true`
in a Visual Studio developer shell. Set `$memoryAdapter` to the full
path of the resulting `.build/traceprocessor-pool/TraceProcessorPool.zip`.
Use the verified archives and executables from the same development build.

```powershell
$tracePin = '8a59fa63479e49d68fc9bf878f1960313ce2ee179f30ee14655973a5bd7ec3d5'
$readerPin = (Get-FileHash -LiteralPath $reader -Algorithm SHA256).Hash
$cpuPin = (Get-FileHash -LiteralPath $cpuAdapter -Algorithm SHA256).Hash
$memoryPin = (Get-FileHash -LiteralPath $memoryAdapter -Algorithm SHA256).Hash
$folder = [IO.Directory]::CreateDirectory((Join-Path ([IO.Path]::GetTempPath()) ([guid]::NewGuid().ToString('N')))).FullName
$reportPath = Join-Path $folder 'memory.json'
$selection = @('--etl', $trace, '--etl-sha256', $tracePin, '--exe', $reader, '--exe-sha256', $readerPin,
               '--left', '10784', '8828', '--right', '39424', '34248', '--phases',
               '--traceprocessor', $cpuAdapter, $cpuPin, '--memory', $memoryAdapter, $memoryPin,
               '--available-below-bytes', '23996000000')
$receipt = python -I -B tools/measure-scheduler-waits.py @selection --output $reportPath | ConvertFrom-Json
if ($LASTEXITCODE -ne 0) { throw 'Inspect the trace, reader and any partial report' }
$report = Get-Content -LiteralPath $reportPath -Raw | ConvertFrom-Json
$report.scheduler_memory.sampled_totals
python -I -B tools/measure-scheduler-waits.py @selection --check-report $receipt.report_sha256
```

The example uses 23,996,000,000 bytes to exercise both sides of the
comparison. Eight of 16 observations fell strictly below this test
value. Choose a threshold appropriate to the workload or omit
`--available-below-bytes` for the minimum, maximum, first and last
available, modified and committed byte counts. The CPU comparison is
optional. The memory query requires `--phases`.

In the v3 report, follow `scheduler_memory.window_samples[].phase_window`
to the zero-based scheduler window. The corresponding samples in
`memory_query.correspondence.samples` cite the original memory records
and SDK table rows. With `--at-qpc`, check the selected window for
samples. A value elsewhere in that window does not establish the
memory state at the exact tick.

Exit 1 indicates partial coverage or a digest mismatch. Check
`scheduler_memory.scope_gaps` for missing data, a failed adapter or
a selected window without a sample. Exit 2 indicates invalid arguments
or an output collision. Omit the memory options to keep the v2 phase
format. Keep both the report and the receipt private.
[Matching rules](ARCHITECTURE.md#memory-observations-during-scheduler-waits) ·
[Validation](VALIDATION.md#system-memory-samples-during-scheduler-waits)

### Compare Ready and resume order

Use `$trace`, `$reader` and `$cpuAdapter` from the
[shared time example](#account-for-shared-off-cpu-time).
The disk adapter is optional here. Keep the output and receipt
private. This TaskbarLatency selection has a known gap in CPU
ownership and deliberately returns status `partial`.

```powershell
$tracePin = '8a59fa63479e49d68fc9bf878f1960313ce2ee179f30ee14655973a5bd7ec3d5'
$readerPin = (Get-FileHash -LiteralPath $reader -Algorithm SHA256).Hash
$cpuPin = (Get-FileHash -LiteralPath $cpuAdapter -Algorithm SHA256).Hash
$folder = [IO.Directory]::CreateDirectory((Join-Path ([IO.Path]::GetTempPath()) ([guid]::NewGuid().ToString('N')))).FullName
$reportPath = Join-Path $folder 'resume-order.json'
$selection = @('--etl', $trace, '--etl-sha256', $tracePin, '--exe', $reader, '--exe-sha256', $readerPin,
               '--left', '10784', '8828', '--right', '39424', '34248', '--phases',
               '--traceprocessor', $cpuAdapter, $cpuPin, '--resume-order')
$receipt = python -I -B tools/measure-scheduler-waits.py @selection --output $reportPath | ConvertFrom-Json
if ($LASTEXITCODE -ne 1 -or $receipt.status -ne 'partial') { throw 'Unexpected measurement status' }
$report = Get-Content -LiteralPath $reportPath -Raw | ConvertFrom-Json
$resume = $report.scheduler_resume
if (($resume.scope_gaps -join ',') -ne 'resume_owner_unresolved') { throw 'Check CPU coverage' }
$resume.totals.resume_pair_indices.contrary | ForEach-Object { $resume.pairs[$_] }
$resume.totals.remaining_context_ticks
$replay = python -I -B tools/measure-scheduler-waits.py @selection --check-report $receipt.report_sha256 | ConvertFrom-Json
if ($LASTEXITCODE -ne 1 -or $replay.matched -ne $true) { throw 'Private resume report changed' }
```

For pair 5, thread 34248 became Ready 59 ticks before thread
8828 and resumed 289 ticks later. Its remaining Ready interval
contains 287 ticks after the guard at each end. The CPU that
next ran thread 34248 had the idle thread scheduled throughout
those ticks. The trace leaves the thread's eligibility for
that CPU unknown. [Results and limits](VALIDATION.md#resume-order-after-simultaneous-waiting)
cover all ten pairs and the 704 ticks of unconfirmed ownership
in this selection.

`--resume-order` requires `--phases` and `--traceprocessor`,
enables `--interrupts` and selects report and receipt v15.
`--resume-batches` bounds additional queries of up to 128
Ready intervals each. The default is 32 batches and the allowed
range is 1 through 512. CPU chains already checked by
`--dispatch-activity` or `--wake-path` can cover some or all of
the work. Missing CPU data leaves order evidence available and
the corresponding context totals null. If no simultaneous
Waiting interval qualifies, pair counts are null.

Use the zero-based `phase_window` and `episode_indices` to check
the original rows. With `--at-qpc`, `remaining_pairs` lists all
matching pairs and `remaining_part` identifies a Ready interval
in `scheduler_resume.parts` if present. A point beyond the shared
windows still yields `point_outside_guarded_overlap` in the
phase report. [Timing rules](ARCHITECTURE.md#resume-order-after-simultaneous-waiting)
explain why the two reports can cover the same tick.

### Measure saved network activity

On current main, build the x64 reader in a Visual Studio developer
shell. Set `$trace` to the extracted
[PerfView two-container ETL](https://github.com/microsoft/perfview/blob/ea4e78e0e363a0838c963338619221f3e211ddb5/src/TraceEvent/TraceEvent.Tests/inputs/netcore.3.1.x64.twocontainers.etl.zip).
The digest below covers the ETL. Keep reports and receipts private.
This example counts send and receive events between two process
rundown observations in the saved trace.

```powershell
MSBuild.exe tools\TransferRecords\TransferRecords.vcxproj /p:Configuration=Release /p:Platform=x64 /nr:false
if ($LASTEXITCODE -ne 0) { throw 'Transfer reader build failed' }
$transfer = (Resolve-Path -LiteralPath '.build\transfer-records\bin\TransferRecords.exe').Path
$transferPin = (Get-FileHash -LiteralPath $transfer -Algorithm SHA256).Hash
$tracePin = 'ba4c4df533ae100de8b26a5a02bd24500a4e9c97366bc9eb49fa835c7334cca1'
$folder = [IO.Directory]::CreateDirectory((Join-Path ([IO.Path]::GetTempPath()) ([guid]::NewGuid().ToString('N')))).FullName
$reportPath = Join-Path $folder 'transfers.json'
$selection = @('--etl', $trace, '--etl-sha256', $tracePin, '--reader', $transfer, '--reader-sha256', $transferPin,
               '--between-qpc', '912059672936', '912193329489')
$receipt = python -I -B tools/measure-network-activity.py @selection --output $reportPath | ConvertFrom-Json
if ($LASTEXITCODE -ne 0) { throw 'Transfer observation failed or incomplete' }
$activity = (Get-Content -LiteralPath $reportPath -Raw | ConvertFrom-Json).network_activity
$activity.totals.by_transfer
$activity.transfer_groups | Select-Object process_records, transfer_events, recorded_bytes
$replay = python -I -B tools/measure-network-activity.py @selection --check-report $receipt.report_sha256 | ConvertFrom-Json
if ($LASTEXITCODE -ne 0 -or $replay.matched -ne $true) { throw 'Private transfer report changed' }
```

`--between-qpc` includes the start and excludes the stop. It
filters the counts across all processes. Both endpoints must fit
the observed range of marks, allowing a stop one tick past the
last mark. The example returns 1,551 transfers in three process
generations. Omitting the interval includes four more transfers
without a confirmed generation, giving a partial result. The
original page evidence covers the entire trace in both cases.
Each zero-based `activity_mark` indexes the concatenated page
arrays. Original record ordinals start at one.

For an existing [shared time selection](#account-for-shared-off-cpu-time),
append `--network-io $transfer $transferPin` to the scheduler
command. This requires `--phases` and includes
`--process-generations`. In v14, `transfer_events` counts the
recorded transfers in the trace. `window_transfer_events` counts
the subset placed in shared windows for the selected processes.
The optional `--at-qpc` point lists transfers at the exact tick.
Use the process indexes on each link to see whether one or both
actors belong to the recorded process.

`--max-pages` in the standalone reader and `--network-pages`
in the scheduler allow 1 to 32 pages of 1,024 marks, default 8.
Each reader traversal is limited to 512 MiB and two million
records. Missing transfer rows, unsupported layouts, unqualified
clocks or buffers and a short page budget leave totals null.
An absent schedule can leave process totals with null window
totals. Exit 0 means evaluated, exit 1 means partial or a digest
mismatch, and exit 2 covers invalid arguments or inconsistent
evidence. A partial report can replay exactly with exit 1.

### Account for shared off-CPU time

Use the same pinned ETL, reader, disk adapter and CPU adapter as
[the issuer example](#follow-the-issuer-from-readythread-to-dispatch).
Keep both the report and its receipt private.

```powershell
$tracePin = '8a59fa63479e49d68fc9bf878f1960313ce2ee179f30ee14655973a5bd7ec3d5'
$readerPin = (Get-FileHash -LiteralPath $reader -Algorithm SHA256).Hash
$diskPin = (Get-FileHash -LiteralPath $diskAdapter -Algorithm SHA256).Hash
$cpuPin = (Get-FileHash -LiteralPath $cpuAdapter -Algorithm SHA256).Hash
$folder = [IO.Directory]::CreateDirectory((Join-Path ([IO.Path]::GetTempPath()) ([guid]::NewGuid().ToString('N')))).FullName
$reportPath = Join-Path $folder 'delay-breakdown.json'
$selection = @('--etl', $trace, '--etl-sha256', $tracePin, '--exe', $reader, '--exe-sha256', $readerPin,
               '--left', '88', '8932', '--right', '88', '33228', '--phases',
               '--disk-requests', $diskAdapter, $diskPin, '--traceprocessor', $cpuAdapter, $cpuPin,
               '--delay-breakdown', '--at-qpc', '6024508055852')
$receipt = python -I -B tools/measure-scheduler-waits.py @selection --output $reportPath | ConvertFrom-Json
if ($LASTEXITCODE -ne 0) { throw 'Delay measurement failed or incomplete' }
$report = Get-Content -LiteralPath $reportPath -Raw | ConvertFrom-Json
$delay = $report.scheduler_delay
$part = $delay.parts[$delay.point.delay_part]
$part | Select-Object qpc, delay_observations, disk_fragment, fault_fragment
$delay.totals.joint_observations | Where-Object { ($_.delay_observations -join ',') -eq 'one_match,one_match' }
$delay.totals.guarded_wall_ticks
$replay = python -I -B tools/measure-scheduler-waits.py @selection --check-report $receipt.report_sha256 | ConvertFrom-Json
if ($LASTEXITCODE -ne 0 -or $replay.matched -ne $true) { throw 'Private delay report changed' }
```

The selected tick starts the first of 1,189 parts. Both issuers
were Waiting and each had one disk read matching its own hard
fault fields. That combination covers 2,756 ticks across all the
windows. The first part ends when the interrupt context changes.
Follow its zero-based `fault_file_spans` into
`scheduler_files.fault_comparison.spans` to check how the
enclosing file operations compare.

`--delay-breakdown` requires `--phases`, `--traceprocessor`
and `--disk-requests`. It enables `--fault-io`, `--interrupts`
and `--dispatch-activity` with their existing limits. Add
`--memory` for sample links. A null `delay_part` on a memory
link means the sample crossed a part boundary. A separate
`--wake-path` can extend outside these shared windows.

While Waiting, `one_match`, `several_matches`, `different`,
`incomplete` and `no_read` describe the disk read comparison
when both streams overlap on that actor. The other buckets show
which stream had an observation. While Ready, the labels describe
an ISR, a DPC or the underlying scheduled context by process
generation, including idle and unresolved cases. `transition`
keeps the ReadyThread timing guard separate. Each hypothesis
lists supporting, contrary and unresolved part indexes.

The v13 receipt gives the part count. Exit 0 means the requested
observations were evaluated. Exit 1 covers partial results and a
failed digest comparison. An unknown process owner can leave
measured parts with a partial status. Missing required tables,
no qualified Ready schedule or more than 65,536 parts leave
the breakdown and receipt count null. Check for a null point
before indexing on other selections. Invalid options or conflicting
source counts return 2.

### Follow the issuer from ReadyThread to dispatch

Use the reader, trace and disk package from
[the disk completion comparison](#compare-disk-completion-with-readythread-and-dispatch)
and the CPU package from [CPU activity](#measure-cpu-activity-during-ready-time).
The CPU adapter must support interrupt rows and dispatch slices.
Keep the report and receipt private.

```powershell
$tracePin = '8a59fa63479e49d68fc9bf878f1960313ce2ee179f30ee14655973a5bd7ec3d5'
$readerPin = (Get-FileHash -LiteralPath $reader -Algorithm SHA256).Hash
$diskPin = (Get-FileHash -LiteralPath $diskAdapter -Algorithm SHA256).Hash
$cpuPin = (Get-FileHash -LiteralPath $cpuAdapter -Algorithm SHA256).Hash
$folder = [IO.Directory]::CreateDirectory((Join-Path ([IO.Path]::GetTempPath()) ([guid]::NewGuid().ToString('N')))).FullName
$reportPath = Join-Path $folder 'wake-path.json'
$selection = @('--etl', $trace, '--etl-sha256', $tracePin, '--exe', $reader, '--exe-sha256', $readerPin,
               '--left', '88', '8932', '--right', '88', '33228', '--phases',
               '--disk-requests', $diskAdapter, $diskPin, '--traceprocessor', $cpuAdapter, $cpuPin,
               '--wake-path', '--at-qpc', '6024508056268')
$receipt = python -I -B tools/measure-scheduler-waits.py @selection --output $reportPath | ConvertFrom-Json
if ($LASTEXITCODE -ne 0) { throw 'Wake path failed or incomplete' }
$report = Get-Content -LiteralPath $reportPath -Raw | ConvertFrom-Json
$path = $report.scheduler_wake_path
$part = $path.parts[$path.point.ready_path_parts[0]]
$episode = $path.paths[$part.wake_path]
$episode | Select-Object ready_record, ready_cpu, dispatch_cpu, ready_dpc_record, ready_dpc_stop_qpc
$episode.dispatch_ticks
$part | Select-Object qpc, schedule_section, dispatch_batch, dispatch_pair, dispatch_observation
$replay = python -I -B tools/measure-scheduler-waits.py @selection --check-report $receipt.report_sha256 | ConvertFrom-Json
if ($LASTEXITCODE -ne 0 -or $replay.matched -ne $true) { throw 'Private wake path changed' }
```

The first issuer became Ready on CPU 1 and resumed on CPU 0.
Interrupt record 692 covers both disk completion and ReadyThread.
Its remaining 116 ticks on CPU 1 overlap the 133 ticks of Ready
time. CPU 0 had another thread scheduled for 32 ticks, then the
idle thread for 101. The example selects the first tick of that
idle interval. Adding the 116 ticks to the 133 would count the
same time twice.

`--wake-path` includes `--io-wake` and `--interrupts`. Supply
`--phases`, `--traceprocessor` and `--disk-requests`. With
`--dispatch-activity`, a part can reference an existing batch.
Follow `schedule_section` to the corresponding query list.
`requested_episodes` counts the extra ranges. Array indexes start
at zero. The v12 receipt counts issuer paths and their parts.

`--wake-limit` selects up to 64 episodes, with 32 by default.
A shortfall leaves the measured prefix and marks the report partial.
Each supplemental batch admits up to 768 switch pairs. Missing
CPU or interrupt tables or more than 65,536 parts leave path totals
unavailable. Check for null results and empty `ready_path_parts`
before indexing. A tick outside the guarded shared windows can still
fall inside an issuer's full Ready interval. The original phase gap
remains visible. Exit 1 covers partial results and replay mismatches.
Invalid options and inconsistent native and SDK switch totals return 2.

### Compare disk completion with ReadyThread and dispatch

Use the pinned reader, saved TaskbarLatency trace and disk package
from [the file comparison](#check-file-operations-and-hard-faults-in-shared-windows).
The reader must support `--ready-stack`. Keep both the full report
and its receipt private.

```powershell
$tracePin = '8a59fa63479e49d68fc9bf878f1960313ce2ee179f30ee14655973a5bd7ec3d5'
$readerPin = (Get-FileHash -LiteralPath $reader -Algorithm SHA256).Hash
$diskPin = (Get-FileHash -LiteralPath $diskAdapter -Algorithm SHA256).Hash
$folder = [IO.Directory]::CreateDirectory((Join-Path ([IO.Path]::GetTempPath()) ([guid]::NewGuid().ToString('N')))).FullName
$reportPath = Join-Path $folder 'io-wake.json'
$selection = @('--etl', $trace, '--etl-sha256', $tracePin, '--exe', $reader, '--exe-sha256', $readerPin,
               '--left', '88', '8932', '--right', '88', '33228', '--phases',
               '--disk-requests', $diskAdapter, $diskPin, '--fault-io', '--io-wake', '--at-qpc', '6024508055852')
$receipt = python -I -B tools/measure-scheduler-waits.py @selection --output $reportPath | ConvertFrom-Json
if ($LASTEXITCODE -ne 0) { throw 'Wake comparison failed or incomplete' }
$report = Get-Content -LiteralPath $reportPath -Raw | ConvertFrom-Json
$wake = $report.scheduler_io_wake
$pair = $wake.candidates[$wake.point.wake_candidates[0]]
$episode = $wake.episodes[$pair.wake_episode]
$episode | Select-Object ready_record, wait_to_completion_ticks, completion_to_ready_ticks, ready_to_dispatch_ticks
$query = $wake.wake_queries[$episode.wake_query]
$query.page.relationship
$query.page.ready_stack | Select-Object stack_relation, same_tick_trigger_records, matching_stack_records
$pair.file_endings
$replay = python -I -B tools/measure-scheduler-waits.py @selection --check-report $receipt.report_sha256 | ConvertFrom-Json
if ($LASTEXITCODE -ne 0 -or $replay.matched -ne $true) { throw 'Private wake report changed' }
```

At this tick two requests overlap. For disk row 17 the issuer
spent 892 ticks waiting up to completion and another 25 ticks
waiting before ReadyThread record 123,953. It resumed 133 ticks
later. The file operation ended 95 ticks after dispatch. Only 359
of the first 892 ticks are in the selected shared window. The
DPC context leaves the waking thread and wait dependency unknown.

`--io-wake` requires `--phases` and `--disk-requests` and includes
`--file-operations`. Add `--fault-io` for hard fault comparisons
or `--file-lifetimes` for observed opens. The v11 report and
receipt preserve the other requested comparisons. All references
into arrays are zero-based. `--wake-limit` accepts 1 through 64
original stack queries and defaults to 32. A budget shortfall leaves
unqueried episodes with a null `wake_query`. Missing or ambiguous
stacks leave a null `stack_record`. Check these fields before indexing
a partial result. More than 4,096 request and episode pairs or
65,536 pair and context references leave wake totals unavailable.
Exit 1 covers partial results and replay mismatches. Invalid options
or inconsistent evidence return 2.

### Compare file lifetimes in shared waits

Use the pinned TaskbarLatency input, reader and disk adapter from
[the file comparison](#check-file-operations-and-hard-faults-in-shared-windows).
The reader must support `--etl-file-lifetime`. The disk package must
include `FileOperationRecords.exe` with name history support. The
private report can contain original file names and open paths.

```powershell
$tracePin = '8a59fa63479e49d68fc9bf878f1960313ce2ee179f30ee14655973a5bd7ec3d5'
$readerPin = (Get-FileHash -LiteralPath $reader -Algorithm SHA256).Hash
$diskPin = (Get-FileHash -LiteralPath $diskAdapter -Algorithm SHA256).Hash
$folder = [IO.Directory]::CreateDirectory((Join-Path ([IO.Path]::GetTempPath()) ([guid]::NewGuid().ToString('N')))).FullName
$reportPath = Join-Path $folder 'file-lifetimes.json'
$selection = @('--etl', $trace, '--etl-sha256', $tracePin, '--exe', $reader, '--exe-sha256', $readerPin,
               '--left', '88', '8932', '--right', '88', '33228', '--phases',
               '--disk-requests', $diskAdapter, $diskPin, '--fault-io', '--file-lifetimes', '--at-qpc', '6024508055852')
$receipt = python -I -B tools/measure-scheduler-waits.py @selection --output $reportPath | ConvertFrom-Json
if ($LASTEXITCODE -ne 1 -or $receipt.status -ne 'partial') { throw 'Expected missing open and close records' }
$report = Get-Content -LiteralPath $reportPath -Raw | ConvertFrom-Json
$life = $report.scheduler_file_lifetimes
$life.totals.shared_request_ticks
$binding = $life.context_bindings[$life.point.lifetime_bindings[0]]
$binding.sightings | Select-Object name_record, kind, position
$query = $life.lifetime_queries[$binding.lifetime_index]
$query.page | Select-Object lifetime_status, requested_file_start, matching_boundaries
$life.fault_key_links | Select-Object fault_read_pair, fault_file_key_value, fault_file_object_value
$replay = python -I -B tools/measure-scheduler-waits.py @selection --check-report $receipt.report_sha256 | ConvertFrom-Json
if ($LASTEXITCODE -ne 1 -or $replay.matched -ne $true) { throw 'Private lifetime report changed' }
```

For these two threads the three reads have confirmed operation
ends. The only name for the shared file key appears in rundown
record 936,133 after the reads. The file object has no recorded
create or close. The 2,756 ticks with disk requests on both sides
remain unresolved.

`--file-lifetimes` includes `--file-operations` and requires
`--phases` and `--disk-requests`. Add `--fault-io` to compare the
hard fault with both file fields. The private v10 report uses
zero-based indexes in `lifetime_bindings`, `context_bindings` and
`lifetime_queries`. An entry in `observed_opens` identifies one
recorded open interval. Its file path at I/O remains unknown.

`--lifetime-limit N` allows 1 to 64 enclosing contexts across the
two issuers, default 32. This bounds the joint selection to 128
operands and the number of separate lifetime queries to 64. Above
the limit the lifetime totals are null. A zero count records how many opens the
reader could confirm. A null count means the measurement did not finish. Check
`scope_gaps` for missing boundaries, name records or file context.
Exit 1 marks a partial report or replay mismatch. An exact replay
of partial evidence still exits 1. Invalid options, contradictory
records and output collisions exit 2.

[Evidence rules](ARCHITECTURE.md#file-lifetimes-in-shared-waits)
· [Validation](VALIDATION.md#file-lifetimes-in-shared-waits)

### Check file operations and hard faults in shared windows

Use `$reader`, `$trace` and the trusted `$diskAdapter` from the
[shared disk example](#compare-disk-requests-with-shared-wait-windows).
The disk package must include `FileOperationRecords.exe`. Select
`--file-operations` for enclosing operations alone. The example
uses `--fault-io`, which includes both `--file-operations` and
`--hard-faults`. Both options require `--phases` and `--disk-requests`.

```powershell
$tracePin = '8a59fa63479e49d68fc9bf878f1960313ce2ee179f30ee14655973a5bd7ec3d5'
$readerPin = (Get-FileHash -LiteralPath $reader -Algorithm SHA256).Hash
$diskPin = (Get-FileHash -LiteralPath $diskAdapter -Algorithm SHA256).Hash
$folder = [IO.Directory]::CreateDirectory((Join-Path ([IO.Path]::GetTempPath()) ([guid]::NewGuid().ToString('N')))).FullName
$reportPath = Join-Path $folder 'file-reads.json'
$selection = @('--etl', $trace, '--etl-sha256', $tracePin, '--exe', $reader, '--exe-sha256', $readerPin,
               '--left', '88', '8932', '--right', '88', '33228', '--phases',
               '--disk-requests', $diskAdapter, $diskPin, '--fault-io', '--at-qpc', '6024508055852')
$receipt = python -I -B tools/measure-scheduler-waits.py @selection --output $reportPath | ConvertFrom-Json
if ($LASTEXITCODE -ne 0) { throw 'Check the private report and the disk adapter version' }
$report = Get-Content -LiteralPath $reportPath -Raw | ConvertFrom-Json
$ops = $report.scheduler_files
$match = $ops.fault_comparison
$span = $match.spans[$ops.point.fault_file_spans[0]]
$pair = $match.pairs[$span.read_pairs[0]]
$pair.disk_fields | Select-Object fault_record, disk_table_row, fault_disk_object_value, disk_read_fields_match
$fileRead = $pair.file_reads[0]
$fileRead | Select-Object file_table_row, file_byte_range, fault_file_object_value, file_read_fields_match
$ops.contexts[$fileRead.file_context]
python -I -B tools/measure-scheduler-waits.py @selection --check-report $receipt.report_sha256
```

At this tick both actors have a read in flight. For the left actor,
fault record 123,971 agrees with disk row 17 on timing, object value
and transfer size. File read row 6 covers the same 4,096 bytes at
offset 162,816, but the recorded object value differs from the fault.

The private v9 report uses zero-based indexes for its internal
references. The SDK rows and original record ordinals start at one.
Follow the point's `fault_file_spans` to `read_pairs`. Each pair
retains separate file and disk comparisons. `one_match` and
`several_matches` count positive candidates. `different` means
every candidate failed at least one comparison. `incomplete` marks
unresolved evidence and `no_read` covers overlap without a disk read.

`--file-pages N` allows 1 to 64 native operation queries across
both actors, default 32. Exhaustion leaves the affected result null.
If only the combined fault comparison is unavailable, the file
coverage remains available. Exit 1 indicates partial coverage or
a replay mismatch. Invalid inputs, conflicting records and output
collisions return 2. Keep the receipt and report private.
[Evidence rules](ARCHITECTURE.md#file-operations-and-faults-in-shared-scheduler-windows)
· [Validation](VALIDATION.md#file-operations-and-faults-in-shared-scheduler-windows)

### Compare disk requests with shared wait windows

Use the original TaskbarLatency ETL and reader from the
[phase example](#separate-simultaneous-waiting-and-ready-phases).
Build and select `$diskAdapter` as in the
[disk activity example](#measure-disk-requests-during-a-thread-activity).
The following tick is the recorded completion of a left-side read.

```powershell
$tracePin = '8a59fa63479e49d68fc9bf878f1960313ce2ee179f30ee14655973a5bd7ec3d5'
$readerPin = (Get-FileHash -LiteralPath $reader -Algorithm SHA256).Hash
$diskPin = (Get-FileHash -LiteralPath $diskAdapter -Algorithm SHA256).Hash
$folder = [IO.Directory]::CreateDirectory((Join-Path ([IO.Path]::GetTempPath()) ([guid]::NewGuid().ToString('N')))).FullName
$reportPath = Join-Path $folder 'requests.json'
$selection = @('--etl', $trace, '--etl-sha256', $tracePin, '--exe', $reader, '--exe-sha256', $readerPin,
               '--left', '88', '8932', '--right', '88', '33228', '--phases',
               '--disk-requests', $diskAdapter, $diskPin, '--hard-faults', '--at-qpc', '6024508056211')
$receipt = python -I -B tools/measure-scheduler-waits.py @selection --output $reportPath | ConvertFrom-Json
if ($LASTEXITCODE -ne 0) { throw 'Check the private report and the disk adapter version' }
$report = Get-Content -LiteralPath $reportPath -Raw | ConvertFrom-Json
$io = $report.scheduler_disk
$io.totals.by_side_ticks
$piece = $io.fragments[$io.point.disk_fragment]
$request = $io.requests[$piece.disk_indices[0]]
$request | Select-Object table_row, operation, init_record, complete_record
$io.totals.actors | Select-Object actor, disk_union_ticks, concurrent_fault_ticks
python -I -B tools/measure-scheduler-waits.py @selection --check-report $receipt.report_sha256
```

Only the right thread's read remains at this tick. Its SDK row is
18 and its original event ordinals are 123,911 and 124,059.
The two threads had reads in flight during 2,915 shared ticks,
including 2,756 ticks with reads on both sides. Each issuer's disk
overlap also falls within its hard-fault intervals.

`--disk-requests ZIP SHA256` requires `--phases` and includes
[`--process-generations`](#check-process-generations-in-scheduler-windows).
`--disk-limit N` caps SDK queries across both actors at 1 to 32,
default 8. Add `--hard-faults` to compare the same issuer's recorded
faults. Without it, fault overlaps and concurrent ticks are null.

The private v8 report keeps all confirmed requests in each query
range. Only `fragments` count toward shared time. Fragment indexes
are zero-based. The optional point's `disk_fragment` is null outside
these fragments. A partial measurement or replay mismatch returns
1. Invalid arguments, conflicting source identities and existing
output files return 2. Keep the report and receipt private.
[Evidence rules](ARCHITECTURE.md#disk-requests-across-shared-scheduler-windows)
· [Validation](VALIDATION.md#disk-requests-across-shared-scheduler-windows)

### Compare concurrent requests on the same disk

Use the [disk request example](#compare-disk-requests-with-shared-wait-windows)
to set `$reader`, `$readerPin`, `$trace`, `$tracePin`, `$diskAdapter`,
`$diskPin` and a new private `$folder`. Build the current disk adapter.
The following point is the completion tick of a write outside the
selection in the TaskbarLatency recording.

```powershell
$peerPath = Join-Path $folder 'disk-peers.json'
$query = @('--etl', $trace, '--etl-sha256', $tracePin, '--exe', $reader, '--exe-sha256', $readerPin,
           '--left', '4556', '7988', '--right', '10784', '8828', '--phases',
           '--disk-requests', $diskAdapter, $diskPin, '--disk-peers', '--at-qpc', '6024545157410')
$receipt = python -I -B tools/measure-scheduler-waits.py @query --output $peerPath | ConvertFrom-Json
if ($LASTEXITCODE -ne 0) { throw 'Check the private report and disk adapter' }
$report = Get-Content -LiteralPath $peerPath -Raw | ConvertFrom-Json
$peers = $report.scheduler_disk_peers
$peers.totals.peer_class_ticks | Format-List
$peers.peer_parts[$peers.point.peer_part].same_disk_groups | Format-List
$peers.peer_requests | Where-Object table_row -eq 63 | Format-List operation, init_record, complete_record
python -I -B tools/measure-scheduler-waits.py @query --check-report $receipt.report_sha256
```

The outside request in SDK row 63 stops at this point. Only the selected
read remains on disk 0. Two distinct outside requests overlapped that
read for 26,511 of 27,074 guarded ticks. Open `scheduler_disk.native_pages`
at the recorded ordinals to check the endpoints.

`--disk-peers` requires `--phases` and `--disk-requests ZIP SHA256`.
It adds one query across all issuers, separate from the per-generation
`--disk-limit`. The v17 report links `peer_parts` to the original disk
fragments. Within each disk group, `selected_disk_indices` index
`scheduler_disk.requests` from zero. Look up `outside_table_rows`
by the one-based `table_row` in `peer_requests`. The receipt counts
parts and distinct outside requests with observed overlap.

An older adapter can still answer the earlier disk query. If it rejects
the extra query, exit 1 preserves the original section and leaves the
new totals null. Exit 1 also covers partial evidence and replay
mismatches. Invalid inputs, conflicting record identities and existing
output paths return 2. Keep both files and receipts private.
[Accounting rules](ARCHITECTURE.md#concurrent-requests-on-the-same-disk)
· [Measurements](VALIDATION.md#concurrent-requests-on-the-same-disk)

### Compare disk service estimates and queue counts

Use `$reader`, `$trace`, both pins, the freshly built `$diskAdapter`,
`$diskPin` and an empty private `$folder` from the
[shared disk example](#compare-disk-requests-with-shared-wait-windows).
This TaskbarLatency example selects a read that overlapped two writes.
TraceProcessor marked its durations as partial, so both commands return
1. Check the replay flag separately.

```powershell
$servicePath = Join-Path $folder 'service.json'
$selection = @('--etl', $trace, '--etl-sha256', $tracePin, '--exe', $reader, '--exe-sha256', $readerPin,
               '--left', '4556', '7988', '--right', '10784', '8828', '--phases',
               '--disk-requests', $diskAdapter, $diskPin, '--disk-service', '--at-qpc', '6024545157410')
$receipt = python -I -B tools/measure-scheduler-waits.py @selection --output $servicePath | ConvertFrom-Json
if ($LASTEXITCODE -ne 1 -or $receipt.partial_service_requests -ne 1) { throw 'Check the saved inputs' }
$report = Get-Content -LiteralPath $servicePath -Raw | ConvertFrom-Json
$service = $report.scheduler_disk_service
$detail = $service.service_details | Where-Object table_row -eq 64
$detail | Format-List init_record, complete_record, previous_completion_row, completion_gap_ticks, service_minus_io_ns
$detail.reconstructed_queue | Format-List
$row = $service.service_query.page.service_rows[$detail.table_row - 1]
$row.disk_service_duration | Format-List
$replay = python -I -B tools/measure-scheduler-waits.py @selection --check-report $receipt.report_sha256 | ConvertFrom-Json
if ($LASTEXITCODE -ne 1 -or $replay.matched -ne $true) { throw 'Replay differs' }
```

`--disk-service` requires `--phases` and `--disk-requests ZIP SHA256`.
It includes [same-disk overlap](#compare-concurrent-requests-on-the-same-disk)
and one additional query for the complete request histories. In the
private v18 report, `selected_service_rows` lists one-based SDK row
numbers for requests in the guarded disk union. Locate each result in
`service_details` by `table_row`. Use `history_totals` for the entire
recording and `totals` for contributing requests only.

Row 64 began with one write outstanding. That write finished before the
read. A later write remained outstanding at read completion. The SDK
reported 2,001,000 ns of partial service data. The signed difference
from its I/O duration is −721,300 ns. Neither value establishes queue
delay. Exit 1 retains incomplete comparisons, missing reader support
or replay mismatches. Exit 2 covers invalid inputs, conflicting record
identities and occupied outputs. Keep the report and receipts private.
[Interpretation](ARCHITECTURE.md#disk-service-and-queue-comparison)
· [Results](VALIDATION.md#disk-service-and-queue-comparison)

### Check process generations in scheduler windows

Add `--process-generations` to `--phases` for a v7 report. The selected
threads alone need no SDK adapter. To include other threads scheduled
during Ready, also use [dispatch activity](#measure-cpu-activity-during-ready-time).
Set `$reader`, `$trace` and `$cpuAdapter` as in the
[phase example](#separate-simultaneous-waiting-and-ready-phases).

```powershell
$tracePin = '8a59fa63479e49d68fc9bf878f1960313ce2ee179f30ee14655973a5bd7ec3d5'
$readerPin = (Get-FileHash -LiteralPath $reader -Algorithm SHA256).Hash
$cpuPin = (Get-FileHash -LiteralPath $cpuAdapter -Algorithm SHA256).Hash
$folder = [IO.Directory]::CreateDirectory((Join-Path ([IO.Path]::GetTempPath()) ([guid]::NewGuid().ToString('N')))).FullName
$reportPath = Join-Path $folder 'generations.json'
$selection = @('--etl', $trace, '--etl-sha256', $tracePin, '--exe', $reader, '--exe-sha256', $readerPin,
               '--left', '88', '8932', '--right', '88', '33228', '--phases',
               '--traceprocessor', $cpuAdapter, $cpuPin, '--dispatch-activity',
               '--process-generations', '--at-qpc', '6024526461123')
$receipt = python -I -B tools/measure-scheduler-waits.py @selection --output $reportPath | ConvertFrom-Json
if ($LASTEXITCODE -ne 0) { throw 'Check the private report and the CPU adapter version' }
$report = Get-Content -LiteralPath $reportPath -Raw | ConvertFrom-Json
$processes = $report.scheduler_processes
$processes.totals.ready_by_process_ticks[1]
$link = $processes.point.scheduled_processes[1]
$binding = $processes.bindings[$link.owner_binding]
$processes.generations[$binding.process_generation]
python -I -B tools/measure-scheduler-waits.py @selection --check-report $receipt.report_sha256
```

At the selected tick, the scheduled thread and the right actor
both belong to the observed process bracket at original records
3,382 and 852,762. Both records are rundown observations. The
65 ticks in this interval account for all of the right actor's
`same_generation` Ready time. The report uses zero-based indexes.
Original ETL ordinals start at one.

`--process-limit N` requires `--process-generations` and
`--dispatch-activity`. It allows 1 to 256 extra PID/TID queries,
with a default of 64.
The tool visits distinct pairs in PID then TID order. Missing
evidence leaves affected time unresolved. Without a dispatch
comparison, `ready_by_process_ticks` is null. A partial result or
a digest mismatch returns 1. Invalid input, a conflicting source
or an existing output path returns 2. Keep reports and receipts
private. [Evidence rules](ARCHITECTURE.md#process-generations-in-scheduler-windows)
· [Recorded results](VALIDATION.md#process-generations-in-scheduler-windows)

### Measure CPU activity during Ready time

Use the original TaskbarLatency ETL and the trusted reader and CPU
adapter paths from the [phase example](#separate-simultaneous-waiting-and-ready-phases).
Build the CPU adapter from current sources for the dispatch query.
This example follows two threads in the same recorded PID and
looks up a tick during the right thread's Ready interval.

```powershell
$tracePin = '8a59fa63479e49d68fc9bf878f1960313ce2ee179f30ee14655973a5bd7ec3d5'
$readerPin = (Get-FileHash -LiteralPath $reader -Algorithm SHA256).Hash
$cpuPin = (Get-FileHash -LiteralPath $cpuAdapter -Algorithm SHA256).Hash
$folder = [IO.Directory]::CreateDirectory((Join-Path ([IO.Path]::GetTempPath()) ([guid]::NewGuid().ToString('N')))).FullName
$reportPath = Join-Path $folder 'dispatch.json'
$selection = @('--etl', $trace, '--etl-sha256', $tracePin, '--exe', $reader, '--exe-sha256', $readerPin,
               '--left', '88', '8932', '--right', '88', '33228', '--phases',
               '--traceprocessor', $cpuAdapter, $cpuPin, '--dispatch-activity', '--at-qpc', '6024526461123')
$receipt = python -I -B tools/measure-scheduler-waits.py @selection --output $reportPath | ConvertFrom-Json
if ($LASTEXITCODE -ne 0) { throw 'Check the private report and the CPU adapter version' }
$report = Get-Content -LiteralPath $reportPath -Raw | ConvertFrom-Json
$dispatch = $report.scheduler_dispatch
$dispatch.totals.actors[1].by_context_ticks
$part = $dispatch.parts[$dispatch.point.dispatch_parts[1]]
$query = $dispatch.queries[$part.dispatch_batch]
$query.projection.pairs[$part.dispatch_pair]
$query.correspondence.links[$part.dispatch_pair]
python -I -B tools/measure-scheduler-waits.py @selection --check-report $receipt.report_sha256
```

Within the shared windows, at least one thread was Ready for 7,410
ticks. The right thread was Ready for 7,172 ticks. Its subsequent
dispatch processor had the idle thread scheduled for 3,700 ticks,
a thread with another PID for 3,407 and one with PID 88 for 65.
The selected point starts that last interval in phase window 100.

`--dispatch-activity` requires `--phases` and `--traceprocessor`.
Use `--dispatch-batches N` to limit queries of up to 128 Ready
episodes each. The default is 32 batches and the range is 1 to 512.
Add [`--interrupts`](#measure-interrupts-during-scheduler-waits) to
separate recorded DPC and ISR ticks in each scheduled context.
Without this option the interrupt breakdown is null.

The v6 report uses zero-based indexes for actors, phase windows,
parts, batches and switch pairs. SDK rows and filtered event ordinals
are one-based. A missing lifetime can leave unresolved ticks and a
partial report. If the schedule itself cannot be verified, totals are
null. Exit 1 covers partial reports and replay mismatches. Exit 2
covers invalid inputs and output conflicts. Keep both files private.
[Evidence rules](ARCHITECTURE.md#scheduled-contexts-during-ready-time) ·
[Recorded results](VALIDATION.md#scheduled-contexts-during-ready-time)

### Measure interrupts during scheduler waits

Use the original TaskbarLatency ETL and the reader and CPU adapter
paths from the [phase example](#separate-simultaneous-waiting-and-ready-phases).
Rebuild the CPU adapter from the current sources for the interrupt
query. This example checks the processor recorded at each thread's
next dispatch and looks up a tick from the left thread's Ready time.

```powershell
$tracePin = '8a59fa63479e49d68fc9bf878f1960313ce2ee179f30ee14655973a5bd7ec3d5'
$readerPin = (Get-FileHash -LiteralPath $reader -Algorithm SHA256).Hash
$cpuPin = (Get-FileHash -LiteralPath $cpuAdapter -Algorithm SHA256).Hash
$folder = [IO.Directory]::CreateDirectory((Join-Path ([IO.Path]::GetTempPath()) ([guid]::NewGuid().ToString('N')))).FullName
$reportPath = Join-Path $folder 'interrupts.json'
$selection = @('--etl', $trace, '--etl-sha256', $tracePin, '--exe', $reader, '--exe-sha256', $readerPin,
               '--left', '10784', '8828', '--right', '39424', '34248', '--phases',
               '--traceprocessor', $cpuAdapter, $cpuPin, '--interrupts', '--at-qpc', '6024515309953')
$receipt = python -I -B tools/measure-scheduler-waits.py @selection --output $reportPath | ConvertFrom-Json
if ($LASTEXITCODE -ne 0) { throw 'Check the private report and the CPU adapter version' }
$report = Get-Content -LiteralPath $reportPath -Raw | ConvertFrom-Json
$irq = $report.scheduler_interrupts
$irq.totals.actors[0].by_state_ticks.ready
$irq.spans[$irq.point.interrupt_span]
python -I -B tools/measure-scheduler-waits.py @selection --check-report $receipt.report_sha256
```

On this trace the left thread was Ready for 3,422 ticks within the
shared windows. On CPU 6 at the selected tick, the SDK recorded a
DPC in fragment 1 of activity row 5,630, corresponding to interrupt
record 1,657. Across all the left thread's subsequent dispatch CPUs,
1,152 Ready ticks overlapped recorded DPCs and 2,270 fell outside
the observed fragments. This cannot establish the cause of delay.

`--interrupts` requires both `--phases` and `--traceprocessor`.
`--interrupt-pages N` bounds the number of complete adapter queries
from 1 to 32, with a default of 8. Each query returns one page of
up to 2,048 records from each list. An older CPU adapter or a page
cutoff leaves interrupt totals null. An evaluated zero measures
no overlap in these windows. Check each section's status when
combining the query with `--hard-faults` or `--memory`.

The v5 report uses zero-based span, actor and phase indexes.
Activity rows, exclusive fragments and filtered PerfInfo records
are one-based. For activity row N, `activity_to_record[N-1]`
gives the original interrupt record number. Keep the report and
receipt private. Exit 1 covers partial results and digest mismatches.
Exit 2 covers invalid inputs and output collisions.
[Matching rules](ARCHITECTURE.md#interrupts-during-paired-scheduler-waits) ·
[Validation](VALIDATION.md#interrupts-during-scheduler-waits)

### Measure hard faults during scheduler waits

Use the original TaskbarLatency ETL, the current reader and the two
trusted adapter paths from the [memory example](#check-system-memory-during-scheduler-waits).
Rebuild the pool adapter with the current sources to include its
hard-fault query. The following PowerShell command checks two threads
from one process in the trace.

```powershell
$tracePin = '8a59fa63479e49d68fc9bf878f1960313ce2ee179f30ee14655973a5bd7ec3d5'
$readerPin = (Get-FileHash -LiteralPath $reader -Algorithm SHA256).Hash
$cpuPin = (Get-FileHash -LiteralPath $cpuAdapter -Algorithm SHA256).Hash
$memoryPin = (Get-FileHash -LiteralPath $memoryAdapter -Algorithm SHA256).Hash
$folder = [IO.Directory]::CreateDirectory((Join-Path ([IO.Path]::GetTempPath()) ([guid]::NewGuid().ToString('N')))).FullName
$reportPath = Join-Path $folder 'faults.json'
$selection = @('--etl', $trace, '--etl-sha256', $tracePin, '--exe', $reader, '--exe-sha256', $readerPin,
               '--left', '88', '8932', '--right', '88', '33228', '--phases', '--hard-faults',
               '--traceprocessor', $cpuAdapter, $cpuPin, '--memory', $memoryAdapter, $memoryPin)
$receipt = python -I -B tools/measure-scheduler-waits.py @selection --output $reportPath | ConvertFrom-Json
if ($LASTEXITCODE -ne 0) { throw 'Check the private report and the selected adapter versions' }
$report = Get-Content -LiteralPath $reportPath -Raw | ConvertFrom-Json
$report.scheduler_faults.totals
python -I -B tools/measure-scheduler-waits.py @selection --check-report $receipt.report_sha256
```

The two threads had five recorded hard faults. Their simultaneous
off-CPU windows intersected both threads' fault intervals for a total
of 3,256 ticks. Count this once. At tick `6024508056237`, fragment 2
shows the left thread Ready and the right thread Waiting. With
`--at-qpc 6024508056237`, this selection returns a partial report
because that window has no memory sample. Check each section's status.

`--hard-faults` requires `--phases`. Both adapters are optional. Adding
`--memory` also requires corroboration from its hard-fault table.
`--page-size` and `--max-pages` apply independently to each thread
and the full fault stream. `--fault-limit N` bounds the combined
number of selected fault queries from 1 to 256, with a default of 32.

Follow a fragment's zero-based `phase_window` and `fault_indices`
into `scheduler_phases.windows` and `scheduler_faults.selected`.
Use the retained one-based fault ordinal with the native
`--etl-hard-faults` reader and `--schedule-of` to inspect its
`episode_intervals`. The explanations cite supporting and contrary
fragments separately for each actor. Transition time stays unresolved.

An evaluated zero means no measured intersection in the selected
windows. A null total means the comparison could not be established.
Exit 1 covers partial data and digest mismatches. Invalid inputs and
output collisions return exit 2. Keep the v4 report and receipt private.
[Evidence rules](ARCHITECTURE.md#hard-faults-during-paired-scheduler-waits) ·
[Independent checks](VALIDATION.md#hard-faults-during-scheduler-waits)

### Compare system memory before and after hard faults

A hard page fault may finish between two system memory samples. Use
`--fault-memory-ms` to look for the nearest observation entirely before
the fault and the nearest entirely after it. Supply a positive whole
number of milliseconds for the maximum distance **on each side**.
The option requires `--phases`, `--memory` and `--available-below-bytes`
and enables [hard fault replay](#measure-hard-faults-during-scheduler-waits).

Use the TaskbarLatency trace, reader and memory adapter from the
[memory example](#check-system-memory-during-scheduler-waits). The
600 ms distance and 23,996,000,000 byte threshold exercise this trace.
Choose both values for the workload under investigation.

```powershell
$tracePin = '8a59fa63479e49d68fc9bf878f1960313ce2ee179f30ee14655973a5bd7ec3d5'
$readerPin = (Get-FileHash -LiteralPath $reader -Algorithm SHA256).Hash
$memoryPin = (Get-FileHash -LiteralPath $memoryAdapter -Algorithm SHA256).Hash
$folder = [IO.Directory]::CreateDirectory((Join-Path ([IO.Path]::GetTempPath()) ([guid]::NewGuid().ToString('N')))).FullName
$reportPath = Join-Path $folder 'fault-memory.json'
$selection = @('--etl', $trace, '--etl-sha256', $tracePin, '--exe', $reader, '--exe-sha256', $readerPin,
               '--left', '88', '8932', '--right', '88', '33228', '--phases',
               '--memory', $memoryAdapter, $memoryPin, '--available-below-bytes', '23996000000',
               '--fault-memory-ms', '600')
$receipt = python -I -B tools/measure-scheduler-waits.py @selection --output $reportPath | ConvertFrom-Json
if ($LASTEXITCODE -ne 0) { throw 'Inspect the inputs and any partial report' }
$report = Get-Content -LiteralPath $reportPath -Raw | ConvertFrom-Json
$report.scheduler_fault_memory.totals
$report.scheduler_fault_memory.memory_pairs[0].change_bytes
python -I -B tools/measure-scheduler-waits.py @selection --check-report $receipt.report_sha256
```

The v16 receipt reports five bracketed faults and one distinct pair.
In the report, `scheduler_fault_memory.fault_contexts` follows the order
of `scheduler_faults.selected`. Follow each zero-based `memory_pair`
to the observed changes in available, modified and committed bytes.
The sample indices refer to `scheduler_memory.memory_query.correspondence.samples`.
The signed differences cover the whole time between samples. They
cannot measure the memory consumed by a particular thread or fault.

Exit 1 covers incomplete evidence or a replay digest mismatch. An
unavailable measurement has null counts. A completed search with no
selected faults has zero counts. A missing or distant neighbor leaves
that fault unbracketed. The report can remain partial when the
surrounding samples qualify but no sample is inside a shared phase.
Exit 2 covers invalid inputs and output collisions. Keep reports and
receipts private. [Interpret the observations](ARCHITECTURE.md#memory-observations-around-hard-faults)
and [check the measured limits](VALIDATION.md#memory-samples-around-hard-faults).

### Compare explanations for a recorded wait

Use the file and SHA-256 from a capture above. The Python
replayer reads the saved bytes and writes a private `kn.wait_diagnosis.v1`
report. The command also works after the target process has exited.

```powershell
python tools/replay-wait-chain.py $file --sha256 $pin --diagnose
```

For a single root or two roots in one process, the diagnosis compares the
following explanations for the primary thread.

- Could the first observed cycle involving this thread generation have
  persisted until collection ended? The report lists every matching view
  and qualifying repeated group. A different directed cycle is recorded as
  counterevidence. A signaled handle for the same process or an exact member
  generation establishes that the original membership ended by that point.
  The reason the wait ended still requires separate evidence.
- Can the observations be explained by lock contention throughout the
  recording without a reported cycle? A qualified wait with a distinct
  owner and a native cycle flag of false supplies one supporting observation
  when the chain has no repeated thread or scope boundary. A qualified
  cycle involving the primary thread supplies counterevidence. An
  unsupported tail or a missing traversal leaves the question open.
- When WCT reports a generation-bound thread termination wait, the report
  includes `primary_waited_for_thread_termination`. Its facts identify the
  target thread in the original traversal. Establishing how the waiter
  woke requires its wait result and independent target-exit evidence.
- `primary_waited_for_message_receiver` cites the original sender, message
  object, receiver and handle checks. To establish how the wait ended, compare
  the sender's return with the receiver's entry and reply. A receiver can keep
  processing after calling `ReplyMessage`. [Windows message-wait evidence](ARCHITECTURE.md#windows-synchronous-message-waits)

Each entry in `supporting_facts` and `counterevidence` is a zero-based
index into `facts`. Each fact cites JSON pointers into the original file
identified by `receipt_sha256`. An empty JSON pointer refers to the entire
single-root receipt. `unclassified_views` preserves the source
and reason for each view with insufficient evidence. A candidate's
`unobserved` and `next_observation` describe the evidence still needed
to establish a cause. A timeout, cancellation, system-wide deadlock or
malicious intent cannot be inferred from these observations alone.

### Check a proposed wait claim

Use the saved WCT file and SHA-256 from the capture examples above. The first
command returns a private `kn.wait_investigation.v1` report. The default
`kn.wait_claim_policy.v2` evaluates seven hypotheses within `--max-views` (0–16,
default 16). Use `coverage` for the separate issued and unissued query counts.

```powershell
$report = python -I -B tools/replay-wait-chain.py $file --sha256 $pin --investigate --max-views 16 | ConvertFrom-Json
$claim = $report.hypotheses | Where-Object { $_.verdict -in @('supported', 'refuted') } | Select-Object -First 1
if ($null -ne $claim) {
    $ids = @(foreach ($group in $claim.required_evidence_groups) { $group[0] })
    $proposal = [ordered]@{
        schema = 'kn.wait_claim_proposal.v1'
        policy = $report.policy
        receipt_sha256 = $pin
        target = $report.target
        claims = @(@{ claim = $claim.claim; verdict = $claim.verdict; evidence_ids = $ids })
    }
    $proposal | ConvertTo-Json -Depth 8 -Compress | python -I -B tools/replay-wait-chain.py $file --sha256 $pin --check-claims
}
```

The example submits a claim only when replay found decisive witnesses. Supply
a UTF-8 proposal of up to 32 KiB on standard input. The same-process policies
allow seven distinct claims in v2 or six in v1. The two-process policy allows
three. Each proposed claim takes 1–32 distinct evidence IDs.
The checker verifies each proposed `supported` or `refuted` verdict against the original file. It reports
the reason for each rejection, including a missing witness or a citation from
another observation. An unexpected file digest or target generation, unsupported
policy, extra field or unknown claim makes the proposal invalid. No proposal field selects a
command, file or provider.

Use `--investigate --policy kn.wait_claim_policy.v1` to reproduce an earlier
investigation with its original cycle rules. `--check-claims` reads the policy
from the saved proposal. An explicit `--policy` on that command must match it.

Exit 0 means the plan was evaluated and every submitted claim passed. An
investigation without proposals can finish with every hypothesis inconclusive.
Exit 1 means the view budget was insufficient or a claim failed verification.
Exit 2 indicates invalid input or an input/output file collision. Exit 3 indicates
a report write failure. Keep captures, proposals and reports private.
[Evidence semantics](ARCHITECTURE.md#evidence-checked-wait-investigations)

### Check a selected mutex in a saved wait capture

On current `main`, use `--mutex-slot N` with `--investigate` to check one
recorded selection. Use the original private `$file` and its separately
retained lowercase SHA-256 `$pin`. In a [named mutex capture](#observe-a-wait-on-an-existing-named-mutex),
count from zero in `mutex_observation.objects`. In an
[owner capture](#sample-mutex-owners-around-a-wait-query), count from zero
in `owner_observation.selections`, including inherited and failed selections.

```powershell
$slot = 0
$reader = @('-I', '-B', 'tools/replay-wait-chain.py', $file, '--sha256', $pin, '--mutex-slot', $slot)
$record = python @reader --investigate --max-views 16
if ($LASTEXITCODE -ne 0) { throw 'Cannot evaluate this selection' }
$review = $record | ConvertFrom-Json
$review.selection_coverage
$review.hypotheses | Select-Object claim, verdict
```

The private `kn.mutex_investigation.v1` report identifies the roster entry in
`selection_evidence`. Its `selection_coverage` counts only that slot.
`retained_mutex_coverage` and `owner_coverage`, when present, cover the
entire file. The report checks three wait claims. Owner captures add five
claims about samples, changes and agreement with the first qualified wait.
Read the [claim rules](ARCHITECTURE.md#claims-about-one-recorded-mutex)
before interpreting a match.

To recheck a verdict, submit a private `kn.mutex_claim_proposal.v1` on
standard input. This example selects one decided claim and takes one
citation from every required group.

```powershell
$claim = $review.hypotheses | Where-Object { $_.verdict -in @('supported', 'refuted') } | Select-Object -First 1
if ($null -ne $claim) {
    $ids = @(foreach ($group in $claim.required_evidence_groups) { $group[0] })
    $proposal = [ordered]@{
        schema = 'kn.mutex_claim_proposal.v1'
        policy = 'kn.mutex_claim_policy.v1'
        receipt_sha256 = $pin
        target = $review.target
        mutex_slot = $slot
        claims = @(@{ claim = $claim.claim; verdict = $claim.verdict; evidence_ids = $ids })
    }
    $proposal | ConvertTo-Json -Depth 8 -Compress | python @reader --check-claims
    if ($LASTEXITCODE -ne 0) { throw 'Mutex claim did not verify' }
}
```

The [wait proposal limits and exit codes](#check-a-proposed-wait-claim)
apply. The checker reads the policy and slot from the proposal. Explicit
`--policy` and `--mutex-slot` arguments must match it. Each slot is local
to the pinned capture. Even two names for the same mutex have distinct
evidence IDs. Keep reports and proposals private.
[Windows validation](VALIDATION.md#claims-about-one-recorded-mutex)

### Review a local model proposal for a wait chain

On Windows, `tools/propose-wct-claim.py` uses one saved WCT capture and
the [isolated local worker](AI_ASSISTED_WORKFLOWS.md#run-a-local-model).
Use `$file` and its separately retained lowercase SHA-256 `$pin` from the
[capture example](#capture-a-windows-wait-chain). Pick a claim from
[the investigation](#check-a-proposed-wait-claim) for that file.

Run from the repository root. Set `$exe` to the development `KnLiveDbg.exe`
with `KnOfflineModel.exe` beside it. Supply `$modelPath` for the local GGUF
and independently approved lowercase SHA-256 values for all three files.
Keep both output streams on a private console or pipes.

```powershell
$tool = 'tools/propose-wct-claim.py'
$inputs = @('--exe', $exe, '--exe-sha256', $exeSha256, '--worker-sha256', $workerSha256,
            '--model', $modelPath, '--model-sha256', $modelSha256)
$source = @('--capture', $file, '--sha256', $pin, '--max-views', '16')
$question = @('--claim', 'primary_cycle_observed')
$review = python -I -B $tool preview @inputs @source @question | ConvertFrom-Json
if ($LASTEXITCODE -ne 0) { throw 'No review available' }
$review | ConvertTo-Json -Depth 12
```

Use the same source options for both actions. Substitute one of these
questions before preview when the recording supports it.

| Recording | Question |
| --- | --- |
| Same-process capture under the original six-claim policy | `$question = @('--policy', 'kn.wait_claim_policy.v1', '--claim', 'primary_cycle_observed')` |
| Two-process capture | `$question = @('--claim', 'primary_wait_path_to_selected_peer')` |
| [Retained mutex](#check-a-selected-mutex-in-a-saved-wait-capture) | `$question = @('--mutex-slot', '0', '--claim', 'primary_wait_owner_identified')` |
| Mutex owner samples | `$question = @('--mutex-slot', '0', '--claim', 'first_primary_wait_owner_matches_both_samples')` |

Review `request.target`, `request.source.policy`, the optional zero-based
`mutex_slot`, the question, line-by-line facts and proposed citations.
Only if you approve this request, supply its digest separately.

```powershell
$assessment = python -I -B $tool run @inputs @source @question --approve $review.review_sha256 | ConvertFrom-Json
if ($LASTEXITCODE -gt 1) { throw 'Assessment unavailable' }
$assessment | Select-Object claim, outcome, model_claims_verified, reason
$assessment.investigation.proposal_checks
$assessment.investigation.coverage
```

`preview` exits 0 with a review and runs no model. `run` exits 0 only
when the independent reader verifies the proposed verdict and citations
after evaluating every recorded view. Check the coverage separately for
queries that never ran. Exit 1 includes `not_verified` and `abstained`.
Either action can defer with exit 1 and zero model calls if no relevant
observations exist or the recorded views exceed `--max-views` (0–16,
default 16). Exit 2 indicates an invalid input, review mismatch or
unavailable inference. Exit 3 indicates an unsuitable stream or delivery
failure. Keep the capture and all results private.
[Evidence selection](ARCHITECTURE.md#checking-a-local-choice-against-a-wait-chain)
and [Windows tests](VALIDATION.md#local-model-proposals-for-wait-chains)

### Evaluate recorded proposals

On Windows, [register a common set of questions](BENCHMARK_CORPUS.md#evaluate-recorded-model-choices)
for one or two approved broker, worker and GGUF combinations. Retain
the original journals or WCT captures and the output of each separate
review and decision. Run `tools/evaluate-claim-cohort.py seal` to
publish the private package. Use `replay` with the original plan digest
and the package digest after the target exits. The report gives
[per-claim counts and denominators](BENCHMARK_CORPUS.md#read-the-denominators)
even when individual attempts are missing. Neither command grants
approval or performs inference.

For [a comparison with development originals excluded](BENCHMARK_CORPUS.md#exclude-development-originals-from-claim-evaluation),
run `register-split` with the evaluation plan and one or more
`--development-plan PATH SHA256` pairs before collecting answers.
Retain the returned digest separately. Pass the same pairs and
`--split-sha256` to both `seal` and `replay`. Only this mode accepts
a v2 package. The ordinary recorded-choice commands use v1.

To [exclude related captures](BENCHMARK_CORPUS.md#exclude-related-claim-sources-across-partitions),
add `--split-corpus PATH SHA256` to the development plan arguments on
`register-split`, `seal` and `replay`. Check the reported sample family
and independence group counts on both sides before accepting the digest.

To [score every question in a group](BENCHMARK_CORPUS.md#score-whole-claim-groups),
add `--group-results` once to `evaluate-claim-cohort.py replay`,
`record-claim-cohort.py replay` or `compare-claim-references.py adjudicate`.
Keep the development plans, split digest and corpus arguments.
The first two use the submitted labels. The third uses independent
references. Each returns a private summary with the original completion
status and separate scores for independence groups and sample families.

### Record a local broker execution

Use [signed broker recording](BENCHMARK_CORPUS.md#record-signed-local-broker-executions)
to register a frozen cohort before execution. On Windows,
`tools/record-claim-cohort.py` accepts `register`, `preview`, `run`,
`status`, `seal` and `replay`. Each action has its own `--help`.
The controller admits one approved question per slot. Use `status` after
an interrupted request and [verify the snapshot](BENCHMARK_CORPUS.md#verify-a-signed-snapshot)
on the reviewing system. The report identifies the broker separately
from the worker and the supplied reference labels.

To [exclude development originals from signed trials](BENCHMARK_CORPUS.md#bind-a-development-split-to-signed-trials),
supply `--development-plan PATH SHA256` for each plan and
`--split-sha256` with the independently retained split digest on all
six actions. Include `--split-corpus PATH SHA256` when the split
uses a corpus. Repeat those options when adjudicating the snapshot
against independent references. A changed plan fails before dispatch.
Existing approvals remain specific to their signed registration.

For [two orders per question](BENCHMARK_CORPUS.md#compare-two-models-in-both-orders),
add `--reverse-repeat` to the cost registration with two arms sharing
the same broker, worker and role. The models must differ. Specify
`--round 1` or `--round 2` for every `preview` and `run`. Complete the
reverse order on the same question before proceeding to the next.
Use the mixed reference adjudicator for independent labels.

For [dispatch accounting](BENCHMARK_CORPUS.md#measure-dispatch-costs)
add `--cost-first-arm 1` or `--cost-first-arm 2` once to `register`
with one worker receipt role per arm. A single arm requires 1.
Approve in question order, alternating which arm goes first.
A later admission closes earlier gaps. Missing costs give exit 1
on replay. Inspect `costs` separately from worker and answer coverage.

For [worker receipts](BENCHMARK_CORPUS.md#record-a-worker-decision),
add `--worker-receipt cpu` or `--worker-receipt probe` to `register`
once per arm. The controller selects the private pipe command
`--offline ai propose choice-receipt` for these slots. It passes
the model path, model, worker and prompt SHA-256 values and the
digest of the signed admission. The broker does not check a controller
signature itself. Verify signed evidence with the controller's
`replay` command. The interactive console rejects this pipe command.

### Check an answer against an owned wait

On Windows use [the parent probes](BENCHMARK_CORPUS.md#check-wait-answers-against-parent-probes)
from a [retained lab operation](#recover-a-local-lab-wait-operation)
to check wait success, selection and consumption. Run
`tools/wait-claim-references.py collect` with the plan, pinned manifest
and lab store to retain the checkpoints. Use `replay` to verify the
archive or `adjudicate` with the separate signed snapshot to compare
answers. Each action supports `--help`. These commands do not issue a
wait, ask the model or change the original operation.

For [directory completions](BENCHMARK_CORPUS.md#check-directory-completions),
`tools/io-claim-references.py journal` compares the issuer's status block
with a second thread's receipt from the private completion port.
`adjudicate` checks the same evidence inside a signed claim snapshot.
Use `--help` on each action for its required digests. Both commands
operate offline and leave the original scores intact.

For [cooperating mutex participants](BENCHMARK_CORPUS.md#check-wait-paths-against-participant-journals),
`tools/wct-claim-references.py check` inspects the original WCT queries
and actor journals in each pinned capture. Use `adjudicate` to compare
with a signed answer roster. The commands need the original capture
file and its collector digest. They run after both programs exit.
When recording a new capture from a Windows Python virtual environment,
the coordinator starts each participant with the base interpreter to
bind the process handle to the actual mutex owner.

For [mixed signed comparisons](BENCHMARK_CORPUS.md#freeze-references-for-a-mixed-cohort),
use `tools/compare-claim-references.py prepare` to retain the original
observations and derive the registration challenge. Check `replay`
before signing. After sealing the cohort, use `adjudicate` to compare
answers by question, family and distinct source. These commands work
on saved data without starting a model or a live collector.

To [time a private claim review](BENCHMARK_CORPUS.md#time-a-private-claim-review),
use `tools/review-claim-evidence.py capture` with the same comparison
inputs, a separate signing key and a fresh session value. Choose
`--view unaided`, `arm-1` or `arm-2`. Use `--review-mode console` for a
console session and `scripted` for piped controls. The `replay` action
requires a retained checkpoint and its independently recorded digest.
Keep both output streams private.

After an [isolated review](BENCHMARK_CORPUS.md#isolate-the-review-hosts),
use `investigate` with the same reviewer scope and packet, the first
checkpoint and its digest. The evaluator can [compare follow-up
results](BENCHMARK_CORPUS.md#record-the-results-of-follow-up-work)
with `--unaided-investigation` and `--assisted-investigation`. Explicitly
declare any missing side. The signed follow-up file contains private
observations and failure reasons.

For a study that releases additional measurements after the initial
review, use [observation checks](BENCHMARK_CORPUS.md#check-readings-against-retained-observations).
The evaluator runs `observations` for each signed first-pass checkpoint.
The reviewer passes the issued file and approved digest to
`investigate --observations PATH SHA256`. The evaluator runs
`compare --check-observations` with the original adjudication inputs
and both sets of checkpoints. The comparison reports agreement with
the retained measurements separately from verdict accuracy.

For [two groups with different follow-up material](BENCHMARK_CORPUS.md#compare-review-groups-with-and-without-measurements),
use `assign-contrast` with four reviewer key digests. Run `respond` for
each person and issue `observations` only for the observed pair. Run
`investigate` for all four, adding `--observations` for the observed pair.
Use `contrast` with the v4 assignment and all eight checkpoint declarations.
The evaluator keeps missing work in the registered counts. A checkpoint
from the wrong condition fails verification.

When all four first passes must be complete, use
[`assign-contrast --joint-release`](BENCHMARK_CORPUS.md#verify-four-first-passes-before-releasing-measurements).
This v5 assignment requires `release-observations` with the four signed
first passes. The observed pair adds `--review-set-sha256` to
`investigate --observations`. The standard pair follows the original
procedure. The evaluator's `contrast` command verifies the shared set
again and reports the observed roles with matching signed checkpoints.

## Session and memory

Current main starts with the native mutation gate off. Use `write on` explicitly
for an authorized lab change and `write off` afterward. The client requires the
matching driver with the default-write-denied capability flag. Returning from
MCP requests write-off; a failed transition is reported as an unknown write state.

```text
drvstatus
write off
.sympath
lm
x nt!PsInitialSystemProcess
dq nt!PsInitialSystemProcess
dt nt!_EPROCESS
help procctx
help vtop
help db
```

Native memory commands accept address expressions and symbols. `d*`, `e*`, and
`vtop` support a process context; kernel writes default to System PID 4.
Keep the process instance/context with saved addresses. An address from an old
mapping or exited PID is not a stable identity. Unreadable display bytes remain
`??`; they are not zero values.

| Family | Purpose |
| --- | --- |
| `db/dw/dd/dq`, `dps/dds/dqs` | Virtual memory and symbolized pointer tables |
| `!db/!dw/!dd/!dq`, `pdb/pdw/pdd/pdq` | Physical memory |
| `vtop`, `procctx`, `!address` | Address translation, selected context, effective permissions and ownership |
| `dt`, `dtx`, `x`, `ln`, `u`, `uf` | Types, fields, symbols and disassembly |
| `e*`, `pe*`, `f`, `m`, `setfield` | Explicit mutations; require write mode |
| `c`, `s` | Compare and search ranges |

Native write mode begins disabled. `write on` explicitly arms it after the
driver confirms the transition; `write off` disarms it. Address-only native
edit forms can prompt locally; remote edits require values on the command line.
Small recognized writes can show backup/restore and verification evidence.
Do not treat a failed or short backup as a complete restore plan.

### Compare kernel pool lifetimes across repeated work

`!pool tags` gives a system-wide usage snapshot. To follow allocations made
by a particular workload thread, record the Pool and ProcessThread events
and the workload markers in the same ETL. The supplied
[WPR profile](../tools/TraceProcessorPool/PoolWorkload.wprp) enables those
providers. Start recording before launching the workload so the trace
contains the process and thread creation events.

The workload uses provider `5e4181bc-8b62-4dfc-aebb-d598a186fa0a` and a
fresh activity GUID for each run. All markers use version 1, channel 0,
level 4, opcode 0, task 1 and keyword 1 on the same thread.

| Event ID | When to emit it |
|---|---|
| 1 | Begin the warmup on this activity. |
| 2 | After a unit completes, put its stable input and operation identifier in the related activity GUID. |
| 3 | End the warmup. |
| 4 | End each steady round after repeating the warmup's ordered units. Record 3–32 steady rounds. |
| 5 | Mark completion of the application's cleanup phase. |
| 6 | End the followup observation. |

Events other than 2 have no related activity ID. Each round supports 1–256
completed units. The file-work example derives each identifier from the
file's logical name and the bytes it actually read. Set the minimum
steady and followup durations for the workload being investigated.

From a Visual Studio developer shell, build the pinned adapter. Set
`$etl` to the original ETL and `$activity` to the run GUID recorded by the
workload. The short duration budgets below are for the file-work example.

```powershell
MSBuild tools/TraceProcessorPool/TraceProcessorPool.csproj /restore /t:PackageAdapter /p:Configuration=Release /p:RestoreLockedMode=true
if ($LASTEXITCODE) { throw 'Pool reader build failed' }
$adapter = (Get-Item .build/traceprocessor-pool/TraceProcessorPool.zip).FullName
$query = @('--etl', $etl, '--sha256', (Get-FileHash $etl).Hash, '--activity', $activity,
    '--adapter', $adapter, (Get-FileHash $adapter).Hash, '--min-steady-ms', '100', '--min-followup-ms', '75')
$report = Join-Path '.build' ('pool-' + [guid]::NewGuid().ToString('N') + '.json')
$receipt = python -I -B tools/measure-pool-lifetimes.py @query --output $report | ConvertFrom-Json
if ($LASTEXITCODE -gt 1) { throw 'Pool study input rejected' }
python -I -B tools/measure-pool-lifetimes.py @query --check-report $receipt.report_sha256
```

Read the counts and bytes for each tag and pool type across the recorded
rounds. The reader takes the process and thread creation records from the
kernel lifecycle events. It converts marker counters with the trace clock
and compares them with TraceProcessor's trace-relative allocation and free
times. Each report retains the cutoffs in both time representations.
A retention candidate requires growth in outstanding bytes at every
steady cutoff and an allocation from every steady round with no free in the
rest of the trace. The report separates frees during cleanup, during
followup and later in the recording. A warmup plateau retains the warmup
allocations at the same byte total through the steady cutoffs. Each
finding applies to the observed thread and duration. Determining that
memory has become unreachable requires additional application evidence.

Exit code 0 means the study measured the marked work and any supplied
report digest matched. Code 1 covers partial evidence, an unavailable reader
or a digest mismatch. Code 2 indicates an input or publication failure.
The ETL and reports are private. [File-work validation](VALIDATION.md#kernel-pool-lifetimes-across-repeated-file-work)

### Compare explanations for a kernel pool allocation group

Use the original ETL, activity, adapter and durations from the pool study.
Each index selects one tag and raw pool type in that study's order. The
diagnosis reads the original intervals again. The following example uses
`$report` and `$query` from the preceding command and inspects index 0.

```powershell
$study = Get-Content -LiteralPath $report -Raw | ConvertFrom-Json
$i = 0
foreach ($group in $study.pool_projection.pool_groups) {
    [pscustomobject]@{ Index = $i; Tag = $group.tag; PoolType = $group.pool_type; Finding = $group.finding }
    $i++
}
$groupIndex = 0
$detailArgs = $query + @('--diagnose-group', [string]$groupIndex)
$detailFile = Join-Path '.build' ('pool-diagnosis-' + [guid]::NewGuid().ToString('N') + '.json')
$detailReceipt = python -I -B tools/measure-pool-lifetimes.py @detailArgs --output $detailFile | ConvertFrom-Json
if ($LASTEXITCODE -gt 1) { throw 'Pool diagnosis input rejected' }
$detail = Get-Content -LiteralPath $detailFile -Raw | ConvertFrom-Json
$detail.diagnosis.hypotheses | Format-Table candidate, state, next_observation -Wrap
python -I -B tools/measure-pool-lifetimes.py @detailArgs --check-report $detailReceipt.report_sha256
```

Follow a hypothesis's `supporting_facts`, `counterevidence` and
`unresolved_facts` indices into `diagnosis.facts`. The JSON pointers in
each fact lead to the original projection in the same report. Round 0 is
warmup. For each birth round, `releases_by_birth_round` gives the counts
and bytes freed by the last steady cutoff, during cleanup, during
followup, later in the trace, or without an observed free. Each nonempty
cell includes the earliest observed allocation in that cell, using free
time and size to break ties. Its trace-relative times, size and
`matching_rows` let a separate query find every interval matching that
example on the selected thread, tag and pool type.

Repeated growth and later frees can both have support in one group.
An allocation with no observed free keeps its eventual release open.
The report identifies the additional observations needed to establish
object reachability or deliberate resource exhaustion. Loss, insufficient
duration and an absent group each leave a reason and an empty hypothesis
list. A reader built before this option returns `reader_unavailable`.
An ordinary study can still be replayed with its original adapter.
[Controlled and recorded comparisons](VALIDATION.md#competing-explanations-for-kernel-pool-lifetimes)

### Compare pool allocations at a fixed age

Add `--age-ms` to the [group diagnosis](#compare-explanations-for-a-kernel-pool-allocation-group).
Reuse `$report` and `$detailArgs` with the original ETL, adapter, activity, observation
minimums and group index. Choose 1–2,147,483,647 whole milliseconds.
This example compares one tag and pool type 25 ms after each allocation.

```powershell
$ageArgs = $detailArgs + @('--age-ms', '25')
$ageFile = Join-Path (Get-Item -LiteralPath $report).DirectoryName ('pool-age-' + [guid]::NewGuid().ToString('N') + '.json')
$ageReceipt = python -I -B tools/measure-pool-lifetimes.py @ageArgs --output $ageFile | ConvertFrom-Json
if ($LASTEXITCODE -gt 1) { throw 'Pool age input rejected' }
$ageReport = Get-Content -LiteralPath $ageFile -Raw | ConvertFrom-Json
$comparison = $ageReport.pool_age_comparison
$ageReport.status
$comparison.reason
$comparison.hypothesis | Format-List state, age_support, age_counterevidence, age_unknown
$comparison.steady.survivors_at_age | Format-List
$comparison.steady | Select-Object exposure_lower_byte_ns, exposure_upper_byte_ns
python -I -B tools/measure-pool-lifetimes.py @ageArgs --check-report $ageReceipt.report_sha256
```

Read `pool_projection.age_by_birth_round` for the original counts, bytes,
representative intervals and byte-time. A free at exactly the requested
age counts as released. A later free establishes that the allocation was
still live at that age, including when the free followed the final marker.
With no free recorded, the reader uses the followup end marker. An
allocation too young at that marker contributes to the upper bound on
survivors only.

`pool_age_comparison.steady` excludes warmup. Its exposure bounds sum
the allocated bytes multiplied by the elapsed nanoseconds up to the
requested age. An unresolved lifetime contributes its observed duration
to the lower bound and the requested duration to the upper bound.
These totals are decimal strings. Compare them alongside the number
and size of allocations born in each round. The hypothesis asks whether
each steady round supplied at least one survivor. An empty round leaves
that round unresolved.

Exit 0 requires a measured comparison and a matching digest on replay.
Exit 1 includes a short observation, an unavailable reader or a digest
mismatch. With `age_followup_incomplete`, the base projection is measured
and the comparison retains bounds. A missing or unqualified base
projection supplies no age hypothesis. Exit 2 indicates an input or
publication error. Keep these reports private.
[Measurement rules](ARCHITECTURE.md#pool-allocation-age-and-byte-time) · [Validation](VALIDATION.md#pool-allocation-age-across-repeated-work)

## Native investigation

| Question | Commands | Interpretation |
| --- | --- | --- |
| Which processes and mappings exist? | `ps`, `!vad`, `!threads`, `!handles`, `!hiddenproc`, `!hunt` | Cross-view and bounded metadata; inaccessible processes remain gaps |
| Which modules and drivers own code? | `lm`, `!module integrity`, `!driver integrity`, `!driver object`, `!device stack` | Ownership and byte/dispatch evidence; coverage depends on layout and reads |
| Which callbacks and hooks are registered? | `!callbacks`, `!minifilter`, `!ssdt`, `!idt`, `!msrcheck`, `!cr` | Registered/observed state, not proof of current instruction execution |
| What other execution surfaces exist? | `!hal`, `!hive`, `!dpc`, `!timer`, `!etw`, `!nmi`, `!fwtable`, `!inputstack` | Check candidate layouts, sampling and symbol availability |
| What platform policy is visible? | `!vbs`, `!ci`, `!securekernel`, `!hv`, `!dma`, `!token` | Current posture, with unknowns preserved |
| What communication structures exist? | `!wfp`, `!alpc`, `!wnf` | A registered pointer or endpoint is not an attributed communication history |
| Which driver/payload traces remain? | `!byovd`, `!mapper`, `!kpage`, `!pool pe`, `!payload`, `!wdfilter` | Independent layers; one quiet layer does not establish absence in another |

`ps` / `ps -f <image>` is the simple native process list. `!process` and other
WinDbg names have routing-specific behavior; consult the
[coverage table](WINDBG_COMMAND_COVERAGE.md) before assuming native support.

`!hiddenproc [/json <path>]` keeps discovery membership separate from a fresh
lifetime-bracketed kernel/SPI/Toolhelp comparison. Its additive
`lifetime-cross-view-v2` policy reports `cross_view_discrepancy`, `unverified`,
`auxiliary`, `terminating` or `reconciled`. Check `qualification.before/after`,
comparison completeness and `reason`; an unread lifecycle value is null there.
`eprocess_scope` distinguishes a qualified object from a discovery hint;
`discovery_eprocess` preserves the original address. Image labels are PID-based
discovery hints and are not an assertion about the confirmed lifetime.
Legacy `suspicious` counts admitted sampled discrepancies, not proven hiding or
actor attribution. SPI and Toolhelp have a shared process-list dependency.
Confirmation rotates a session-bound pending queue, attempting at most 128
candidates per scan with a cooperative five-second budget, excluding initial
discovery. The batch adapts to recent read costs and reserves fresh comparison
time. Timely failures rotate. Cancellation and connection changes preserve
unverified records. `scheduling` reports attempt/deferred counts and queue wait,
which does not measure successful revisits. Remaining candidates stay unverified;
zero suspicious records with incomplete coverage is not a clean bill of health.
The report contains private process evidence and must not be committed.

<a id="process-discovery-counts"></a>

**How to reconcile the discovery counts**

On development main, use `discovery` in the full `!hiddenproc` or
`hiddenproc.list` report. In KMON parse `discovery_json` beside
`process_reads_json` in `coverage.process_reads`. Join only within the
same scan. A candidate event has `source_count_scope=record` and includes
its own membership counts. Its scheduling totals still describe the
parent batch. The event omits the two batch histograms.

1. Check `measured`. If false, the legacy zero counters convey no inventory
   measurement. Otherwise inspect `complete` and the associated inventory
   receipts for partial returns, missing sources or stopped work.
2. Add `reserved_by_mask` and `eligible_by_mask` over all bins to recover
   `observed`. The first counts PIDs 0 through 4. Apply the
   [selection rule](ARCHITECTURE.md#process-discovery-membership) to the
   second. Compare the sum to `scheduling.candidates` and the record count.
3. Bit 3 denotes a published CID entry. Bit 5 denotes an accepted extra
   lookup. The union is `cid_table + resolved_hint - cid_and_hint`.
   Identical PIDs across sources need not refer to one lifetime.
4. In `hint_inputs` check that `offered` equals `filtered + accepted +
   unresolved + unvisited`. The terms count inputs including duplicates.
   Filtered entries have PID at most four. Unresolved calls include local
   refusals. Use lookup receipts to determine actual device submissions.
   The unvisited suffix received no lookup. Creation-notification totals
   are separate. The ordinary CLI supplies no extra PIDs.

Older reports can include successful extra lookups in `cid_table`.
Do not infer separate source counts for those files.

<a id="process-scan-limits"></a>

**How to check why a process scan stopped**

On development main, find `process_budget` in the `hiddenproc.list`
response or the private `!hiddenproc /json <path>` file. In KMON, parse
`evidence.process_budget_json` on the `coverage.process_reads` event.
Match its `operation_id` to `read_operation_id` on the candidate.
A single candidate does not repeat the scan totals.

* In `kn.process_scan_budget.v1`, `stopped` can be `deadline`,
  `parse_limit`, `call_limit`, `byte_limit`, `cancelled` or
  `clock_conflict`. An empty value only means the shared limits did
  not stop work. Check `coverage_complete` and individual collectors.
* With `clock_valid=true`, `age_ms` equals `queue_ms` plus
  `preparation_ms` plus `execution_ms`. `parse_ms` counts time within
  execution. Direct scans have `scheduled=false` and zero queue and
  preparation times. Invalid durations are null. Keep Windows tick
  values separate from the steady-clock inventory timestamps.
* `total_calls` and `charged_bytes` sum the six groups of
  [admitted work](ARCHITECTURE.md#process-scan-limits).
  `cleanup_calls` counts explicit Toolhelp close attempts separately.
  These counters cannot measure physical traffic or peak memory.

<a id="process-inventory-memory-reads"></a>

**How to check supplementary memory reads**

On development main, look for `supplement_reads` in `hiddenproc.list`
or in the private file written by `!hiddenproc /json <path>`. For KMON,
parse `evidence.supplement_reads_json` on `coverage.process_reads`.
This field appears when the scan records supplementary reads. An absent
field cannot establish that the collectors succeeded.

The `kn.process_supplement_reads.v1` report shares the scan's
`operation_id` with the [inventory calls](#process-inventory-queries)
and [scalar reads](#process-field-read-receipts). Receipt and outcome
numbers are local to each report. For an individual request, use the
private file and match the receipt's `outcome` to the corresponding
group ID. Current discovery reads owner PIDs from the handle snapshot.
Expect `cid` for supplementary reads. Earlier reports can also contain
`handle_owners`. The `accepted` flag
indicates whether a read supplied an exact value. Check the containing
list separately.

* `charged_bytes` and `charged_calls` include failed source calls.
  Compare them to `byte_limit` and `call_limit`. The limits apply
  across the scan, including retries. They do not measure
  physical device traffic.
* `recorded` includes a budget rejection if space remained.
  `refused` counts later requests without individual records.
  `stopped` gives the reason. Check the affected inventory's
  `observed` and `published` counts before interpreting a gap.
* The [summary](ARCHITECTURE.md#memory-reads-inside-process-inventories)
  describes up to 24 outcome groups and counts omitted rows in
  `undescribed`. Only the private file contains request addresses,
  timings and segment lengths. Neither form exports the bytes.

<a id="process-inventory-queries"></a>

**How to check a process list query**

On development main, the `hiddenproc.list` response and the private
`!hiddenproc /json <path>` file can include `inventory_queries`.
KMON stores the summary in `evidence.inventory_queries_json` on the
`coverage.process_reads` event. Parse this JSON string and match its
`operation_id` to the candidate's `read_operation_id`. Separate command
runs have different IDs.

Each `kn.process_inventory_reads.v1` collector row names the source
and phase. `observed` counts parsed entries before publication.
`published` counts entries admitted to this phase. Partial CID or
handle-owner discovery can publish hints with `complete=false`.
For `scope=collector_only`, the call count is zero because internal
calls are outside this table. Check [memory reads](#process-inventory-memory-reads)
for the related transfers. An unstarted collector can
have a null `collector_succeeded`. Check `stopped` and `reason`.

* A started CID collector can include `cid_attempts` in both report
  views. Older reports and skipped collectors can lack it. In
  `kn.process_cid_attempts.v1`, `setup` gives the stage that failed or
  `ready`. Add `setup_reads` to each attempt's `reads` to obtain
  `total_reads`. These count reader requests, requested bytes and
  false returns, including refusals. For device costs use the
  [supplementary ledger](#process-inventory-memory-reads).
  Each `sequence` starts at one within the row. A null `classification`
  means the collector never began classifying that snapshot. For a
  measured prefix, `nonempty_visited` is the sum of `processes`,
  `threads` and `unclassified`. Subtract one from the last process count
  when `system_seen` is true to obtain `observed`. An unavailable
  recheck leaves stability unknown. A changed snapshot requires two
  observations. Check `complete` and `published` even when the final
  attempt succeeded. See [CID collection attempts](ARCHITECTURE.md#cid-collection-attempts).
  A stop before a retry leaves the last attempted outcome intact.
  The collector can have a positive `observed` count and zero
  `published`. An older trace can include a final failed retry with
  no admitted read. Keep those requests in the original denominator.
  A short attempt list alone cannot establish why retrying stopped.
* A handle-owner row with `scope=handle_snapshot` retains module and
  procedure resolution and every native query even in the summary.
  Check `snapshot_parsed`, `snapshot_entries` and `snapshot_reason`
  separately from `published`. A null parse result means no parser ran.
  With `owner_projection.source=snapshot_pid`, a finished pass has
  `examined = observed + duplicates + out_of_range`. Check
  `trailing_bytes` for data beyond the declared entries. A nonzero
  value or an out-of-range PID makes the set partial. An unfinished
  pass has null `duplicates`. A stopped pass can publish zero PIDs
  even after finishing the projection. An older report may lack
  [projection counts](ARCHITECTURE.md#process-handle-owners).
* System process information records every query in `calls`, including
  retries. `capacity_bytes` is the allocated size and `reported_bytes`
  is the return-length field. An error can report a required size.
  Only the parser decides whether a successful response forms a list.
* For Toolhelp, `collector_succeeded` describes snapshot creation and
  `collector_complete` describes the walk. `last_call` excludes `close`.
  Win32 error 18 on `next` after accepted entries can signal normal
  completion. The same code on `first` cannot establish an empty list.
  Successful Win32 calls have a null status. A failed close, cancellation
  or timeout can still prevent publication.
* The private file lists every Toolhelp call. The summary keeps the count
  including cleanup, the last non-cleanup call and the close result.
  Start and end ticks use the same collector clock as the
  [process field receipts](#process-field-read-receipts).

<a id="image-permission-queries"></a>

**How to read a KMON image permission scan**

On development main, find `coverage.image_permissions` in private KMON
events. Decode the evidence string `image_permission_queries_json` once.
Paired scans use `kn.image_permission_queries.v5` on both ABI 17 paths.
Earlier pairs use `kn.image_permission_queries.v4`.
Earlier single-response scans with a detailed walk use `kn.image_permission_queries.v3`.
Without such a request, earlier process scans with the recheck policy use
`kn.image_permission_queries.v2`, including early stops. Current-root
scans without the extension and older process reports use
`kn.image_permission_queries.v1`. The [scan](ARCHITECTURE.md#kmon-image-permission-observations)
reports relative offsets and Windows uptime in milliseconds. Page IDs
start at one within each operation. Do not join events across sessions
on the operation ID alone.

* Check `root_source`, `connection_epoch`, `lookup`, `creation_read` and
  `stopped` first. A partial creation read cannot qualify the process.
  `current_per_call` uses no process lookup.
* In v4 and v5, compare `translation_calls` with `translation_limit`. The limit
  is four calls per slice. A successful first call normally consumes two
  slots including the recheck. `entry_recheck=null` means the second
  call did not run. Inspect its own transport, walk and validation
  fields when present. `entry_pairs_matched` counts equal pairs before
  process qualification. It can exceed the number of decisions.
* `entry_recheck.result` can indicate `matched`, `entry_changed`,
  `root_changed`, `inconsistent_reply`, `unavailable`, `cancelled` or
  `source_changed`. Even unchanged permission summaries can accompany
  different raw entries. An entry mismatch leaves `candidate=null`.
  Treat a match as two observations of the same mapping. The report
  cannot rule out an intervening change or reconstruct the raw values.
* In process-root reports from v2 onward inspect `process_recheck`. A null value means
  there was no follow-up check. `object_changed` or `root_changed` stops
  before another creation read. The lookup and creation receipts keep
  their own status domains. Even `matched` can precede a late cancellation
  or connection change. Check `used` before taking a decision.
* `root_revalidated=true` requires at least one checked process page,
  no unused page and no stop. It describes matching samples. It cannot
  establish unchanged entries between samples. Prior v1 reports provide
  no second observation.
* `visited` includes offsets skipped because the image declares them
  executable. `pages_checked` counts the entries in `pages`. A failed
  transport preserves `transport_win32` and leaves `reply_size` null.
  A successful call with a short reply can retain both `returned_bytes`
  and a different `reply_size`. Check `validation_reason`.
* `reply_valid=true` can coincide with `used=false`. A cancelled or
  replaced connection can leave the cursor at that page for retry.
  `candidate=null` means no decision. `false` records a negative decision.
  `translations_unavailable` counts unused entries. `candidates` counts
  positive decisions before queue admission or later verification.
* In v5, count positions in `image_bytes` from `initial_cursor_rva` in
  4 KiB steps, rounding up. `declared_executable` counts positions
  skipped under the PE policy. Subtract `visited` and add one when
  `retry_page` is true to obtain `positions_remaining`. A retry can
  occur before the first translation or after a withheld decision.
* `cycle_finished` means the scan reached the image end and reset the
  cursor. Check unavailable translations even when it is true. Older
  slices could require a separate reset after reaching a work limit.
  In v5 a late stop can leave zero positions and a pending reset.
  Paging attributes alone cannot show that code ran.

For v3 through v5, check `walk_receipt_requested` and `walk_receipt` on
each translation, including any second call. A null receipt
means the client lacks a usable status record. A valid record can still
have no entries if the operation failed before reading. The slice flag
`entry_read_status_available` requires at least one reported read for
every translation and at least one checked page. The older ABI 17
contract can provide two matching replies without per-entry status.

| Inside `walk_receipt` | Interpretation |
| --- | --- |
| `status_domain`, `walk_status` | NTSTATUS domain and unsigned result of the original translation |
| `paging_levels` | Depth reported by the driver for this invocation |
| `entry_reads` | Ordered prefix of levels, ending at the leaf or the failure |
| `level`, `copy_attempted` | Entry level and whether the driver reached the copy routine |
| `ntstatus`, `requested_bytes`, `transferred_bytes` | Raw read status and byte counts for that entry |

For example, a [reserved page](VALIDATION.md#native-translation-read-status-on-2026-12-29)
had four complete eight-byte reads and `walk_status=3221225477`
(`0xC0000005`). It had no usable mapping. A valid list of reads cannot
override a rejected reply or a withheld decision.

The [fixture checks](VALIDATION.md#image-permission-reports-on-2026-12-29)
exercise this report without inspecting host mappings. The
[optional device check](MANUAL_TEST_CHECKLIST.md#native-connection-lab)
wraps three scans in a private `kn.native_connection_test.v1` document
on the original contract or `kn.native_connection_test.v2` with detailed walks.
The `trials` array records independent close attempts. A false `completed`
marks a local refusal before submission. An `overlap` records intersecting
caller intervals. One can occur without the other.
The same lab runs `--live-entry-json` separately. Replay those six
private lines with `python -I -B tools/test-native-read.py --entry-report <path>`.

<a id="process-image-timing-series"></a>

**Replay the four-page process image timing series**

Use a private, closed UTF-8 JSONL file from the
[controlled image trial](VALIDATION.md#process-image-cycles-on-2026-12-29).

```powershell
python -I -B tools/test-native-read.py --image-series $series
```

Each of the 260 lines must contain `ns`, `lookups`, `translations` and
one nested `slice` object. The reader accepts the detailed four-level
ABI 17 test schedule only. It checks the complete sequence, bindings,
page decisions and cursor. The [v5 schedule](VALIDATION.md#image-cursor-bounds-on-2026-12-29)
uses 20 calls per paired cycle and excludes four final interruption
and recovery slices from timing. Earlier v4 files have 325 lines,
22 calls per paired cycle and five excluded slices. Mixing formats
or padding a shorter sequence to 325 lines fails. Files over 4 MiB,
lines over 32 KiB, a missing final newline, contradictory reports and
absent durations fail without a summary. The simulated
`--permission-series-json` mode always supplies null durations.

`kn.image_permission_series.v1` reports the file SHA-256 and separate
`single` and `paired` distributions for 64 cycles each. A cycle includes
the final cursor reset. Median nanoseconds round down. Tail values use
the nearest rank. Times sum the individual scan durations and exclude
inter-slice delays. The digest identifies the checked bytes. Keep a
separate record of how the duration, boot, driver and test range were
established. Offline replay alone cannot establish those facts.

<a id="process-lookup-replies"></a>

**How to distinguish PID lookup failures**

On development main, find `kind=pid_lookup` in the [process read
outcomes](#process-field-read-receipts). The `abi17_resolve_process`
contract identifies the negotiated lookup protocol. Check `source_epoch`
against `connection_epoch`. Older files may lack these details.

| Observation | Interpretation |
| --- | --- |
| `invoked=false` | The lookup did not reach device submission. Check for a missing layout, a changed connection or an exhausted budget. |
| `transport_succeeded=false` | `status_domain=win32` and `status` record the failed call. Ignore the reply contents. |
| `transport_succeeded=true` with `lookup_reply_short` | The device call succeeded but the returned buffer was short. The compatibility error 122 is local. The native status stays null. |
| `state=complete` with `accepted=false` | Check cancellation, deadline and source changes before using the observation. |

`lookup_returned_bytes` counts control bytes reported by the call.
`lookup_reply_size` records the first four bytes as a size only when a
successful call reports between 4 and 40 bytes. It is null when the
header cannot be trusted. Both fields are omitted before submission.
`transferred_bytes` stays null for a lookup. The [budget](#process-scan-limits)
reserves 40 bytes per admitted lookup even when fewer bytes return.
A valid reply still needs the later lifetime checks.

<a id="process-field-read-receipts"></a>

**How to trace a process field read**

On development main, use the existing `!hiddenproc /json <path>` form with a
private destination. The file can contain kernel addresses and process IDs.
The scan's `read_operation_id` matches `process_reads.operation_id` in
`kn.process_reads.v1`. A report without a read log omits these fields.

* In the local file, follow each numbered `receipts` row to the `outcomes` entry
  whose `id` matches `outcome`. The table order can differ from ID order.
  Phases identify discovery, a creation hint, the first lifetime sample,
  the comparison and the second sample. A null PID means no PID was assigned.
* Scalar addresses are decimal strings. Consecutive span lengths start at that
  address. Missing bytes have no payload. A lookup has a null address, length
  zero and no spans. Start and end ticks use the collector's steady clock in
  milliseconds, independent of the wall clock used for KMON events.
* `invoked` counts calls to the observation source, including source
  admission failures, and [PID lookups](#process-lookup-replies) submitted
  to the device. Inspect `transport_win32`, `status_domain` and
  `status` separately. A null status is unknown. Only `accepted` results reached
  the parser. A late complete read can still have a rejection reason.
  `refused` counts requests beyond the [scan limit](ARCHITECTURE.md#process-field-read-receipts)
  and is separate from `recorded`.

The structured `hiddenproc.list` response and KMON `coverage.process_reads`
event omit request ranges. For KMON, parse the JSON string in
`evidence.process_reads_json`. Each summary carries at most 24 outcome groups.
`undescribed` counts rows in omitted groups. Totals cover all recorded rows.
An individual candidate's `cross_view_json` carries only the operation ID for
this join. No form exports the scalar payload. Keep summaries private too.

<a id="budget-for-paired-process-reads"></a>

**Budget for paired process reads**

On development main, read `scheduling.pair_budget` in the `!hiddenproc`
JSON report or in KMON's `cross_view_json` evidence. A single-record event repeats the
parent batch's values. The object is null when sizing did not run.
Older records may omit it.

| Field inside `pair_budget` | Meaning |
| --- | --- |
| `budget_ms` | Cooperative qualification budget after the five-second cap |
| `read_estimate_ms` | Estimated cost of one lifetime read at selection time |
| `base_limit` | Candidate limit before accounting for consecutive slow comparisons |
| `slow_comparison_ms` | Smaller of two qualifying elapsed times, the first measurement when `single_cost` is true, or null without an applied estimate |

Compare `scheduling.batch_limit` with `pair_budget.base_limit` to see
whether [the estimate](ARCHITECTURE.md#budget-for-paired-process-reads)
reduced admission. A non-null estimate can leave the limit unchanged
if the ordinary limit already fits or no complete pair is predicted.
Check `attempted`, `completed_boundaries` and `timed_successes` separately.
Only the last count requires a successful active observation.
Compare [whole-session gaps](#candidate-gaps-across-a-kmon-session)
when judging whether a smaller batch helped.

<a id="process-candidate-arrivals"></a>

**Process candidate arrivals**

Read `scheduling.arrival_reservation` in the batch or an individual
`cross_view_json` report. KMON also writes it as the JSON string
`evidence.arrival_reservation_json` on `coverage.process_reads` when the
scan has a read log. Older reports can omit it. Join on `batch` and
`source_epoch` within the same session. The scope is `candidate_arrivals`.
Each copy covers the entire batch. Count it only once.

| Field | Meaning |
| --- | --- |
| `entered` | PIDs absent from the preceding comparable roster, null when no baseline was available at selection |
| `reserved` | Places in the first-read suffix, either zero or the full arrival count |
| `attempted` | Arrivals whose first call started, including ordinary service |
| `paired` | Arrivals with two timely calls that survive source checks, including unsuccessful reads |
| `succeeded` | Arrivals credited with a first successful active observation |
| `single_cost` | One slow comparison reduced this batch specifically for the reservation |

For a measured roster check `succeeded <= paired <= attempted <= entered`.
When `entered` is null the service counts are zero. A partial roster
can change the PID difference even when no places are reserved. A
missing PID can return with the same owner. The console shows `arrivals`
or `n/a`, `reserved_arrivals`, `arrivals_attempted`, `arrivals_paired`
and `arrivals_succeeded`. Use the
[eligibility rules](ARCHITECTURE.md#process-candidate-arrivals) and the
[gap report](#candidate-gaps-across-a-kmon-session) together.

<a id="hidden-process-comparison-coverage"></a>

**Hidden-process comparison coverage**

The boundary counts apply to `oldest-boundary-v1`,
[`oldest-boundary-v2`](#hidden-process-retry-scheduling) and
[`oldest-boundary-v3`](#short-process-qualification-windows) under
`scheduling.after_policy`. The candidate count minus
`completed_boundaries` includes deferred candidates and attempts that
did not finish both calls on time within the same connection.

| JSON field under `scheduling` | Scope |
| --- | --- |
| `attempted`, `after_attempted` | Candidates that entered the first and second read respectively. A call may fail or overrun. |
| `completed_boundaries` | Both calls finished on time before cancellation and the source stayed unchanged. The identity can still be unreadable. |
| `max_completed_boundary_wait_ms` | Longest interval ending at such a completion in this batch, measured since admission to the queue or the previous completion. |
| `max_pending_boundary_wait_ms` | Longest open interval for a current candidate at scan finish, including ones without a second read. |

Use `qualification.after_attempted`, `qualification.boundary_complete`
and the record's `reason` together. A zero maximum can mean no completion
or an invalidated batch. Check the counts and `source_changed` first.
These intervals track scheduling by PID across [fresh batches](ARCHITECTURE.md#hidden-process-boundary-service).
They do not establish a process lifetime or a successful revisit.
The console summary and incomplete-coverage KMON warning include
`after_attempted`, `completed_boundaries` and `max_pending_boundary_ms`.

<a id="hidden-process-success-revisits"></a>

**Hidden-process success revisits**

Look for `scheduling.revisit_policy` set to `sampled-active-v1` on
development main. Repeat scans in the same scheduler session.
`revisit_status` is `measured` when timing is usable, even if no
candidate repeated. A missing run, changed source or inconsistent clock
gives `not_run`, `source_changed` or `clock_conflict` respectively.
Earlier reports lack this policy.

| Batch count | Interpretation | Maximum in milliseconds |
| --- | --- | --- |
| `timed_successes` | First and repeated [active observations](ARCHITECTURE.md#hidden-process-success-revisits) | None |
| `success_revisits` | Successes matching a retained lifetime key | `max_revisit_ms` between successful ends and `max_between_windows_ms` from previous end to current start |
| `open_histories` | Prior successes still pending at batch finish | `max_open_age_ms` since those successes |

Each maximum is independent and is `null` for an empty set. A measured
zero is possible. `success_revisit_measured` means at least one revisit.
The console and KMON incomplete-coverage warning include the three
counts. The console also prints `max_revisit_ms` or `n/a`.

Check `scheduling.scope` before using totals. The CLI reports a
`reported_batch`. A KMON `cross_view_json` event carries one record and
its own disposition counts, with `parent_batch` scheduling for the full
scan. Several events can share those totals. Do not sum them across
events or infer scan frequency from deduplicated output.

Each record includes `discovery_create_time` as hex or `null` and a
`qualification_visit` object. Its `state` can be `first_success`,
`revisit`, `open_history`, `without_success` or `not_measured`.
`before_started_ms` and `after_finished_ms` time the calls when attempted
on a usable clock. A failed call can still have a timestamp.

For a revisit, subtract `previous_success_ms` from the current end for
`revisit_ms` and from the current start for `between_windows_ms`.
For open history, subtract it from `scheduling.finished_ms` for
`open_age_ms`. The latter describes the last known success and cannot
identify the current PID owner. `missed_batches` includes the current batch
only while open. Unavailable values are `null`. A contradiction that
retires the prior key sets `prior_invalidated` on that record.

<a id="hidden-process-retry-scheduling"></a>

**Hidden-process retry scheduling**

On development main, look for `scheduling.policy` set to
`fair-fresh-batch-v3` for ordinary selection or `fair-fresh-batch-v4`
with [reserved arrivals](#process-candidate-arrivals). Both use
`oldest-boundary-v3` for `after_policy`.
The v2 pair also reports these retry counts. An absent field gives
no measurement. The [retry order](ARCHITECTURE.md#hidden-process-retry-scheduling)
affects both phases. The existing disposition rules still apply.

When `revisit_status` is `measured`, check that `timed_successes`,
`open_histories` and `waiting_for_first` sum to `candidates`. For a
one-record event use the parent batch for all four counts.

| Field under `scheduling` | What it counts or measures |
| --- | --- |
| `waiting_for_first` | Candidates with no retained active success at batch finish |
| `max_first_pending_ms` | Longest such wait at batch finish |
| `max_first_wait_ms` | Longest first wait ending at a successful second read in this batch |
| `retry_eligible`, `retry_attempted`, `retry_completed` | Candidates due for another try, those entering the first read and those completing both calls on time |
| `new_priority_completed` | Candidates with new API-unlisted priority completing both calls on time |

The retry and new counts include ordinary queue service. A completed
call pair can still fail to identify the candidate. The console and
KMON incomplete-coverage warning include `waiting_for_first`,
`retry_completed` and `new_priority_completed`. The console also shows
`max_first_pending_ms` or `n/a`.

In each `qualification_visit`, `retry_eligible` and `new_priority`
are flags at selection time. `first_wait_ms` applies to `first_success`
and `without_success`. It ends at the second read or batch finish,
respectively. This is a PID queue interval. Do not assign it to a
particular process lifetime. A clock conflict or source change leaves
visit intervals and their maxima null.

<a id="short-process-qualification-windows"></a>

**Short process qualification windows**

The v3 scheduling policies keep a turn across short scans. CLI reports
and KMON `cross_view_json` events expose the following fields under
`scheduling`. Use the parent batch once when reading multiple events.

| Field | Meaning |
| --- | --- |
| `before_on_time` | First reads returning before the reserved deadline, even when no identity was available |
| `admission_offset`, `after_offset` | Starting positions from 0 through 7 in the two independent cycles |
| `recover_boundary` | A previous admission phase produced no complete pair and the oldest unfinished boundary can receive priority |
| `completion_spacing` | Admission turns between the last two batches with completed pairs, zero until both exist, saturated at the 32-bit unsigned maximum |
| `recovery_delay` | Extra FIFO turns left before resuming the admission cycle, independent of wall time |

The console summary and KMON incomplete-coverage warning also include
`before_on_time`. The other fields describe the state entering the scan.
Positions 3 and 7 can serve priorities. A first call that stalls uses a
turn, while a late call after a timely prefix retains its turn. See the
[service rules](ARCHITECTURE.md#short-process-qualification-windows).
Compare `attempted`, `before_on_time`, `after_attempted` and
`completed_boundaries` before interpreting any shortfall. Each counts
a different step. A timely return alone cannot establish a lifetime.

<a id="process-candidate-turnover"></a>

**Process candidate turnover**

On development main, `!hiddenproc` includes `turnover`, `left`,
`left_waiting_for_first` and `left_open` in its summary. In the JSON
report, `scheduling.turnover` describes two calls of the same scheduler.
The scope is `adjacent_candidate_pids`. Read `source_epoch`, the
scheduler-local `batch` number and `started_ms` within one session.
The command and KMON have separate queues.

| Field | Meaning |
| --- | --- |
| `previous_finished_ms` | End of the previous qualification batch on the same clock |
| `previous`, `current` | Candidate counts before and after the list change |
| `retained`, `added`, `left` | PID intersection and the two differences. Previous equals retained plus left. Current equals retained plus added |
| `left_waiting_for_first` | Left while still waiting for a first qualified observation |
| `left_unattempted` | Subset of that first group without a first read attempt during this wait |
| `left_open` | Left after one or more misses following a success |
| `left_successful` | Left after succeeding in the previous batch |
| `max_first_to_scan_ms`, `max_open_to_scan_ms` | Longest interval in each unresolved group to this scan's start. An empty group gives `null`. A measured zero is valid |

The three groups sum to `left`. A departure only means the PID left the
candidate set. The current `coverage_complete` flag concerns this scan.
A complete empty scan can follow an unresolved wait.

With `status=compared`, both discovery inventories were complete.
With `incomplete_inventory`, use `previous_inventory_complete` and
`inventory_complete` to identify missing coverage. Counts still describe
the queues. With `no_baseline`, `source_changed`, `clock_conflict` or
`prior_clock_conflict`, the previous fields, differences and intervals
are `null`. The console prints `n/a` for unavailable counts. A report
built without scheduling has status `not_run`.

For each comparison with departures KMON submits
`coverage.process_candidates`. Read the JSON string in
`evidence.turnover_json` once per event. It has no subject PID and
is suppressed on live display. Per-record `cross_view_json` repeats the
parent batch's totals. Summing those copies would double count.
See [membership and timing](ARCHITECTURE.md#process-candidate-turnover).

<a id="process-candidates-at-kmon-shutdown"></a>

**Process candidates at KMON shutdown**

On development main, look for `coverage.process_session_end` after
`!kmon stop` in the retained events or session log. KMON submits one
aggregate if the scheduler received at least one batch, including an
empty batch, or recorded a skipped or failed scan. A session with only
misses has a `not_run` final queue. Repeating stop adds no second
aggregate. Live display is suppressed. Read the JSON string in
`evidence.session_end_json`.

The scope is `last_candidate_queue`. The session-local `batch` ordinal
includes an interrupted attempt. `source_epoch` identifies the last
accepted connection. `finished_ms` is the last returned batch's final
clock reading. `cutoff_ms` is sampled after the worker joins. Both
are monotonic clock readings in milliseconds. The event timestamp can
be later. The queue holds `candidates` PID hints at the last batch.

| Group | Start of the interval to the cutoff |
| --- | --- |
| `waiting_for_first` | Beginning of the current wait for a first success |
| `open_histories` | Last success before one or more missed batches |
| `last_successful` | Successful second read in the last batch |

For `measured` and `incomplete_inventory`, the three `count` values sum
to `candidates`. `unattempted` counts a subset of the first group.
An empty group has `max_ms=null`. Each group has six disjoint `bins`
with inclusive upper bounds in `bin_upper_ms` and a final overflow bin.
The intervals in ms are 0, 1–999, 1,000–4,999, 5,000–29,999,
30,000–59,999 and 60,000 or more. These boundaries describe a
distribution. They set no deadline.

Check `inventory_complete` before interpreting counts.
`clock_conflict` or `source_changed` leaves the groups and
`unattempted` null. `interrupted` also withholds the last batch size
and clock reading. Missing events cannot establish a zero count.
These [intervals](ARCHITECTURE.md#process-candidates-at-kmon-shutdown)
do not establish a process lifetime. Keep the final queue separate from
[departures](#process-candidate-turnover) and repeated per-record totals.

<a id="candidate-gaps-across-a-kmon-session"></a>

**Candidate gaps across a KMON session**

On development main, use a closed private KMON JSONL log containing
one `coverage.process_session_end` event. The [reader](../tools/analyze-candidate-gaps.py)
checks `candidate_gaps_json` and `session_end_json` on the same event.
No device is opened. Set the limit before measuring a workload. The
60,000 ms value here illustrates the command syntax.

```powershell
python tools/analyze-candidate-gaps.py --live-log $log
python tools/analyze-candidate-gaps.py --live-log $log --max-candidate-gap-ms 60000
python tools/analyze-candidate-gaps.py --live-log $log --max-candidate-gap-ms 60000 --require-initial-revisit
python tools/analyze-candidate-gaps.py --live-log $log --require-batches --require-initial-revisit
python tools/analyze-candidate-gaps.py --live-log $log --require-outcomes --require-initial-revisit
```

Exit 1 with no report indicates unusable input, including an older
event without the second aggregate, conflicting totals, multiple end
events or a torn log. A readable result includes the file digest and
the event's line and sequence. Without a limit, inspect `gaps.status`
before interpreting any counts. The optional limit requires a measured
session, at least one candidate, a first success for every residence
and no interval longer than the limit. Exit 3 keeps the report with
`budget.passed=false` if any of these conditions fails.

Use `--require-initial-revisit` with or without a time limit to check
that every continuing initial candidate succeeded at least twice.
The session must be measured and at least one initial candidate must
remain. With both options, both checks must pass. Exit 3 preserves the
report when the requested coverage is absent. Older events lacking
`candidate_revisits_json` remain readable. With the new option they
report `initial_revisit.status=missing` and cannot pass. A malformed
record or one that disagrees with the other aggregates gives exit 1.

Use `--require-batches` to [rebuild the session](ARCHITECTURE.md#reconciling-candidate-batches)
from the earlier `coverage.process_reads` events in file order. Keep the
entire private log. Each event needs the new `candidate_batch_json`
and the original companion evidence. Completed discovery, a nonempty
series of candidates, continuous batches, matching totals and no scan
budget stop, refused request or connection change are required.
Unrelated event sequence numbers can intervene. Contradictions return
1 without a report. A missing older field, omitted batch or partial
session returns 3. Omitting this option preserves end-only analysis.

Inspect `batches.batch_rows`, `missing_batches`, `missing_evidence` and
`not_run` before using the counts. An event lacking the new field may
also account for a missing batch. `candidate_slots` counts all candidate
appearances, including deferred ones. `candidate_ms` is null if the
integral cannot be reconstructed. `incomplete_sources` counts incomplete
discovery inputs on measured batches. `collectors` reports observed,
published and withheld rows, including any discovery before a skipped
qualification. Its stop counts are local to each collector.
`budget_stops` counts whole-scan stops separately. Counts can overlap.
No process identity is inferred from aggregate totals.

A passing batch check alone gives no minimum number of successful
visits. Add the revisit and time options when those conditions matter.
Each requested check must pass. The [device example](VALIDATION.md#candidate-batch-replay-on-2026-12-29)
includes a complete discovery with zero qualifying successes.

Use `--require-outcomes` to require the batch check plus at least one
completed boundary and a known classification for every completed
pair. This reads `candidate_outcomes_json` (`kn.candidate_outcomes.v1`).
It can pass with zero successful visits. Add `--require-initial-revisit`
to test successful returns. Inspect `batches.outcomes.passed` separately
from `batches.passed`. An earlier log can still pass the batch check
alone. Missing classifications, an empty set of completions or a
partial session prevent the outcome requirement from passing (exit 3).
Inconsistent evidence fails either batch option with exit 1.

In `batches.outcomes`, `rows` counts measured batches with a breakdown
and `missing` counts measured rows without one. `boundaries` counts
completed pairs in the available breakdowns. `completed` partitions
them by [decision](ARCHITECTURE.md#outcomes-at-completed-candidate-boundaries).
`exit_time` and `zero_threads` each count a single sign.
`exit_and_zero_threads` counts both signs once. Incomplete calls and
deferrals stay outside this partition. Do not use a later run to fill
missing reasons in an earlier log.

<a id="initial-wait-outcomes"></a>

**Explain original candidates still waiting at shutdown**

Use `--require-outcomes` or `--require-recording` above. Inspect
`batches.outcomes.initial_waits`. A missing batch, unavailable
residence history or missing outcome breakdown leaves it null.
The section can be present for a partial session. Check the
ordinary status fields and exit code separately.

| Field | Interpretation |
| --- | --- |
| `residences` | Original scheduler residences still awaiting their first success at cutoff |
| `batches` and `slots` | Returned batches and that count times the number of residences |
| `reasons` | Minimum and maximum positions per non-success reason, including `deferred` and `unpaired` |
| `guaranteed_pair_batches` | Batches in which every member of this group must have completed both calls |
| `pair_gap_upper_ms` | Upper bound on time between those completions including the first and final waits, null without a guaranteed batch |

Read each [range](ARCHITECTURE.md#explaining-initial-waits-through-cutoff)
independently. Endpoints for different reasons need not be possible
together. Completion can include a terminating process or a failed
comparison. It cannot clear `--require-initial-revisit` or satisfy a
successful-visit time limit by itself.

To check the private writer and shutdown with controlled inputs, run
the following with a current x64 controller. Keep its output private.

```powershell
python tools/analyze-record-events.py --exe $exe --require-complete --require-candidate-sessions
```

Alternatively, use `--input` with the saved `--self-test record-events`
JSON. The new requirement applies only to fixtures. It requires both a
successful schedule and a partial schedule with a missed device scan
and unavailable identities. The latter must fail the coverage tests.
Neither schedule opens a device. Do not use their `candidate_ms` as
latency. Older fixtures without `candidate_sessions` remain readable
by default. Requesting missing controls returns 1 without a report.
Use `analyze-candidate-gaps.py --live-log` for a closed device file.

To check one complete native file, use the SHA-256 kept separately
when recording closed. Do not derive the expected digest from the
copy under review.

```powershell
python tools/analyze-candidate-gaps.py --live-log $log --require-recording $savedSha256
```

`--require-recording` accepts 64 hexadecimal digits and includes the
batch and outcome requirements. It is intended for a single ordered
native recording starting at event one. Partial ring exports and
synthetic writer controls cannot establish this result. See the
[file contract](ARCHITECTURE.md#binding-a-closed-candidate-recording).

For a [rotated recording](ARCHITECTURE.md#reading-a-rotated-candidate-recording),
start with the oldest retained file and its saved digest. Repeat
`--next-log` for each later file with its own digest. Follow event
order even when slot four is followed by slot zero.

```powershell
python tools/analyze-candidate-gaps.py --live-log $first --require-recording $firstHash `
    --next-log $second $secondHash --next-log $third $thirdHash
```

This mode accepts two to five distinct, nonempty files up to 100 MiB
each. The one-file limit remains 256 MiB. Each line must fit in 8 MiB
and end with LF in its original file. Only the first row may have a
UTF-8 BOM. Keep the output private. `recording.rotations` lists each
file's digest, byte count, row count and first and last sequence.
`receipt_sha256` covers all input bytes in the order supplied.
`line` counts rows across the files. Compare the result with a
separately retained ring copy only if both cover the same events.
If a file has been overwritten, supply the remaining files in order
and check for missing sequences and batches. The session end must
still be present.

Inspect `recording.matched` for sequence, boot, source, operation and
shutdown continuity. `recording.passed` also requires complete outcomes
and no refused supplemental requests. A matched file can have partial
discovery. Add `--require-initial-revisit` to check actual revisits.
Missing sequences, context, charged supplement summaries or a final
drain prevent a match and return 3 with the available evidence. A
changed digest, malformed evidence, conflicting collectors, duplicate
or reversed sequence, or a row after the end returns 1 without a
report. An invalid digest argument returns 2. Without this option the
existing modes keep their prior file requirements.

<a id="replay-owned-visits"></a>

**Replay a fixed job alongside background scans**

Use the [owned process lab](MANUAL_TEST_CHECKLIST.md#owned-process-candidate-lab)
with one closed background file. Preserve the SHA-256 of the original
single-line report separately at close. Supply all four private files
explicitly. The [reader](../tools/analyze-owned-revisits.py) opens no
device and never resolves paths from the report.

```powershell
python -I -B tools/analyze-owned-revisits.py --report $report --sha256 $reportHash `
  --selected $ordinalLog --recording $backgroundFile --snapshot $ringExport
```

The report is limited to 16 KiB, the job ledger to 1 MiB and each
background copy to 100 MiB. Use four distinct files. The report binds
both identical background copies and the ordinal ledger by digest.
The concurrent profile expects two denied rounds, a 5,000 ms period
and a 60,000 ms gap limit. Follow with ten allowed rounds for 24 or
257 children, or 22 for 1,025. See the [24-child trial](VALIDATION.md#owned-visits-during-background-scans-on-2026-12-30),
[257-child trial](VALIDATION.md#concurrent-257-child-roster-on-2026-12-30)
and [1,025-child trial](VALIDATION.md#concurrent-1025-child-roster-on-2026-12-30).
Read `denied.expected` as a check that denied requests produced no
visits. `control_passed` also requires FIFO admission, the allowed
visits, at least 5,000 ms from finish to the next start and a positive
measured overlap with
background execution. `background.passed` independently requires a
matched complete recording and schedule, successful initial revisits
and coverage within the limit. The output includes analysis overruns
for context. The elapsed overlap cannot establish simultaneous I/O.

Compare `allowed_overlap` for entire batches with `allowed_boundary_overlap`
for individual qualification intervals. The latter counts a pair once
if its duration inside any scan is positive. `children` counts distinct
ordinals with such a pair. `repeated_children` requires two or more
overlapping pairs per child. `elapsed_ms` counts the union of the
overlaps once. `zero_ms_pairs` identifies intervals with no measurable
duration at the clock's resolution. The corresponding denied counts
describe attempts only. The control still evaluates the whole-batch
overlap, spacing, admission order and roster-wide visits.

Exit 0 requires both workloads to meet these checks. Exit 3 prints the
separate results when a criterion fails. Exit 1 withholds output for a
changed digest, incompatible profile or inconsistent evidence. Exit 2
indicates invalid arguments. Keep the [lab result](VALIDATION.md#owned-visits-during-background-scans-on-2026-12-30)
separate from the ordinary KMON and deployment evaluations.

**Replay two isolated rosters**

Use the original 31-line file with seven allowed rounds for 257
children, a stop, 22 allowed rounds for 1,025 children and a final
stop. Supply the SHA-256 of that file. The file may be up to 1 MiB.

```powershell
python -I -B tools/analyze-owned-revisits.py --isolated-pair $pair --sha256 $pairHash
```

This mode checks the shared epoch from arrivals and stop reports.
It rejects concurrent inputs. It reports `background` as null.
Exit 0 applies only to the two fixed trials, FIFO order, the 60,000 ms
comparison and distinct revisits. The shorter interval between calls
is measured independently. Exit 3 retains a failed criterion. Parse,
digest and argument errors use the same codes as the concurrent mode.
In both modes `all_first_batch` and `all_repeat_batch` are one-based.
They stay null until the last member qualifies. `deferred` sums
per-round deferrals. `unattempted` counts distinct children still
without an attempt at cutoff.

<a id="owned-replacement-trials"></a>

**Replay an isolated replacement trial**

```powershell
python -I -B tools/analyze-owned-revisits.py --isolated-turnover $trial --sha256 $trialHash
```

Supply the separately retained SHA-256 of one owned-job file up to
1 MiB. It must contain one of these pairs of sessions, each with
its own stop row.

| Continuing children | Fixed control rounds | Replacement group | Changing rounds | Lines |
| ---: | ---: | ---: | ---: | ---: |
| 193 | 2 | 64 | 7 | 11 |
| 1,017 | 8 | 8 | 22 | 32 |

`control` reports the short run, including any unserved children.
`changing.first`, `revisit` and `revisited` apply to continuing children.
`later_entered`, `later_first` and `later_missed` count replacement
residences. `later_first_max_ms` measures the longest wait to first
success. `later_max_gap_ms` also includes departure and cutoff waits.
`reported_pid_reuses` retains the producer's count. See the
[independent checks](ARCHITECTURE.md#replaying-owned-replacement-trials).

Exit 0 requires consistent evidence for both sessions, matching FIFO
order, a repeat success for every continuing child in the changing run,
all arrivals observed and gaps within 60,000 ms. The short control
does not have to finish a rotation. Exit 3 preserves unmet criteria.
Exit 1 covers contradictory evidence or a digest mismatch. Exit 2
covers invalid arguments. `background` is null. This mode makes no
claim about five-second pacing or ordinary KMON candidates.

<a id="concurrent-owned-replacements"></a>

**Replay a concurrent replacement trial**

```powershell
python -I -B tools/analyze-owned-revisits.py --replacement-report $report --sha256 $reportHash --selected $selected --recording $recording --snapshot $snapshot
```

Use the saved SHA-256 of the worker report and the three files from
the same closed session. The report binds the selected trace and
both copies of the ordinary recording. Use `--report` for concurrent
fixed rosters and `--isolated-turnover` for the standalone pair.

| Continuing | Denied rounds | Allowed rounds | New per round after the first | Total new |
| ---: | ---: | ---: | ---: | ---: |
| 193 | 2 | 10 | 64 | 576 |
| 1,017 | 2 | 22 | 8 | 168 |

In `kn.owned_turnover.v1`, `allowed` uses the same continuing and
arrival metrics as the isolated changing trial. The
`allowed_boundary_overlap` totals count distinct residences.
Read `continuing` and `later` separately. Their elapsed times and
scans can overlap. See [the counting rules](ARCHITECTURE.md#concurrent-replacement-trials).

`control_passed` requires the expected denial, FIFO order, successful
continuing repeats and arrivals, gaps at most 60,000 ms, at least
5,000 ms between selected batches and some positive overlap of an
allowed batch with an ordinary scan. Exit 0 also requires the
ordinary recording, revisit, schedule and gap checks to pass.
Exit 3 keeps measured failures visible in the report. Exit 1
rejects inconsistent evidence and exit 2 rejects invalid options.

<a id="cid-coverage-across-scans"></a>

**Check CID coverage for all process operations**

```powershell
python -I -B tools/analyze-candidate-gaps.py --live-log $log --require-recording $savedSha256 --require-cid
```

Use the digest retained at capture. The check also works with
`--next-log` and `--require-scan-period-ms`. The optional `cid`
result preserves both `operations` and `batches`. Add the following
counts to recover `operations`.

| Field | Meaning |
| --- | --- |
| `no_inventory` | The scan stopped before discovery returned inventories |
| `not_called` | A collector record exists but the stop preceded the CID call |
| `missing_history` | A collector ran without the required attempt history |
| `stopped` | The collector started and its result was withheld on a stop |
| `complete` | Complete CID publication |
| `partial` | Some hints were published from an incomplete collection |
| `failed` | An incomplete collection returned no hints and no stop was recorded |

`attempts` and `retries` count individual attempts. `recovered`
counts operations that finished complete after retry. Read
`matched_calls` and `matched_bytes` only for the operations whose
supplementary costs could be reconciled. `known_transports` counts
explicit CID transport results, including failures. A missing history
or unassignable cost prevents `matched`. `passed` additionally
requires complete CID publication for every operation. The command
still requires the recording checks to pass. An unmet requirement
returns 3 with the report. Contradictory evidence returns 1 and a
missing required option returns 2. See the [device replay](VALIDATION.md#cid-coverage-across-scans-on-2026-12-30)
for a file with complete CID coverage and no successful initial revisit.

For matched CID charges the following counters distinguish failures.

| Field | Meaning |
| --- | --- |
| `invoked_failures` | Invoked requests that the reader did not accept |
| `recorded_not_invoked` | A recorded request with no invocation |
| `refused_without_record` | A refusal counted outside the receipt list |
| `uncharged_requests` | Sum of the two categories without an invocation |
| `uncharged_bytes` | Requested bytes that were never charged to the supplement |

`failed_requests` includes all three failure categories. Transport
submission and request acceptance are independent. With incomplete
or mixed groups the charge breakdown covers only matched operations.
Check the [large roster result](VALIDATION.md#concurrent-1025-child-roster-on-2026-12-30)
before treating the refusal field alone as a measure of lost requests.

<a id="resident-image-progress"></a>

**Check final resident image progress**

```powershell
python -I -B tools/analyze-candidate-gaps.py --live-log $log --require-recording $savedSha256 --require-image-progress
```

Supply the SHA-256 saved at closure. Include any further closed files
with `--next-log` in order. The check can run together with `--require-cid`
and the scan timing checks. The output adds `image_progress`.

| Field | Meaning |
| --- | --- |
| `unloaded`, `loaded_unattempted` | No page denominator yet, or reference ready without a sweep attempt |
| `scheduled`, `traversed`, `at_end` | Attempted sweep, at least one traversal, current cursor at end |
| `total_pages`, `remaining_pages` | Known executable ranges and unvisited ranges in current cycles |
| `current`, `last_cycle` | Byte counts in current cycles and each entry's most recent completed cycle. These sets overlap |
| `last_cycle_with_gaps` | Last completed cycles with failed or skipped bytes |
| `current_gap_free` | Complete current comparisons with no pending attempt and a matching episode |
| `matched` | Recording and resident snapshot reconciled with complete details |
| `passed` | Matched, nonempty and every resident comparison currently gap-free |

A missing snapshot, omitted details or an unfinished comparison leaves
the requirement unmet (exit 3). A contradictory cursor or range fails
the read (exit 1). Missing `--require-recording` is an option error
(exit 2). The recording requirement also applies to a passing image
result. Evicted work and deferred admissions remain separate. Neither
a gap-free comparison nor a low remaining count certifies unchanged
bytes, execution or durable storage. See [worked results](VALIDATION.md#resident-image-progress-on-2026-12-30).

<a id="image-publication-diagnostics"></a>

**Check image publication diagnostics**

```powershell
python -I -B tools/analyze-candidate-gaps.py --live-log $log --require-recording $savedSha256 --require-image-publication
```

The report adds `image_publication` for the closed session. Include all
rotations with `--next-log`. Add `--require-image-progress` to also
check final resident work. Neither option opens any named artifacts.

| Field | Meaning |
| --- | --- |
| `attempted`, `read_rows`, `dropped` | All read-set admission attempts, recorded writer results and drops |
| `denied`, `abandoned` | Reservation refused, or ticket released without a finished publication |
| `drop_stages` | Counts and maximum rejected sizes at admission, or `null` when the original recording lacks this breakdown |
| `read_files`, `recipes`, `slice_claims`, `complete_batches` | Reported raw files, recipes, original claims and complete journal batches |
| `visible_ordinal_gaps` | Absent earlier ordinals exposed by later slices or an unqueued terminal |
| `unlocated_drops` | Remaining drops after subtracting visible gaps and unqueued terminal rows. A nonzero value prevents a match even with known failure stages |
| `missing_entries` | Missing entries reported inside manifests |
| `terminal_manifests`, `close_manifests` | Manifests triggered by a terminal slice or by closing an unfinished sweep |
| `sweep_claims`, `sweep_commits` | Original claims and committed manifest transactions |

`matched` requires consistent accounting with enough context to locate
losses. `passed` additionally requires nonempty work, complete read
batches and claims, all terminal manifests with claims and commits,
a closed journal and no reported drops or storage failures. A file
can reconcile and return 3. Contradictions return 1. Missing the
required digest option returns 2. For a separate check of retained
files, use `--offline !kmon journal` and `--offline !kmon replay-image`
on explicit trusted paths. See [device results](VALIDATION.md#image-publication-diagnostics-on-2026-12-30).

The final `coverage.pipeline` field `image_read_drop_stages_json` and
`drop_stages` in the image ledger and hunt store use the same
[accounting](ARCHITECTURE.md#image-read-drop-stages). An exception
before acquiring a ticket counts toward `dropped`. A policy refusal
counts toward `denied`. After admission, check `estimate_limit`,
`slice_inputs_unavailable`, `payload_limit`, `archive_failed`,
`queue_rejected` and `after_ticket_exception` against `abandoned`.
The maximum estimate and maximum encoded payload use bytes. An
absent breakdown gives no evidence for the cause of a drop.

<a id="reference-retention-failures"></a>
**Reference retention failures**

For a verified private `.knreads` payload with
`reference.capture=retention_unavailable`, inspect
`reference.capture_failure`. The [content worker](ARCHITECTURE.md#asynchronous-image-reference-content-preparation)
can prepare the comparison lease even when there is no snapshot.

| Field | Interpretation |
| --- | --- |
| `stage`, `status` | Last retention operation and its failure, such as `lease_open` and `reopen_failed` |
| `win32` | Decimal system error when available, or 995 for cancellation |
| `file_bytes`, `limit_bytes`, `read_bytes` | Available after the size query. The limit is the smaller of the caller allowance and 64 MiB. The read count includes bytes returned by incomplete reads |
| `final_bytes` | Size observed by the final check, when available |

An empty or generic older message leaves the cause unknown. Keep
`reference.persistence_failure` separate. No reference bytes, file
identity or successful recheck can be inferred from the reason.
See [controls and device results](VALIDATION.md#reference-retention-failures-on-2026-12-30).

<a id="dynamic-relocation-diagnostics"></a>
**Dynamic relocation diagnostics**

The [image publication check](#image-publication-diagnostics) groups
`coverage.image_reads.reference_dynamic_relocation` into
`image_publication.dynamic_relocation`. Counts are per read-set event.
One file can contribute many rows. A session with no reported values
returns null. Mixed present and missing fields or invalid labels are
inconsistent. A successfully published claim may explain an
incomplete comparison.

| Value | Metadata observation |
| --- | --- |
| `not_checked` | No reported outcome for this reference |
| `no_table_reported` | No table located from the available directory fields |
| `parsed` | Dynamic table parser succeeded within its supported scope |
| `load_config_unavailable`, `location_invalid`, `header_unavailable` | Could not read or locate the declared metadata |
| `table_limit`, `table_unavailable`, `invalid_table`, `unsupported_version` | Size bound, read, structural or version check stopped parsing |
| `unsupported_guard_import`, `unsupported_symbol` | First unsupported entry was a guard import control transfer or another unsupported symbol |
| `override_rejected`, `overlapping_fixups`, `range_invalid` | Function override or range checks failed |

These counts do not establish that a target read occurred or that
the loader applied a particular change. Compare the [controls and
retained inputs](VALIDATION.md#dynamic-relocation-diagnostics-on-2026-12-30).

<a id="default-recording-rotation"></a>

**Check the 100 MiB boundary**

For a fresh private recording that crossed at least one default
rotation, supply every retained file from the start in event order.

```powershell
python tools/analyze-candidate-gaps.py --live-log $first --require-recording $firstHash `
    --next-log $second $secondHash --require-default-rotation
```

The extra check requires two to five files with saved digests.
`default_rotation.boundaries` pairs each closed file's byte count
and remaining space with the next file's first sequence and raw row
size, including LF. `matched` requires each file to stay below
104,857,600 bytes and the first row of every later file to fill or
exceed the previous file's remaining space. `passed` also requires
`recording.matched`. A boundary mismatch returns 3. Oversize files
and digest errors still fail without a report. An omitted second
file is an argument error.

These checks establish consistency with the threshold. Keep
independent evidence of the actual writer, starting state and
settings. Test rows contribute to byte and sequence counts. Report
their count separately. A failed discovery or revisit requirement
can still return 3 after the rotation check passes.

<a id="candidate-discovery-timing"></a>

**Check the recorded discovery schedule**

Supply the configured delay in milliseconds after a returned scan.
Use the effective interval, which defaults to 5,000 ms.

```powershell
python tools/analyze-candidate-gaps.py --live-log $log --require-recording $savedSha256 --require-scan-period-ms 5000
```

The option accepts 1,000 through 4,294,967,295 and works with
`--next-log`. It requires at least two scans, an ordered recording,
a fixed interval, no extra requests for this group and a matching
[final schedule](ARCHITECTURE.md#matching-candidate-scans-to-the-discovery-schedule).
A count of `timed_scans` only shows that budgets had scheduled ticks.
Compare it with `attempts`. A direct caller can supply ticks without
advancing the discovery scheduler.

Replay accepts the original rotation policy and
[the second policy](ARCHITECTURE.md#resumable-discovery-scheduling).
The latter records `last_was_hidden`. A peer cannot start inside
the last process scan's dispatch-to-return interval or after cutoff.
If a peer went last, its latest dispatch must be at or after that
return. Equal ticks can describe adjacent callbacks. The final
statistics alone cannot establish every intermediate dispatch.

For a stop during a mapper phase, also inspect the final
`discovery_scheduling_json` in `coverage.pipeline`. Check
`cancelled` and `cancelled_service` against the phase's attempts
and the group's `cycle_active`, `next_phase` and `pending_since_ms`.
The last return clock excludes cancelled attempts and may refer to
an earlier cycle. The candidate timing result only compares the
process schedule and its ordering relative to peers.

Newer v2 recordings include `cpu_next_section`, the zero-based
ordinal for the next CPU integrity callback. Zero is also the idle
value. Consult `kernel_pages.cycle_active` and `next_phase` in the
group entry to distinguish a pending callback from an idle group.
The reader checks the range 0 through 11, phase accounting and
whether the reported continuation is possible at the final drain.
Older recordings omit the ordinal. The field cannot reconstruct
every intermediate section or prove that its source was available.

The optional `callback_next_section` in v2 records the position in
`hook_callbacks`. Values 0 through 6 refer to object, registry,
process, thread, image load, minifilter and executive callbacks.
Position 7 refers to the final check of the collected targets.
Zero also represents an idle cursor. Check the mapper group's
`cycle_active`, `next_phase` and `remaining_phases` together.
Before the first entry, the preceding mapper phase can leave the
group at `hook_callbacks` with six phases remaining.

The reader checks the ordinal at final drain against mapper cycles,
callback outcomes, service distributions and the closed process
intervals. A continuation requires a cursor field. Older v2 logs
without callback continuations remain readable. Phase returns can
include an unavailable source or incomplete walk. The cursor gives
no assurance that a callback was delivered or every target was
verified.

#### Callback connection controls

Run the [discovery checks](../tools/test-discovery-scheduling.py) against
the controller with no driver loaded. The worker test includes a closed
binding before entry and at all seven continuation positions.

```powershell
python tools/test-discovery-scheduling.py --exe $controller
python tools/test-discovery-scheduling.py --callback-epochs $closedReport --callback-sha256 $savedHash
```

The second command reads a closed [lab report](../tools/callback-epoch-selftest.cpp).
It never opens the device. Supply the separately recorded SHA-256 of the
original file. The reader requires 24 complete JSON lines in the original
order and format, with LF or CRLF endings and at most 4,096 bytes in all.
For each prefix length 0 through 7 the rows keep, close and replace the
connection in that order. Each fresh open advances the process-local
epoch. A closed client reports zero. The file covers 32 opens in one
fresh process. These checks cannot authenticate the producer or establish
that a surface walk took place. See the [test procedure](MANUAL_TEST_CHECKLIST.md#callback-connection-controls).

<a id="scan-phase-overlap"></a>

**Compare process waits with the first callback and last driver pass**

```powershell
python -I -B tools/analyze-candidate-gaps.py --live-log $log --require-recording $savedSha256 `
  --require-scan-period-ms 5000 --require-scan-phases
```

The optional check requires the recording and configured scan period.
It works across rotations. Read `scan_phases.first_callback` and
`scan_phases.last_driver_pass`. Each gives an elapsed duration and
outcome. A null phase means the [measurement](ARCHITECTURE.md#process-waits-across-two-discovery-phases)
was unavailable. A measured phase with null `wait_scan` and `scan`
had no positive overlap with a recorded queue wait.

For a positive overlap, `wait_scan` is one-based. In `scan`, add
`queue_before_ms` and `queue_after_ms` to the phase's
`queue_overlap_ms` to recover `queue_ms`. Preparation and execution
are separate. Compare `age_ms`, `calls` and `stopped` with the
[actual deadlines](VALIDATION.md#scan-phase-overlap-on-2026-12-30).
Use `matched` for timing availability. `passed` also requires the
recording and process schedule to pass. A missing interval or a
failed schedule returns 3. Conflicting clocks or counters return 1
without a report. Add `--require-initial-revisit` separately to
require successful revisits. Timing alone cannot prove callback
source completeness.

**Read the driver call breakdown**

When the recording includes `last_driver_pass`, the reader also
checks the last `unbacked_drivers` attempt against its phase totals
and every reconstructed process dispatch-to-return interval. It
holds three 64-bit ticks per scan while reading the bounded files.
Older recordings omit the field. A present null value at a matched
final drain means there were no driver attempts.

Inspect `scan_schedule.last_driver_pass`. Its `wait_scan` gives
the one-based process attempt whose queue wait overlapped this pass,
including attempts that expired before collection. It is null for
no positive overlap. Compare the pass `queue_overlap_ms` and
`elapsed_ms` with those under `calls`. The four possible keys
are `modules`, `directory`, `backrefs` and `type_list` in execution
order. An absent key means the call was skipped. A boolean return
describes that function alone. Check the phase outcome and source
coverage separately. `outside_calls_ms` covers the rest of the
whole pass. Overlap shows elapsed time in common with a wait and
does not attribute all the wait to that call.

In newer records the back-reference and type-list calls carry
`metadata_state` on a boolean return. `retained` means the [same symbol
generation](ARCHITECTURE.md#driver-inventory-within-a-discovery-pass)
was kept after another inventory query. This measures eligibility,
independent of cache hits and scanner success. If the back-reference
check drops the generation, the type list cannot retain it.

| State | Why metadata could not be retained |
|---|---|
| `sequence` | No eligible preceding step |
| `generation` | The source or its metadata generation changed |
| `previous_failure` | The engine recorded an index acquisition failure |
| `clock`, `window` | Reversed clock or the 10 s continuation window elapsed |
| `invalid`, `changed` | Invalid original inventory or a different ordered list |
| `unavailable` | The inventory query failed |

For a retained generation the reader can reject an impossible
gap of at least 10 s from directory return to call entry. The exact
time of the comparison within a call is unavailable. Older attempts
and calls interrupted by exceptions may lack this field.

`scan_schedule.matched` reports timing agreement. `passed` also
requires the recording and outcomes checks. Missing schedule evidence
or a mismatch leaves durations null and returns 3. Malformed input
returns 1. A missing digest option or an invalid interval returns 2.
Use `--require-initial-revisit` or `--max-candidate-gap-ms` separately
to check coverage of individual candidates.

| Field in `scan_schedule` | Milliseconds measured |
| --- | --- |
| `max_queue_ms` | Longest delay from due to dispatch |
| `max_dispatch_gap_ms` | Longest interval between successive dispatches |
| `max_between_scans_ms` | Longest time between a scan budget ending and the next starting |
| `max_end_to_return_ms` | Longest time from a budget end until its discovery phase returns |
| `last_end_to_cutoff_ms` | Time between the last budget end and the candidate cutoff |
| `overdue_at_cutoff_ms` | Time beyond the next due tick at cutoff, zero if still on time |

The same option reports `scan_schedule.deadlines` when timing matches.
It is null if the schedule cannot be reconciled. Each count covers one
stage of [expiry](ARCHITECTURE.md#candidate-scan-deadlines) under the
10,000 ms budget. A zero is meaningful only in a matched schedule.

| Counter | When the age reached the limit |
| --- | --- |
| `by_dispatch` | At or before dispatch |
| `during_preparation` | After dispatch and at or before the scanner's first tick |
| `after_start_without_calls` | Later, with no calls charged |
| `after_start_with_calls` | Later, with at least one call charged |

Only a recorded `deadline` counts. A cancellation can take precedence.
Check `batches.budget_stops` for the other reasons. The budget can expire
after work starts even if some observations succeeded. Compare the
actual batch and outcome totals. See the [background replay](VALIDATION.md#candidate-scan-deadlines-on-2026-12-29).

A balanced overall time sum can still fail validation. For example,
if an initial candidate waits for the entire session, that wait must
account for the full interval from `started_ms` to `cutoff_ms`. The
reader also checks the time available for successful candidates before
departure or shutdown. Changing the numerical gap limit cannot repair
an inconsistent log. Keep the original event for comparison with the
[recorded batch times](ARCHITECTURE.md#candidate-gaps-across-a-kmon-session).

`initial_revisit.retained` counts first-batch residences still present
without an intervening departure or invalidation. The partition is
`waiting_for_first`, `observed_once` and `revisited`. On partial
sessions the counts remain visible with `passed=false`. The
`kn.candidate_revisits.v1` record also retains the `later` cohort.
Within each cohort, `left`, `invalidated` and `tail` each report
distinct `revisited` residences and the total `repeat_successes`
after their first success. These counts cover the observed session.
They cannot establish a future deadline or a continuously live process.
See the [collection rules](ARCHITECTURE.md#distinct-candidates-with-successful-revisits).

| Field in the session report | Meaning |
| --- | --- |
| `gaps.returned`, `gaps.incomplete` | Scheduler returns and the subset with incomplete discovery |
| `gaps.no_device`, `gaps.no_inventory`, `gaps.failed` | Skipped or failed scanner calls. A scanner can fail after qualification returns |
| `gaps.candidate_ms` | Sum over batch intervals of elapsed milliseconds multiplied by candidate count |
| `cohorts.initial`, `cohorts.later` | Waits opened in the first batch and those opened later, including replacements |
| `entered`, `observed`, `unobserved` | Residences started, with a first success and without any success |
| `unattempted` | Subset of unobserved residences that never received a first read |
| `max_gap_ms` | Largest interval across the cohort or the session, including departures and the stop boundary |

Each interval group in `gaps.initial` and `gaps.later` has a count,
a total and a maximum in milliseconds. The groups are `first`,
`revisit`, `left_waiting`, `left_observed`, `invalidated`,
`tail_waiting` and `tail_observed`. An empty group has a null maximum.
The last two groups cover the same population as the final queue.

A `partial` report retains timings for the observed rosters.
`not_run`, `source_changed`, `interrupted`, `clock_conflict`,
`overflow` and `inconsistent` withhold the session durations and cohorts.
A final queue can be valid while the session is incomplete. These
[intervals](ARCHITECTURE.md#candidate-gaps-across-a-kmon-session) cover
discovered candidates only. They cannot establish that every process
was discovered or that every scheduled scan was invoked.


<a id="kmon-collection-across-timeline-clears"></a>

**KMON collection across timeline clears**

On development main, inspect the final `coverage.pipeline` row in a
retained session or its log. When KMON has a timeline at shutdown,
`evidence.final_drain` is `true` and the following evidence fields
are decimal strings. Use one final snapshot. Missing fields in earlier
builds, periodic updates or a later stop without a timeline mean the
counts are unavailable.

| Evidence field | Meaning from arm to the frozen stop position |
| --- | --- |
| `live_source_assigned` | New timeline IDs across all sources and generations |
| `live_source_read` | Rows reached by the collector, including rows filtered out before analysis |
| `live_source_missing` | IDs skipped because rows had already been evicted or cleared |
| `live_source_deferred` | IDs still beyond the collector cursor at the drain deadline |
| `live_source_clears` | Clears in the interval, including clears of an empty store |

Add read, missing and deferred to recover assigned. A clear need not lose
any rows. `source_continuity_lost` is broader and counts observed clears
as well as skipped IDs and other collection failures. Do not add it to
the three row counts. `live_analysis_dropped` refers to the downstream
queue. A read need not result in a successful classification.

For a deferred live range, `coverage.shutdown_event` labels the two
local IDs with `source_generation_after` and `source_generation_through`.
Use `deferred_source_events` across generations. Subtracting local IDs
can give a negative value. See [cursor rules](ARCHITECTURE.md#kmon-collection-across-timeline-clears)
before comparing with [process creation hints](#kmon-process-creation-hints).

<a id="kmon-timeline-source-groups"></a>

**KMON timeline source groups**

On development main, read `evidence.live_source_groups_json` in the
final `coverage.pipeline` event. For an offline check, point `$log` at
one closed, private KMON JSONL file with a single final pipeline row.

```powershell
python tools/analyze-record-events.py --live-log $log
```

The reader requires UTF-8, newline-terminated records, at most 8 MiB
per line and 256 MiB per file. It returns 0 with a private
`kn.kmon_live_sources.v1` report or 1 without a report on invalid data.
It rejects duplicate keys, a missing or repeated terminal row, an
unbalanced breakdown and inconsistent totals. The digest identifies
the bytes read. It cannot establish log authenticity or retention of
earlier events. Use the file containing the final row after rotation.

| Group in `groups` | Population |
| --- | --- |
| `ring_create`, `ring_exit`, `ring_other` | Rows from the kernel ring ingestion path |
| `label_create`, `label_exit`, `label_other` | Other rows carrying the same `kernel-live` source label |
| `other_source` | Rows with a different source |

Create and exit require a PID above 4. Lower PIDs and other actions
stay in the corresponding other group. A ring path describes how the
store accepted the record. It does not prove that the driver was active
or that a process lifetime was verified.

Within each group, `assigned` equals `read` plus `missing` plus
`deferred`. `queued` counts successful inserts. `ingested` counts
entries to analysis. `hints` counts successful create registrations
before watch filtering. `drain_ingested` and `drain_hints` are subsets
after the worker stopped. A balanced report can still contain losses.
If `balanced` is false, `groups` is null. The earlier scalar fields
remain separate evidence.

Compare the sum of the two create groups' `hints` with `received` on
the same session's [last hint snapshot](#kmon-process-creation-hints).
Use `drain_hints` for `drain_received`. The offline reader checks the
terminal source event alone. It does not infer a session join between
adjacent rows. See the [source rules](ARCHITECTURE.md#kmon-timeline-source-groups).

<a id="kmon-timeline-admission"></a>

**KMON timeline admission**

On development main, `coverage.pipeline` carries
`evidence.live_source_admission_json` at shutdown. To require this
evidence in a closed private log or both schedules of the offline test,
run the corresponding command.

```powershell
python tools/analyze-record-events.py --live-log $log --require-admission
python tools/analyze-record-events.py --exe $exe --require-complete --require-admission
```

The reader checks admission whenever present. Older source reports can
omit it unless requested. With the option, missing evidence returns 1
and no report. For log size and rotation rules see
[source groups](#kmon-timeline-source-groups).

| Field under `admission` | Meaning |
| --- | --- |
| `samples`, `failures` | Successful responses including empty reads, and attempts with no reliable response |
| `rows` | Decoded rows returned by successful reads |
| `pending_begin`, `pending_end` | Returned rows still awaiting a store decision at each boundary |
| `abandoned` | Rows left uncommitted when a batch was released |
| `direct` | Completed ring inputs outside the drain reader |
| `duplicates` | Suppressed inserts by the same seven groups as the ID report |
| `invalid`, `regressions` | Inconsistent response sequences and backward transitions between valid responses |
| `baseline` | `prior` uses the last response at arm, `first` uses the first response in this window, `none` means no successful read in the window |
| `begin`, `end` | Baseline and last response with next sequence, remaining depth, cumulative drops, rows returned and validity |
| `dropped_change`, `sequence_gaps` | Observed increase in the driver drop counter and sequences absent from these responses |

Add `pending_begin`, `rows` and `direct`. The result must equal
`pending_end` plus `abandoned` plus assignments and duplicates in
the three ring groups. Label duplicates are outside this sum. If the
balance fails the controller reports `balanced: false` and the reader
rejects the admission record.

For each endpoint subtract `remaining` from `next`. Subtract the
baseline result from the final result and then subtract the rows
returned **after** the baseline to obtain the gap count. With
`baseline=first`, exclude the first response's rows from that last
subtraction. Both interval values are null without two comparable
samples, on malformed sequences or after a counter regression.

The baseline can predate arming. An unseen legacy reset or another consumer
can change the result. Never add driver drops, sequence gaps, duplicate
counts and missing IDs to estimate total loss. See the
[observation boundaries](ARCHITECTURE.md#kmon-timeline-admission).

<a id="kmon-timeline-driver-counters"></a>

**KMON timeline driver counters**

On development main, `admission.driver` gives the counter evidence for
the [admission interval](#kmon-timeline-admission). To require a covered
baseline and counters on every successful drain, including at least one
success, use the corresponding command.

```powershell
python tools/analyze-record-events.py --live-log $log --require-driver-counters
python tools/analyze-record-events.py --exe $exe --require-complete --require-driver-counters
```

The second command runs controlled replies. Neither command starts a
driver. A required but missing observation gives exit 1 without a report.
A reset can be fully documented and still have no comparable interval.
The option accepts that case. Older source and admission records
remain readable without the new option. A malformed counter object
always fails validation.

| Field under `admission.driver` | Meaning |
| --- | --- |
| `samples` | Successful reads with a validated counter trailer inside this window |
| `begin`, `end` | Counter snapshot at each corresponding admission endpoint, or null when unavailable |
| `discontinuities` | Adjacent pairs with changed receipt coverage, connection, generation or inconsistent component progress |
| `thread_shed` | Thread events skipped before sequence assignment during the comparable interval |
| `overwritten` | Ring slots replaced before a reader removed their rows |
| `unseen_rows` | Rows drained from the ring but absent from the successful responses **after** the baseline |

Each snapshot contains `connection`, `generation` and three cumulative
counts named `thread_shed`, `overwritten` and `drained`. The interval
breakdown is null without comparable counter samples. A discontinuity
also invalidates the parent `dropped_change` and `sequence_gaps` values.
If all readings are legacy, those parent estimates can still miss resets.

For a continuous interval, `dropped_change` equals `thread_shed` plus
`overwritten`. The sequence gap equals `overwritten` plus `unseen_rows`.
For example, two skipped events, one overwritten slot and one unseen
row give an increase of three and a gap of two. The single overwritten
slot contributes to both values. An unseen row could reflect a different
reader or a failed reply. These counters cannot distinguish those causes
or identify a lost PID. See the [wire contract](ARCHITECTURE.md#kmon-timeline-driver-counters).

<a id="kmon-timeline-drain-timing"></a>

**KMON timeline drain timing**

On development main, use a closed private log with one final
`coverage.pipeline` row. The example threshold of 250,000 microseconds
is illustrative. Set a limit for the intended workload before measuring.

```powershell
python tools/analyze-record-events.py --live-log $log --require-drain-timing
python tools/analyze-record-events.py --live-log $log --max-drain-gap-us 250000
python tools/analyze-record-events.py --exe $exe --require-complete --require-drain-timing
```

The executable runs two controlled schedules. For saved fixture JSON
use `--input` with the same options. Timing applies to both schedules.
The reader accepts older records by default. Either timing option
requires measurements. Missing required evidence or malformed data
gives exit 1 without a report. A measured window can contain no calls.

`--max-drain-gap-us N` accepts an inclusive unsigned 64-bit limit.
It returns the report with `drain_gap_budget.limit_us` and `passed`.
Exit 3 means a maximum exceeded the limit or a window had no valid
reply. Check completeness separately when also using `--require-complete`.
A valid empty reply counts as an observation of the ring.

| Under `admission.timing` | Meaning |
| --- | --- |
| `clock`, `duration` | Controller steady clock in microseconds and time from arm to the stop fence |
| `before_arm` | Calls queued before arm whose outcomes arrived inside this window. Durations include the full call |
| `valid`, `empty` | Usable replies and the subset returning zero rows |
| `first`, `last` | Offsets of the first and last usable replies, both null without a reply |
| `wait`, `publish` | All attempts. Time before entering the reader and time from return or exception through admission accounting |
| `read`, `failed_read` | Reader times for success, including invalid sequences, and for failure or exception |
| `gaps` | Arm to first valid reply, between replies and last reply to fence |
| `longest_start`, `longest_failures`, `longest_invalid` | Earliest maximum gap's start offset and counts of failures and unusable responses in it |

Each distribution contains `count`, `sum`, `max` and 15 `bins`.
The inclusive upper bounds are zero, the powers of four from 1
through 16,777,216, then all larger values. The report gives
`drain_percentile_upper_us` for P50, P95 and P99. Each value is the
upper edge of the nearest-rank bucket capped at the measured maximum.
A distribution with no samples has a null maximum and null percentiles.

These [measurements](ARCHITECTURE.md#kmon-timeline-drain-timing) end at
publication in the store. They cannot establish callback delivery,
per-process visibility, or the latency of an individual device request.

<a id="kmon-process-creation-hints"></a>

**KMON process creation hints**

On development main, read `evidence.hints_json` on
`coverage.process_hints` in retained events or the KMON log. Live
display is suppressed. The scope is `ingested_create_hints`.
Use one **cumulative** snapshot per session. Adding snapshots would
count earlier receipts again. A scan emits a snapshot when receipts
changed or some remain pending. A session with at least one eligible
create also submits a final `shutdown` snapshot after the event drain.

`received` counts accepted create notifications, including repeated
PIDs. `drain_received` is the subset first ingested in the shutdown
drain. The following six counts sum to `received`.

| Group | Outcome and endpoint for `max_ms` |
| --- | --- |
| `resolved` | Start of the first extra lookup returning true |
| `unresolved` | Start of the first extra lookup returning false, including unavailable information or cancellation |
| `replaced` | Next create for the same PID before a lookup returned |
| `evicted` | Removal for capacity while pending |
| `expired` | Removal at scan preparation after the retention interval |
| `pending` | Still awaiting a lookup at the snapshot tick `at_ms` |

Each group reports `count`, the subset `with_exit_hint` and the longest
elapsed time from ingestion. An exit is a same-PID notification received
while pending. It does not prove that the original process exited.
`max_first_to_lookup_ms` uses the earliest still-pending create across
replacements. All times use controller monotonic milliseconds. Empty
groups have null maxima. If `clock_valid` is false, all durations are null.

`skipped_device`, `skipped_inventory`, `scans_failed` and `scans_returned`
count cross-view scan invocations since session start, including those
before the first create. `incomplete_returned` counts returned scans
with incomplete discovery. These counters do not cover discovery turns
that never invoked the scanner. Check [queue and timing rules](ARCHITECTURE.md#kmon-process-creation-hints)
before comparing them with [candidate departures](#process-candidate-turnover).

CI/VBS structured output is `kn-live-dbg.vbs.v2`. Unavailable values are `null`;
HVCI flags and CI debugger mode have distinct meanings. The removed v1 fields
`hvciEnforced` and `hvciDebugMode` must not be inferred from renamed booleans.

`!byovd` uses a local catalog, with optional refresh/signature/YARA work in the
console path. Inspect catalog age and source counts with `!byovd status`.
MCP `byovd.scan` does not refresh the network catalog or run a subprocess.
The benign metadata fixture tests a name/version path, not a vulnerable driver.

`!mapper` checks bookkeeping remnants; a clean ledger does not prove payload
absence. `!kpage` checks executable mappings outside known modules, and `/deep`
adds a slower PFN path. `!pool pe` and `!payload` supply independent byte/reference
evidence. Firmware-table inspection reads registrations without invoking handlers.

Native user evidence in hunt includes a bounded `native_observations` list under
`execution_evidence`. Each `kn.execution_evidence.v1` record identifies its X0
reference, X1 metadata or unqualified state. PSS/saved RIP, a thread start, a
queued APC and a raw stack value do not assert execution. CPU/code-version
fields remain null. KMON's legacy `process.execution` category carries the same
distinction in `execution_evidence_json`; it is a deduplicated reference stream.
For VAD findings, use `execution_reference_observed`, `wx_reference_observed`
and `permission_range_reference_observed` to inspect the existing correlations.
The old execution booleans remain false for these sources. This is not a trace
importer or a CPU execution/writer sensor.

KMON's `io.request_observation` events include `irp_observation_json`, a bounded
`kn.irp_observation.v1` report. It exposes the observed thread/request/stack
relations, optional cancel/pending/status fields and reference pointers, including
requests without a completion routine. Graph IDs apply only inside that event.
The final outcome stays unknown; addresses and flags do not establish a request
lifetime, a completed/cancelled operation or a deadlock. The normal KMON event
query and JSON log expose these records; routine snapshots do not print live.

Normalized external samples can be inspected without a live target:

```text
KnLiveDbg.exe --offline !kmon trace capture.kntrace /limit 64 /json
KnLiveDbg.exe --offline !kmon trace capture.kntrace /limit 64 /cursor <next_cursor> /json
```

The [trace input contract](TRACE_IMPORT.md) defines required identity, clock,
code-version and loss fields. The importer also accepts saved CPU profile
JSON from the ETL reader. Reported execution levels retain their source
scope. Changed input or page limits invalidate the cursor. Exit 1 covers an
unavailable result or a partial native page. Invalid arguments return exit 2.

### Check a private ETW collection path

`KnLiveDbg.exe --etl-canary <local-directory> [--cpu <group:number>]... [--probe-loss] [--verify-placement] [--verify-code <exe-sha256>]`
creates a new ETL and writes a JSON report to stdout before driver initialization.
Run it once with the default small events to check delivery. Add `--probe-loss`
to compare rejected writes with the private controller's loss counters and
the closed file. Exit 0 indicates a match, 1 an unavailable measurement or
discrepancy, 2 an invalid request or withheld output and 3 an output failure.
[Canary fields and replay example](TRACE_IMPORT.md#measure-delivery-from-an-owned-etw-provider)

Use [`--verify-placement`](TRACE_IMPORT.md#verify-etw-marker-placement) to check
the ETL processor and raw timestamp against each write. Report v2 includes
the [controller's observations of the writer](TRACE_IMPORT.md#check-the-writer-lifetime)
and requires a stable, densely numbered group 0. All versions skip CPUs
outside the writer's allowed mask and return 1 if any placement fails.

On x64, [`--verify-code`](TRACE_IMPORT.md#check-the-writer-context-against-the-executable)
includes those checks and compares 32 bytes starting at the writer's
captured PC with the pinned executable. The v3 marker retains the bytes and addresses.
Keep the recording and report private. Check `contexts_checked` and
deliveries separately when using `--probe-loss`.

### Replay an ETW writer report

`KnLiveDbg.exe --etl-canary-replay <local.etl> --sha256 <digest> --report <v3.json> <report-sha256> --reference-image <local.exe> <exe-sha256>`
checks three local files after the writer exits. Supply separately saved
digests and the original matched v3 report. No driver or live session is
started. The reference executable is read as data. [Capture and replay example](TRACE_IMPORT.md#replay-a-saved-writer-context)

Exit 0 means the files agree. Check `contexts_replayed` for delivered
records and `rejected_writes_reported` for attempted writes that ETW
refused. Exit 1 means replay is unavailable, 2 indicates invalid arguments
or withheld output and 3 indicates an output failure. Restricted launch
modes do not expose this native ETL reader.

### Compare a separate observation of the ETW writer

`python -B tools/record-etl-canary.py --exe <trusted.exe> --exe-sha256 <digest> --output <new-directory> [--cpu 0:N]... [--probe-loss]`
starts one pinned writer, observes its thread and checks the completed
capture. Save the returned JSON line separately. Exit 0 means the
comparison matched, 1 means the capture or comparison failed, and 2
covers usage and output errors. The recorder manages the writer's
`--witness-writer` pipe exchange.

Append `--writer-witness <writer-witness.json> <witness-sha256>` to
`--etl-canary-replay` for the four-file v2 comparison. Retain the original
`--report` and `--reference-image` arguments. A failed witness check
returns no delivered rows. [Parent observation and replay](TRACE_IMPORT.md#observe-the-writer-from-its-parent)

### Require the supervisor signature for an ETW writer

Append `--observer-statement <observer.jws> <statement-sha256> <trusted-p256-point> <challenge> <python-sha256> <package-sha256>`
after `--writer-witness <json> <sha256>`. Use the uncompressed P-256
point as 130 hex digits starting with `04`. The verifier's nonzero
challenge and each SHA-256 value are 64 hex digits. The supervisor
statement is limited to 8 KiB.

The signed comparison uses replay v3. An invalid argument returns 2.
Missing material or a mismatched signature returns 1 and no marker rows.
A matching signed launch leaves the execution grade unqualified.
[Build the observer, sign a live launch and replay it](TRACE_IMPORT.md#verify-a-signed-observer-launch)

### Require an independent writer lifetime

Use `-VerifyWriterLifetime` with the PowerShell supervisor at capture
time. Append `--require-writer-lifetime` after the last digest of
`--observer-statement` during replay. The v4 reader requires the
supervisor's signed measurements from the live process and thread
handles. A matching result sets `writer_lifetime_independently_verified`
to true and `writer_witness.writer_lifetime_source` to
`supervisor_held_handles`. The reader rejects mismatched statement
versions and leaves CPU execution unqualified.
[Capture and replay](TRACE_IMPORT.md#verify-the-etw-writer-lifetime-at-the-supervisor)

### Collect and replay managed thread samples

The Windows x64 [managed sample CLI](../tools/managed-samples.py) offers
two commands on current `main`. Use the [build and replay example](TRACE_IMPORT.md#managed-thread-samples-from-a-separate-process)
with an approved .NET 10 build and a private local directory.

- `capture` requires `--collector`, `--collector-sha256` and a new
  `--output` directory. The collector starts its own workload.
- `replay` takes `--trace`, `--sha256`, `--receipt` and
  `--receipt-sha256` from that run. Keep the pins separately.

Only a match for the selected comparison returns zero. Partial results and
unavailable runs return one. Usage and output errors return two.
Keep both streams off regular files. The result describes thread samples
and does not qualify CPU execution.

For a [managed code comparison](TRACE_IMPORT.md#compare-the-jit-code-around-managed-samples),
add `--verify-code` to capture. Keep `jit.nettrace` with the main recording
and receipt. Replay v2 requires `--jit-trace` and `--jit-sha256` in addition
to the original four arguments. The private receipt now contains method
bytes. The caller receives a pair of read indices for each matched sample.
Changed mappings, changed bytes or detected loss suppress every offset.

For a [signed managed launch](TRACE_IMPORT.md#verify-a-signed-managed-collector-launch)
supply `--signing-key` on capture and use `--collector-sha256`,
`--supervisor-key-sha256` and `--challenge` on both commands. This works
with or without the code comparison. Signed v3 replay still requires
the original files and pins for the selected mode. Check
`supervisor_signature_verified`, `collector_launch_verified` and
`target_lifetime_verified` separately from the sample status.

For [sampled JIT versions](TRACE_IMPORT.md#compare-sampled-jit-versions)
use `--track-versions` with the signing key and all three policy arguments.
The v4 replay requires `--versions` and `--versions-sha256` for the
private archive plus the four ordinary replay arguments and the policy.
The v2 JIT input options are incompatible with this mode. Check
`version_status` and `version_witness`. A zero exit requires samples
in two distinct code bodies with both load times between those samples.
The comparison covers the launched workload only.

For [collectible module address reuse](TRACE_IMPORT.md#check-address-reuse-after-module-unload),
use `--track-reuse` with the signing key and policy. Supply `--reuse`
and `--reuse-sha256` for the private v5 archive on replay alongside
the main trace, receipt, their pins and the policy. Choose one capture
mode and only its corresponding archive options. A match describes
samples in overlapping code ranges from two consecutive generations
separated by unload records and a check of the former range. Inspect
`reuse_witness`, `reuse_status` and `reuse_issues` before using it.

For [individual dynamic method unloads](TRACE_IMPORT.md#check-individual-dynamic-method-unloads),
use `--track-unload` with the signing key and policy. Replay with
`--unload` and `--unload-sha256` alongside the policy, trace, receipt
and their hashes. Use only one tracking mode per run. Inspect
`unload_witness` for a pair that reused a method ID and address.
A page can still be committed after the runtime records a method
unload. `unload_issues` explains why a lifetime remains uncertain.

For [arithmetic observations in ETW and EventPipe](TRACE_IMPORT.md#cross-check-arithmetic-thread-samples-with-etw),
use `--track-arithmetic` with the signed launch policy. Supply `--exe`
and `--exe-sha256` for the native ETL reader on capture and replay.
Replay needs the trace and receipt, plus `--arithmetic` and `--etl`
with their respective SHA-256 values. Check `matching_observer_reads`,
`thread_reuse_pairs` and the nested `arithmetic_etl` report separately.
A matched managed run remains a thread sample comparison.

To [compare a separate CPU recording](TRACE_IMPORT.md#compare-a-signed-arithmetic-run-with-a-merged-etl),
add both `--merged-etl` and `--merged-etl-sha256` to that arithmetic
replay. Retain the private `--etl` and its pin. The v8 report keeps the
signed thread result in `managed_status`. Check the overall `status`,
`merged_profile.gaps` and the pairs relative to `signed_reused_starts`.
The additional ETL has its own pin and remains unsigned. A partial or
unavailable result exits 1. Omitting both additional options keeps v7.

### Query a saved ETL profile page

For a [process and image lookup](TRACE_IMPORT.md#read-process-and-image-records-for-a-saved-sample),
use `--process-evidence --image-evidence` when saving and replaying the page.
Look at `reported_process_generation` first. If the generation is present
but `reported_image_mapping` is null, check `reported_mapping_relation`.
An image range for a numeric PID alone cannot identify the image for that
process lifetime.

Add [`--sample-schedule`](TRACE_IMPORT.md#check-the-scheduled-thread-at-a-cpu-sample)
to `--etl-profile` to compare each sampled thread with the surrounding
context switches on its CPU. Include the same option when continuing
the page or checking its digest. The offline query reports the result in
`reported_sample_schedule`. A missing duration means that the evidence
did not qualify for timing.

Use [`--sample-migration`](TRACE_IMPORT.md#check-whether-a-sampled-thread-changed-cpus)
to include the previous switch-out, even on another CPU. This selects v10
and includes the schedule, thread, process, image and CLR checks. Inspect
`reported_sample_migration` for the CPUs' relationship, raw off-CPU ticks
and when a qualifying image or CLR method loaded. Repeat the flag on each
page and on replay. The default and `--sample-schedule` formats are unchanged.

[`--clr-history`](TRACE_IMPORT.md#inspect-clr-lifetimes-at-the-same-start-address)
includes the v10 checks and selects v11. Inspect `reported_clr_history`
for the QPC distance to the enclosing load and unload, then follow
the adjacent record numbers into the saved page's `clr_records`. Method
IDs and start addresses can recur. Keep the original ETL digest and
repeat `--clr-history` when continuing or checking the page.

[`--clr-pair A B`](TRACE_IMPORT.md#compare-two-cpu-samples-across-clr-lifetimes)
selects two increasing sample ordinals in the same ETL and includes the
history checks. Omit native `--after` and `--limit`. The v12 page has
two rows and a `clr_sample_pair` comparison. Missing ordinals return
`sample_not_observed` and exit 1. The offline query returns
`reported_clr_sample_pair` even under `/limit 1`. Repeat both ordinals
when checking the page. A reused range leaves runtime bytes unverified.

For the owned .NET 10 workload, use the
[arithmetic window checker](TRACE_IMPORT.md#find-cpu-samples-around-arithmetic-address-reuse)
to select ordinals from one ETL and compare the native page with
Windows XML records. A private run without kernel samples reports
the six calculation windows and exits 1 with CPU evidence missing.
With [`sample-reuse-code`](TRACE_IMPORT.md#compare-code-at-a-reused-arithmetic-address),
the workload also records its own JIT code hashes and memory regions
before and after each calculation. Pass `--require-code` to the Python
checker to retain missing reads as gaps even on an older recording.
The native page and its execution grade stay unchanged.

In a working directory containing `capture.etl`, choose a fresh output name.
The native file redirection below preserves the report's UTF-8 bytes on
Windows PowerShell and PowerShell 7.

```powershell
$pin = (Get-FileHash -LiteralPath .\capture.etl -Algorithm SHA256).Hash
cmd.exe /d /c "KnLiveDbg.exe --etl-profile capture.etl --sha256 $pin --capture-settings --limit 8 > profile-page.json"
$page = & KnLiveDbg.exe --offline '!kmon' trace profile-page.json /limit 4 /json | ConvertFrom-Json
& KnLiveDbg.exe --etl-profile capture.etl --sha256 $pin --capture-settings --limit 8 --check-page $page.file_sha256
```

The final command checks the bytes of the whole native page. The normalized
query's `next_cursor` continues within that page. The ETL reader uses the
separate `source_page.source_next_after` value. [Source and replay fields](TRACE_IMPORT.md#query-and-reproduce-a-saved-etl-profile-page)

### Verify the author of an ETL capture statement

After the saved-page example above, use the recorder's signed statement
and the public point independently provisioned for its capture-controller
role. The point file in this example contains the 130 hexadecimal digits
of the trusted uncompressed P-256 key.

```powershell
$trustedPoint = (Get-Content -Raw -LiteralPath .\approved-recorder-p256.hex).Trim()
& KnLiveDbg.exe --etl-profile capture.etl --sha256 $pin --capture-settings --limit 8 --check-page $page.file_sha256 --capture-statement capture.knetlstatement capture_controller $trustedPoint
```

The same option works with `--etl-switches`, `--etl-disk-io` and `--etl-hard-faults`. Use `archive_witness` for a
key authorized to attest to archived bytes. A matching controller receipt
identifies the signed claims, the original ETL, the regenerated page, the
statement file and the trusted key. It records the role check separately
from the signature check. Image loader reports also require the original
capture and its recipe digest. [Signed statement fields](TRACE_IMPORT.md#verify-a-signed-capture-statement)
[Loader report example](TRACE_IMPORT.md#verify-a-retained-loader-report)

Use `--etl-rotation-set` to verify the order, file identities and any signed
controller stop for a rotating recording. Supply an explicit ordinal for
each file. Missing positions stay in the report. [Rotation inventory format and example](TRACE_IMPORT.md#verify-an-ordered-rotation-inventory)

### Replay a saved Intel PT segment

`KnPtReplay.exe` is an optional x64 Windows tool. Build it from the
repository root with Visual Studio 2022 C++ tools, CMake, Git and Python.
Give the [build script](../tools/build-intel-pt.ps1) a local Git repository
containing [Intel libipt v2.2.1](https://github.com/intel/libipt/releases/tag/v2.2.1).
It exports the pinned commit and builds a static decoder. The `-Test`
switch runs the native checks and the end-to-end CLI controls. Tests use
OpenSSL for temporary signing keys and PowerShell 7.2 or later to run
the controller signer. The test runner looks for OpenSSL on PATH and
under Git for Windows. Use `-OpenSsl` with the executable path to select
a specific copy. The reader itself uses Windows signature verification.

```powershell
git clone --depth 1 --branch v2.2.1 https://github.com/intel/libipt.git .build/libipt
pwsh -NoProfile -File tools/build-intel-pt.ps1 -Libipt .build/libipt -Test
```

Set `$reader` to the printed `KnPtReplay` path. Keep the license files with
the executable. For a [private recording](TRACE_IMPORT.md#single-segment-intel-pt-input)
set `$segment` and `$stream` to its manifest and original PT stream. Obtain
`$segmentPin` from the trusted record of the capture. Both digests below
use lowercase hexadecimal SHA-256. Write output to a console or pipe.

```powershell
& $reader --capabilities
$query = @('--segment', $segment, '--sha256', $segmentPin, '--pt', $stream)
$receipt = & $reader @query | ConvertFrom-Json
if ($LASTEXITCODE -gt 1 -or $null -eq $receipt) { throw 'Intel PT replay unavailable' }
$receipt.report | Select-Object status, gap, pt_cross_check, verified_level
$receipt.report.pt_steps
& $reader @query --check-report $receipt.report_sha256
```

Keep the original digest, both files and the same reader build. Exit 0
means the decoders agreed on the bounded path and any requested report
digest matched. Exit 1 means a partial comparison or digest mismatch.
A matching partial report stays partial. Exit 2 covers invalid input,
a missing or changed file, a failed sandbox or an invalid worker reply.
Check the exit status before consuming the receipt.

The reader has no live collection or VMI mode. Hardware support and
collector identity remain unverified. [Controlled results](VALIDATION.md#offline-intel-pt-segments)

For [indirect transfers and returns](TRACE_IMPORT.md#intel-pt-branch-targets)
inspect `pt_target_ip` and the raw TIP packet range. Compressed returns
use a TNT decision instead. The target can be the final disable point
even though that IP has no following step.

```powershell
$receipt.report.pt_steps | Where-Object { $_.PSObject.Properties['pt_target_ip'] } |
    Select-Object ip, kind, pt_target_ip, pt_tip_offset, pt_tip_bytes, pt_decision
```

#### Require a controller signature for Intel PT

Use the same `$reader` and `$query` for the saved segment. Set
`$statement` to the private [controller statement](TRACE_IMPORT.md#signed-intel-pt-controller-statement)
file. Supply `$controllerPoint` as 130 hexadecimal digits and `$sessionId`
as a lowercase UUID from the trusted capture log. Use the three options
together in the order shown.

```powershell
$signedQuery = $query + @('--statement', $statement, '--controller', $controllerPoint, '--session', $sessionId)
$bound = & $reader @signedQuery | ConvertFrom-Json
if ($LASTEXITCODE -gt 1 -or $null -eq $bound) { throw 'PT controller verification failed' }
if ($bound.schema -ne 'kn.intel_pt_replay.v2' -or
    $bound.report.pt_statement.capture_controller_statement_authenticated -ne $true) { throw 'Missing PT signature evidence' }
$bound.report | Select-Object status, gap, pt_statement, verified_level
& $reader @signedQuery --check-report $bound.report_sha256
```

A signature, identity or input mismatch stops replay with exit 2 and no
receipt. A valid signature can accompany a partial path with exit 1.
The signature covers the capture declaration. Execution and the running
collector remain unverified. For a single enabled interval the unsigned
command still emits v1.

#### Inspect code changes after Intel PT resumes

Use the same `$reader` and `$query` with a
[resumed recording](TRACE_IMPORT.md#code-versions-across-intel-pt-disable-and-enable).
The manifest must identify the active code at every pair of boundaries.
A single recording can include two to eight enabled intervals. Keep
the original stream intact, from the first PSB through STOP.

```powershell
$windows = & $reader @query | ConvertFrom-Json
if ($LASTEXITCODE -ne 1 -or $windows.schema -ne 'kn.intel_pt_replay.v3') {
    throw 'Expected a resumed Intel PT receipt'
}
$windows.report | Select-Object status, gap, pt_cross_check, verified_level
foreach ($window in $windows.report.pt_windows) {
    $window | Select-Object index, pt_from_tick, pt_to_tick, pt_unobserved_ticks,
        pt_resume_offset, pt_disable_offset, pt_code_version, pt_code_sha256
    $window.pt_steps | Select-Object ip, pt_code_offset, kind, pt_decision
}
& $reader @query --check-report $windows.report_sha256
```

When both readers agree, `gap` is `tracing_disabled` and each window
has its own steps. The top-level step array stays empty. Exit 1 is
expected even when the report digest matches. Other gaps leave no
window paths. Inspect the reason before interpreting the results.

For a signed recording, construct `$signedQuery` with the same
[three signature options](#require-a-controller-signature-for-intel-pt).
Both unsigned and signed resumed recordings use v3 receipts. Check
the signature field explicitly when authentication is required.

```powershell
$signedWindows = & $reader @signedQuery | ConvertFrom-Json
if ($LASTEXITCODE -ne 1 -or $signedWindows.schema -ne 'kn.intel_pt_replay.v3' -or
    $signedWindows.report.pt_statement.capture_controller_statement_authenticated -ne $true) {
    throw 'Expected signed evidence for the resumed recording'
}
$signedWindows.report.pt_windows | Select-Object index, pt_code_version, pt_code_sha256
```

### Replay an ordered Intel PT series

Use the [same reader build](#replay-a-saved-intel-pt-segment) for every
member. A [private series index](TRACE_IMPORT.md#ordered-intel-pt-series)
pins two to eight recordings in the order supplied. Use PowerShell 7.2
or later for these examples. Set `$metaA` and `$metaB` to the original
segment manifests, `$pinA` and `$pinB` to their independently obtained
SHA-256 digests and `$ptA` and `$ptB` to the original streams. Choose a
new local `.knptseries` path in private storage for `$index`.

```powershell
$inputs = @('--segment', $metaA, '--sha256', $pinA, '--pt', $ptA,
            '--segment', $metaB, '--sha256', $pinB, '--pt', $ptB)
$line = & $reader --prepare-series @inputs
if ($LASTEXITCODE -ne 0 -or !$line) { throw 'PT index preparation failed' }
$bytes = [Text.Encoding]::UTF8.GetBytes($line + "`n")
$indexPin = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($bytes)).ToLowerInvariant()
$file = [IO.File]::Open($index, 'CreateNew', 'Write', 'None')
try { $file.Write($bytes, 0, $bytes.Length) }
finally { $file.Dispose() }
$indexPin
```

Retain the printed digest with the approved order. Preparing the index
checks file identities and common scope. It does not decode packets or
verify a signature. To replay a saved index, supply its retained
`$indexPin` and the original files in order.

```powershell
$series = @('--series', $index, '--sha256', $indexPin,
            '--segment', $metaA, '--pt', $ptA, '--segment', $metaB, '--pt', $ptB)
$replay = & $reader @series | ConvertFrom-Json
if ($LASTEXITCODE -notin 0,1 -or !$replay) { throw 'PT series unavailable' }
$replay.report.pt_segments | Select-Object index, pt_stream_offset, report_sha256
$replay.report.pt_boundaries
& $reader @series --check-report $replay.report_sha256
```

Alternatively, `$combined` can contain the exact concatenation of the
raw streams. Keep the original manifests. For [signed replay](#require-a-controller-signature-for-intel-pt),
use the controller point and session from the approved capture log and
one statement file per member. Here the files are `$statementA` and
`$statementB`. The same signature options work with separate streams.

```powershell
$approved = @('--series', $index, '--sha256', $indexPin,
              '--controller', $controllerPoint, '--session', $sessionId, '--packed-pt', $combined,
              '--segment', $metaA, '--statement', $statementA, '--segment', $metaB, '--statement', $statementB)
$checked = & $reader @approved | ConvertFrom-Json
if ($LASTEXITCODE -notin 0,1 -or !$checked.report.pt_all_statements_authenticated) {
    throw 'PT series signature verification failed'
}
$checked.report | Select-Object status, pt_decoded_count, pt_segment_count, verified_level
```

Exit 0 means every member decoded, the boundaries agreed and any
requested digest matched. Exit 1 preserves a partial result or reports
a digest mismatch. Inspect each member's `report.gap` and each boundary's
`pt_boundary_issues`. Exit 2 rejects the request, including a wrong
member order, failed signature or incompatible capture identity.
No series claims continuous execution across recordings.

### Verify the controller's Intel PT series order

Use the [series replay inputs](#replay-an-ordered-intel-pt-series) and
a separate [series statement](TRACE_IMPORT.md#signed-intel-pt-series-inventory).
Only the capture controller should issue this statement. Replay
requires the public key and the approved hashes. It never needs the
private key.

#### Issue the statement from the capture log

From the repository root in PowerShell 7.2 or later, supply the
controller's P-256 `ECDsa` object in `$controllerKey`, its nonzero
session UUID in `$sessionId` and the original ordered index hash in
`$indexPin`. Set `$stopStatus` to `completed` or `interrupted` and
`$slotCount` to the final assigned slot number as a decimal string.
Include failed or missing slots in this count.

For each retained segment in original order, put a dictionary with
the two string fields `Ordinal` and `StatementSha256` in `$captureLog`.
Use the original one-based slot and the digest of the complete member
statement. Obtain these values from the controller's own log. Generating
them from replay files could certify a selection with missing members.
Choose a new private `.knptstatement` path for `$seriesStatement`.

```powershell
$issue = @{
    SigningKey = $controllerKey
    SessionId = $sessionId
    SeriesSha256 = $indexPin
    CaptureStop = $stopStatus
    CaptureSegmentCount = $slotCount
    Members = $captureLog
}
$signed = & ./tools/New-IntelPtSeriesStatement.ps1 @issue
$file = [IO.File]::Open($seriesStatement, 'CreateNew', 'Write', 'None')
try { $file.Write($signed.Statement, 0, $signed.Statement.Length) }
finally { $file.Dispose() }
$signed | Select-Object ControllerPoint, StatementSha256
```

The [signer](../tools/New-IntelPtSeriesStatement.ps1) checks the log's
shape and order. It receives only the controller's declarations and key.
It does not open any recording. Keep the returned statement digest
with the session and index digest in the authorized capture log.

#### Check the original slots at replay

For this two-member example use the approved series statement digest
as `$statementPin`. Obtain it and the other pins independently of the
submitted files. The same options also work with separate streams.

```powershell
$ordered = @('--series', $index, '--sha256', $indexPin,
             '--controller', $controllerPoint, '--session', $sessionId,
             '--series-statement', $seriesStatement, '--statement-sha256', $statementPin,
             '--packed-pt', $combined, '--segment', $metaA, '--statement', $statementA,
             '--segment', $metaB, '--statement', $statementB)
$verified = & $reader @ordered | ConvertFrom-Json
if ($LASTEXITCODE -notin 0,1 -or !$verified.report.pt_series_order_authenticated) {
    throw 'PT controller inventory unavailable'
}
$verified.report | Select-Object status, pt_capture_stop, pt_capture_segment_count, pt_missing_segments
$verified.report.pt_missing_ranges
$verified.report.pt_segments | Select-Object index, pt_capture_ordinal, report_sha256
& $reader @ordered --check-report $verified.report_sha256
```

Exit 2 rejects an invalid signature, a different statement file or a
mismatch with the signed inventory before decoding. Exit 1 keeps any
interrupted collection or missing slot partial, even when both paths
decode and the report digest matches. If the capture log requires this
check, never retry without the series statement.

### Inspect CPU samples from a saved ETL

```powershell
$etl = Get-Item .\capture.etl
$pin = (Get-FileHash -LiteralPath $etl.FullName -Algorithm SHA256).Hash
$page = & KnLiveDbg.exe --etl-profile $etl.FullName --sha256 $pin --limit 64 | ConvertFrom-Json
if ($null -ne $page.next_after) {
    & KnLiveDbg.exe --etl-profile $etl.FullName --sha256 $pin --after $page.next_after --limit 64
}
```

Each sample carries the raw ETW timestamp, CPU, payload thread ID, instruction
pointer and original record ordinal. Check `status`, `buffer_comparison` and
the reported loss counters before interpreting the page. A buffer-count
mismatch returns `partial` and exit 1. [ETL fields and limits](TRACE_IMPORT.md#saved-windows-cpu-samples)

Use `--capture-settings` to inspect the collector records surrounding a
sample. The same option on `--etl-switches` reports the group-mask witnesses
for each switch. A reported timer period uses 100-nanosecond units.

```powershell
$etl = Get-Item .\capture.etl
$pin = (Get-FileHash -LiteralPath $etl.FullName -Algorithm SHA256).Hash
$page = & KnLiveDbg.exe --etl-profile $etl.FullName --sha256 $pin --capture-settings --limit 8 | ConvertFrom-Json
$page.capture_settings.records | Select-Object record_ordinal, kind, opcode, profile_source_name
$page.samples | Select-Object sample_ordinal, @{Name='TimerPeriod100ns'; Expression={$_.capture_setting_evidence.timer_bracket.reported_period_100ns}}
$switches = & KnLiveDbg.exe --etl-switches $etl.FullName --sha256 $pin --capture-settings --limit 8 | ConvertFrom-Json
$switches.switches | Select-Object switch_ordinal, capture_setting_evidence
```

Look up each witness by its original record ordinal in the manifest.
[Capture settings and limits](TRACE_IMPORT.md#read-recorded-capture-settings)

Add `--thread-evidence` to inspect the nearest start, end or rundown records
for each sampled TID. `paired_record_pid` is populated when both source
records agree and coverage permits the comparison.

```powershell
& KnLiveDbg.exe --etl-profile $etl.FullName --sha256 $pin --limit 8 --thread-evidence
```

Use `--image-evidence` to include the thread boundaries and check which
recorded image range contains the sampled IP in the same PID. Look up each
witness ordinal in `image_records`. A null `reported_rva` leaves the
association unresolved. Keep the report private because it carries the
original file names. [Image evidence fields](TRACE_IMPORT.md#locate-image-records-for-a-sampled-ip)

```powershell
& KnLiveDbg.exe --etl-profile $etl.FullName --sha256 $pin --limit 8 --image-evidence
```

Use `--process-evidence` to follow the thread's payload PID to the process
records around a CPU sample. This example also checks whether the loader
records supporting its RVA lie inside the recorded process generation.

```powershell
$page = & KnLiveDbg.exe --etl-profile $etl.FullName --sha256 $pin --process-evidence --image-evidence --limit 64 | ConvertFrom-Json
$sample = $page.samples | Where-Object { $null -ne $_.process_evidence.recorded_generation } | Select-Object -First 1
if ($null -ne $sample) {
    $sample.process_evidence
    $ordinals = @($sample.process_evidence.before_record, $sample.process_evidence.after_record)
    $page.process_records | Where-Object { $_.record_ordinal -in $ordinals }
    $sample.image_process_evidence
}
```

Use the same digest and options with `--after $page.next_after` to continue
when `next_after` has a value.
[Process generation fields and limits](TRACE_IMPORT.md#match-a-sample-to-a-recorded-process-generation)

### Compare a sampled image with an explicit PE file

Pass the local reference path and its SHA-256 together. Use the digest of the
specific build under review and keep the recorded leaf name when copying
the file. The following example lists the samples on one page that have
file-backed reference bytes.

```powershell
$etl = Get-Item .\capture.etl
$pe = Get-Item .\reference\msvcrt.dll
$pin = (Get-FileHash -LiteralPath $etl.FullName -Algorithm SHA256).Hash
$pePin = (Get-FileHash -LiteralPath $pe.FullName -Algorithm SHA256).Hash
$page = & KnLiveDbg.exe --etl-profile $etl.FullName --sha256 $pin --reference-image $pe.FullName $pePin --limit 128 | ConvertFrom-Json
$page.reference_image
$page.samples | Where-Object { $null -ne $_.reference_evidence.reference_window } |
    Select-Object sample_ordinal, reference_evidence
```

Continue with `--after $page.next_after` when the cursor has a value, using
the same reference and ETL. Each window hash belongs to the supplied file.
[Reference comparison fields](TRACE_IMPORT.md#compare-a-recorded-image-with-a-pinned-pe)

To include the build identity recorded by the trace merger, add
`--build-evidence`. With the same ETL, PE and digests as above, the following
page shows which samples have matching RSDS markers at both image boundaries.

```powershell
$page = & KnLiveDbg.exe --etl-profile $etl.FullName --sha256 $pin --build-evidence --reference-image $pe.FullName $pePin --limit 128 | ConvertFrom-Json
$page.reference_build
$page.samples | Where-Object { $_.build_evidence.relation -eq 'paired_merge_build' } |
    Select-Object sample_ordinal, build_evidence, reference_evidence
```

Omit `--reference-image` and its two arguments to inspect the ETL markers
alone. [Merge-time build fields](TRACE_IMPORT.md#compare-merge-time-build-identifiers)

### Inspect disk I/O from a saved ETL

Read a local capture using the SHA-256 supplied with it. The three operation
summaries cover the whole file even when `--limit` selects one event.

```powershell
$etl = (Get-Item -LiteralPath .\case.etl).FullName
$pin = (Get-Content -LiteralPath .\case.etl.sha256 -Raw).Trim()
$page = & KnLiveDbg.exe --etl-disk-io $etl --sha256 $pin --limit 1 | ConvertFrom-Json
$page.operations | Select-Object operation, initiations, completions, transfer_bytes, first_longest_response
```

The longest-response entry identifies the original completion record. Its
counter and the header frequency allow a conversion to milliseconds. Check
`status` and the loss counters before using the totals. [Field definitions, paging and timing example](TRACE_IMPORT.md#read-saved-disk-io-response-times)

### Inspect hard page faults from a saved ETL

Each page includes the total observed read bytes and the first fault with the
longest measured interval across the file. The original event ordinal identifies
the record even when it falls on another page.

```powershell
$etl = Get-Item -LiteralPath '.\case.etl'
$pin = (Get-Content -LiteralPath '.\case.etl.sha256' -Raw).Trim()
$page = & KnLiveDbg.exe --etl-hard-faults $etl.FullName --sha256 $pin --limit 16 | ConvertFrom-Json
$page.fault_summary | Select-Object timed_faults, untimed_faults, read_bytes, longest_fault_ties
$page.hard_faults | Select-Object record_ordinal, faulting_thread_id, byte_count, timing_status, elapsed_qpc_ticks
```

Check `status` and the loss counters when comparing captures. [Event fields and timing units](TRACE_IMPORT.md#read-saved-hard-page-faults)

### Inspect scheduling during one hard page fault

Pass the one-based `fault_ordinal` from a hard-fault row. To inspect the
longest timed fault in the file, use the ordinal in the summary.

```powershell
$longest = $page.fault_summary.first_longest_fault
if ($null -ne $longest) {
    $detail = & KnLiveDbg.exe --etl-hard-faults $etl.FullName --sha256 $pin --schedule-of $longest.fault_ordinal | ConvertFrom-Json
    $detail.fault_schedule | Select-Object status, on_cpu_ticks, off_cpu_ticks
    $detail.fault_schedule.intervals | Select-Object relation, start, end, overlap_ticks, readiness
}
```

`covered` means that the faulting thread's on-CPU and off-CPU intervals
account for the entire reported fault duration. Select a single fault per
call. Paging the ordinary list still uses `--after` and `--limit`.
The detail page also supports `--check-page` and `--capture-statement`.
[Measurement requirements](TRACE_IMPORT.md#scheduling-during-a-hard-page-fault)

### Measure hard faults during a recorded activity

Pass the one-based original ETL record numbers of a Start event and a Stop
event. The following pair is from the pinned TaskbarLatency recording.
[Recording and validation](VALIDATION.md#hard-fault-time-inside-activity-markers-on-2026-11-22)

```powershell
$result = & KnLiveDbg.exe --etl-hard-faults $etl.FullName --sha256 $pin --activity-window 339732 374019 | ConvertFrom-Json
$result.activity_window | Select-Object status, window_ticks, fault_union_ticks, candidate_faults
$result.hard_faults | Select-Object fault_ordinal, record_ordinal, elapsed_qpc_ticks
```

To find the boundaries emitted by the thread from a hard-fault row, page
through its activity markers. The query accepts `--after` and `--limit`.
Use the nested event's `record_ordinal` as an endpoint. Keep the source
file and its pin together throughout the investigation.

```powershell
$faultPage = & KnLiveDbg.exe --etl-hard-faults $etl.FullName --sha256 $pin --after 6 --limit 1 | ConvertFrom-Json
$faultTid = $faultPage.hard_faults[0].faulting_thread_id
$cursor = 0
do {
    $markers = & KnLiveDbg.exe --etl-hard-faults $etl.FullName --sha256 $pin --activity-markers --thread-id $faultTid --after $cursor --limit 128 | ConvertFrom-Json
    $markers.markers | ForEach-Object { $_.event } |
        Select-Object record_ordinal, provider_guid, activity_id, task, opcode, header_process_id, header_thread_id
    $cursor = $markers.next_after
} while ($null -ne $cursor)
```

Use `--check-page` to verify an exact replay. The receipt retains both
requested record numbers. [Window and coverage rules](TRACE_IMPORT.md#hard-faults-inside-an-activity-window)

### Compare an activity across two recordings

Select a Start and Stop in each ETL using the marker query above. Supply the
SHA-256 values retained for the two inputs and the reader. This example uses
the original record numbers from the x64 and x86 PerfView fixtures. Run it
in the repository with Python 3.11 or later and an existing private output
directory. [Fixture pins and measurements](VALIDATION.md#activity-duration-across-two-recordings-on-2026-11-22)

```powershell
$reader = (Get-Item .\x64\Release\KnLiveDbg.exe).FullName
$query = @(
    '--exe', $reader, '--exe-sha256', $readerPin,
    '--baseline', $baselineEtl, $baselinePin, '135036', '135051',
    '--candidate', $candidateEtl, $candidatePin, '122133', '122302'
)
$receipt = python -B tools/compare-etl-activities.py @query --output .\private\activity-pair.json | ConvertFrom-Json
$report = Get-Content -LiteralPath .\private\activity-pair.json -Raw | ConvertFrom-Json
$report.comparison.activity_duration
$report.comparison.observed_hard_fault_union
python -B tools/compare-etl-activities.py @query --check-report $receipt.report_sha256
```

The output path must be new. Exit 0 means both time differences qualified.
Exit 1 retains a limited comparison or indicates a replay digest mismatch.
Check the receipt's `status` and `comparison_status` separately. Exit 2
reports invalid arguments, an unusable reader pin or an output failure.
`--timeout-ms` sets the per-query deadline, with a default of 240,000 ms.
[Comparison fields and scope](TRACE_IMPORT.md#comparing-activity-windows-across-recordings)

### Check the same markers with Microsoft TraceProcessor

In a Visual Studio 2022 Developer PowerShell with MSBuild and NuGet, build the
x64 adapter. Restore uses the committed .NET Framework 4.8 package lock.
Keep the resulting ZIP and its SHA-256 together for replay.

```powershell
MSBuild tools\TraceProcessorMarkers\TraceProcessorMarkers.csproj /restore /t:PackageAdapter /p:Configuration=Release
$adapter = (Get-Item .\.build\traceprocessor-markers\TraceProcessorMarkers.zip).FullName
$adapterPin = (Get-FileHash -LiteralPath $adapter -Algorithm SHA256).Hash
$sdkQuery = @('--traceprocessor', $adapter, $adapterPin)
$checked = python -B tools/compare-etl-activities.py @query @sdkQuery --output .\private\activity-pair-sdk.json | ConvertFrom-Json
$report = Get-Content -LiteralPath .\private\activity-pair-sdk.json -Raw | ConvertFrom-Json
$report.traceprocessor.baseline.correspondence
$report.traceprocessor.candidate.correspondence
python -B tools/compare-etl-activities.py @query @sdkQuery --check-report $checked.report_sha256
```

Use the `$query` from the preceding example. The receipt gives a native
`comparison_status` and a separate `traceprocessor_status`. Exit 0 also
requires both pairs of marker headers to match unique SDK rows. Each
attempt identifies its native page by hash. [SDK table, filters and limits](TRACE_IMPORT.md#traceprocessor-marker-correspondence)

### Measure a caller waiting for a worker

Run this example in an x64 Visual Studio Developer PowerShell at the
repository root. Use a new private output directory and an existing Release
reader. The recorder starts one in-process Windows ETW session per run.

```powershell
New-Item -ItemType Directory -Path .\private\handoff -Force | Out-Null
cl /nologo /std:c++17 /EHsc /O2 /W4 /WX /DUNICODE /D_UNICODE /Fo:private\handoff\recorder.obj /Fe:private\handoff\recorder.exe tools\etl-statement-capture.cpp
$recorder = (Get-Item .\private\handoff\recorder.exe).FullName
$reader = (Get-Item .\x64\Release\KnLiveDbg.exe).FullName
$recorderPin = (Get-FileHash -LiteralPath $recorder -Algorithm SHA256).Hash
$readerPin = (Get-FileHash -LiteralPath $reader -Algorithm SHA256).Hash
$tool = 'tools/measure-etl-handoff.py'
$plan = python -B $tool plan --pairs 8 --steps 20000 --baseline-ms 0 --candidate-ms 25 --recorder-sha256 $recorderPin --exe-sha256 $readerPin --output .\private\handoff\plan.json | ConvertFrom-Json
$capture = python -B $tool capture --plan .\private\handoff\plan.json --plan-sha256 $plan.plan_sha256 --recorder $recorder --output .\private\handoff\originals.zip | ConvertFrom-Json
$query = @('replay', '--package', '.\private\handoff\originals.zip', '--sha256', $capture.package_sha256, '--plan-sha256', $plan.plan_sha256, '--exe', $reader)
$receipt = python -B $tool @query --output .\private\handoff\report.json | ConvertFrom-Json
$report = Get-Content -LiteralPath .\private\handoff\report.json -Raw | ConvertFrom-Json
$report.changes.activity
$report.changes.join_timer_overlap
python -B $tool @query --check-report $receipt.report_sha256
```

Register 2 to 16 pairs. Each thread performs 1 to 1,000,000 iterations per
run. Each timer accepts 0 to 1,000 ms. To measure variation with identical
settings, register a second plan with both timers set to 0. Keep the plan
digest when registering and the archive digest when capturing. Each named
output must be new. The capture receipt counts retained ETLs. Replay reports
planned and measured pairs, signed differences per pair, and medians by
which condition ran first. Exit 1 preserves a partial study or reports a
digest mismatch. Exit 2 reports an admission, argument or output failure.
[Timing fields and interpretation](TRACE_IMPORT.md#paired-timing-of-an-owned-thread-handoff)

### Identify the last prerequisite at a thread join

From an x64 Visual Studio Developer PowerShell at the repository root,
choose a new private output directory. This example compares two worker
timer settings while requesting the same 25 ms pause on the caller.

```powershell
$out = '.\.build\handoff-join-example'
New-Item -ItemType Directory -Path $out -ErrorAction Stop | Out-Null
cl /nologo /std:c++17 /EHsc /O2 /W4 /WX /DUNICODE /D_UNICODE "/Fo:$out\recorder.obj" "/Fe:$out\recorder.exe" tools\etl-statement-capture.cpp
$recorder = (Get-Item "$out\recorder.exe").FullName
$reader = (Get-Item .\x64\Release\KnLiveDbg.exe).FullName
$recorderPin = (Get-FileHash -LiteralPath $recorder -Algorithm SHA256).Hash
$readerPin = (Get-FileHash -LiteralPath $reader -Algorithm SHA256).Hash
$tool = 'tools/measure-etl-handoff.py'
$plan = python -B $tool plan --pairs 8 --steps 20000 --baseline-ms 2 --candidate-ms 80 --caller-delay-ms 25 --recorder-sha256 $recorderPin --exe-sha256 $readerPin --output "$out\plan.json" | ConvertFrom-Json
$capture = python -B $tool capture --plan "$out\plan.json" --plan-sha256 $plan.plan_sha256 --recorder $recorder --output "$out\originals.zip" | ConvertFrom-Json
$query = @('replay', '--package', "$out\originals.zip", '--sha256', $capture.package_sha256, '--plan-sha256', $plan.plan_sha256, '--exe', $reader)
$receipt = python -B $tool @query --output "$out\report.json" | ConvertFrom-Json
$report = Get-Content -LiteralPath "$out\report.json" -Raw | ConvertFrom-Json
$report.join_path_summary.last_prerequisites
$report.join_path_summary.changes.exposed_worker
python -B $tool @query --check-report $receipt.report_sha256
```

Passing `--caller-delay-ms 0` records both probes and skips the caller
pause. The v2 report identifies the original probe rows and bounds the
worker time exposed after caller arrival. Add `--join-path` to a v1
archive's replay command to derive bounds from its original ten events.
The default replay of that archive reproduces the v1 report. [Field definitions](TRACE_IMPORT.md#critical-path-at-a-joined-worker)

### Measure scheduling during a thread join

From an x64 Visual Studio Developer PowerShell at the repository root,
use a new private directory for the plan, original ETLs and report.
This example gives the caller a 30 ms pause and changes the worker's
requested timer from 2 to 180 ms.

```powershell
$out = '.\.build\handoff-scheduling-example'
New-Item -ItemType Directory -Path $out -ErrorAction Stop | Out-Null
cl /nologo /std:c++17 /EHsc /O2 /W4 /WX /DUNICODE /D_UNICODE "/Fo:$out\recorder.obj" "/Fe:$out\recorder.exe" tools\etl-statement-capture.cpp
if ($LASTEXITCODE -ne 0) { throw 'Recorder build failed' }
$recorder = (Get-Item "$out\recorder.exe").FullName
$reader = (Get-Item .\x64\Release\KnLiveDbg.exe).FullName
$recorderPin = (Get-FileHash -LiteralPath $recorder -Algorithm SHA256).Hash
$readerPin = (Get-FileHash -LiteralPath $reader -Algorithm SHA256).Hash
$tool = 'tools/measure-etl-handoff.py'
$plan = python -B $tool plan --observe-scheduling --pairs 4 --steps 20000 --baseline-ms 2 --candidate-ms 180 --caller-delay-ms 30 --recorder-sha256 $recorderPin --exe-sha256 $readerPin --output "$out\plan.json" | ConvertFrom-Json
$capture = python -B $tool capture --plan "$out\plan.json" --plan-sha256 $plan.plan_sha256 --recorder $recorder --output "$out\originals.zip" | ConvertFrom-Json
$query = @('replay', '--package', "$out\originals.zip", '--sha256', $capture.package_sha256, '--plan-sha256', $plan.plan_sha256, '--exe', $reader)
$receipt = python -B $tool @query --output "$out\report.json" | ConvertFrom-Json
$report = Get-Content -LiteralPath "$out\report.json" -Raw | ConvertFrom-Json
$report.timing_status
$report.scheduling_summary.measured_pairs
$report.scheduling_summary.changes.caller_residency
python -B $tool @query --check-report $receipt.report_sha256
```

With `--observe-scheduling`, the caller pause defaults to zero. The
recorder starts a private ETW session and profiles its own two waiting
threads. Each original ETL travels with its recorder outcome in the
archive. Replay returns exit 1 for a partial study and retains the
available wall-time measurements when a dispatch read or wait-chain
query fails. Use `observations[].measurement.scheduling` for the
counter values, Win32 statuses, query intervals and source record numbers.
[How to read the bounds](TRACE_IMPORT.md#scheduler-evidence-at-a-thread-join)

### Retain independent table rows for a thread handoff

Use the variables from the preceding capture in the same x64 Developer
PowerShell. Build the marker adapter once, then keep its ZIP and SHA-256
with the plan and archive. This replay works with v1, v2 and v3 handoff
archives.

```powershell
MSBuild tools\TraceProcessorMarkers\TraceProcessorMarkers.csproj /restore /t:PackageAdapter /p:Configuration=Release
if ($LASTEXITCODE -ne 0) { throw 'Marker adapter build failed' }
$adapter = (Get-Item .\.build\traceprocessor-markers\TraceProcessorMarkers.zip).FullName
$adapterPin = (Get-FileHash -LiteralPath $adapter -Algorithm SHA256).Hash
$sdkArgs = @('--traceprocessor', $adapter, $adapterPin)
$sdkReceipt = python -B $tool @query @sdkArgs --output "$out\report-sdk.json" | ConvertFrom-Json
$sdkReport = Get-Content -LiteralPath "$out\report-sdk.json" -Raw | ConvertFrom-Json
$first = $sdkReport.observations[0].traceprocessor.correspondence
$first.marker_links | Select-Object -First 4 record_ordinal, status, matching_table_rows
$first.phase_intervals.activity
$sdkReport.traceprocessor.changes.activity
python -B $tool @query @sdkArgs --check-report $sdkReceipt.report_sha256
```

The receipt reports the native study status, SDK correspondence and
the number of pairs timed independently. Exit 1 preserves a partial study,
an unconfirmed SDK comparison or a report digest mismatch. Exit 2
reports input admission or output failure. Replay without `--traceprocessor`
keeps the native report format. [Table coordinates, clocks and limits](TRACE_IMPORT.md#independent-table-rows-and-phase-timing-for-a-thread-handoff)

To verify each saved coordinate, run the Windows ETW oracle and query
the SDK again with a separate filter per task.

```powershell
cl /nologo /std:c++17 /EHsc /O2 /W4 /WX "/Fo:$out\oracle.obj" "/Fe:$out\oracle.exe" tools\etl-hard-fault-oracle.cpp
if ($LASTEXITCODE -ne 0) { throw 'ETW reader build failed' }
python -B tools/test-etl-handoff.py --package "$out\originals.zip" --sha256 $capture.package_sha256 --plan-sha256 $plan.plan_sha256 --exe $reader --oracle "$out\oracle.exe" --traceprocessor $adapter $adapterPin --check-marker-report --check-controls
```

### Measure timer pending time at a thread join

Run this example from the repository root in x64 Developer PowerShell.
It compares two worker timer settings with the same fixed work, caller
pause and observer schedule. Use a fresh output directory per study.

```powershell
$out = '.\.build\handoff-timer-example'
New-Item -ItemType Directory -Path $out -ErrorAction Stop | Out-Null
cl /nologo /std:c++17 /EHsc /O2 /W4 /WX /DUNICODE /D_UNICODE "/Fo:$out\recorder.obj" "/Fe:$out\recorder.exe" tools\etl-statement-capture.cpp
if ($LASTEXITCODE -ne 0) { throw 'Recorder build failed' }
$tool = 'tools/measure-etl-handoff.py'
$recorder = (Get-Item "$out\recorder.exe").FullName
$reader = (Get-Item .\x64\Release\KnLiveDbg.exe).FullName
$recorderPin = (Get-FileHash -LiteralPath $recorder -Algorithm SHA256).Hash
$readerPin = (Get-FileHash -LiteralPath $reader -Algorithm SHA256).Hash
$plan = python -B $tool plan --observe-timer --pairs 4 --baseline-ms 2 --candidate-ms 180 --caller-delay-ms 30 --recorder-sha256 $recorderPin --exe-sha256 $readerPin --output "$out\plan.json" | ConvertFrom-Json
$capture = python -B $tool capture --plan "$out\plan.json" --plan-sha256 $plan.plan_sha256 --recorder $recorder --output "$out\originals.zip" | ConvertFrom-Json
$query = @('replay', '--package', "$out\originals.zip", '--sha256', $capture.package_sha256, '--plan-sha256', $plan.plan_sha256, '--exe', $reader)
$receipt = python -B $tool @query --output "$out\report.json" | ConvertFrom-Json
$report = Get-Content -LiteralPath "$out\report.json" -Raw | ConvertFrom-Json
$report.timer_path_summary.changes.timer_pending
python -B $tool @query --check-report $receipt.report_sha256
```

The receipt's `timer_path_pairs` counts pairs with enough evidence in
both arms. The summary gives the lower and upper bounds on the median
candidate-minus-baseline change in nanoseconds. The plan also accepts
`--observe-scheduling` to measure the caller's off-CPU time in the same
run. [Timer bounds and source events](TRACE_IMPORT.md#timer-signal-on-the-callers-join-path)

### Compare two caller delays at a worker join

Use the recorder and reader paths `$recorder` and `$reader` from
[the handoff example](#measure-a-caller-waiting-for-a-worker).
Run at the repository root. This starts eight private recordings
of the fixture in a new directory. Keep the output local.

```powershell
$out = [IO.Directory]::CreateDirectory([IO.Path]::Combine([IO.Path]::GetTempPath(), [guid]::NewGuid().ToString('N'))).FullName
$tool = 'tools/measure-etl-handoff.py'
$rp = (Get-FileHash -LiteralPath $recorder -Algorithm SHA256).Hash
$ep = (Get-FileHash -LiteralPath $reader -Algorithm SHA256).Hash
$plan = python -B $tool plan --pairs 4 --baseline-ms 100 --candidate-ms 330 --caller-delay-ms 20 --long-caller-ms 520 --timeout-ms 120000 --recorder-sha256 $rp --exe-sha256 $ep --output "$out\plan.json" | ConvertFrom-Json
if ($LASTEXITCODE -ne 0) { throw 'Registration failed' }
$saved = python -B $tool capture --plan "$out\plan.json" --plan-sha256 $plan.plan_sha256 --recorder $recorder --output "$out\originals.zip" | ConvertFrom-Json
if ($LASTEXITCODE -eq 2) { throw 'Acquisition failed' }
$query = @('replay', '--package', "$out\originals.zip", '--sha256', $saved.package_sha256, '--plan-sha256', $plan.plan_sha256, '--exe', $reader)
$receipt = python -B $tool @query --output "$out\report.json" | ConvertFrom-Json
if ($LASTEXITCODE -eq 2) { throw 'Replay failed' }
$report = Get-Content -LiteralPath "$out\report.json" -Raw | ConvertFrom-Json
$comparison = $report.caller_contrast
$comparison.exposure_blocks
$comparison.interaction_ns.exposed_worker
$comparison.blocks | Select-Object block, first_caller, first_worker, exposure_reason
python -B $tool @query --check-report $receipt.report_sha256
```

`--long-caller-ms` selects a v5 plan and v7 report. Register 4, 8,
12 or 16 worker pairs in total. The long pause must exceed the short
pause (`--caller-delay-ms`, default zero) and be at most 1,000 ms.
Each block compares the same two worker delays twice with one seed.
Eight pairs cover all four combinations of caller and worker order.

Read `compared_blocks` against `caller_blocks` in the receipt.
For each block, subtract the long-pause worker change from the
short-pause worker change. Both changes are candidate minus baseline.
A positive activity result means the signed difference was larger
with the shorter pause. Decreasing the candidate timer can reverse
the sign. Compare both original pairs and the
[exposure bounds](ARCHITECTURE.md#caller-delay-and-worker-exposure)
before interpreting it. A missing recording leaves its block in the
denominator. Exit 1 retains partial results or reports a digest mismatch.
An admission or output failure returns 2.

The optional timer and scheduling observations work with either
pause. Register both to use `--timer-residency` on replay. If you
request [independent table rows](#retain-independent-table-rows-for-a-thread-handoff),
a block also needs agreement on both worker pairs.

### Compare changes along the critical path of a worker join

Use the saved archive and `$tool`, `$query` and `$out` from
[the two caller delays](#compare-two-caller-delays-at-a-worker-join).
Choose a new report name. The replay reads the original ETLs again.

```powershell
$pathReport = Join-Path $out 'critical-path.json'
$savedPath = python -I -B $tool @query --critical-path --output $pathReport | ConvertFrom-Json
if ($LASTEXITCODE -eq 2) { throw 'Critical path replay failed' }
$study = Get-Content -LiteralPath $pathReport -Raw | ConvertFrom-Json
$paths = $study.critical_path_changes
$paths.pair_counts
$paths.block_counts
$paths.path_blocks[0].path_comparison.largest_change
$paths.path_pairs[0].path_comparison.offset_witness
python -I -B $tool @query --critical-path --check-report $savedPath.report_sha256
```

The v8 report compares the candidate with the baseline in every pair.
With two caller pauses it also compares the short-pause change with the
long-pause change. Without two pauses, read `path_pairs` only. For the
original ten-event plan, this option includes `--join-path`.
Register `--observe-timer` before capture to separate the pending timer
from the rest of the exposed worker interval. If that observation fails,
the affected comparison stays unavailable. A replay without
`--critical-path` keeps the earlier report format.

Read `largest_change.supporting` for the phase that changed most in the
direction of the total, across all allowed timings. A tie can leave this
list empty. An unchanged total has no direction. Check `max_offset_ns`
for changes in the opposite direction and `missing_paths` for absent
evidence. Exit 1 covers partial results and digest mismatches. Exit 2
covers invalid input and I/O failure. Keep reports and receipts private.
[Timing rules](ARCHITECTURE.md#changes-along-the-worker-join-path) ·
[Windows results](VALIDATION.md#critical-path-changes-across-worker-joins)

### Measure caller time off CPU during a worker timer

In an x64 Developer PowerShell at the repository root, use a new
private directory for each study. Both timer probes and scheduling
observations must be enabled at registration. Replay reads the original
ETLs. The reader executable must match the hash in the registered plan.

```powershell
$out = [IO.Directory]::CreateDirectory([IO.Path]::Combine([IO.Path]::GetTempPath(), [guid]::NewGuid().ToString('N'))).FullName
cl.exe /nologo /std:c++17 /EHsc /O2 /W4 /WX /DUNICODE /D_UNICODE "/Fo:$out\recorder.obj" "/Fe:$out\recorder.exe" tools\etl-statement-capture.cpp
if ($LASTEXITCODE -ne 0) { throw 'Recorder build failed' }
$tool = 'tools/measure-etl-handoff.py'
$recorder = Join-Path $out 'recorder.exe'
$reader = (Get-Item .\x64\Release\KnLiveDbg.exe).FullName
$rp = (Get-FileHash -LiteralPath $recorder -Algorithm SHA256).Hash
$ep = (Get-FileHash -LiteralPath $reader -Algorithm SHA256).Hash
$plan = python -B $tool plan --observe-timer --observe-scheduling --pairs 4 --baseline-ms 2 --candidate-ms 220 --caller-delay-ms 35 --recorder-sha256 $rp --exe-sha256 $ep --output "$out\plan.json" | ConvertFrom-Json
if ($LASTEXITCODE -ne 0) { throw 'Plan registration failed' }
$saved = python -B $tool capture --plan "$out\plan.json" --plan-sha256 $plan.plan_sha256 --recorder $recorder --output "$out\originals.zip" | ConvertFrom-Json
if ($LASTEXITCODE -eq 2) { throw 'Capture failed' }
$query = @('replay', '--timer-residency', '--package', "$out\originals.zip", '--sha256', $saved.package_sha256, '--plan-sha256', $plan.plan_sha256, '--exe', $reader)
$receipt = python -B $tool @query --output "$out\report.json" | ConvertFrom-Json
if ($LASTEXITCODE -eq 2) { throw 'Replay failed' }
$report = Get-Content -LiteralPath "$out\report.json" -Raw | ConvertFrom-Json
$report.timer_residency_summary.changes.off_cpu_while_pending
python -B $tool @query --check-report $receipt.report_sha256
```

The receipt's `timer_residency_pairs` counts pairs with usable evidence
in both arms. Inspect `overlap_support` for each bounded observation.
A positive lower bound establishes overlap under the recorded counter
assumptions. With `possible_only` the evidence also permits zero.
[Interpret the three intervals](TRACE_IMPORT.md#caller-time-off-cpu-during-a-pending-timer)

Use [the marker adapter](#retain-independent-table-rows-for-a-thread-handoff)
with the same query to require independent header matches. Include the
same adapter and digest when checking the saved report. Omitting
`--timer-residency` preserves the earlier report format and digest.
Exit 1 indicates partial coverage or a mismatched report. Exit 2 covers
unavailable recording modes, invalid inputs and I/O errors.

### Inspect context switches from a saved ETL

```powershell
$etl = Get-Item .\capture.etl
$pin = (Get-FileHash -LiteralPath $etl.FullName -Algorithm SHA256).Hash
$page = & KnLiveDbg.exe --etl-switches $etl.FullName --sha256 $pin --limit 64 | ConvertFrom-Json
if ($null -ne $page.next_after) {
    & KnLiveDbg.exe --etl-switches $etl.FullName --sha256 $pin --after $page.next_after --limit 64
}
```

Each switch identifies the recorded CPU and outgoing and incoming TIDs.
Inspect `version` before interpreting `old_wait_mode` or `thread_flags`.
The raw timestamps and `new_wait_time` have distinct meanings.
[Switch fields and limits](TRACE_IMPORT.md#saved-windows-context-switches)

To read elapsed scheduler ticks, use `--intervals`. A `--thread-id` filter
selects both switch directions and enables the same interval report. This
example follows the first nonidle incoming TID on the page above.

```powershell
$chosen = $page.switches | Where-Object { $_.new_thread_id -gt 0 -and $_.new_thread_id -lt [uint32]::MaxValue } | Select-Object -First 1
if ($null -ne $chosen) {
    $targetTid = $chosen.new_thread_id
    $threadPage = & KnLiveDbg.exe --etl-switches $etl.FullName --sha256 $pin --thread-id $targetTid --limit 64 | ConvertFrom-Json
    $threadPage.switches | Select-Object switch_ordinal, cpu, on_cpu, off_cpu
    if ($null -ne $threadPage.next_after) {
        & KnLiveDbg.exe --etl-switches $etl.FullName --sha256 $pin --thread-id $targetTid --after $threadPage.next_after --limit 64
    }
}
```

[Interval fields, clock and coverage](TRACE_IMPORT.md#reconstruct-scheduler-intervals)

### Measure scheduling inside an activity

Select the original Start and Stop record ordinals from the marker query.
This example follows a TaskbarLatency activity. Each page reports the
totals for the whole activity as well as the switch records for that page.

```powershell
$etl = (Get-Item .\TaskbarLatency.etl).FullName
$reader = (Get-Item .\x64\Release\KnLiveDbg.exe).FullName
$pin = (Get-FileHash -LiteralPath $etl -Algorithm SHA256).Hash
$query = @('--etl-switches', $etl, '--sha256', $pin, '--schedule-activity', '339732', '374019', '--limit', '7')
$page = & $reader @query | ConvertFrom-Json
$page.activity_schedule | Select-Object status, window_ticks, on_cpu_ticks, off_cpu_ticks, after_ready_ticks, unclassified_off_cpu_ticks
$page.activity_schedule.intervals
while ($null -ne $page.next_after) {
    $page = & $reader @query --after $page.next_after | ConvertFrom-Json
    $page.activity_schedule.intervals
}
```

The two selectors use original record ordinals. The continuation cursor
counts intersecting switch intervals. Page size defaults to 64 and accepts
1 to 128. Keep the same ETL digest and selectors throughout. The native
`--check-page` option accepts the SHA-256 of one page's exact output bytes.
Exit 0 means the file was read. Inspect `activity_schedule.status` for
timing coverage. Exit 1 includes partial sources and replay mismatches.
[Timing fields and source requirements](TRACE_IMPORT.md#thread-scheduling-inside-an-activity)

### Find the CPU context of a ReadyThread event

Choose a ReadyThread record from a saved scheduling page. In the public
TaskbarLatency recording, record 369897 belongs to the first off-CPU
interval of the activity above. The command accepts the original ETW
record ordinal. The context-switch and TraceProcessor tables have their
own row numbers.

```powershell
$etl = (Get-Item .\TaskbarLatency.etl).FullName
$reader = (Get-Item .\x64\Release\KnLiveDbg.exe).FullName
$pin = (Get-FileHash -LiteralPath $etl -Algorithm SHA256).Hash
$query = @('--etl-switches', $etl, '--sha256', $pin, '--ready-origin', '369897')
$page = & $reader @query | ConvertFrom-Json
$page.relationship
$page.source_cpu_context
$page.target_dispatch | Select-Object relation, switch_out_to_ready_ticks, ready_to_switch_in_ticks
```

Inspect the source and target relations independently. A DPC can ready a
thread while another thread occupies the CPU. In that case the target
timing can still be measured and the readying PID and TID are null. Exit 1
covers an unavailable selector, a partial source, or a page replay
mismatch. Use the same selector with `--check-page` to verify exact output
bytes. [ReadyThread evidence and timing](TRACE_IMPORT.md#cpu-context-at-a-readythread-event)

To inspect several ready events from the same recording, pass up to 128
increasing original record numbers in one argument, for example
`--ready-origins 369897,373207,373233`. The reader resolves all
selectors in two ETW traversals. The v6 page returns one result per
requested event in order. A selector that names a different event type
or lies outside the recording returns the first failed record.

### Read the stack at a ReadyThread event

In the public TaskbarLatency recording, disk completion 373206 precedes the
target's ReadyThread at 373207. Select the ReadyThread ordinal to inspect
the saved stack. The following commands read the ETL and replay the exact
UTF-8 output bytes.

```powershell
$etl = (Get-Item .\TaskbarLatency.etl).FullName
$reader = (Get-Item .\x64\Release\KnLiveDbg.exe).FullName
$pin = (Get-FileHash -LiteralPath $etl -Algorithm SHA256).Hash
$query = @('--etl-switches', $etl, '--sha256', $pin, '--ready-stack', '373207')
$page = & $reader @query | ConvertFrom-Json
$page.ready_stack | Select-Object stack_relation, same_tick_trigger_records, matching_stack_records
$page.ready_stack.stack_records[0].frames | ForEach-Object { $_.image } | Select-Object leaf, rva, pdb_guid, pdb_age
$pagePin = python -c "import hashlib, subprocess, sys; print(hashlib.sha256(subprocess.check_output(sys.argv[1:])).hexdigest())" $reader @query
& $reader @query --check-page $pagePin
```

`status` describes source acquisition. Check `ready_stack.stack_relation`
before using a frame. A complete read can have zero matches, a same-tick
collision or multiple stack fragments. Bytes, frame offsets and image
coordinates belong in the private evidence report. [Stack interpretation](TRACE_IMPORT.md#recorded-stack-at-a-readythread-event)

### Account for waits across one activity

From the repository root, select the two original ETW marker records
for one thread activity. The command writes a new private JSON report
and prints its SHA-256. The example follows the same public TaskbarLatency
activity as the single-event query.

```powershell
$etl = (Get-Item .\TaskbarLatency.etl).FullName
$reader = (Get-Item .\x64\Release\KnLiveDbg.exe).FullName
$pin = (Get-FileHash -LiteralPath $etl -Algorithm SHA256).Hash
$readerPin = (Get-FileHash -LiteralPath $reader -Algorithm SHA256).Hash
$query = @('--exe', $reader, '--exe-sha256', $readerPin, '--etl', $etl, '--sha256', $pin, '--start', '339732', '--stop', '374019')
$report = Join-Path $PWD 'private-activity-waits.json'
$receipt = python -B tools\measure-etl-activity-waits.py @query --output $report | ConvertFrom-Json
(Get-Content -Raw -LiteralPath $report | ConvertFrom-Json).result.summary
python -B tools\measure-etl-activity-waits.py @query --check-report $receipt.report_sha256
```

For an independent CPU-table comparison, build the adapter in a Visual
Studio Developer PowerShell. Supply its archive and digest on both the
measurement and replay commands. Use a fresh output path for this report.

```powershell
MSBuild tools\TraceProcessorReadyTest\TraceProcessorReadyTest.csproj /restore /t:PackageAdapter /p:Configuration=Release
$adapter = (Get-Item .\.build\traceprocessor-ready-test\TraceProcessorCpu.zip).FullName
$sdk = @('--traceprocessor', $adapter, (Get-FileHash -LiteralPath $adapter -Algorithm SHA256).Hash)
$verified = Join-Path $PWD 'private-activity-waits-with-sdk.json'
$receipt = python -B tools\measure-etl-activity-waits.py @query @sdk --output $verified | ConvertFrom-Json
python -B tools\measure-etl-activity-waits.py @query @sdk --check-report $receipt.report_sha256
```

`--page-size` controls the number of switch intervals read at a time
(default 128, range 1–128). The report covers the entire marker window.
Exit 1 covers unavailable timing, an unconfirmed requested SDK comparison
or a report hash mismatch. Invalid arguments, input pins and occupied
output paths return exit 2. [Wait categories and source overlap](TRACE_IMPORT.md#waits-across-one-activity)

### Measure interrupt handling during a thread activity

Use the native reader, marker selection and CPU adapter from the
preceding example. This option writes a v2 activity wait report. The
report links DPC and ISR execution on the selected thread's CPU to
the original switch records and TraceProcessor table rows.

```powershell
$interruptReport = Join-Path $PWD 'private-activity-interrupts.json'
$receipt = python -B tools\measure-etl-activity-waits.py @query @sdk --interrupt-overlap --output $interruptReport | ConvertFrom-Json
$overlap = (Get-Content -Raw -LiteralPath $interruptReport | ConvertFrom-Json).result.interrupt_overlap
$overlap.summary | Select-Object residency_ns, observed_dpc_ns, observed_isr_ns, residency_outside_observed_fragments_ns
python -B tools\measure-etl-activity-waits.py @query @sdk --interrupt-overlap --check-report $receipt.report_sha256
```

The receipt's `interrupt_overlap_status` is `measured` when the
comparison succeeds. Exit 1 retains the report for an unavailable
measurement or a replay mismatch. Omitting the adapter with this option
returns exit 2. [Time and coverage fields](TRACE_IMPORT.md#interrupt-handling-during-a-marked-threads-cpu-residency)

### Measure disk requests during a thread activity

Use the same `$query` from **Account for waits across one activity**.
Build the disk adapter in a Visual Studio 2022 Developer PowerShell with the v143 x64 C++ tools and Windows SDK. The
following commands write a private v3 report and replay its digest.

```powershell
MSBuild tools\TraceProcessorDisk\TraceProcessorDisk.csproj /restore /t:PackageAdapter /p:Configuration=Release
$diskAdapter = (Get-Item .\.build\traceprocessor-disk\TraceProcessorDisk.zip).FullName
$disk = @('--disk-requests', $diskAdapter, (Get-FileHash -LiteralPath $diskAdapter -Algorithm SHA256).Hash)
$diskReport = Join-Path $PWD 'private-activity-disk.json'
$receipt = python -B tools\measure-etl-activity-waits.py @query @disk --output $diskReport | ConvertFrom-Json
$measurement = (Get-Content -Raw -LiteralPath $diskReport | ConvertFrom-Json).result.disk_requests
$measurement.summary | Select-Object request_union_ticks, waiting_before_ready_ticks, on_cpu_ticks
python -B tools\measure-etl-activity-waits.py @query @disk --check-report $receipt.report_sha256
```

The receipt reports `disk_requests_status` as `measured` when all
participating records agree. Exit 1 retains the reason for an unavailable
measurement or a digest mismatch. Invalid pins and occupied output paths
return exit 2. Add the CPU adapter options to the same invocation to
include ReadyThread correspondence or interrupt overlap.
[Request pairing and time fields](TRACE_IMPORT.md#disk-requests-during-a-thread-activity)

### Compare enclosing file operations

Use the same `$query` and `$disk` from the preceding examples. The disk
adapter package now contains a Windows TDH reader alongside TraceProcessor.
Older disk packages still support the v3 disk query. Supply the updated
package for the v4 file comparison and use the same package for replay.

```powershell
$fileReport = Join-Path $PWD 'private-activity-file.json'
$receipt = python -B tools\measure-etl-activity-waits.py @query @disk --file-operations --output $fileReport | ConvertFrom-Json
$files = (Get-Content -Raw -LiteralPath $fileReport | ConvertFrom-Json).result.file_operations
$files.summary.contexts | Select-Object operation, file_start_record, disk_init_record, disk_completion_record, file_end_record, ntstatus, actual_bytes
python -B tools\measure-etl-activity-waits.py @query @disk --file-operations --check-report $receipt.report_sha256
```

`file_operations_status` is `compared` when the selected rows were checked,
or `no_disk_requests` when the disk query measured zero. Exit 1 preserves
the reason for incomplete evidence or a replay mismatch. Exit 2 covers an
invalid package pin, a package missing the native helper or an occupied
output path. [Fields and limits](TRACE_IMPORT.md#file-operations-enclosing-disk-requests)

### Place file and disk completions around a wait

Use `--file-disk-lifetimes` with the activity `$query` and disk adapter
`$disk` above. It includes `--file-operations`. The reader must support
[`--disk-init`](#compare-file-and-disk-request-lifetimes). Add
`--file-names` or `--fault-io` to compare the same records in those
queries. Keep the report private. An open record can contain a path.

```powershell
$requestReport = Join-Path $PWD 'private-activity-requests.json'
$receipt = python -B tools\measure-etl-activity-waits.py @query @disk --file-disk-lifetimes --output $requestReport | ConvertFrom-Json
$requests = (Get-Content -Raw -LiteralPath $requestReport | ConvertFrom-Json).result.file_disk_lifetimes
$requests.summary.request_wait_ticks
$requests.summary.comparisons | ForEach-Object {
    $_.request_wait_records
    $_.segment_ticks
}
python -B tools\measure-etl-activity-waits.py @query @disk --file-disk-lifetimes --check-report $receipt.report_sha256
```

In the TaskbarLatency window from 339732 to 374019, two requests
overlapped 8,752 ticks of Waiting before Ready. The seven records for
each comparison show where the disk and file operations ended. The
elapsed times alone cannot identify the request that woke the thread.

The v7 receipt reports `file_disk_lifetimes_status`. A completed
comparison gives `compared`, including when the records show a different
order. A measured zero gives `no_disk_requests`. Exit 1 covers incomplete
comparisons or a report hash mismatch. An older reader can still return
the scheduler and disk evidence. Inspect `gaps` and the original reader
exit codes in `native_queries`. Exit 2 covers invalid arguments, incorrect
input pins and occupied output paths.
[Counting rules](TRACE_IMPORT.md#file-and-disk-completions-around-a-wait) · [Measured intervals](VALIDATION.md#file-and-disk-completions-around-a-wait)

### Compare disk completions in the ReadyThread DPC

Use the activity `$query`, disk adapter `$disk` and CPU adapter `$sdk`
above. The CPU package must support `--interrupt-rows`. Rebuild it from
the current checkout if needed and refresh its SHA-256. The native reader
must support `--ready-stack` and `--disk-init`. This option includes
`--file-disk-lifetimes`. Keep the report and receipt private.

```powershell
$wakeReport = Join-Path $PWD '.build\private-activity-wakes.json'
$receipt = python -B tools\measure-etl-activity-waits.py @query @disk @sdk --wake-completions --output $wakeReport | ConvertFrom-Json
if ($null -eq $receipt -or $LASTEXITCODE -eq 2) { throw 'No report was published. Check the reader error.' }
$receipt.wake_completions_status
$wake = (Get-Content -Raw -LiteralPath $wakeReport | ConvertFrom-Json).result.wake_completions
$wake.gaps
$wake.episodes | Select-Object ready_record, stack_record, completion_count_status, waiting_completions
python -B tools\measure-etl-activity-waits.py @query @disk @sdk --wake-completions --check-report $receipt.report_sha256
```

For 339732–374019, the two ReadyThread events 373207 and 373271
each have one earlier disk completion in the same DPC during the wait.
Inspect `dpc_completions` on each episode for other issuers and
`ordered_file_pairs` for links to the seven-event comparisons.
A single completion cannot identify the request that woke the thread.

The v8 receipt reports `compared` or `no_dpc_ready` on success. A
missing stack or interrupt table gives `partial` with the available
evidence. Exit 1 covers incomplete results or a digest mismatch. Check
the exit code even when replay returns `matched`. Exit 2 covers invalid
arguments, incorrect input pins, occupied paths and write errors.
[Counting rules](TRACE_IMPORT.md#disk-completions-in-the-readythread-dpc) · [Six reads and two writes](VALIDATION.md#disk-completions-in-the-readythread-dpc)

### Look up recorded file names

Use the activity wait query's `$query` and `$disk` arguments with the
current disk adapter. `--file-names` includes the enclosing file operation
comparison. It can also run alongside `--fault-io`.

```powershell
$nameReport = Join-Path $PWD 'private-activity-file-names.json'
$receipt = python -B tools\measure-etl-activity-waits.py @query @disk --file-names --output $nameReport | ConvertFrom-Json
$names = (Get-Content -Raw -LiteralPath $nameReport | ConvertFrom-Json).result.file_names
$names.summary.contexts | Format-Table file_start_record, disk_completion_record, key_relation
foreach ($pair in $names.summary.contexts) {
    $pair.sightings | Select-Object @{Name='file_start'; Expression={$pair.file_start_record}}, name_record, kind, position
}
python -B tools\measure-etl-activity-waits.py @query @disk --file-names --check-report $receipt.report_sha256
```

`name_page` is the one-based index in `file_names.native_pages`. Within
that page, use `sightings[].name_record` to find the original spelling
in `page.name_history.records`. Keep the report private because the
spelling can disclose paths. The v6 receipt gives `compared` for a
completed comparison and `no_disk_requests` for a measured zero. An older
TDH reader that rejects the option leaves its exit status in the private
report and gives `name_records_unavailable`.
[Field meanings and limits](TRACE_IMPORT.md#recorded-file-names-during-a-thread-activity)

### Check the lifetime of an opened file object

Use `--etl-file-lifetime` on a saved ETL. Choose the original, one-based
`file_start_record` from a file operation comparison, or the original
record number of a classic FileIo read, write or flush. In the public
TaskbarLatency recording, read 127317 has a successful open and a later
close. Read 373168 has an I/O completion and no matching object boundaries.

```powershell
$exe = (Resolve-Path '.\x64\Release\KnLiveDbg.exe').Path
$etl = (Resolve-Path '.\TaskbarLatency.etl').Path
$sha = (Get-FileHash -Algorithm SHA256 -LiteralPath $etl).Hash
$query = @('--etl-file-lifetime', $etl, '--sha256', $sha, '--record', '127317')
$page = & $exe @query | ConvertFrom-Json
$page | Select-Object lifetime_status, create_record, cleanup_record, close_record
$page.io_completion.candidate_end | Select-Object record_ordinal, ntstatus, transferred_bytes
$pageSha = python -c "import hashlib,subprocess,sys; print(hashlib.sha256(subprocess.run(sys.argv[1:],stdout=subprocess.PIPE).stdout).hexdigest())" $exe @query
& $exe @query --check-page $pageSha
```

The page includes the original spelling supplied to Create and belongs in
private evidence. The replay command hashes the exact UTF-8 output including
its final newline. Exit 0 means the operation was bracketed and any supplied
page digest matched. Exit 1 retains incomplete evidence, an input digest
mismatch or a replay mismatch. Exit 2 covers invalid arguments or an output
failure. [Field meanings and limits](TRACE_IMPORT.md#opened-file-objects-in-a-saved-trace) · [Measured record numbers](VALIDATION.md#opened-file-object-lifetimes-on-2026-12-02)

### Compare file and disk request lifetimes

Use `--disk-init` with `--record` to check two original record numbers
in a single saved ETL. Both numbers are one-based ProcessTrace ordinals.
Choose the FileIo read, write or flush and the DiskIo initiation. The
[file and disk table](VALIDATION.md#file-operations-enclosing-disk-requests-on-2026-11-23)
gives examples for the pinned TaskbarLatency recording. Keep the page
private because it can include a path recorded at file creation.

With `$exe`, `$etl` and `$sha` from the preceding example, compare a
file read at 373168 with the disk read initiated at 373169.

```powershell
$request = @('--etl-file-lifetime', $etl, '--sha256', $sha, '--record', '373168', '--disk-init', '373169')
$page = & $exe @request | ConvertFrom-Json
$page.file_disk_lifetime | Select-Object relation_status, disk_packet_status, thread_bracket
$page.file_disk_lifetime.file_disk_candidate
$pin = python -c "import hashlib,subprocess,sys; print(hashlib.sha256(subprocess.run(sys.argv[1:],stdout=subprocess.PIPE).stdout).hexdigest())" $exe @request
& $exe @request --check-page $pin
```

Exit 0 means the selected disk interval lies strictly inside the file
operation on one observed issuer generation and any requested page hash
matched. The file object's open and close can remain unobserved. Read
`lifetime_status` separately for those boundaries. Exit 1 keeps missing
or conflicting evidence and hash mismatches visible. Invalid selectors
and output failures return 2.

The [comparison rules](TRACE_IMPORT.md#file-and-disk-request-lifetimes)
explain why another disk interval or another enclosing file operation
can also qualify. [Recorded examples and controls](VALIDATION.md#file-and-disk-request-lifetimes)

### Follow a directory request to completion

Use `--directory-record` with the original one-based record number of a
DirNotify or DirEnum in a saved ETL. In the public ETWAnalyzer scheduler
recording, notification 549878 has a terminal OpEnd followed by a ReadyThread
for the issuing TID. Enumeration 2371 has a completed open and a later Close.
The example uses `scheduler.etl` as the local name of that recording.

```powershell
$exe = (Resolve-Path '.\x64\Release\KnLiveDbg.exe').Path
$etl = (Resolve-Path '.\scheduler.etl').Path
$sha = 'b4cf77219bacbe8b7ed9467e2b499962cc679373cf141eaae8c25c23bdc7fb23'
$query = @('--etl-file-lifetime', $etl, '--sha256', $sha, '--directory-record', '549878')
$page = & $exe @query | ConvertFrom-Json
$page | Select-Object request_completion_observed, lifetime_status, request_elapsed_qpc
$page.issuer_dispatch | Select-Object recorded_tid_interval, issuer_interval, completion_to_ready_ticks, ready_to_dispatch_ticks
$page.issuer_dispatch.completion_context | Select-Object processor, cpu_interval, same_scheduled_thread_context
$pageSha = python -c "import hashlib,subprocess,sys; print(hashlib.sha256(subprocess.run(sys.argv[1:],stdout=subprocess.PIPE,check=True).stdout).hexdigest())" $exe @query
& $exe @query --check-page $pageSha
```

Exit 0 requires a qualified terminal packet and a match for any supplied
page hash. Check `ntstatus` for the operation's outcome and `lifetime_status`
for the object bracket. Exit 1 retains partial evidence or a hash mismatch.
Exit 2 covers invalid arguments or failure to write the report. Keep the
page private because it can include the directory query pattern and the
spelling supplied at Create. [Trace provenance](VALIDATION.md#context-switch-trace-comparison) · [Field meanings](TRACE_IMPORT.md#directory-requests-in-a-saved-trace)

### Compare hard faults with disk and file reads

Use the same `$query` and `$disk` from the activity wait examples. Build
the current disk adapter for this query. `--fault-io` also collects the
enclosing file operations. The v5 report measures overlap in QPC ticks
and keeps the original fault, disk and file record numbers.

```powershell
$faultReport = Join-Path $PWD 'private-activity-fault-io.json'
$receipt = python -B tools\measure-etl-activity-waits.py @query @disk --fault-io --output $faultReport | ConvertFrom-Json
$io = (Get-Content -Raw -LiteralPath $faultReport | ConvertFrom-Json).result.fault_io
$io.summary.comparisons | Format-Table fault_record, disk_table_row, fault_disk_object_value, disk_read_fields_match
$io.summary.matching_disk_ticks | Format-List total, on_cpu, waiting_before_ready, ready_to_dispatch, other_off_cpu
python -B tools\measure-etl-activity-waits.py @query @disk --fault-io --check-report $receipt.report_sha256
```

In the public TaskbarLatency recording, records 339732 and 374019 bound
two overlapping reads with different object values. Records 397312 and
398477 bound two reads with matching disk fields. A qualified window can
also return zero overlaps. The receipt retains each query's status when
a reader or evidence source is unavailable. [Fields and limits](TRACE_IMPORT.md#hard-faults-and-reads-during-a-thread-activity)

## Whole-host hunt

```text
help !hunt
!hunt
!hunt /deep
!hunt /quick /burden <pid> <creation-filetime> /json <new-private-report.json>
!hunt /quick /burden <pid> <creation-filetime> /latency /json <new-private-report.json>
```

Default/deep hunt joins user memory, VAD/PTE, thread/APC, driver/service, WFP,
QoS/Bind, CloudFiles and Filter Manager evidence. Deep collection has additional
prerequisites and budgets; an unavailable TI subscription is incomplete evidence,
not an empty clean ring. Use the JSON coverage fields and domain warnings.

The [hunt fixture guide](HUNT_TEST_TARGET.md) owns the scenario descriptions,
ESET indicator-validation workflow, cleanup procedures, and output expectations.
Its name, permission, exact-hash and observed-effect controls are separate.
No sample detection percentage follows from the fixture count.

`/burden` registers a PID with its decimal Windows creation FILETIME.
Repeat the pair to measure several generations in one scan. The JSON
links the original finding rows to each generation and reports distinct
investigations and observed process-hours. A partial scan preserves the
available findings and time. For repeated checks of the built-in image-path
rules, run `KnLiveDbg.exe --hunt-process-burden`.
[Arguments, exit codes and replay](BENCHMARK_CORPUS.md#measure-hunt-investigations-per-observed-process-hour)

Use `tools/replay-hunt-workloads.py` to replay a list of final game,
CLR and Defender studies. It retains incomplete and missing studies in
the requested order and reports eligible time separately for each target.
[Arguments, study pins and exit codes](BENCHMARK_CORPUS.md#recheck-game-clr-and-defender-studies)

Add `--reader-costs` to report the reader's own process counters,
measurement counts and the [time between native scans](BENCHMARK_CORPUS.md#measure-reader-costs-and-scan-spacing).
Without this flag the original workload report stays unchanged.

[New CLR captures](BENCHMARK_CORPUS.md#compare-a-private-clr-workload-with-image-path-hunt-rounds)
use study v2. The individual replay includes `clr_reader_cost`. The batch
report counts one reader for the study when `--reader-costs` is set.
Earlier CLR v1 studies still replay with no terminal counters.

Use `tools/measure-hunt-clr-workload.py capture-pairs` and `replay-pairs`
to [compare CLR request timing with the reader on and off](BENCHMARK_CORPUS.md#compare-clr-requests-with-and-without-the-reader).
Both runs keep CLR events enabled. Supply the paired study digest to
`replay-pairs`. In the workload list use `--clr` for an individual
study and [`--clr-pairs DIR SHA256 EXE`](BENCHMARK_CORPUS.md#recheck-paired-clr-studies-in-a-workload-list)
for a paired study. Both accept the original KnLiveDbg executable.

Use [`capture-pairs --checkpoint-log PATH`](BENCHMARK_CORPUS.md#replay-a-clr-checkpoint-after-interruption)
to save receipts to a new file outside the study directory. Supply one
receipt's index and digest to `replay-pairs --checkpoint INDEX --sha256 SHA256`
or use `--clr-checkpoint DIR SHA256 EXE INDEX` in the workload list.
A verified checkpoint returns exit 1 even when all runs have sealed.

Add `--dispatch-timing` to `replay-pairs` to [locate wait intervals
and missed cutoffs](BENCHMARK_CORPUS.md#inspect-overlapping-clr-waits)
in each run. The option also covers runs excluded from paired deltas.
For new pairs, use [`capture-pairs --worker-timing`](BENCHMARK_CORPUS.md#measure-clr-worker-intervals)
to record when the worker received each request and prepared its reply.
Both forms of `replay-pairs` detect these measurements automatically.

The Windows game benchmark measures this image-path reader during a fixed
Freedoom timedemo. It reports paired game costs, the reader's own process
counters and the time for which it observed the game generation.
The same replay arguments work with earlier timedemo logs. Preserve
their original filenames and use the final study digest.
[Capture and replay a game comparison](BENCHMARK_CORPUS.md#measure-image-path-hunt-cost-during-a-freedoom-timedemo)

For normal-speed playback, `tools/measure-hunt-game-frames.py capture`
compares the same Direct3D 11 demo with the image-path reader enabled
and disabled. Its `replay` command checks original graphics events
and reports separate pair counts for application submission intervals
and OS display-sync delays. Its `recover` command closes an orphaned
study session using the original plan digest.
[Capture, replay and recover a paced frame study](BENCHMARK_CORPUS.md#compare-paced-freedoom-frames-with-and-without-an-image-path-hunt)

`tools/measure-hunt-game-rotation.py capture` follows successive maps in
one game process per run. Its `replay` command accepts the final study
digest or a numbered checkpoint and its digest. It reports map-to-map
elapsed time bounds, process counters and the native hunt rounds inside
each interval. With graphics enabled, it also reports submission and
display coverage for paired windows. Use `recover` with the original
plan digest after collector exit to check or close its ETW sessions.
[Run and recover a multi-map comparison](BENCHMARK_CORPUS.md#compare-an-image-path-hunt-across-successive-freedoom-maps)

The Defender benchmark starts an ordinary custom scan and queries its
`MpCmdRun.exe` client. It compares the reader's interval with the
service's original scan events and measures the engine through Windows
performance counters. [Capture and replay a Defender comparison](BENCHMARK_CORPUS.md#measure-image-path-hunt-cost-during-a-defender-custom-scan)

`/latency` records the time window of the scan that produced each
generation's findings and the window in which it published the report.
Keep the JSON receipt printed by `/json`
with the original file to measure publication time. The standalone image-path
reader accepts `--latency` with the same output fields.
[First finding, capture time and retries](BENCHMARK_CORPUS.md#measure-time-to-the-first-hunt-finding-and-its-capture)

The registered image-path study accepts `capture --journal <new-directory>`.
Save the checkpoint digests printed to standard error. After a collector
stop, `recover` uses the plan and checkpoint digests to replay completed
attempts and identify the remaining registered attempts. It can extract
the original report and its native publication receipt.
[Recover a hunt study after interruption](BENCHMARK_CORPUS.md#recover-a-hunt-study-after-interruption)

Add `--native-witness-dir <existing-directory>` to the registered journal
capture to preserve a native publication before the collector can record
the outcome. The underlying reader accepts `--witness-publication
<admission-sha256> <witness-directory>` with `--latency` and `--output`.
It deposits the independent digest before returning its original receipt.
[Native publication recovery and extraction](BENCHMARK_CORPUS.md#recover-a-native-hunt-publication-before-collector-completion)

For an owned .NET Framework workload, the image-path reader accepts
`--latency --qpc-windows`. It records QPC brackets around the start of
the measurement and each image scan boundary. The workload benchmark
uses those brackets to locate CLR method declarations from a private ETL
after both processes exit.
[Capture and replay a CLR workload](BENCHMARK_CORPUS.md#compare-a-private-clr-workload-with-image-path-hunt-rounds)

## KMON

`!kmon cases /json` includes an `ordering` block for the local current view:
retained states and their capacity, expiry, deferrals, the arrival watermark and
any conservative transition floor. Independently delayed paths can remain current
within the 30-second window; older observations of the same path cannot roll it
back. `current_capacity` can mean the ordering guard budget was exhausted as well
as the current-reference budget. Saved snapshots preserve these limits. See
[local ordering and clock restrictions](ARCHITECTURE.md#local-current-view-ordering).

Routed image collection exposes its retention class in `coverage.image_reads`.
The hunt JSON `image_read_store.retention`, pipeline `image_retention` evidence
and final `.knreadledger` report separate first-difference, observation-gap and
repeat/clean budgets and outcomes. These fixed session budgets require no new
command option. See [admission, retry and byte-accounting semantics](ARCHITECTURE.md#image-retention-priority).

```text
!kmon start /name game.exe /background /log C:\kmon-evidence
!kmon status
!kmon recent 100
!kmon cases /json
!kmon save C:\kmon-evidence\session.jsonl
!kmon stop
```

Bare `!kmon` starts or reattaches the live tail; `/background` leaves the prompt
available. Esc detaches the display without stopping collection. `/driver` is
a highlight, not an exclusive collection filter. Starting KMON can configure
TI, process logging and live callbacks, so it requires the applicable write
and collection prerequisites.

Name/PID watches prioritize activity. Starting without either filter latches
full-process layout discovery; adding watches afterwards does not narrow that
scope. Watched reference metadata also rotates independently of deep image
scans. This is still bounded work; every image, page and reference need not
finish within a single run.

- [Coverage](KMON_DETECTION_COVERAGE.md): supported paths and blind spots.
- [Verification](KMON_DETECTION_VERIFICATION.md): image identity, relocations,
  captures, compared/failed/excluded bytes and traversal progress.
- [Process layouts](KMON_PROCESS_LAYOUTS.md): initial/current maps and changes.
- [Analyst surfaces](KMON_ANALYST_SURFACES.md): TLS, KCT, WorkerFactory, scoped cases,
  retained evidence, offline replay and saved diffs.
- [Cross-domain hunting](KMON_CROSS_DOMAIN_HUNTING.md): relationships and replay.
- [Fixture guide](KMON_TEST_TARGET.md): six-control reference checks, 13-control
  image load and real-vctip validation.

`finding.*` describes evidence requiring interpretation. A code difference does
not identify a malicious actor, and a temporal/PFN relationship does not prove
the write mechanism. Inspect loss, name failures, partial capture and remaining
work before judging a quiet run.

## TI and timeline

Run `!timeline live on /image-files` before the image load to request a volume serial and 128-bit file ID from the backing file object. This command resets the live ring and starts its usual automatic drain. The graph scopes each measured identity to its original event. The driver reports unavailable or incomplete measurements in that event. [Image file ID capture and replay](TIMELINE_COMMAND_USAGE.md#verify-an-image-load-against-its-original)

Use `!timeline live on /reference reference.dll` to compare image loads with one local file. Keep a copy of that file and drain the loads before stopping. After exporting the timeline and issuing the receipt, run `KnLiveDbg.exe --offline !timeline mapped-from timeline.jsonl load.knimagemap /reference retained.dll`. A verified copy reproduces a measured `same_stream` or `different_stream` result with exit code 0. A different copy or unresolved comparison returns 1. [Reference files and stream results](TIMELINE_COMMAND_USAGE.md#verify-an-image-load-against-its-original)

To keep the exact bytes at capture time, run `!timeline live on /reference reference.dll /retain private-evidence` with an initialized private store. Pass the printed file path to `KnLiveDbg.exe --offline !timeline mapped-from timeline.jsonl load.knimagemap /retained <blob.knstreamref>`. The reader checks the original event, store identity and protection policy, and the length and SHA-256 of the stored file. `R-retained` describes the verified reference bytes. The stream status and exit code report the mapping comparison. [Retain and replay a reference](TIMELINE_COMMAND_USAGE.md#retain-the-compared-file-during-capture)

To preserve one such load independently of the capture directories, run `--offline !timeline pack-mapped-from <timeline.jsonl> <receipt.knimagemap> <blob.knstreamref> <case.kntimeline>`. Run `--offline !timeline replay-mapped-from <case.kntimeline> <package-sha256>` with the file in a private store. Both commands return 0 for a verified package, 1 for a rejected package or input, and 2 for invalid syntax or unsafe redirection. The nested observation retains the stream result even when its comparison was inconclusive. [Archive one image load](TIMELINE_COMMAND_USAGE.md#archive-one-image-load-for-replay)

On current `main`, `python -B tools/assess-timeline-publisher.py` compares the reference inside that package with a named TUF release target. Supply `--debugger`, `--debugger-sha256`, `--archive`, `--package-sha256`, `--publisher-reference`, `--publisher-reference-sha256`, `--trusted-root-sha256`, `--target` and `--verification-time`. The signed length and every signed digest must agree for `R-approved`. Check `observation.stream_status` for what the load saw. The JSON output is private. [PowerShell example and exit codes](TIMELINE_COMMAND_USAGE.md#compare-the-archived-reference-with-a-publisher-release)

To evaluate a deployment rule at the recorded load time, extend the same command with `--deployment-reference`, `--deployment-reference-sha256`, `--deployment-root-sha256`, `--deployment-target` and `--deployment-scope`. The deployment authority signs the target file descriptor and a rule naming its publisher, scope and effective interval. `covered` and `not_covered` return 0. `unresolved` or `rejected` returns 1. The earlier release comparison remains in `release_assessment`. [Signed fields, trust history and PowerShell example](TIMELINE_COMMAND_USAGE.md#check-the-deployment-rule-at-the-recorded-load-time)

Use `python -B tools/assess-timeline-publisher.py windows-signature` with the debugger, archive and their SHA-256 values, `--signer-sha256` and `--revocation cached_chain|none`. For a catalog member, also supply `--catalog` and `--catalog-sha256`. The command verifies the archived PE under the replay host's Windows trust policy. A different verified signer and an unavailable trust decision have separate results. [Windows signing example and exit codes](TIMELINE_COMMAND_USAGE.md#verify-the-windows-signer-of-an-archived-image)

On current `main`, `!timeline graph /source kernel-live /domain image` reports a `mapped_from` edge for an image load with a qualified backing file object. Use `!timeline mapped-from <decimal-event-id> <original-event-sha256> <new.knimagemap>` to save its local receipt. Pair it with the ordinary JSONL export for `KnLiveDbg.exe --offline !timeline mapped-from <timeline.jsonl> <receipt.knimagemap>`. Success returns the same edge, both input file digests and a one-based line number. The command exits with 0 for a bound row, 1 for an unresolved row and 2 for invalid arguments or an unsafe output destination. [Verify an image load](TIMELINE_COMMAND_USAGE.md#verify-an-image-load-against-its-original)

```text
!ti status
!ti start /name target.exe
!ti recent 100
!ti stats
!ti stop
!timeline ingest observer
!timeline query /source observer /domain observer_action
```

TI access depends on process protection and Windows policy. The console checks
prerequisites; a read-only query cannot silently create a usable subscription.
Starting/stopping collection is a mutation. The ring, console tail and rotating
JSONL log are separate outputs: a quiet display does not imply no retained
events, and failed file output does not make the ring durable. Watch changes
affect live display/selection as documented by `help !ti`; inspect counters and
log state explicitly.

A TI session name collision returns Win32 183 and leaves the existing logger
running. The controller checks the GUID on the handle returned by its own
successful start before requesting a stop. When cleanup is pending, `!ti status`
shows `trace_resources` and `!ti stop` retries. The observer timeline retains
the controller's requests and their original Win32 results. For example,
Win32 `ERROR_MORE_DATA` on a stop means ETW stopped the session and had more
properties to return. [Windows ControlTraceW contract](https://learn.microsoft.com/en-us/windows/win32/api/evntrace/nf-evntrace-controltracew)

`!ti status` queries the owned ETW session for lost events, lost file buffers
and lost real-time buffers. The MCP resource `kn://ti/stats` and the structured
`!etw ti-cross` result expose the measurement as `tiSessionLoss`. A query or
stop can fail after a successful sample. In that case the counts keep their
sample time and the latest request retains its Win32 result.
[Reading TI session loss](TIMELINE_COMMAND_USAGE.md#read-ti-session-loss)

The same outputs include `tiExcludedCallbacks`. Its `records` total counts
callbacks excluded at the provider check. The three `rtLost*` fields count
ETW loss notifications within that total. Only TI-provider deliveries
advance `eventsReceived`, the last-event time and, after filtering, the
ring sequence. Older logs can include trace metadata recorded as TI.
[Provider admission validation](VALIDATION.md#ti-provider-admission)

For each retained TI event, `!ti recent` prints its ETW descriptor ID and
CPU field. Automatic JSONL, `!ti save` and structured queries also preserve
the original provider GUID, header flags, descriptor version, logger ID
and subscriber generation in `etwHeader`. Older exports can omit the object.
[Reading the two CPU encodings](TIMELINE_COMMAND_USAGE.md#read-ti-session-loss)

`KnLiveDbg.exe --self-test ti-ownership` checks collisions, rollback,
same-name replacement and the serialized timeline receipts. A separate private
session tests a fixture provider's write, the live counter and the final stop.

Live callback start, stop and ring clear use the same observer commands. A
matching driver returns ordered callback calls, their raw NTSTATUS values and
the remaining registrations, even when rollback fails. An older driver's
acknowledgment is labeled separately. `KnLiveDbg.exe --self-test callback-ownership`
exercises the control contract and uses an owned Windows pipe for the native
transport rejection. [Live callback control results](TIMELINE_COMMAND_USAGE.md#inspect-live-callback-control-results)

Guided timeline activation and `!kmon start` reuse a running collection. An
automatic start requires a validated, idle status with no event history or
outstanding callback registrations. An explicit `!timeline live start` resets
the event ring. Use `!timeline live status` to inspect its counters beforehand.

For a watched file-handle or graph scan, match the acquisition ID in the KMON
record to the controller's process-handle timeline. [Watched handle scan fields](TIMELINE_COMMAND_USAGE.md#trace-a-watched-handle-scan)

The observer commands also show KMON process logging attempts. The requested
PID and creation time identify the process. Use the identity acquisition ID
to follow the user-mode and driver results for the same request. [Process logging request fields](TIMELINE_COMMAND_USAGE.md#inspect-kmon-process-logging-requests)

Use [timeline workflows](TIMELINE_COMMAND_USAGE.md) to ingest TI, live kernel
events and snapshots, query evidence families, export JSONL, and reconcile
same-boot baselines. Collection loss and capacity eviction constrain absence
claims.

For `!timeline reconcile snapshot [baseline|<path>]`, check `bootComparison`
and `comparedEvents` in structured output. A saved file from another boot or
without a verified local receipt yields zero comparable events. Source counts
distinguish snapshot and diff rows, controller actions, unbound inputs and
local target events. `generationMatches` counts ETW header events whose source
process generation matches the snapshot. Several events can match one process.
`candidateRecords` counts snapshot records with matching endpoint labels.
Both counts precede the finding limit. [Timeline reconciliation](ARCHITECTURE.md#timeline-reconciliation)

`tiRecentRing` in status and reconciliation records the recent TI reader's
cursor, assigned sequences it missed, subscriber generation changes and
cursor resets. `lastReaderGap` reports the most recent missing interval,
including retained CPU contexts, overflow and clear counts, and the number
outside the 256-removal history. Its cumulative `missingSequences` counter
covers the timeline session. The finding's
confidence takes TI gaps into account when its source and domain filters
allow TI events. [Reading TI ring coverage](TIMELINE_COMMAND_USAGE.md#check-coverage-of-recent-ti-reads)

The same object carries `tiSessionLoss` for the generation at the latest
recent read. `lastPositiveTiSessionLoss` retains the last observed event
or buffer loss, including after a restart. The console and dashboard surface
the loss with its generation. [Session loss fields](TIMELINE_COMMAND_USAGE.md#read-ti-session-loss)

For the kernel callback ring, `kernelRingLoss` reports the loss count or
the reason it could not be read. The console displays an unknown count
when the query fails. [Kernel ring loss in reconciliation](TIMELINE_COMMAND_USAGE.md#read-the-kernel-ring-loss-count)

## Baselines, diffs and dumps

For two saved captures, run `!diff <old.json> <new.json> /summary /memory`.
The `bootBasis` field gives the evidence for boot-dependent findings.

To compare the same files without starting a live debugger, use the offline
summary. It reads two resident local files of up to 64 MiB each. The JSON
includes both input hashes, the receipt state of each input, `boot_basis`
and the counts of added, escalated, removed and high-risk findings.

```powershell
$result = & $exe --offline '!diff' $baseline $current /summary /json | ConvertFrom-Json
if ($LASTEXITCODE -ne 0) { throw $result.reason }
$result | Select-Object same_boot, boot_basis, baseline_boot_source, current_boot_source, escalated
```

| Value | Interpretation |
| --- | --- |
| `local_boot_receipts` | Both original JSON files verify under the current Windows user and installation and record the same boot GUID. |
| `collector_session` | The baseline and its new observation came from this running collector. |
| `different_local_boots` | The qualified observations record different boot GUIDs. |
| `origin_unverified` | At least one file lacks a verifiable local receipt. This includes earlier snapshots and edited copies. |
| `comparison_disabled` | At least one input disables the same-boot comparison. |

Keep the original JSON produced by `!snapshot save` or a saved baseline.
Structured display output is a projection of the snapshot. A missing or
unreadable receipt still permits ordinary inventory and risk comparisons.
The warning names the receipt state of each input. [Receipt format and scope](ARCHITECTURE.md#boot-evidence-for-snapshot-comparisons)

```text
!snapshot baseline /all
!snapshot show baseline /domains /warnings
help !diff
help dump-raw
help dump-pe
help dump-kernel
help dump-live
help dump-analyze
```

Snapshots retain domain coverage and stable process/object identities. Compare
compatible same-boot snapshots; missing rows in an incomplete domain are not
proof of removal. Recapture unloaded-driver baselines after upgrading to
v0.0.36. Snapshot files and reports are stored under the EXE-local
`.kn-live-dbg` directory unless an explicit output path is supplied.

Raw/PE dumps capture selected bytes. Complete physical and OS live dumps have
different acquisition paths and are not atomic paused-machine snapshots.
`dump-kernel /strict` rejects unreadable physical ranges instead of accepting
zero-filled gaps. Inspect the dump metadata and warnings before analysis.

### Diagnose a kernel dump in restricted offline mode

On development main, redirect a resident AMD64 kernel dump to standard
input in `cmd.exe`. Put the 64 hexadecimal digits of the approved
whole-file SHA-256 in `DUMP_PIN` and the controller on `PATH`.
These examples read the file from the beginning, even if the inherited
file position is elsewhere.

```bat
KnLiveDbg.exe --mode offline --capabilities --probe-crash - --sha256 %DUMP_PIN% < "saved-kernel.dmp"
KnLiveDbg.exe --mode offline --crash-diagnose - --sha256 %DUMP_PIN% < "saved-kernel.dmp"
```

Use the [probe](#check-a-saved-kernel-stop-and-first-stack-frame)
to check the initial stop and first frame. Use the [diagnosis](#diagnose-a-saved-kernel-dump)
to inspect the saved stop fields and individual stack frames.
For the dump alone, choose at most one flag after the digest.

| Flag | Evidence |
| --- | --- |
| `--fault-site` | [Reported instruction and referenced address](#locate-the-reported-instruction-in-a-saved-kernel-dump) |
| `--exception-context` | [Saved and reconstructed stacks](#compare-a-saved-stack-with-the-exception-context) |
| `--whea` | [Stop-linked error record](#read-the-whea-record-from-a-saved-bugcheck) |
| `--whea-driver` | [Driver names in opaque sections](#compare-driver-names-with-opaque-whea-sections) |

Use `-` literally. A pipe, an alternate data stream, an open writer
or a handle without read access makes the source unavailable. Both
commands retain their normal JSON and comparison results. An input
failure returns 1. An unusable output returns 3 for the probe or 2
for diagnosis. Rejected operations return 5, including named inputs
and these commands under other modes. Keep reports private.
[Input and output checks](ARCHITECTURE.md#inherited-kernel-dump-input)

### Compare inherited events with a kernel dump

On development main, a trusted Windows parent can pass up to two extra
files to `--mode offline --crash-diagnose - --sha256 <digest>`. Supply
each handle as a positive decimal integer with no leading zeros. Use
separate resident files on fixed local volumes. The probe accepts the
dump alone. The controller never treats a handle argument as a path.

| Selection after the dump digest | Source and interpretation |
| --- | --- |
| `--whea --event-xml-handle H --event-sha256 HEX` | [WHEA XML export](#compare-a-saved-whea-event-with-the-dump), up to 8 MiB |
| `--whea --event-log-handle H --event-sha256 HEX --event-record-id N` | [WHEA event in EVTX](#compare-a-whea-record-in-a-saved-system-log), up to 256 MiB |
| `--reboot-log-handle H --log-sha256 HEX --record-id N` | [Restart in EVTX](#compare-a-reboot-event-with-a-saved-dump), up to 256 MiB |

To compare both WER channels with the dump, use the [WER pair](#compare-a-kernel-dump-with-windows-error-reports)
instead of the selections in the table.

The restart selection can stand alone or follow `--fault-site`,
`--exception-context`, `--whea` or either WHEA event selection.
It accepts the same time, clock history and boot window options as
the named command. For a WHEA record and a restart in **one** archive,
use `--whea` and a restart selection with `--compare-time
--clock-history-from FIRST --boot-window --whea-record-id N`.
For the [storage comparison](#compare-a-storage-reset-with-a-saved-restart), use the restart selection alone
with the same time and window options followed by `--storage-record-id N`.
`--whea-driver` remains a dump-only command.

This single-threaded Python example runs on Windows with `KnLiveDbg.exe`
on `PATH`. Set `DUMP_PIN` and `LOG_PIN` to the approved whole-file SHA-256
values and `RESTART_ID` to the decimal record number of a saved restart.
Use a handle list and restore the original inheritance flag after launch.
Keep the report local.

```python
import json, msvcrt, os, subprocess

with open("saved-kernel.dmp", "rb") as dump, open("system.evtx", "rb") as log:
    handle = msvcrt.get_osfhandle(log.fileno())
    startup = subprocess.STARTUPINFO()
    startup.lpAttributeList = {"handle_list": [handle]}
    old = os.get_handle_inheritable(handle)
    try:
        os.set_handle_inheritable(handle, True)
        result = subprocess.run([
            "KnLiveDbg.exe", "--mode", "offline", "--crash-diagnose", "-",
            "--sha256", os.environ["DUMP_PIN"], "--reboot-log-handle", str(handle),
            "--log-sha256", os.environ["LOG_PIN"], "--record-id", os.environ["RESTART_ID"],
        ], stdin=dump, capture_output=True, startupinfo=startup, close_fds=True, timeout=90)
    finally:
        os.set_handle_inheritable(handle, old)
if result.returncode not in (0, 1):
    raise SystemExit(result.returncode)
report = json.loads(result.stdout)
print(report["status"], report.get("reboot_event", {}).get("status"))
raise SystemExit(result.returncode)
```

A malformed selection or a handle that was not passed to the process
returns 5. A failed event admission returns 1 with a top-level reason
and no observed digest or debugger result. An unsafe diagnosis output
returns 2 without a report. Once admitted, the named command's schema,
comparison fields and exit rules apply. Check each requested comparison.
A matching stop tuple alone cannot establish that the log and dump
came from the same boot. See the [file checks](ARCHITECTURE.md#inherited-event-files).

### Diagnose a saved kernel dump

`KnLiveDbg.exe --crash-diagnose <local-kernel-dump> --sha256 <digest>`
compares the AMD64 dump header with the stop code and four parameters
returned by DbgEng. Run it from a shell with the Release controller on
`PATH`. This PowerShell example also prints the status when only the header
could be read.

```powershell
$dump = Get-Item -LiteralPath '.\saved-kernel.dmp'
$pin = (Get-FileHash -LiteralPath $dump.FullName -Algorithm SHA256).Hash
$json = & KnLiveDbg.exe --crash-diagnose $dump.FullName --sha256 $pin
if ($LASTEXITCODE -eq 2) { throw 'Could not read the diagnosis output.' }
$report = $json | ConvertFrom-Json
$report.status
$report.assessment.hypotheses | Select-Object candidate, state
```

Save the digest with the original for later replay. A local regular file
on a fixed drive is required. The size limit is 16 GiB and each hash pass
has a 30-second budget checked between reads. A pinned small kernel dump
may yield a stop tuple even when its saved stack is unavailable. The
report includes native HRESULTs, the debugger version, up to 32 frames
and evidence pointers for each hypothesis. `frame_limit_reached` means the
returned frames filled the buffer.

Exit 0 means the two decoders returned the same tuple. Exit 1 covers a
missing or unsupported input, pin mismatch, header-only observation or
conflict. Exit 2 covers command usage and output failures. Error output
to a disk file is suppressed when it could overwrite the input, including
through a hard link. Keep the dump
and the JSON private. Module ranges, stack coordinates and stop
parameters can identify the target. [Dump diagnosis evidence](ARCHITECTURE.md#typed-crash-dump-diagnosis)

### Compare a saved stack with the exception context

Select `--exception-context` after the dump digest to request a
`kn.crash_diagnosis.v8` report. Use a local, pinned AMD64 kernel dump
and the current Release controller on `PATH`. Work in a private folder.

| Stop | Exception code | Instruction | Exception record | Register context |
| --- | ---: | ---: | ---: | ---: |
| [0x3B](https://learn.microsoft.com/en-us/windows-hardware/drivers/debugger/bug-check-0x3b--system-service-exception) | 1 | 2 | None | 3 |
| [0x7E](https://learn.microsoft.com/en-us/windows-hardware/drivers/debugger/bug-check-0x7e--system-thread-exception-not-handled) | 1 | 2 | 3 | 4 |
| [0x1000007E](https://learn.microsoft.com/en-us/windows-hardware/drivers/debugger/bug-check-0x1000007e--system-thread-exception-not-handled-m) | 1 | 2 | 3 | 4 |

The numbers refer to positions in the stop parameters. For 0x3B
the fourth parameter must be zero.

```powershell
$dump = Get-Item -LiteralPath '.\saved-kernel.dmp'
$pin = (Get-FileHash -LiteralPath $dump.FullName -Algorithm SHA256).Hash
$json = & KnLiveDbg.exe --crash-diagnose $dump.FullName --sha256 $pin --exception-context
$code = $LASTEXITCODE
if ($code -eq 2) { throw 'Diagnosis failed' }
$report = $json | ConvertFrom-Json
$report.status
$report.exception_context | Select-Object status, complete
$detail = $report.exception_context.details
if ($null -ne $detail) {
    $detail | Select-Object exception_matches_saved, exception_matches_selected, first_matches_exception
    $detail | Select-Object consistent_frame_prefix, exception_limit_reached
    $detail.exception_frames | Select-Object ip, sp, previous_return_matches, reconstructed_control_matches, saved_frame_indices
}
$report.assessment.hypotheses | Select-Object candidate, state
```

The outer status compares the two stop decoders. Check the inner status
even when the two agree. `context_incomplete` or
`exception_record_incomplete` means required bytes were missing.
`conflicting_exception_evidence` retains the disagreeing observations
and suppresses the stack walk. A difference between the original saved
stack and the exception stack can be legitimate. Compare the instruction
and stack pointers together. A mismatch in either selected register
establishes a difference. Agreement requires both registers. If a
register is missing and no difference is observed, the selected-context
comparison stays null. Frame indices start at zero.

Exit 0 requires agreement on the attached records, a matching first
exception frame and a uniquely located instruction. Later frames may
still have incomplete evidence. Exit 1 includes a partial or unavailable
comparison, a different stop code or an input failure. Exit 2 means a
usage or output error. Choose one of `--exception-context`, `--fault-site`
and `--whea` per invocation. Optional [reboot evidence](#compare-a-reboot-event-with-a-saved-dump)
follows that selection and has its own status. See the
[frame comparison rules](ARCHITECTURE.md#stop-linked-exception-contexts).
The optional [saved bytes](ARCHITECTURE.md#saved-bytes-at-the-reported-instruction-pointer)
use the reported exception IP only after its context and top frame agree.
Keep dumps, receipts and both stack projections local.

### Compare signed return positions across two WHEA dumps

Use the [signed module example](#follow-returns-through-several-signed-images)
on development main with `--mode top`. Set `$comparison` and `$walk` for
the first dump. Use the same reader and approved images for both dumps.
Set `$peerPath` to the second local dump and `$peerPin` to its independently
recorded SHA-256. Keep both dumps, reports and output streams private.

```powershell
$json = & python -E -s -B -X utf8 tools/compare-crash-image.py @comparison @walk --peer-dump $peerPath $peerPin
$exit = $LASTEXITCODE
if ($exit -notin 0, 1 -or -not $json) { throw 'Paired comparison failed' }
$pair = $json | ConvertFrom-Json
$pair.status
$pair.reason
$pair.paired_crash_reports | Format-Table status,reason,crash_window_status
$pair.paired_reader_terminals
$pair.paired_projection |
    Format-List paired_stop,paired_matching_positions,paired_matching_returns,paired_named_returns,paired_unknown_names
```

The [pair report](ARCHITECTURE.md#paired-whea-return-positions) uses
`kn.crash_image.v7`. Read the two v3 reports in input order, including
each reader disagreement and code window. Inspect the last row of
`paired_crash_positions` for the first missing or different position
when the comparison stops early. A matching prefix can survive a reader
conflict. `paired_named_returns` counts matched returns where both records
contain the corresponding module name. `paired_unknown_names` counts
matched returns missing at least one name comparison.

Exit 0 requires matching projections through two zero slots, at least one
matched return and reader agreement including both final returns. Exit 1
retains differences and unresolved evidence. Exit 2 includes duplicate
dump pins, malformed options, use outside a top module walk, debugger
log options and unsafe output. Run [log comparisons](#compare-recorded-debugger-stacks)
separately for each dump. Even exit 0 cannot identify an I/O request,
prove two separate incidents or assign a cause.

### Compare PDB changes at fixed image mappings

On development main, use the [SDK image study](#compare-stacks-across-reported-image-sets)
to record the same dump with the same images, changing one PDB at a
time. Keep the original logs and all comparison results private.

For each PDB, use a local symbol directory ending in the PDB file name
and its symbol store key. The key consists of the 32 hexadecimal GUID
digits followed by the hexadecimal link age. The file inside that
directory must have the same PDB name. Include the directory in the
debugger symbol search path for the run with that PDB. Keep the other
run free of that file. Use `-logo` and the same module commands in
both runs. The comparison never opens a path from a transcript.

Set `$comparison` and `$walk` as in the [signed module example](#follow-returns-through-several-signed-images).
Use the two log paths and their saved hashes. Set `$pdb` to the local
PDB and `$pdbPin` to its previously approved SHA-256. Repeat
`--debugger-pdb` for other PDBs reported by these logs. Supply at most
one per signed image. Each PDB is limited to 128 MiB and shares the
256 MiB budget for reference files.

```powershell
$symbols = @(
    '--compare-debugger-images',
    '--debugger-log', $firstLog, $firstLogPin,
    '--debugger-log', $secondLog, $secondLogPin,
    '--debugger-pdb', $pdb, $pdbPin
)
$json = & python -E -s -B -X utf8 tools/compare-crash-image.py @comparison @walk @symbols
$exit = $LASTEXITCODE
if ($exit -notin 0, 1 -or -not $json) { throw 'Symbol comparison failed' }
$result = $json | ConvertFrom-Json
$result | Format-List status,reason,primary_unwind_status,debugger_pdb_use_verified
$result.debugger_pdb_references |
    Format-Table debugger_pdb_role,status,reason,triage_entry_offset,debugger_info_age,debugger_link_age,debugger_pdb_observed
foreach ($log in $result.debugger_log_comparisons) {
    $log | Format-List debugger_input_role,status,reason
    $log.debugger_module_receipts |
        Format-Table triage_entry_offset,debugger_mapping_reported,debugger_symbol_state,debugger_timestamp_flag,debugger_pdb_role
}
$result.debugger_image_pairs |
    Format-List debugger_log_indices,debugger_control,status,reason,debugger_pdb_changes,debugger_mapping_changes,debugger_differing_row
$result.debugger_pdb_assessment | Format-List support,contrary,missing
```

The `kn.crash_image.v6` report separates a matched input from a PDB
reported in a complete log. `debugger_pdb_observed` tracks the latter.
A timestamp warning remains visible even when a PDB is reported.
A matching path and build cannot authenticate the file used during
capture. For each pair, read the [control and row comparison](ARCHITECTURE.md#pdb-identity-and-debugger-stack-comparisons)
together. Log and row indices start at zero.

Exit 0 requires a primary prefix agreement, supporting logs, at least
one PDB change at fixed reported mappings, every supplied PDB observed
and agreement through zero in every pair. A change of image mapping
is optional in this mode. Inspect exit 1 for disagreements, missing
inputs or an incomplete comparison. Exit 2 indicates a command or
output error. See the [controlled measurements](VALIDATION.md#debugger-pdb-controls-on-2026-12-24).

### Compare stacks across reported image sets

Use this development main option to find the first numeric difference
between debugger tables for the same dump. It also shows where the
debugger reported a mapped file and where the symbol state changed.
It reads existing logs offline. Keep all inputs and output private.

Use `$comparison` and `$walk` from the
[multiple image example](#follow-returns-through-several-signed-images).
Supply two to four distinct English AMD64 SDK logs. Set `$firstLog` and
`$secondLog` to their paths and use the SHA-256 values saved at capture.

```powershell
$logs = @(
    '--debugger-log', $firstLog, $firstLogPin,
    '--debugger-log', $secondLog, $secondLogPin
)
$json = & python -E -s -B -X utf8 tools/compare-crash-image.py @comparison @walk --compare-debugger-images @logs
$exit = $LASTEXITCODE
if ($exit -notin 0, 1 -or -not $json) { throw 'Image study failed' }
$result = $json | ConvertFrom-Json
$result | Format-List status,reason,primary_unwind_status
foreach ($log in $result.debugger_log_comparisons) {
    $log | Format-List debugger_input_role,status,reason,debugger_version,debugger_stack_limit
    $log.debugger_module_receipts |
        Format-Table triage_entry_offset,debugger_mapping_reported,debugger_symbol_state
    $log.debugger_table_warnings | Format-Table triage_entry_offset,debugger_row_index
}
$result.debugger_image_pairs |
    Format-List debugger_log_indices,status,reason,debugger_matching_rows,debugger_differing_row,debugger_sp_equal,debugger_return_equal,debugger_mapping_changes,debugger_symbol_changes
$result.debugger_image_assessment | Format-List support,contrary,missing
```

For a controlled recording, use a new private [KD log file](https://learn.microsoft.com/en-us/windows-hardware/drivers/debugger/kd-command-line-options)
with `-logo` for every run. Preserve each file unchanged. Record the
debugger binary, dump, image hashes and search paths separately. Keep
the debugger and symbol path fixed and change one image at a time.
Redirected console output can lose the end of a register line.

Use one initial command sequence. Start with `.bugcheck`, then the
[exception context selection](#compare-recorded-debugger-stacks) only
in `exception` mode. Request `r rip`, `r rsp` and one numbered `k` or
`kv` table with a hexadecimal count. Follow it with one
[verbose module listing](https://learn.microsoft.com/en-us/windows-hardware/drivers/debuggercmds/lm--list-loaded-modules-)
per signed reference using `lmv a` and its full 16-digit loaded base
from the dump. Use the same order even for images withheld from KD.
Finish with `r rip`, `r rsp` and `q`. Separate commands with semicolons.

The `kn.crash_image.v5` report numbers logs and rows from zero.
`debugger_mapping_changes` and `debugger_symbol_changes` contain dump
module entry offsets. Look up each offset in `crash_module_location`
or `unwind_references`. A missing mapping line leaves file use unknown.
See [comparison rules](ARCHITECTURE.md#comparing-debugger-image-sets)
and [validation](VALIDATION.md#debugger-image-sets-on-2026-12-24).

Exit 0 requires the [existing stack checks](#compare-recorded-debugger-stacks),
a change in reported mappings and agreement through the terminal zero
for every pair. Review exit 1, including the primary result, both
assessments and any log failures. An earlier input failure can leave
the pairs absent. Exit 2 indicates a command or output error.

### Compare recorded debugger stacks

On development main, keep the dump, raw logs and resulting JSON private.
Prepare `$comparison` and `$walk` as in the
[multiple image example](#follow-returns-through-several-signed-images).
Supply one to four distinct local SDK logs with `--debugger-log`, each
followed by its previously recorded SHA-256. Here `$firstLog` and
`$secondLog` are the two paths. The tool reads the files offline.
It never runs a command from a transcript.

```powershell
$logs = @(
    '--debugger-log', $firstLog, $firstLogPin,
    '--debugger-log', $secondLog, $secondLogPin
)
$json = & python -E -s -B -X utf8 tools/compare-crash-image.py @comparison @walk @logs
$exit = $LASTEXITCODE
if ($exit -notin 0, 1 -or -not $json) { throw 'Log comparison failed' }
$result = $json | ConvertFrom-Json
$result | Format-List status,reason,primary_unwind_status
foreach ($log in $result.debugger_log_comparisons) {
    $log | Format-List debugger_input_role,status,reason,debugger_registers_checked
    if ($log.status -eq 'compared') {
        $rows = foreach ($path in 'debugger_vs_projection', 'debugger_vs_reader') {
            $match = $log.$path
            [pscustomobject]@{
                Path = $path
                Status = $match.status
                Rows = $match.debugger_matching_rows
                Transitions = $match.debugger_matching_transitions
                Unchecked = $match.debugger_uncompared_rows
            }
        }
        $rows | Format-Table
    }
}
$result.debugger_log_assessment | Format-List support,contrary,missing
```

Use unedited English AMD64 KD or CDB console output with one initial
command string. The simplest form for `top` and `fault` is
`.bugcheck; r rip; r rsp; k 21; q`. For `exception` insert `.cxr`
with the full saved context address immediately before the register
commands. Use the third stop argument for 0x3B and the fourth for
0x7E or 0x1000007E. The stack count is hexadecimal. The
[accepted formats](ARCHITECTURE.md#comparing-pinned-debugger-transcripts)
also cover specific older logs. A copied stack table alone is insufficient.

Read `Rows` as matching stack positions and return values. A transition
also requires the following stack pointer. `Unchecked` counts log rows
beyond the last comparison, including those after a conflict. A terminal
zero adds one matching row and no transition. Each path stops at its own
first difference. See the [two-log example](VALIDATION.md#recorded-debugger-stacks-on-2026-12-24).

With logs the report uses `kn.crash_image.v4`. An input failure can
stop the comparison before any table is available. Exit 0 requires the
original `unwind_prefix_agrees` and support from every requested log
including explicit register checks. Missing evidence or disagreement
can turn that outcome into `unresolved` with
`debugger_log_requirements_unmet`. An existing `unwind_conflict`
remains a conflict. Exit 1 needs inspection. Exit 2 indicates a command
or output error.

### Follow returns through several signed images

From the root of development main, prepare `$comparison` as in
[the signed image example](#compare-a-saved-instruction-with-a-signed-image).
Use the image containing the starting instruction as `$image`. For this
example, `$firstPath` and `$secondPath` are additional local PE paths.
Set each `Pin` to the approved file SHA-256 and each `Signer` to the
independently approved certificate SHA-256 for that file.

```powershell
$walk = @(
    '--unwind-modules',
    '--caller-image', $firstPath, $firstPin, $firstSigner,
    '--caller-image', $secondPath, $secondPin, $secondSigner
)
$json = & python -E -s -B -X utf8 tools/compare-crash-image.py @comparison @walk
$exit = $LASTEXITCODE
if ($exit -notin 0, 1 -or -not $json) { throw 'Module comparison failed' }
$result = $json | ConvertFrom-Json
$result.status
$result.reason
$trace = $result.reference_unwind
$trace.unwind_stop
$trace.reader_agreement_prefix
$trace.unwind_steps |
    Format-Table triage_entry_offset,unwind_slot_offset,unwind_caller_entry,reader_transition_agrees
$trace.unwind_code_windows | Group-Object unwind_code_status | Format-Table Name,Count
if ($trace.unwind_terminal_slot) {
    $trace.unwind_terminal_slot |
        Format-List unwind_stack_offset,unwind_stack_adjustment,unwind_slot_offset,unwind_slot_zero,unwind_adjustment_basis
}
$positions = @($trace.unwind_steps) + @($trace.unwind_terminal_slot)
$positions | Where-Object { $_.unwind_frame_register } |
    Format-Table unwind_frame_register,unwind_frame_source,unwind_frame_saved_by,unwind_frame_base_offset,unwind_slot_offset
$positions | Where-Object { $_.unwind_adjustment_basis -in 'v2_pop_return','v3_epilog_descriptors' } |
    Format-Table unwind_adjustment_basis,unwind_epilog_remaining,unwind_epilog_pending_registers,unwind_slot_offset
$machineRows = @($trace.unwind_steps) + @($trace.unwind_machine_boundary)
foreach ($row in $machineRows) {
    if ($row.unwind_machine_frame) {
        $row | Format-List unwind_stack_block_index,unwind_slot_offset,reader_transition_agrees
        $row.unwind_machine_frame |
            Format-List machine_frame_offset,machine_frame_bytes,machine_error_code_present,machine_rsp_offset,machine_resume_block_index,machine_resume_offset
    }
}
$trace.unwind_stack_blocks | Format-Table unwind_stack_block_index,stack_file_offset,stack_byte_count
$difference = $trace.reader_divergence
if ($difference) {
    $step = $trace.unwind_steps[$difference.unwind_step_index]
    $step.unwind_slot_offset
    $difference | Format-List reader_slot_status,reader_slot_offset,reader_slot_matches_return,reader_slot_matches_next_ip
}
$drivers = $result.whea_return_comparison
if ($drivers) {
    $drivers | Format-List status,reason,referenced_driver_returns,range_only_driver_returns,reader_driver_frame_overlaps
    $result.whea_return_assessment.state
    foreach ($row in $drivers.projected_return_rows) {
        foreach ($index in $row.driver_text_indices) {
            [pscustomobject]@{
                Step = $row.unwind_step_index
                Leaf = $drivers.driver_text_matches[$index].image_leaf
                Supplied = $row.caller_image_supplied
            }
        }
    }
}
```

Use `--unwind-modules` on its own to follow linked unwind records in a
single image. Add up to seven caller images in any order. Each
`--caller-image` takes the image path, file digest and embedded signer
digest. For a catalog member, use `--caller-catalog-image` with the image
path, file digest, catalog signer digest, catalog path and catalog digest,
in that order. The [single-image option](#check-return-positions-against-an-image)
is mutually exclusive with this mode.

The private `kn.crash_image.v3` report uses exit 0 for reader agreement
through a return into a recorded module outside the supplied set. All
supplied images must have been reached. Exit 1 covers a conflict,
an unresolved comparison or a different starting window. A reader
conflict can coexist with a later stop. Check `unwind_stop` even if
the top-level status is `unwind_conflict`. Exit 2 covers invocation or
output errors.

For a [frame register](ARCHITECTURE.md#recovering-amd64-frame-registers),
`unwind_frame_source` identifies the header context, exception context,
push or saved register. `unwind_frame_saved_by` is the zero-based
earlier step that supplied the stack word when applicable. The file
offset and digest identify its eight bytes. Add `unwind_fixed_adjustment`
to `unwind_frame_base_offset` to obtain `unwind_slot_offset`.
`unwind_stack_adjustment` measures the total distance from the current
stack pointer, including any gap before the fixed frame. A missing
register or invalid base can stop the calculation with
`frame_register_unavailable` or `invalid_frame_base`. Check the
[validation limits](VALIDATION.md#frame-registers-on-2026-12-24)
before interpreting agreement.

During a [supported epilog](ARCHITECTURE.md#caller-registers-during-an-amd64-epilog),
`unwind_epilog_pending_registers` names the remaining tracked integer
restores in order. An empty list can still have a stack adjustment
pending. A pair counts as one operation and may supply two registers.
On the caller row, `pair_word` identifies a paired push in the body.
`epilog_pop`, `epilog_pair_word` and `epilog_save` identify a word
recovered from an outstanding restore. If the restore has already run,
look for the current context or an earlier source. Compare the
[checked positions](VALIDATION.md#epilog-registers-on-2026-12-24)
before interpreting a difference.

For an [interrupted stack](ARCHITECTURE.md#resuming-an-interrupted-amd64-stack),
`unwind_slot_offset` identifies saved RIP. The `unwind_caller_*` fields
locate the interrupted instruction. `machine_rsp_offset` identifies
the word holding the next stack pointer. `machine_resume_offset` is
its position in the destination block. A missing block index refers
to the original saved stack. For another block, match
`machine_resume_block_index` or the following row's
`unwind_stack_block_index` to `unwind_stack_blocks` by index.
Add the matching `stack_file_offset` to a block-relative position
to locate the bytes in the dump.

A complete frame that cannot supply a transition may appear under
`unwind_machine_boundary`. Inspect `unwind_stop` before using it.
A machine transition never contributes a WHEA driver return. On a
reader conflict, `reader_next_sp_matches_machine` compares the saved
stack pointer directly. See [validation](VALIDATION.md#machine-frames-on-2026-12-24)
for the supported forms and evidence limits.

For an ordinary call, `reader_divergence` gives the zero-based step
and compares the saved word immediately before the reader's next stack
pointer with both reader addresses. `different_saved_slot` means this
word matches both, at a different position from the calculated return.
`word_conflict` means at least one value differs. An excluded record
or invalid stack position cannot supply a word.

With `--mode top`, inspect [driver returns](ARCHITECTURE.md#driver-names-and-calculated-returns)
even on exit 1. The example prints one line per text occurrence.
Use `referenced_driver_returns` for the count of distinct return
positions with a supplied caller image. `range_only_driver_returns`
counts matches without one. The assessment stays `unresolved` when
there is no supported match. Neither the comparison nor the separate
reader frame count changes the walk, status or exit code.

For [fixed epilogs](ARCHITECTURE.md#return-positions-in-fixed-amd64-epilogs),
compare `unwind_body_stack_bytes` with `unwind_stack_adjustment`.
The latter counts only the remaining stack change. A V2 pop sequence
needs a matched saved code window. A missing or partial window can
therefore stop the walk with `unconfirmed_epilog_bytes`.

At `zero_return_slot` the tool found eight saved zero bytes at the
calculated position. Inspect `unwind_terminal_slot` separately from
`unwind_steps`. The offsets are relative to the start of the active
stack block. This stop yields exit 1. An earlier conflict still takes
precedence over `unresolved`. A missing word never counts as zero.

Inspect `unwind_code_assessment` separately. A window marked `partial`
or `not_saved` leaves code agreement open even if the return positions
agree. Keep reports and all input paths private. See
[the limits of this calculation](ARCHITECTURE.md#following-returns-across-signed-images).

### Check return positions against an image

Prepare the `$comparison` arguments in [the signed image example](#compare-a-saved-instruction-with-a-signed-image).
Use the same private local files and separately approved pins.
Add `--unwind` once to request `kn.crash_image.v2` on development main.
Without it the byte comparison retains its first report version.

```powershell
$json = & python -E -s -B -X utf8 tools/compare-crash-image.py @comparison --unwind
$exit = $LASTEXITCODE
if ($exit -notin 0, 1 -or -not $json) { throw 'Return position check failed' }
$result = $json | ConvertFrom-Json
$result.status
$result.reason
$result.reference_unwind.unwind_stop
$result.reference_unwind.reader_agreement_prefix
$result.reference_unwind.unwind_steps |
    Select-Object unwind_version,unwind_stack_offset,unwind_stack_adjustment,unwind_slot_offset,reader_transition_agrees
```

Exit 0 (`unwind_prefix_agrees`) requires at least one transition, agreement
through the first return into a different loaded range and no missing
comparison in that prefix. Exit 1 distinguishes a saved window difference,
an unresolved prerequisite and `unwind_conflict`. For a conflict, compare
the first disputed slot with an independent symbolized stack. A null
transition can indicate that the paths have already diverged. Exit 2
indicates an option or output error. Keep the complete report private.

The [calculation](ARCHITECTURE.md#calculating-saved-return-positions)
uses one image and a bounded stack. A matching prefix cannot establish
the complete execution path or identify the cause.

### Compare a saved instruction with a signed image

From the root of development main on Windows x64, use Python 3.12 and a
current Release build of KnLiveDbg. Set `$reader`, `$dumpPath` and `$image`
to private local file paths. Supply the corresponding SHA-256 strings
`$readerPin`, `$dumpPin` and `$imagePin` from a trusted record.
`$leafPin` is the approved SHA-256 of the signing certificate's DER bytes.
Obtain it independently of the file under review. Avoid redirecting either
output stream onto an input. The shell can truncate the file before startup.

```powershell
$comparison = @(
    '--mode', 'top', '--exe', $reader, '--exe-sha256', $readerPin,
    '--dump', $dumpPath, '--dump-sha256', $dumpPin,
    '--image', $image, '--image-sha256', $imagePin,
    '--signer-sha256', $leafPin
)
$json = & python -E -s -B -X utf8 tools/compare-crash-image.py @comparison
$exit = $LASTEXITCODE
if ($exit -notin 0, 1 -or -not $json) { throw 'Comparison failed' }
$result = $json | ConvertFrom-Json
$result.status
$result.reason
$result.crash_build_agreement
$result.crash_image_comparison
```

Use `top` for the saved WHEA driver stop stack, `fault` for the reported
fault site or `exception` for the reconstructed exception location.
The tool runs the corresponding [offline diagnosis](#locate-the-reported-instruction-in-a-saved-kernel-dump).
For catalog verification append `--catalog` and `--catalog-sha256` with their
values and use the catalog signer's certificate pin. Omit both for an
embedded signature. There is no fallback between the two.

Exit 0 means the [adjusted window](ARCHITECTURE.md#comparing-saved-code-with-a-signed-image)
matches. Exit 1 distinguishes `reference_window_differs` from `unresolved`.
For the latter check `reason` and the first missing prerequisite. Exit 2
indicates a usage or output error. Keep the JSON, paths, digests and
diagnostic files private. A match cannot establish the cause of a crash.

### Locate the reported instruction in a saved kernel dump

For an AMD64 dump, add `--fault-site` immediately after the SHA-256
digest. Use a private directory and put the current Release controller
on `PATH`. This option selects `kn.crash_diagnosis.v7`.

```powershell
$dump = Get-Item -LiteralPath '.\saved-kernel.dmp'
$pin = (Get-FileHash -LiteralPath $dump.FullName -Algorithm SHA256).Hash
$json = & KnLiveDbg.exe --crash-diagnose $dump.FullName --sha256 $pin --fault-site
$code = $LASTEXITCODE
if ($code -eq 2) { throw 'Diagnosis failed' }
$report = $json | ConvertFrom-Json
$report.status
$report.fault_site | Format-List status, complete
$site = $report.fault_site.details
if ($null -ne $site) {
    $site | Format-List access_kind, matches_saved_ip, matches_selected_ip, matching_frame_indices
    $site.instruction, $site.reference | Format-List stop_parameter, range_state, module_offset
}
$window = $report.instruction_window
if ($null -ne $window) {
    $window | Format-List instruction_window_role, status, window_requested_bytes, window_covered_bytes, window_bytes_read
    $window.instruction_slices | Format-Table window_block_index, window_file_offset, window_slice_start, window_slice_size
}
$report.assessment.hypotheses | Format-Table candidate, state
```

The outer status reports agreement on the stop tuple. The fault-site
status describes the location comparison. Read the optional
[byte comparison](ARCHITECTURE.md#saved-bytes-at-the-reported-instruction-pointer)
separately. `matched` means the saved blocks and the debugger supplied
identical bytes at the reported IP. Check `window_requested_bytes` for
clipping at the module end. A missing block or a short debugger read
leaves the byte comparison unresolved. `conflicting_saved_bytes` means
the dump contains disagreeing copies. These results do not change the
location exit code. Older versions can omit `instruction_window`.
Parameter numbers start at one. The instruction column identifies the
reported instruction address. The reference column identifies the memory
address involved in the access.

| Stop | Instruction | Reference | Operation | Other field |
| --- | ---: | ---: | ---: | --- |
| [0xA](https://learn.microsoft.com/en-us/windows-hardware/drivers/debugger/bug-check-0xa--irql-not-less-or-equal) | 4 | 1 | 3 | IRQL in 2 |
| [0xD1](https://learn.microsoft.com/en-us/windows-hardware/drivers/debugger/bug-check-0xd1--driver-irql-not-less-or-equal) | 4 | 1 | 3 | IRQL in 2 |
| [0x50](https://learn.microsoft.com/en-us/windows-hardware/drivers/debugger/bug-check-0x50--page-fault-in-nonpaged-area) | 3 when known | 1 | 2 | Page fault type in 4 |

A zero reference remains observable. A zero instruction address is
unavailable. An empty frame list for the instruction means no matching
IP among the returned frames. A null list means there was no comparison.
Use [the range and context rules](ARCHITECTURE.md#reported-fault-instruction-and-reference)
before naming a component. The module at the top of the saved stack
may differ from both locations.

For small dumps, check `triage_directory.status` and the original
entry offsets. When the raw table disagrees with the debugger,
`incomplete_module_list` withholds the location. On other dump types,
the raw table comparison is unavailable. See `top_range_confirmed`
before using the first frame's module lookup.

Exit 0 requires a recognized access, a uniquely located instruction and
either a uniquely located reference or a reference outside all reported
loaded ranges. Exit 1 includes incomplete results, other stop codes and
input failures. Exit 2 covers usage and output failures. Optional
[reboot evidence](#compare-a-reboot-event-with-a-saved-dump) follows
`--fault-site` and retains its own status. Choose one of `--fault-site`
and `--whea` per invocation. Keep the dump and all results private.

### Read the WHEA record from a saved bugcheck

Add `--whea` to request `kn.crash_diagnosis.v2`. On a qualified `0x124`
dump, the command follows the second stored bugcheck parameter to one
Common Platform Error Record (CPER). The default command continues to
return `kn.crash_diagnosis.v1`.

```powershell
$dump = Get-Item -LiteralPath '.\saved-kernel.dmp'
$pin = (Get-FileHash -LiteralPath $dump.FullName -Algorithm SHA256).Hash
$json = & KnLiveDbg.exe --crash-diagnose $dump.FullName --sha256 $pin --whea
if ($LASTEXITCODE -eq 2) { throw 'Could not read the diagnosis output.' }
$report = $json | ConvertFrom-Json
$report.status
$report.whea_record | Format-List status, captured_bytes, captured_sha256, qualifiers
$report.whea_record.sections | Format-Table type, severity, decode
$report.assessment.hypotheses | Where-Object candidate -eq 'fatal_error_reported_at_stop' |
    Format-List candidate, state, contrary, missing, next
```

Read `whea_record.status` even on exit 0. `linked` means the entire declared
record and its section extents were available. Each section has an offset,
length, GUID and SHA-256. `decode` identifies the fields supported for that
section. `incomplete_read` includes the count and hash of the contiguous
bytes recovered, plus each debugger request and its HRESULT. A malformed
descriptor, unsupported revision or budget limit has its own status.
Input admission failures contain only the diagnosis status.

For a machine-check exception, `matches_stop_status` compares a valid
bank with parameters 3 and 4. A null comparison identifies missing or
inapplicable data. `qualifiers` and the hypothesis's `contrary` and
`missing` evidence distinguish conflicting observations from unavailable
ones. Hardware identifiers, addresses and the report belong with the
original private dump. [WHEA evidence boundaries](ARCHITECTURE.md#stop-linked-whea-records)

### Compare driver names with opaque WHEA sections

On development main, use `--whea-driver` alone after the dump path and
SHA-256 to compare names in a saved AMD64 kernel small dump. This mode
requires a matching `0x124` stop with first parameter `0x10`. It produces
`kn.crash_diagnosis.v11`. Keep the output private.

```powershell
$dump = Get-Item -LiteralPath '.\saved-kernel.dmp'
$pin = (Get-FileHash -LiteralPath $dump.FullName -Algorithm SHA256).Hash
$json = & KnLiveDbg.exe --crash-diagnose $dump.FullName --sha256 $pin --whea-driver
$code = $LASTEXITCODE
if ($code -eq 2) { throw 'Could not read the diagnosis output.' }
$report = $json | ConvertFrom-Json
$report.status
$check = $report.whea_driver
if ($null -ne $check) {
    $check | Select-Object status, unknown_attribute_bits, eligible_driver_count, opaque_sections_compared
    $check.driver_text_matches | Format-Table image_leaf, opaque_section_index, section_byte_offset, text_bytes, encoding
    $frames = $check.driver_frame_comparison
    if ($null -ne $frames) {
        $frames | Select-Object status, confirmed_frame_count, overlap_frame_count
        $frames.driver_frame_rows | Format-Table frame_index, frame_range_status, driver_text_indices
    }
    $words = $check.driver_stack_words
    if ($null -ne $words) {
        $words | Select-Object status, compared_stack_words, matching_stack_words, driver_return_word_hits, omitted_stack_hits
        $words.return_slot_checks | Format-Table return_frame_index, return_slot_status, stack_word_offset
        $words.driver_stack_hits | Format-Table stack_word_offset, driver_text_indices, return_frame_indices
    }
}
```

Exit 0 means the comparison finished, including when the list is empty.
Exit 1 means the input or comparison was unresolved. Check the outer
status first. An admitted input can have matching stop data and still
lack a usable record or module list. An unresolved comparison returns
null for matches. A name in a section only establishes a text match.
Check [stack coverage](ARCHITECTURE.md#whea-driver-names-and-returned-frames)
separately. Exit 0 can accompany a partial or unavailable stack. Each
confirmed row links to zero-based positions in `driver_text_matches`.
A null list means that frame could not be compared. With `partial`
coverage, zero overlaps cannot exclude a driver. Even `compared` covers
only the returned frames. Check the unwind with matching symbols and
images, then compare independent device logs. Older reports can omit
`driver_frame_comparison` and `driver_stack_words`.

The [saved stack comparison](ARCHITECTURE.md#saved-stack-words-and-return-slots)
reports the number of eight-byte values within the named driver ranges.
Each hit gives its byte offset from the start of the stored stack, the
matching text indices and any agreeing caller indices in `dbgeng.frames`.
An empty caller list means no checked return slot linked that word to a
frame. Look at `return_slot_checks` for skipped comparisons. A range hit
alone cannot put a driver on the call stack. Exit 0 can accompany an
unavailable stack comparison. In this mode and in a storage window,
[the instruction window](ARCHITECTURE.md#saved-bytes-at-the-reported-instruction-pointer)
uses the saved top of the stack. It cannot identify the instruction
that caused a device failure. Keep the report with the private dump.

The ordinary [record query](#read-the-whea-record-from-a-saved-bugcheck)
continues to withhold reads for unrecognized attributes. This separate
[byte comparison](ARCHITECTURE.md#whea-driver-name-comparison) preserves
the unknown bits and cannot qualify a stop or select a cause.

### Compare a storage reset with a saved restart

On development main, use `--storage-record-id` after `--boot-window`
to place one `stornvme` warning in a saved System log. Supply the record
number of Event 129, the record number of the later Kernel-Power Event 41
and the first ID of a continuous range covering both OS starts. Replace
the example IDs with those in your archive. The range can include up to
8,192 IDs. Use a saved AMD64 kernel small dump and keep the report private.

```powershell
$dump = Get-Item -LiteralPath '.\saved-kernel.dmp'
$log = Get-Item -LiteralPath '.\system.evtx'
$dumpPin = (Get-FileHash -LiteralPath $dump.FullName -Algorithm SHA256).Hash
$logPin = (Get-FileHash -LiteralPath $log.FullName -Algorithm SHA256).Hash
$first, $warningId, $restart = 214524, 214527, 214530
$json = & KnLiveDbg.exe --crash-diagnose $dump.FullName --sha256 $dumpPin `
    --reboot-log $log.FullName --log-sha256 $logPin --record-id $restart `
    --compare-time --clock-history-from $first --boot-window --storage-record-id $warningId
$code = $LASTEXITCODE
if ($code -eq 2) { throw 'Could not read the diagnosis output.' }
$report = $json | ConvertFrom-Json
if ($null -eq $report.storage_window) { throw $report.status }
$report.storage_window | Select-Object status, storage_record_window, storage_timestamp_window,
    recorded_tuple_equal, storage_provider_in_driver_text, storage_publication_order, storage_minus_dump_100ns
```

The command includes the [driver name comparison](#compare-driver-names-with-opaque-whea-sections)
for `0x124` with first parameter `0x10`. Omit all other analysis modes,
including `--whea-driver`. The `storage_window` object in
`kn.crash_diagnosis.v12` reports record order and timestamp placement
separately. Two `previous` values place the warning between the saved
starts. Check `status` before using the signed interval in 100 ns units.

Exit 0 means the comparison finished. A completed name comparison can
return false. Exit 1 leaves part of the comparison unresolved. For
example, `dump_stop_unqualified` can coexist with matching stop data
and driver text. Exit 2 indicates a usage or output error.
[Evidence and limits](ARCHITECTURE.md#storage-resets-between-saved-starts)

### Compare a saved WHEA event with the dump

Use the XML view of **one** System event exported independently of the dump.
Windows Event Viewer and `EventLogRecord.ToXml()` use the Windows Event
namespace. Keep each original and its SHA-256. The command takes the
dump pin and the event pin separately.

```powershell
$dump = Get-Item -LiteralPath '.\saved-kernel.dmp'
$eventXml = Get-Item -LiteralPath '.\whea-event.xml'
$dumpPin = (Get-FileHash -LiteralPath $dump.FullName -Algorithm SHA256).Hash
$eventPin = (Get-FileHash -LiteralPath $eventXml.FullName -Algorithm SHA256).Hash
$json = & KnLiveDbg.exe --crash-diagnose $dump.FullName --sha256 $dumpPin --whea --event-xml $eventXml.FullName --event-sha256 $eventPin
if ($LASTEXITCODE -eq 2) { throw 'Could not read the diagnosis output.' }
$report = $json | ConvertFrom-Json
$report.status
$report.whea_event | Format-List status, same_payload_bytes, payload_sha256, dump_record_sha256
$report.whea_event.event | Format-List event_id, event_record_id, system_time_utc
```

`matching_payload_bytes` means the event payload and the entire linked
dump record have equal lengths and SHA-256 digests. A change in padding
alone produces `different_payload_bytes`. A missing dump page, wrong
event pin, unsupported provider or incomplete event leaves
`same_payload_bytes` null. Exit 0 still means the two dump stop tuples
agree. Use `whea_event.status` for the comparison. The report preserves
the Windows event record ID and the timestamp from the export. Verifying
which host and boot produced them requires independent evidence.
[Event comparison boundaries](ARCHITECTURE.md#saved-whea-event-comparison)

### Compare a WHEA record in a saved System log

With a saved System EVTX, select one WHEA-Logger event by its
`System/EventRecordID`. Use the decimal number from the event's XML.
This example uses the [test record](../tools/whea_archive_fixture.py).
Replace the number with the record under investigation.

```powershell
$dump = Get-Item -LiteralPath '.\saved-kernel.dmp'
$log = Get-Item -LiteralPath '.\System.evtx'
$dumpPin = (Get-FileHash -LiteralPath $dump.FullName -Algorithm SHA256).Hash
$logPin = (Get-FileHash -LiteralPath $log.FullName -Algorithm SHA256).Hash
$record = '214527'
$json = & KnLiveDbg.exe --crash-diagnose $dump.FullName --sha256 $dumpPin --whea --event-log $log.FullName --event-sha256 $logPin --event-record-id $record
$code = $LASTEXITCODE
if ($code -eq 2) { throw 'Check the arguments and output destination.' }
$report = $json | ConvertFrom-Json
$report.status
$report.whea_event | Format-List status, same_payload_bytes, payload_bytes
$report.whea_event.whea_archive | Format-List requested_record_id, log_sha256, typed_whea_fields, win32_error
```

This option selects `kn.crash_diagnosis.v9` and
`kn.whea_event_comparison.v2`. Choose one of `--event-log` and
`--event-xml`. You can append the [reboot selection](#compare-a-reboot-event-with-a-saved-dump)
with its own pin and `--record-id`. The two selections are independent.

Exit 0 requires a completed comparison with a linked dump record. Check
`same_payload_bytes` for agreement or disagreement. Exit 1 includes
missing evidence and input failures. Check the top-level status first.
A wrong pin, absent or repeated record ID, unqualified dump or conflict
between typed properties and rendered XML leaves the comparison unresolved.
The original archive digest covers the file. The XML digest covers the
Windows rendering of the selected record. Keep both inputs and all reports
private. [How the two views are checked](ARCHITECTURE.md#reading-a-whea-record-from-an-archive)
and [test limits](VALIDATION.md#whea-comparison-from-a-saved-system-log).

### Place a WHEA event between saved boot markers

To check when Windows recorded the error, select a WHEA-Logger event
and a later Kernel-Power 41 from **one saved System log**. Choose an
inclusive range of at most 8,192 System record IDs ending at Event 41.
Include the last two Kernel-General 12 starts and every intervening
record. The WHEA ID must be in that range and strictly before Event 41.

The example uses [seven synthetic records](../tools/whea_archive_fixture.py).
Replace all three decimal IDs with values from your export. Use
`--whea` without `--event-log` or `--event-xml`.

```powershell
$dump = Get-Item -LiteralPath '.\saved-kernel.dmp'
$log = Get-Item -LiteralPath '.\System.evtx'
$dumpPin = (Get-FileHash -LiteralPath $dump.FullName -Algorithm SHA256).Hash
$logPin = (Get-FileHash -LiteralPath $log.FullName -Algorithm SHA256).Hash
$first = '214524'
$whea = '214527'
$restart = '214530'
$json = & KnLiveDbg.exe --crash-diagnose $dump.FullName --sha256 $dumpPin --whea --reboot-log $log.FullName --log-sha256 $logPin --record-id $restart --compare-time --clock-history-from $first --boot-window --whea-record-id $whea
$code = $LASTEXITCODE
if ($code -eq 2) { throw 'Check the arguments and output destination.' }
$report = $json | ConvertFrom-Json
$report.status
$report.whea_window | Format-List status, whea_record_window, whea_timestamp_window, whea_publication_order
$report.whea_window.whea_minus_dump_100ns
```

In `kn.crash_diagnosis.v10`, read `whea_window` alongside `whea_event`,
`reboot_event`, `clock_history` and `boot_window`. Inspect the top-level
status first if the dump could not be opened or its digest failed.

| Window result | Interpretation |
| --- | --- |
| Both fields say `previous` | The record number and timestamp place publication between the two saved starts. |
| Both say `receiving` | Windows recorded the event during the next startup, through the selected Event 41. Try record 214529 in the example. |
| `whea_sequence_time_conflict` | The record number and timestamp place publication in different intervals. |
| `compared` | The dump comparison completed. A positive minimum puts publication after the dump second. A negative maximum puts it before. A range spanning zero leaves order within that second unknown. |

Exit 0 means the comparison completed for either interval. Exit 1
covers missing or conflicting evidence, including a gap in the requested
range, an unqualified clock, different error bytes or a mismatched stop
tuple. The time difference remains null in those cases. Keep the
report private. Publication time alone cannot date the hardware fault
or identify a failing component.
[Comparison rules](ARCHITECTURE.md#whea-publication-and-saved-boot-markers)
and [test results](VALIDATION.md#whea-publication-across-a-saved-restart).

### Compare a reboot event with a saved dump

Add `--reboot-log`, the archive's SHA-256 and an explicit record ID to
`--crash-diagnose` to request `kn.crash_diagnosis.v3`. The input is a local
Windows EVTX archive. In the example, PowerShell selects the most recent
Kernel-Power 41 record in the archive. For a particular investigation,
use the record ID from that incident's evidence.

```powershell
$dump = Get-Item -LiteralPath '.\saved-kernel.dmp'
$log = Get-Item -LiteralPath '.\saved-system.evtx'
$record = Get-WinEvent -FilterHashtable @{Path=$log.FullName; ProviderName='Microsoft-Windows-Kernel-Power'; Id=41} -MaxEvents 1 -ErrorAction Stop
$recordId = [uint64]([xml]$record.ToXml()).Event.System.EventRecordID
$dumpPin = (Get-FileHash -LiteralPath $dump.FullName -Algorithm SHA256).Hash
$logPin = (Get-FileHash -LiteralPath $log.FullName -Algorithm SHA256).Hash
$json = & KnLiveDbg.exe --crash-diagnose $dump.FullName --sha256 $dumpPin --reboot-log $log.FullName --log-sha256 $logPin --record-id $recordId
if ($LASTEXITCODE -eq 2) { throw 'Could not read the diagnosis output.' }
$report = $json | ConvertFrom-Json
$report.status
$report.reboot_event | Format-List status, requested_record_id, bugcheck_code_decimal, same_stop_code, same_stop_tuple
```

Exit 0 describes agreement between the dump header and the debugger.
Read `reboot_event.status` for the comparison with the archive. A qualified
nonzero dump stop and all five matching event fields give
`matching_stop_tuple`. One differing field gives `different_stop_tuple`.
A version-one event can corroborate or contradict the code alone.
A zero or unavailable code leaves both comparisons null. The event time
belongs to the Windows startup that recorded the earlier unclean shutdown.
The report leaves the cause and host/boot provenance open. WHEA options
can precede `--reboot-log` when both types of evidence are available.
[Reboot event evidence boundaries](ARCHITECTURE.md#saved-reboot-event-comparison)

### Compare dump and reboot times

Append `--compare-time` to the saved Event 41 command to request
`kn.crash_diagnosis.v4`. Use the same dump, archive, pins and selected
record as in the preceding example.

```powershell
$json = & KnLiveDbg.exe --crash-diagnose $dump.FullName --sha256 $dumpPin --reboot-log $log.FullName --log-sha256 $logPin --record-id $recordId --compare-time
if ($LASTEXITCODE -eq 2) { throw 'Could not read the diagnosis output.' }
$report = $json | ConvertFrom-Json
if ($null -eq $report.reboot_timeline) { throw $report.status }
$report.reboot_timeline | Select-Object status, event_minus_dump_100ns, estimated_dump_boot_filetime
$report.assessment.hypotheses | Where-Object candidate -eq 'same_recorded_stop_at_restart'
```

The signed interval `event_minus_dump_100ns` gives the earliest and latest
possible difference between the recorded UTC times. Positive bounds place the
dump before the event. Negative bounds place the dump after it. An event in
the same debugger second leaves the order unresolved. The hypothesis retains
both the matching stop fields and any contrary timing evidence. Check the
host, boot and clock-change history before attributing the restart.
[Clock sources and precision](ARCHITECTURE.md#saved-reboot-event-comparison)

### Read clock changes preceding a reboot event

Use an inclusive range of up to 8,192 System record IDs ending at the selected
Kernel-Power event. Choose the first ID from the same saved EVTX. The example
inspects up to the last 8,192 IDs using the dump, log, pins and record above.

```powershell
$first = if ($recordId -gt 8191) { $recordId - [uint64]8191 } else { [uint64]1 }
$json = & KnLiveDbg.exe --crash-diagnose $dump.FullName --sha256 $dumpPin --reboot-log $log.FullName --log-sha256 $logPin --record-id $recordId --compare-time --clock-history-from $first
if ($LASTEXITCODE -eq 2) { throw 'Could not read the diagnosis output.' }
$report = $json | ConvertFrom-Json
if ($null -eq $report.clock_history) { throw $report.status }
$report.clock_history | Select-Object status, requested_record_ids, records_read, same_channel_and_computer_records
$report.clock_history.changes | Select-Object record_id, status, clock_delta_100ns
```

In `kn.crash_diagnosis.v5`, a negative `clock_delta_100ns` means the clock
moved backward. A null delta leaves the change unresolved. A filtered export
can preserve a specific adjustment while omitting thousands of intervening
records. Check `saved_window_complete` before interpreting an empty list.
If the endpoint is unavailable, `reboot_event.status` gives the archive or
record lookup result.
The original dump comparison is available in `reboot_timeline`.
[Clock evidence and limits](ARCHITECTURE.md#saved-reboot-clock-changes)

### Compare a dump with the previous boot window

Reuse the pinned dump, System log, Event 41 and first record ID from the
preceding example. Include at least the two most recent OS start records
before Event 41. Windows writes the restart event during the following boot.
[Microsoft's Event 41 guidance](https://learn.microsoft.com/en-us/troubleshoot/windows-client/performance/event-id-41-restart)

```powershell
$json = & KnLiveDbg.exe --crash-diagnose $dump.FullName --sha256 $dumpPin --reboot-log $log.FullName --log-sha256 $logPin --record-id $recordId --compare-time --clock-history-from $first --boot-window
if ($LASTEXITCODE -eq 2) { throw 'Could not read the diagnosis output.' }
$report = $json | ConvertFrom-Json
if ($null -eq $report.boot_window) { throw $report.status }
$report.boot_window | Select-Object status, boot_suffix_complete, dump_position, previous_start_in_estimated_boot
$report.assessment.hypotheses | Where-Object candidate -eq 'same_recorded_stop_at_restart'
```

In `kn.crash_diagnosis.v6`, `within_previous_boot_window` places the whole
recorded dump second between the two starts. `at_or_after_receiving_start`
can occur even when the dump precedes Event 41 and all five stop fields
match. A second spanning a boundary leaves placement open. Inspect
`previous_start`, `receiving_start` and the two clock-change counts when
the comparison is unresolved. [Boot window evidence](ARCHITECTURE.md#saved-boot-windows)

### Compare a kernel dump with Windows error reports

On development main, use an AMD64 kernel dump and the two saved
[Windows Error Reporting records](#compare-windows-error-reporting-records-across-saved-logs).
Use PowerShell with `Get-FileHash` available. Set the paths and decimal
record IDs in the environment variables below. Select each report by
its own record number. Repeated Application
reports can share the same report ID. Omit the last option to compare
only the dump and the two reports. Hashing a file identifies the bytes
read by the example. It cannot establish where those bytes came from.

```powershell
$dump = Get-Item -LiteralPath $env:KN_KERNEL_DUMP -ErrorAction Stop
$systemLog = Get-Item -LiteralPath $env:KN_SYSTEM_EVTX -ErrorAction Stop
$applicationLog = Get-Item -LiteralPath $env:KN_APPLICATION_EVTX -ErrorAction Stop
$dumpPin = (Get-FileHash -LiteralPath $dump.FullName -Algorithm SHA256).Hash
$systemPin = (Get-FileHash -LiteralPath $systemLog.FullName -Algorithm SHA256).Hash
$appPin = (Get-FileHash -LiteralPath $applicationLog.FullName -Algorithm SHA256).Hash
$json = & KnLiveDbg.exe --crash-diagnose $dump.FullName --sha256 $dumpPin `
    --wer-system-log $systemLog.FullName --system-sha256 $systemPin --system-record $env:KN_SYSTEM_WER_RECORD `
    --application-log $applicationLog.FullName --application-sha256 $appPin --application-record $env:KN_APPLICATION_WER_RECORD `
    --restart-record $env:KN_RESTART_RECORD
$code = $LASTEXITCODE
if ($code -notin 0, 1) { throw 'Check the inputs and output destination.' }
$report = $json | ConvertFrom-Json
$report.status
$report.wer_evidence.status
$report.wer_evidence.wer_system_vs_header
$report.wer_evidence.wer_application_vs_header
$report.wer_evidence.wer_restart_vs_header
```

For [restricted offline input](#compare-inherited-events-with-a-kernel-dump)
pass the dump on standard input and the two EVTX files in the parent's
handle list. Use this argument order after `--mode offline`.

```text
--crash-diagnose - --sha256 <digest> --wer-system-log-handle <handle> --system-sha256 <digest> --system-record <id> --application-log-handle <handle> --application-sha256 <digest> --application-record <id> [--restart-record <id>]
```

This is a separate diagnosis mode. It cannot be combined with WHEA,
fault-site or reboot-log options. The optional restart record belongs
to the same System archive as its WER report. Both EVTX files must be
distinct, with different hashes. Keep the output private.

Check `wer_evidence.status` even when `status` is `matched_stop_data`.
The top-level status compares the dump header with the debugger.
Each `wer_*_vs_header` object compares the stop code and the four
parameters in order. A missing comparison is null. The archive fields
retain decimal strings and the dump fields retain hexadecimal strings.

| Comparison result | Meaning |
| --- | --- |
| `matching_recorded_fields` | Both reports agree with one another and with the qualified dump stop. Any requested restart is corroborated. |
| `conflicting_recorded_fields` | At least one observed comparison contradicts the proposed match. Inspect the cited fields. |
| `report_pair_unresolved` | The report pair could not be confirmed. |
| `restart_interval_unresolved` | The requested restart comparison lacks a complete, consistent interval. |
| `dump_stop_unqualified` | The dump could not qualify its stop information. Raw field comparisons can still be available. |

Exit 0 requires `matching_recorded_fields`. Exit 1 covers disagreement,
incomplete evidence or a failed input check. A failed admission has only
a top-level reason. Exit 2 covers named syntax or output errors. A blocked
restricted selection returns 5. These comparisons cannot establish that
Windows wrote this particular file, identify a physical host or attribute
the crash. [Evidence rules](ARCHITECTURE.md#matching-dump-fields-to-windows-error-reports)

### Compare Windows Error Reporting records across saved logs

`--wer-reports` works without a dump. Choose a System Event 1001 from
`Microsoft-Windows-WER-SystemErrorReporting` and an Application Event 1001
from `Windows Error Reporting` whose event name is `BlueScreen`. Each record
ID belongs to its own log. To check a particular reboot, also select its
Kernel-Power Event 41 from the same System export. Windows records the stop
parameters and report ID in the System error report. [Windows reboot events](https://learn.microsoft.com/en-us/troubleshoot/windows-server/performance/troubleshoot-unexpected-reboots-system-event-logs)

Set the two file paths and three selected record IDs in the environment
variables below. Omit `--restart-record` and its argument to compare just
the two WER records. The commands accept positive unsigned 64-bit record
numbers through `18446744073709551615`. When using PowerShell, take the
decimal `EventRecordID` from the event XML as in the reboot example.
The .NET `RecordId` property displays the upper half of this range as
negative numbers. [Maximum record number checks](VALIDATION.md#maximum-record-numbers-in-saved-windows-logs)

```powershell
$systemLog = Get-Item -LiteralPath $env:KN_SYSTEM_EVTX -ErrorAction Stop
$applicationLog = Get-Item -LiteralPath $env:KN_APPLICATION_EVTX -ErrorAction Stop
$systemPin = (Get-FileHash -LiteralPath $systemLog.FullName -Algorithm SHA256).Hash
$applicationPin = (Get-FileHash -LiteralPath $applicationLog.FullName -Algorithm SHA256).Hash
$json = & KnLiveDbg.exe --wer-reports $systemLog.FullName --sha256 $systemPin --system-record $env:KN_SYSTEM_WER_RECORD --application-log $applicationLog.FullName --application-sha256 $applicationPin --application-record $env:KN_APPLICATION_WER_RECORD --restart-record $env:KN_RESTART_RECORD
if ($LASTEXITCODE -eq 2) { throw 'Could not read the WER comparison output.' }
$report = $json | ConvertFrom-Json
$report.report_pair
$report.restart_interval | Select-Object coverage, records_read, same_reported_stop, restart_report_corroborated
```

Exit 0 means the selected reports agree and any requested reboot comparison
is corroborated. Exit 1 carries the available observations, including
conflicts and missing evidence. Exit 2 indicates invalid arguments or an
output failure. Several Application records can refer to one WER report.
The report ID, stop fields and computer-label comparisons are available
separately. The assessment cites the fields supporting or contradicting
the comparison and identifies missing evidence. [Recorded evidence and limits](ARCHITECTURE.md#cross-channel-windows-error-reports)

## Callback control

Inspection is available for external registrations. Mutation supports only the
cooperative fixture and its CREATE counting bodies:

```text
!minifilter show KnLiveDbgMiniFilterFixture
!minifilter disable KnLiveDbgMiniFilterFixture CREATE /pre
!minifilter enable-all KnLiveDbgMiniFilterFixture
```

Control requires `write on`. `/pre`, `/post`, `/both`, and `all` select supported
bodies, not arbitrary registrations; registered pointers and mandatory cleanup
stay active. Owner exit/port closure restores the provider lease. See the
[test checklist](MANUAL_TEST_CHECKLIST.md#pending-io-and-runner-failure-validation).
External callback pointer replacement remains unavailable.

`!kmon iotrace` is separate experimental raw IRP dispatch interposition.
It is not covered by the fixture's cooperative lifetime guarantee. Read the
[driver interaction limits](DRIVER_INTERACTION_TRACKING_DESIGN.md) before use.

## Optional execution paths

| Path | Contract |
| --- | --- |
| DbgEng | `backend`, `kdinit /local`, `kdinit /remote`, `kd`; stop-state commands require a suitable backend/target |
| AI | [Provider and guarded-plan guide](AI_ASSISTED_WORKFLOWS.md); remote model availability is external state |
| Human remote console | [Remote setup](REMOTE_SETUP.md); commands execute on the analysis host |
| MCP | `mcp on --observe` serves retained timeline queries and status over loopback. `--principal <fingerprint> <source>` restricts row and receipt access by source. Use `--principal-access <fingerprint> <access>` to choose what a client may read. To grant one TI process lifetime, run `!timeline targets ti <pid>` and use its boot ID, PID and creation FILETIME with `--principal-target`. Add `--tls --bind <ipv4>` for scoped HTTPS. Add [`--oauth <issuer> <rsa-n>`](MCP_SETUP.md#set-up-an-oauth-client-for-retained-reads) to use a pinned issuer and OAuth identity fingerprints. [MCP setup](MCP_SETUP.md#connect-a-retained-evidence-client-over-https) |

Use `q` for orderly controller exit. Run fixture and collector lifecycle tests
from the [manual checklist](MANUAL_TEST_CHECKLIST.md), with failed cleanup kept
as a failure rather than hidden by a successful command's output.
