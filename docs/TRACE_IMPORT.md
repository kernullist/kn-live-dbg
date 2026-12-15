# Execution trace inputs

## Measure delivery from an owned ETW provider

`--etl-canary` starts a private, in-process Windows file session with a fresh
provider. A dedicated writer pins itself to one logical processor at a time,
samples its group and number around each `EventWrite`, and issues five markers
per processor. By default it selects up to two processors from its primary
group within the inherited thread, process and system masks. Repeat
`--cpu <group:number>` to select up to 64 distinct processors. The writer
checks the requests before pinning. For a CPU outside the allowed
mask the writer skips all five calls. The report preserves any completed
requests and returns `unavailable` at `pin_writer`. With
`pin_policy: outside_affinity`, error 5 in `pin_win32` records the local
decision to skip the pin. A mask lookup failure gives `query_failed`.

```powershell
$canaryDir = (New-Item -ItemType Directory -Force .\canary).FullName
$run = .\KnLiveDbg.exe --etl-canary $canaryDir --probe-loss | ConvertFrom-Json
$run.processors | Select-Object requested_cpu, write_success, rejected_on_cpu, accepted_unseen
$file = Join-Path $canaryDir $run.etl_name
.\KnLiveDbg.exe --etl-profile $file --sha256 $run.etl_sha256
```

The default v1 marker carries a 24-byte payload with the run GUID, ordinal and
requested processor. The optional `--probe-loss` adds 16 KiB to one or two
writes per processor in the session with a requested 4 KiB buffer. The report
retains the actual buffer size and each return code. `rejected_on_cpu` counts
failed writes whose two processor samples agree with the pin.
`unplaced_rejections` counts failures without that placement evidence.
`accepted_unseen` counts successful calls with no matching record on complete
replay. [Windows EventWrite return values](https://learn.microsoft.com/en-us/windows/win32/api/evntprov/nf-evntprov-eventwrite)

The command reserves a new file in the existing local directory. After stop,
it checks the recording's identity, hashes it and reads it through Windows
ETW. Each delivered marker matches the run, provider, descriptor, writer PID
and TID, payload length, ordinal and requested CPU. A unique match preserves
the logger ID and the ETW processor index or legacy processor number. The
writer's group-relative number and the ETW field remain separately available.
The initial and final controller counters cover the whole private session.

`matched` requires the planned writes, deliveries and counter deltas to
agree. `discrepancy` retains contrary observations. `unavailable` identifies
a failed stage and preserves completed measurements. Delivery counts are null
when `replay_complete` is false. A stable file can still have a verified
SHA-256 and byte count when Windows cannot decode it. The recording can
remain on disk after a partial run. These observations cover the canary provider and the
selected CPUs on this host. Other providers require their own evidence.

### Verify ETW marker placement

Add `--verify-placement` for `kn.etl_canary.v2`. Use an existing private
directory or create one in a private workspace. Check the overall status
even when some markers have matching headers.

```powershell
$canaryDir = (New-Item -ItemType Directory -Force .\canary).FullName
$run = .\KnLiveDbg.exe --etl-canary $canaryDir --verify-placement | ConvertFrom-Json
$run | Select-Object status, stage, replay_complete
$run.canary_placement.writer_lifetime | Select-Object lifetime_matched, writes_enclosed, thread_exit_code
$run.canary_placement.etl_accounting
$run.processors.writes.etl_header | Select-Object record_ordinal, etl_cpu_matched, etl_time_enclosed
```

The 48-byte marker extends the v1 layout with the process and thread creation
times (Windows FILETIME) and the QPC reading just before `EventWrite`. The
descriptor and payload both carry version 2. Creation times, counter ticks,
frequency and group masks are decimal strings in JSON. The reader checks
the creation times together with the PID, TID and marker identity. Keep
the ETL, report and extracted rows private.

In addition to the delivery checks, `matched` requires all of the following.

- The controller and writer agree on the [writer's lifetime](#check-the-writer-lifetime).
  The controller observes a normal exit and its QPC interval covers every
  attempted write.
- Each call ran on the requested CPU at both observations. The QPC intervals
  from `canary_begin_qpc` through `canary_end_qpc` are ordered, including
  rejected writes. A delivered marker's
  [raw timestamp](https://learn.microsoft.com/en-us/windows/win32/api/evntrace/ns-evntrace-event_trace_logfilea)
  falls inside that interval, endpoints included. The file must use the
  [QPC clock](https://learn.microsoft.com/en-us/windows/win32/etw/wnode-header)
  at the writer's frequency.
- The active CPU masks before and after the writes agree. The ETL processor
  count matches one group numbered from zero without gaps. The ETL processor
  index or number agrees with the requested CPU for each delivery.
- The file has the expected private session mode. Processed buffers equal
  buffers written and the count is positive. File event and buffer losses
  equal the final controller counts. `record_ordinal` counts all callbacks
  starting at one, including records from other providers.

`canary_placement.etl_accounting` is null without a complete replay. A clock
or processor map that cannot be used gives `unavailable` and leaves the
affected per-record comparison null. A disagreement on a comparable record
gives `discrepancy`. Both outcomes exit 1. A unique delivered marker is
required for `etl_header`. Even on success, `execution_observed` stays false.
This probe measures delivery of the writer's own events. It cannot establish
which target instructions ran or who wrote to memory.
[Test results and limits](VALIDATION.md#private-etw-marker-placement)

### Check the writer lifetime

Current v2 and v3 reports include `canary_placement.writer_lifetime`. Older v2
reports lack this field. Their ETL payload alone cannot reconstruct the
controller's observations. A null object means no observation was attempted.

Before allowing writes, the controller checks the owner PID, thread ID
and both creation times using its own process handle and a retained handle
to the worker. The worker reads its own IDs and creation times separately.
If the first query fails or these observations disagree, no marker is sent.
The controller checks that the worker has
[terminated](https://learn.microsoft.com/en-us/windows/win32/procthread/terminating-a-thread)
before reading the [exit time](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-getthreadtimes).

- `lifetime_matched` requires the same generation on both reads, an exit
  time at or after creation, a zero thread exit code and ordered controller
  readings. The FILETIME values and QPC readings use separate clocks.
- `writes_enclosed` compares all attempted writes, including rejections,
  with `writer_release_qpc` and `writer_exit_observed_qpc`. These are the
  controller's observations on either side of the work. They bound the
  calls without giving the exact QPC tick at which the thread exited.
  This field is null without attempts or both controller readings.
- `start_query_win32` and `exit_query_win32` preserve failures separately.
  A missing observation leaves the corresponding check unverified.
  If all requested CPUs were denied, the thread may have exited normally
  while the run remains `unavailable`.

The controller and writer share a process. This check cannot authenticate
an external producer. [Lifetime tests](VALIDATION.md#etw-writer-lifetime-checks)

### Check the writer context against the executable

Use `--verify-code <exe-sha256>` on an x64 build. Supply the SHA-256 of
the executable you intend to run. The option includes placement and
writer lifetime checks and selects `kn.etl_canary.v3`. The recording
contains process addresses and 32 bytes of executable code. Use an
existing private local directory and keep both the ETL and report private.

```powershell
$exePin = (Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash
$run = & $exe --etl-canary $canaryDir --verify-code $exePin | ConvertFrom-Json
$run | Select-Object status, stage, replay_complete
$run.canary_code | Select-Object contexts_checked, reported_level, verified_level, exe_rechecked
$run.processors.writes.canary_context | Select-Object ordered_context, canary_code_before, canary_code_after
```

1. The controller leases its local executable (up to 64 MiB) and compares
   the digest before session creation. A mismatch returns `unavailable`
   at `executable_digest_mismatch`. No session starts in that case.
2. The controller uses a fixed call site in its own image. It maps the
   captured program counter to an RVA and checks that all 32 bytes are
   backed by a single executable, nonwritable PE section. The memory
   must belong to the main image and have execute/read protection.
3. Before each write, the writer reads the site, captures its own
   [caller context](https://learn.microsoft.com/en-us/windows/win32/api/winnt/nf-winnt-rtlcapturecontext)
   and reads the site again. The PC must match the controller's site.
   Both reads must equal the raw file window. Four QPC readings bound the
   reads and the capture inside them. These bounds precede the existing
   `EventWrite` interval. Equal adjacent ticks are allowed.
4. The controller checks the site again after collection and rechecks
   the leased file. Inspect the run status as well as individual rows.
   For example, a failed final read leaves earlier observations available.

The 192-byte marker starts with the v2 fields and carries version 3. At
offset 48 it appends four signed 64-bit QPC readings in the order read
start, capture start, capture end, read end. Next come two unsigned
64-bit values for image base and PC, the 32 observed bytes and the 64
lowercase ASCII digits of the executable SHA-256. Integers use little
endian order. Replay compares the full extension to the writer's record.
The loss probe adds the same 16 KiB as in the earlier formats.

`contexts_checked` counts local checks before attempted writes, including
writes rejected by ETW. Delivery is counted separately. Without a checked
context, `reported_level` is null. Otherwise the report describes a saved
writer context at X1. `verified_level` stays `unqualified`. Matching reads
cannot exclude a change and restoration between them. This test supplies
no kernel CPU sample, proof of continuous mapping, external authentication
or control-flow trace. [Results and fault cases](VALIDATION.md#etw-writer-context-and-code-bytes)

### Replay a saved writer context

Use `--etl-canary-replay` to compare a closed ETL with the original
`kn.etl_canary.v3` report and the executable that wrote it. The writer
can exit and all three files can move. Keep the files private and record
the three SHA-256 values separately at capture time. Anyone who can
replace both the files and the expected hashes can change the evidence.

Start in a fresh private local directory containing your approved x64
`KnLiveDbg.exe`. Save the original line without parsing and serializing it
again. The native report uses ASCII with LF. One CRLF is also accepted
with its own file hash.

```powershell
$dir = (Get-Location).Path
$report = Join-Path $dir 'writer.json'
if (Test-Path -LiteralPath $report) { throw 'Choose a fresh directory' }
$exePin = (Get-FileHash -LiteralPath .\KnLiveDbg.exe -Algorithm SHA256).Hash
$line = & .\KnLiveDbg.exe --etl-canary $dir --verify-code $exePin
if ($LASTEXITCODE) { throw 'Capture did not match' }
[IO.File]::WriteAllText($report, $line + "`n", [Text.UTF8Encoding]::new($false))
$reportPin = (Get-FileHash -LiteralPath $report -Algorithm SHA256).Hash
$run = $line | ConvertFrom-Json
$etl = Join-Path $dir $run.etl_name
$etlPin = $run.etl_sha256
```

For a later replay, restore the three pins from the trusted record.
Set `$etl` and `$report` to the retained files. If the reader has been
upgraded, pass the saved writer binary to `--reference-image`.

```powershell
$result = & .\KnLiveDbg.exe --etl-canary-replay $etl --sha256 $etlPin `
    --report $report $reportPin --reference-image .\KnLiveDbg.exe $exePin
if ($LASTEXITCODE) { throw 'Replay did not match' }
$result | ConvertFrom-Json | Select-Object status, contexts_replayed, events_lost, verified_level
```

The reader accepts a matched v3 report up to 512 KiB, an ETL up to 4 MiB
and a reference image up to 64 MiB. It requires a single dense processor
group, 4 KiB buffers, zero initial losses and no lost buffers. It checks
the ETL records against the original CPU order and expected writes,
including the oversized writes in a loss probe. The reported image must
have a 64 KiB aligned base and fit below 2⁴⁷. The reader locates the
32-byte window in the executable and checks each delivered marker.

- In `kn.etl_canary_replay.v1`, `matched` means the reconstructed report
  matches the saved line. `contexts_replayed` counts the rows in
  `delivered_markers`. Each row links the event ID to its ETL record
  ordinal, logger, CPU, capture interval and raw timestamp.
- `rejected_writes_reported` counts expected rejections from the original
  report. The file header supplies the aggregate `events_lost`. A rejected
  write has no marker to reread. A loss probe can match with fewer
  replayed contexts than the live `contexts_checked`.
- The original controller supplies the thread exit time, bounds around
  each write and results of the live memory checks. Replay cannot
  independently verify those observations. The writer context remains
  X1 with `verified_level` set to `unqualified`.
- `unavailable` includes a failure stage and omits all delivered rows.
  Keep the original capture even when replay fails. Older reports,
  incomplete runs and reformatted JSON cannot produce a match.
  [Validation and limits](VALIDATION.md#replay-of-saved-etw-writer-contexts)

### Observe the writer from its parent

Use [the Windows recorder](../tools/record-etl-canary.py) to check a new
v3 capture from a second process. Run from the repository root with
Python 3.11 or later and an approved x64 build. Set `$exe` to the build's
path and use a new private directory on a fixed local drive. The example
assumes a trusted local copy of the executable. For a supplied binary,
use the expected SHA-256 from your trusted build record.

```powershell
$exe = (Resolve-Path .\KnLiveDbg.exe).Path
$pin = (Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash
$dir = Join-Path (Get-Location).Path 'observed'
$line = python -B tools/record-etl-canary.py --exe $exe --exe-sha256 $pin --output $dir
if ($LASTEXITCODE) { throw 'Writer observation failed' }
$receipt = $line | ConvertFrom-Json
$receipt | Select-Object status, contexts_replayed, rejected_writes_reported
```

The parent pins the image and checks the running child's image name and
file identity. It obtains a limited handle to the worker before the first
write. It then checks both handles again after exit. The directory holds
the ETL, the child's original `writer.json` and the parent's
`writer-witness.json`. The parent requests native replay of all four
inputs before returning `matched`. Save the complete `$line` separately
so the four original digests remain available. Keep the exact executable
as well as the capture.

Add `--probe-loss` to exercise deliberate write rejections. Each optional
`--cpu 0:N` selects a different CPU in group zero. On failure, inspect
`stage` and preserve any partial files. Use a new directory for a retry.
A redirected stream can suppress diagnostics on a rejected request to
protect an earlier capture.

For a later check, restore `$receipt` from the separately saved JSON line
and set `$dir` to the capture directory. If you upgraded the reader, use
the original writer executable for `--reference-image`.

```powershell
$etl = Join-Path $dir $receipt.etl_name
$report = Join-Path $dir 'writer.json'
$witness = Join-Path $dir 'writer-witness.json'
$proof = & $exe --etl-canary-replay $etl --sha256 $receipt.etl_sha256 `
    --report $report $receipt.canary_report_sha256 --reference-image $exe $receipt.exe_sha256 `
    --writer-witness $witness $receipt.writer_witness_sha256
if ($LASTEXITCODE) { throw 'Witness comparison failed' }
($proof | ConvertFrom-Json).writer_witness | Select-Object status, observer_authenticated
```

With `--writer-witness`, require `kn.etl_canary_replay.v2` and
`writer_witness.status` equal to `matched`. The witness file is limited
to 8 KiB. It must identify the exact ETL, report, session, provider and
writer binary. Replay checks the owner PID, thread ID, both creation
times, termination, exit codes and the parent clock interval. A missing
or inconsistent witness makes this request unavailable. Omitting the
option selects the earlier three-file v1 comparison.

The witness preserves the parent's separate observation of the thread
exit time. A hash alone cannot authenticate the observer. Replay keeps
`observer_authenticated` and `writer_lifetime_independently_verified`
false. The original memory checks, continuous code mapping and actual
CPU execution remain outside this observation.
[Controls and limitations](VALIDATION.md#etw-writer-observations-from-the-parent-process)

### Verify a signed observer launch

Use this option when the verifier trusts a supervisor's signing key and
knows which observer and interpreter the supervisor may start. The
[PowerShell supervisor](../tools/Invoke-EtlCanaryObservation.ps1) starts
the observer itself. It accepts no existing capture for signing. The
observer starts the private ETW writer, checks its lifetime and runs the
four-file comparison. The supervisor signs only after the observer exits
successfully and the supervisor reopens all three capture files.

Use PowerShell 7.4 or later on Windows with an approved Python 3.11 or
later installation. In the repository root, set `$work` to an existing
private local directory and `$exe` to the absolute path of an approved
x64 writer. Use fresh names for the package and output directory.

```powershell
$python = (Get-Command python.exe).Source
$package = Join-Path $work 'observer.pyz'
& $python -B tools/pack-etl-canary-observer.py --output $package
if ($LASTEXITCODE) { throw 'Package build failed' }
```

The [package builder](../tools/pack-etl-canary-observer.py) places the
recorder and three local modules in a [Python zip application](https://docs.python.org/3.12/library/zipapp.html#the-python-zip-application-archive-format).
Approve its digest and those of the interpreter and writer before use.
The supervisor starts Python with `-I -S -B`, including
[isolated mode](https://docs.python.org/3.12/using/cmdline.html#cmdoption-I).
Use a trusted host and installation. The pins do not cover every runtime
library or the code in memory.

This local exercise creates a temporary P-256 key and measures the
trusted files on hand. For a real check, the verifier should supply a
fresh nonzero 32-byte challenge and retain it with the approved digests
and supervisor public point before launch. The trusted supervisor
supplies its own in-memory signing key. Never take the expected key or
challenge from the capture being checked.

```powershell
$challenge = [Convert]::ToHexString([Security.Cryptography.RandomNumberGenerator]::GetBytes(32))
$dir = Join-Path $work 'observed'
$config = @{
    PythonExe = $python
    PythonSha256 = (Get-FileHash -LiteralPath $python).Hash
    Package = $package
    PackageSha256 = (Get-FileHash -LiteralPath $package).Hash
    WriterExe = $exe
    WriterSha256 = (Get-FileHash -LiteralPath $exe).Hash
    OutputDirectory = $dir
    Challenge = $challenge
}
$key = [Security.Cryptography.ECDsa]::Create([Security.Cryptography.ECCurve+NamedCurves]::nistP256)
try {
    $q = $key.ExportParameters($false).Q
    $point = '04' + [Convert]::ToHexString($q.X) + [Convert]::ToHexString($q.Y)
    $signed = & ./tools/Invoke-EtlCanaryObservation.ps1 @config -SigningKey $key
} finally {
    $key.Dispose()
}
```

Retain `$signed` separately, along with the challenge, point and
configuration. Keep the four files under `$dir` and the original writer
private. For later replay, restore those variables and use the saved
writer for `--reference-image` if you have upgraded the reader.

```powershell
$r = $signed.Receipt
$etl = Join-Path $dir $r.etl_name
$line = & $exe --etl-canary-replay $etl --sha256 $r.etl_sha256 `
    --report "$dir\writer.json" $r.canary_report_sha256 --reference-image $exe $config.WriterSha256 `
    --writer-witness "$dir\writer-witness.json" $r.writer_witness_sha256 `
    --observer-statement "$dir\observer.jws" $signed.StatementSha256 $point $challenge `
    $config.PythonSha256 $config.PackageSha256
if ($LASTEXITCODE) { throw 'Supervisor comparison failed' }
$verified = $line | ConvertFrom-Json
$verified.writer_witness | Select-Object status, observer_authentication, observer_runtime_attested
```

Require `kn.etl_canary_replay.v3`, `status=matched` and
`writer_witness.observer_authentication=supervisor_signed_launch`.
The signature binds the observer's launch and lifetime to the specified
challenge, interpreter, package, session, provider and four input
digests. It does not attest the runtime or qualify a kernel CPU sample.
The result stays at reported X1 with an unqualified execution grade.

A missing or inconsistent statement returns no marker rows. Omitting
`--observer-statement` selects unsigned v2, which can accept mutually
consistent changes to both reports. A replay may reproduce the same
signed result repeatedly. Keep track of issued challenges externally
when each new collection must answer a different request.
[Signed launch controls](VALIDATION.md#signed-etw-observer-launches)

### Verify the ETW writer lifetime at the supervisor

Use this check when the supervisor must independently confirm the
writer's process and thread lifetimes. The observer waits for the
supervisor before releasing the writer. A different session, closed
pipe or timeout cancels the gate. The supervisor holds the two Windows
objects through exit and compares its measurements with the final
reports. It also replays the retained files before signing.

Run the [signed launch example](#verify-a-signed-observer-launch) first
with a package built from this checkout. Keep the [Windows helper](../tools/EtlCanaryWriterLifetime.cs)
beside the trusted PowerShell script. This second run uses the same
approved files and another temporary key. Supply the verifier's own
challenge and trusted key in deployment.

```powershell
$live = $config.Clone()
$live.OutputDirectory = Join-Path $work 'observed-lifetime'
$live.Challenge = [Convert]::ToHexString([Security.Cryptography.RandomNumberGenerator]::GetBytes(32))
$key = [Security.Cryptography.ECDsa]::Create([Security.Cryptography.ECCurve+NamedCurves]::nistP256)
try {
    $q = $key.ExportParameters($false).Q
    $livePoint = '04' + [Convert]::ToHexString($q.X) + [Convert]::ToHexString($q.Y)
    $capture = & ./tools/Invoke-EtlCanaryObservation.ps1 @live -SigningKey $key -VerifyWriterLifetime
} finally {
    $key.Dispose()
}
$folder = $live.OutputDirectory
$run = $capture.Receipt
$file = Join-Path $folder $run.etl_name
$json = & $exe --etl-canary-replay $file --sha256 $run.etl_sha256 `
    --report "$folder\writer.json" $run.canary_report_sha256 --reference-image $live.WriterExe $live.WriterSha256 `
    --writer-witness "$folder\writer-witness.json" $run.writer_witness_sha256 `
    --observer-statement "$folder\observer.jws" $capture.StatementSha256 $livePoint $live.Challenge `
    $live.PythonSha256 $live.PackageSha256 --require-writer-lifetime
if ($LASTEXITCODE) { throw 'Writer lifetime replay failed' }
$result = $json | ConvertFrom-Json
if ($result.schema -cne 'kn.etl_canary_replay.v4' -or $result.status -cne 'matched' -or
    !$result.writer_lifetime_independently_verified) { throw 'Writer lifetime unavailable' }
$result.writer_witness | Format-List writer_lifetime_source, supervisor_writer_ready_qpc, supervisor_writer_exit_observed_qpc
```

Keep `$live`, `$livePoint` and `$capture` separately from the private
recording. The signing key stays with the supervisor. The new
`--require-writer-lifetime` option requires a v2 supervisor statement.
A launch-only v1 statement fails this request. Omitting the option
also rejects a v2 statement. Neither mismatch returns marker rows.

A match identifies the held writer process and thread on this host.
It does not authenticate an external collector or prove the code
mapping and CPU execution at each event. The grade remains
`unqualified`. [Lifetime checks and limits](VALIDATION.md#supervisor-observation-of-live-etw-writer-handles)

## Native loader intervals for image captures

Start a sequential, QPC-clocked file session before launching the target and
collector. Enable `Microsoft-Windows-Kernel-Process`
(`{22fb2cd6-0e7b-422b-a0c7-2fad1fd0e716}`, process and image keywords
`0x50`) and the KnLiveDbg read-window provider
(`{02a921c3-281c-47c3-a734-9b233a737d8d}`, keyword `0x1`). Level 5
covers both. Keep the session running through the target's unload and both
process exits. The account controlling a system trace needs Windows ETW
session permissions. Store traces and reports under a private root because
they can contain process identities, image names and addresses.
[Windows trace session access](https://learn.microsoft.com/en-us/windows/win32/api/evntrace/nf-evntrace-starttracew)

Run the following with the target's creation FILETIME, image base and RVA.
`$case` names a fresh capture directory. The capture supplies the inner
recipe pin. Obtain the ETL pin after the recording has closed.

```powershell
$capture = & $exe --verify-process-image $targetPid $creationTime $reference $base $rva 64 $case --allow-residency --trace-loader | ConvertFrom-Json
# After the target and collector exit, stop the session and pin its file.
$etlPin = (Get-FileHash -Algorithm SHA256 -LiteralPath $etl).Hash
& $exe --etl-image-lifetime $etl --sha256 $etlPin --capture $case --recipe-sha256 $capture.recipe_sha256
```

The collector marker carries the recipe digest and raw QPC intervals for
1–64 reads. `loader_marker_submitted` reports the producer's call result.
The join requires one matching event in the saved ETL. It accepts the manifest
process start/end records (IDs 1/2, versions 0–5/0–2) and image load/unload
records (IDs 5/6, version 0). Rundown records cannot qualify an endpoint.
The file limit is 512 MiB, with at most two million events and 4,096 retained
process boundaries and 4,096 retained image boundaries.
[Windows EventWrite](https://learn.microsoft.com/en-us/windows/win32/api/evntprov/nf-evntprov-eventwrite)

The `kn.image_loader_window.v1` report uses `bracketed` for a matching load
before and unload after all reads. `transition_observed` identifies a load or
unload strictly inside the capture. `unavailable` gives a reason, such as
`capture_marker_missing` or `process_generation_unavailable`. Read windows
remain available when a valid marker was present but process boundaries were
missing. The original byte claim is reproduced independently. A matching
interval describes the recorded loader activity for this capture. Event loss
and the visibility of this provider limit conclusions about continuous mapping.
[Windows ProcessTrace](https://learn.microsoft.com/en-us/windows/win32/api/evntrace/nf-evntrace-processtrace)

### Verify a retained loader report

Keep the original report as the native command emitted it, including its final
LF. `--check-page` reruns original-policy image replay, reads the pinned ETL
and hashes the regenerated UTF-8 report. The resulting
`kn.image_loader_window_replay.v1` receipt records both report digests, the
image publication's payload digest, the original claim digest, the inner recipe
digest and the retained reference digest. A direct case directory and its
managed `.kncapture` archive can reproduce the same report.

For a signed ETL, obtain the public point and role through the operator's
key provisioning record. Here `$reportFile` contains the saved native JSON and
`$recipePin` is the inner digest from the original capture.

```powershell
$reportPin = (Get-FileHash -Algorithm SHA256 -LiteralPath $reportFile).Hash
$point = (Get-Content -Raw -LiteralPath $approvedPointFile).Trim()
& $exe --etl-image-lifetime $etl --sha256 $etlPin --capture $case --recipe-sha256 $recipePin --check-page $reportPin --capture-statement $statement archive_witness $point
```

`read_window_in_attested_etl` requires an exact report match, a valid statement
for the supplied role and ETL bytes, and one clock-validated marker for this
recipe. A different event level, task or channel, or a string-only event
header, leaves the read window unqualified. A report about a missing marker
can reproduce byte for byte while this field stays false. `capture_controller`
identifies the author of the recording assertion. `archive_witness` attests
to the saved bytes.
The image collector, continuous mapping identity and code execution each
require other evidence. [Capture statement fields and signer roles](#verify-a-signed-capture-statement)

`source_status` and `source_issue` carry the original loader result. A
matching unavailable observation exits 1. A stale report returns
`page_mismatch`. A matching report with a rejected statement returns
`capture_statement_rejected` and the signature, role or file mismatch.
If the ETL or original claim could not be replayed, `page_bytes_match` is null.

### Compare two retained native image observations

Use a capture-controller key authorized for both recordings. Each controller
statement must bind the ETL bytes and identify the target and its boot in
that controller's namespace. An archive witness can establish custody of a
single recording. A comparison across recordings requires the controller's
target correspondence.

For each observation, supply the SHA-256 digests of the original report,
recipe and ETL. Use the report digest saved at collection or computed from
the retained report as shown above. Each case can be a direct directory or
a managed `.kncapture`.

```powershell
$controllerPoint = (Get-Content -Raw -LiteralPath $approvedPointFile).Trim()
$leftInput = @('--observation', $leftEtl, $leftEtlPin, $leftCase, $leftRecipePin, $leftReportPin, $leftStatement)
$rightInput = @('--observation', $rightEtl, $rightEtlPin, $rightCase, $rightRecipePin, $rightReportPin, $rightStatement)
& $exe --etl-image-lifetime --compare $controllerPoint @leftInput @rightInput
```

The reader replays both original claims and verifies each report, signature
and timing marker before comparing the observed bytes. It requires the same
process creation time and PID, address-space contract, image base, RVA and
length. Each endpoint must have a qualified native image mapping, a complete
read of the range and agreement among overlapping reads. An observed loader
transition during a capture withholds the comparison. A private recording
with only the collector marker can qualify an endpoint from its original
mapping observations.

The `kn.image_observation_pair.v1` result preserves both replay receipts,
the read ordinals and each raw byte digest. A supported `temporal_candidate`
edge gives the order, the gap in QPC ticks and every differing run as an
offset and length within the requested range. The two references can differ.
Overlapping intervals and a separation of one tick leave ordering unresolved.
Equal bytes at the same address can occur across an unload and reload.
Mapping continuity, execution and writer identity remain unestablished.
[Windows QPC guidance](https://learn.microsoft.com/en-us/windows/win32/sysinfo/acquiring-high-resolution-time-stamps)

Exit 0 means the endpoint comparison succeeded. Either original loader report
can still have unavailable kernel process boundaries. Exit 1 covers a missing
prerequisite or a contradiction and returns a null edge with both source
results. Exit 2 covers invalid arguments and unsafe output destinations.

### Check an intervening mapping observation

To investigate address reuse, keep a third direct image capture or managed
archive taken between the two endpoint reads. Use the same image base, RVA,
length and process creation time. A capture taken while the image is absent
can retain successful Windows region queries alongside failed byte reads.
Keep its original loader report, ETL and controller statement. Pass their
pins with the two endpoint groups from the preceding example.

```powershell
$betweenInput = @('--between', $betweenEtl, $betweenEtlPin, $betweenCase, $betweenRecipePin, $betweenReportPin, $betweenStatement)
$pair = & $exe --etl-image-lifetime --compare $controllerPoint @leftInput @rightInput @betweenInput | ConvertFrom-Json
$pair.mapping_history
$pair.between.mapping.mapping_queries | Select-Object original_query_pointer, state, overlap_offset, overlap_bytes
```

The complete intermediate capture must fit between the supporting reads,
with more than one QPC tick at each boundary. All three observations must
agree on the controller's target and boot, native process generation and
address-space contract. `mapping_queries` gives the overlap with each
returned region and the query's JSON pointer in the original claim.

| Intermediate query within the requested range | Meaning |
|---|---|
| `MEM_FREE` | The covered addresses were free. This contradicts an uninterrupted reservation. `whole_range_free_in_one_query` records whether one native result covered every requested byte. |
| `MEM_RESERVE` | The covered addresses were reserved without committed storage. The reservation itself may have persisted. |
| `MEM_COMMIT` with another base or view type | The observed view differs from the committed image at the endpoints. |
| Every qualifying query reports the expected committed image | The result is `only_expected_image_sampled`. An unload and reload can still have occurred between samples. |

The `kn.image_observation_pair.v2` report keeps the two original endpoints
and their byte edge. A rejected intermediate capture returns exit 1 and
leaves the mapping-history conclusions null. An image query with an unknown
allocation base leaves the comparison unresolved unless another query
establishes an interruption. A reproduced single-capture
report can have unavailable kernel loader boundaries and still supply signed
timing for the original process-handle queries. Independent pages can change
between queries. The Windows API reports the region attributes it observed
at each call. [Windows region queries](https://learn.microsoft.com/en-us/windows/win32/api/memoryapi/nf-memoryapi-virtualqueryex) [Memory states](https://learn.microsoft.com/en-us/windows/win32/api/winnt/ns-winnt-memory_basic_information)

## Saved Windows CPU samples

`KnLiveDbg.exe --etl-profile <local.etl> --sha256 <digest> [--after N] [--limit N]`
reads one saved ETL before driver or symbol initialization. Supply the exact
input SHA-256. The default page has 64 samples and the largest has 128.
Use the returned `next_after` and the same digest for the next page.
`after` counts already decoded samples. The command scans the entire file on
every call, including when a page is full. The limits are 512 MiB and 2,000,000
event records. The input must be a resident regular file on a fixed local
volume. The reader retains the file's read lease and the directory chain while
Windows opens the volume-qualified path, then rechecks file identity and bytes.

The `kn.etl_profile.v1` report decodes the classic PerfInfo `SampledProfile`
event, opcode 46, version 2. Pointer width comes from each event header. Each
row identifies the source by the enclosing digest and its one-based
`record_ordinal` across all ETW callbacks. `sample_ordinal` counts accepted
samples. `sampled_thread_id` comes from the payload. The header PID and TID,
CPU field, descriptor, raw timestamp, instruction pointer, 16-bit count and
reserved values remain separately available. `unsupported_profile_records`
counts matching provider/opcode envelopes outside the supported layout.
[Windows sampled profile event](https://learn.microsoft.com/en-us/windows/win32/etw/sampledprofile)

The header supplies the clock type, performance-counter frequency, capture
times and loss counters. `raw_timestamp` stays in the original clock domain.
A stack extension count applies to that event. The recording privilege, stack
policy, exact intervals of lost samples, authenticated process generation,
address space, VTL and code version remain unknown. The reader assigns `unqualified` to the
verified execution level. Thread/image lifetimes and exact code bytes require
separate evidence before an execution claim can be joined to another source.

For a sequential log with a declared buffer count, `buffer_comparison` compares
that count with buffers processed by ETW. A mismatch returns `partial` and
exit 1, with available rows and both counts. `matched` describes only the
buffer count. Circular logs and missing declarations return `not_comparable`.
A successful page returns `read` and exit 0, which includes a valid trace
with zero decoded samples. File, digest, cursor and decoder failures return
exit 1. Malformed arguments and output failures return exit 2.
[Windows trace file header](https://learn.microsoft.com/en-us/windows/win32/api/evntrace/ns-evntrace-trace_logfile_header)

For a rotating recording (`EVENT_TRACE_FILE_MODE_NEWFILE`), supply the
actual member filename and its SHA-256. Each command reads that file alone.
The CPU, context-switch, disk and hard page fault pages report `partial` and exit 1 even
when both buffer counts agree. The numeric mode is in `log_header.log_mode`.
`--capabilities --probe-etl` adds `rotation_member` with file scope and leaves the
ordinal, set size and session completeness unknown. An inventory from the
recorder or archive is needed to establish order and missing files.
Keep ETLs and JSON reports private.
[Windows ETW log filenames](https://learn.microsoft.com/en-us/windows/win32/api/evntrace/ns-evntrace-event_trace_logfilew)

### Verify an ordered rotation inventory

Use `--etl-rotation-set` with a signed inventory, its independently retained
SHA-256, and the trusted signer's role and uncompressed P-256 public point.
Supply the files by recorder ordinal. Their names and argument order are
local choices. For example, this command retains a missing second file
when the controller declared three.

```powershell
& KnLiveDbg.exe --etl-rotation-set .\run.knetlset --sha256 $inventorySha256 --authority capture_controller $trustedPoint --member 3 .\last.etl --member 1 .\first.etl
```

The inventory uses compact JWS with ES256 and protected type
`kn.etl_rotation_inventory.v1+jws`. The protected header has exactly
`alg` and `typ`. The UTF-8 payload has the following fields.
The digest covers the original token file, including an optional final LF
or CRLF. The public point uses SEC 1 hex beginning with `04`.

| Field | Signed value |
| --- | --- |
| `schema` | `kn.etl_rotation_inventory.v1` |
| `role` | `capture_controller` or `archive_witness`, matching the role authorized for the trusted key |
| `session_id` | Controller's nonzero lowercase GUID, or null for an archive witness |
| `members` | Array in increasing ordinal order. Each entry has a JSON integer `ordinal`, a positive decimal **string** `etl_bytes`, and a lowercase `etl_sha256`. Ordinals and byte digests are unique. |
| `stop` | Null for an archive or a controller without a stop observation. A controller can supply `win32_status`, `final_ordinal`, `events_lost` and `log_buffers_lost` in a stop object. A successful stop requires a positive final ordinal and accepts unsigned 32-bit loss counters or null. A failed stop retains its unsigned Win32 code and requires null for the other three fields. |

The reader accepts ordinals 1–32, up to 512 MiB and two million records
per file, and up to 16 KiB for the signed inventory. A successful stop
can declare an end even if all member identities were lost. Every position
through the claimed end is then visible. The reader takes paths only from
the command line. It checks each declared size and digest, traverses the
pinned ETL, confirms rotation mode and rechecks the member leases together
before writing the report.

`closed_controller_inventory` means the supplied files cover every ordinal
through the controller's signed successful stop. `ordered_members_verified`
covers a contiguous archive list or a controller list without a recorded end.
Both return exit 0. A missing declaration, absent file, extra input,
substitution or failed stop returns exit 1 with the observed member statuses.
A failed Windows file or directory open retains its Win32 code. The receipt
keeps that code separate from the ETW reader status and the controller stop.
An untrusted inventory returns exit 1 with a null member list. Invalid
arguments or an unsafe output destination return exit 2.

The stop counters remain controller claims, including any reported loss.
File verification leaves independent session membership, uninterrupted
event coverage and timing across files unverified. Keep the signed inventory
and output private. [Windows rotating log mode](https://learn.microsoft.com/en-us/windows/win32/etw/logging-mode-constants)

### Read recorded capture settings

Add `--capture-settings` to `--etl-profile` or `--etl-switches` for
`kn.etl_profile.v7` or `kn.etl_switches.v3`. A profile that also requests CLR
evidence uses v8. Capture settings work with the other evidence
and paging options. Every page includes the same file-scoped
`capture_settings.records` in original callback order, including when there
are no samples or switches. The enclosing ETL SHA-256 and the one-based
record ordinal locate each witness.

| Record | Retained evidence |
| --- | --- |
| EventTrace Extension / EndExtension, opcodes 5 / 32 | Eight unsigned group-mask words. Versions 0 and 1 have 32 payload bytes. Version 2 adds the kernel event version. |
| PerfInfo SetInterval / CollectionStart / CollectionEnd, opcodes 72 / 73 / 74 | Profile source and raw new and old intervals. Version 2 has 12 payload bytes. Version 3 adds one terminated UTF-16 source name. |
| Lost_Event, opcodes 32 / 33 / 34 | Original loss-indication envelope, including ordinal, tick and opcode. Its position does not identify a lost sample's time or type. |

Each envelope retains the logger ID, raw timestamp, CPU field, original
descriptor (including keyword), header flags and payload length. A recognized
record with an unsupported layout retains its envelope and contributes to the
unsupported count for its family. The reader keeps up to 1,024 setting and
loss records and 65,536 UTF-16 name units. If a record would exceed either
limit, the page reports partial coverage, the retained prefix and totals
across the whole scan.
[Microsoft PerfView kernel parser](https://github.com/microsoft/perfview/blob/ea4e78e0e363a0838c963338619221f3e211ddb5/src/TraceEvent/Parsers/KernelTraceEventParser.cs) · [ETW loss indications](https://learn.microsoft.com/en-us/windows/win32/etw/rt-lostevent)

Each sample or switch points to surrounding group-mask records for its file
logger. `equal_group_snapshots` means a start and an end reported the same
eight words and kernel event version. Merged traces can carry different
original collections under one logger ID. The manifest keeps those snapshots
separate. The original session identity, effective enable flags, stack
capture policy, recording privilege and producer authenticity remain unknown.

For a CPU sample, `timer_bracket` also identifies the nearest timer-source
records and their enclosing CollectionStart and CollectionEnd. Source zero
is the timer. The reader compares the preceding new interval with the
following old interval. The values must agree and be nonzero. At each
collection boundary the old and new values must also agree, including when
a SetInterval divides the collection into segments with distinct periods.
The records must bracket the row in both callback order and raw time,
with a comparable clock, matching layouts and consistent version-3 source
names. Repeated opening or closing boundaries, missing witnesses, loss,
incomplete retention or unsupported records in the relevant family withhold
the derived value. Other profile sources retain their raw units.

`reported_period_100ns` describes the timer setting between witnesses.
`header_timer_resolution_100ns` gives the separate log header value. Neither
measures elapsed execution time for a sample. [Xperf timer interval units](https://learn.microsoft.com/en-us/windows-hardware/test/wpt/start) · [ETW file header](https://learn.microsoft.com/en-us/windows/win32/etw/eventtrace-header)

### Match a CPU sample to thread records

Add `--thread-evidence` to return `kn.etl_profile.v2`. For each page, the
reader indexes up to 65,536 classic Thread version-3 start, end and rundown
events from the same ETL. The payload supplies the PID and TID.
`thread_source` gives the provider, version and decoded, retained and
unsupported record counts for those four opcodes. [Windows thread events](https://learn.microsoft.com/en-us/windows/win32/etw/thread-typegroup1)

A version-3 thread record may end at its fixed fields or append one
NUL-terminated UTF-16LE thread name. The decoder checks the full suffix,
including surrogate pairs and the terminator. The index retains the
record ordinal, timestamp, opcode, logger ID and payload IDs. A malformed suffix counts
as an unsupported event. [PerfView thread parser](https://github.com/microsoft/perfview/blob/ea4e78e0e363a0838c963338619221f3e211ddb5/src/TraceEvent/Parsers/KernelTraceEventParser.cs#L4062)

Each sample's `thread_evidence.before` and `after` locate the closest records
for its TID by ETW callback ordinal. Each available point includes its event
kind, ordinal, raw timestamp, opcode, payload PID and payload TID. A TID of
zero (idle) or all ones has no lookup. `one_boundary` and `no_record` expose
the extent of the available evidence.

`paired_record_pid` reports the PID shared by two enclosing source records.
`start_end` requires an actual start and end. `rundown_bracket` uses at least
one snapshot of threads present during collection. Both require alternating
start/end directions and strictly increasing thread event ticks for that TID,
a sample strictly inside the raw time interval, matching usable PIDs, a
comparable clock, matched sequential buffer counts and no reported loss or
unsupported thread events. Boundary conflicts, a gap or an unknown clock keep
the paired PID null. Exceeding the index limit returns `partial`, keeps the
decoded sample rows and disables lookups across the incomplete index.
Thread creation FILETIME, authenticated process ownership and code version
remain unknown.

### Check the scheduled thread at a CPU sample

`--etl-profile --sample-schedule` selects `kn.etl_profile.v9` and includes
thread evidence. Use a local recording containing both sampled profiles
and context switches. The reader scans the same pinned ETL twice.

```powershell
$etl = Get-Item -LiteralPath .\capture.etl
$pin = (Get-FileHash -LiteralPath $etl.FullName -Algorithm SHA256).Hash
$page = .\KnLiveDbg.exe --etl-profile $etl.FullName --sha256 $pin --sample-schedule --limit 128 | ConvertFrom-Json
$page.sample_switch_source
$page.samples | Group-Object { $_.sample_schedule.relation } | Select-Object Count, Name
```

`sample_switch_source` counts supported and unsupported context switches
across the file. Each `sample_schedule` retains the nearest switch on each
side of the sample on that CPU. The incoming TID at the first switch and
the outgoing TID at the second must both equal the sampled payload TID.
The ETW header TID remains a separate observation.

`running_on_cpu` requires both switches to fall strictly inside one
[thread bracket](#match-a-cpu-sample-to-thread-records). The thread records
can include rundown snapshots. Check `thread_evidence.relation` to tell
them apart from actual start and end records. The logger, CPU numbering,
switch history, QPC order and coverage must also agree. Only then are
`ticks_since_switch_in` and `ticks_to_switch_out` available. They measure
parts of a scheduling interval in raw QPC ticks. They cannot establish
how long a particular instruction ran.

| Example result | Interpretation |
| --- | --- |
| `no_switch_in` or `no_switch_out` | At least one CPU endpoint is missing. |
| `sample_tid_conflict` | The sampled TID disagrees with a switch endpoint. |
| `sample_history_conflict` | A different TID was sampled strictly inside the same CPU run. `conflicting_sample_record` points to the first such record, even outside this page. |
| `switch_outside_bracket` | The thread records enclose the sample but fail to enclose both switches. |
| `coverage_unqualified` | Check loss, incomplete indexes, unsupported records and unknown switch TIDs. |

Both tick fields are null when timing is withheld. A complete read can
still contain gaps or conflicts. Reported loss, unsupported sample,
switch or thread records, or incomplete buffer accounting produce a
partial v9 page and exit 1. Repeat the original options with `--check-page`
to [reproduce the page](#query-and-reproduce-a-saved-etl-profile-page).
Keep the ETL, page and extracted windows private.
[Validation results](VALIDATION.md#cpu-samples-between-context-switches)

### Check whether a sampled thread changed CPUs

Use `--etl-profile --sample-migration` to compare a sampled thread's
previous switch-out with the switch-in that began its current run. The
v10 report includes the v9 scheduling check and the thread, process,
image and CLR evidence. It looks for the thread across CPUs and scans
the whole pinned ETL, including records outside the selected page.

```powershell
$etl = Get-Item -LiteralPath .\capture.etl
$pin = (Get-FileHash -LiteralPath $etl.FullName -Algorithm SHA256).Hash
$page = .\KnLiveDbg.exe --etl-profile $etl.FullName --sha256 $pin --sample-migration --limit 128 | ConvertFrom-Json
$page.samples | Group-Object { $_.sample_migration.relation } | Select-Object Count, Name
```

| `sample_migration.relation` | What the recording supports |
| --- | --- |
| `different_cpu` | The thread left one CPU and resumed on a different CPU. |
| `same_cpu` | The thread left and resumed on the same CPU. |
| `no_previous_switch_out` | The current run qualifies but has no usable earlier departure inside the same thread bracket. |
| `thread_sample_conflict` | A sample of this TID falls in the gap or appears on another CPU during this run. Check `conflicting_sample_record`. |
| `sample_schedule_unqualified` | Check `sample_schedule.relation` for the missing or contradictory evidence. |

Only the first two results supply `off_cpu_ticks`. This is the raw QPC
difference from the previous switch-out to the current switch-in. It
includes time waiting to run. A gap does not identify a wait object or
a cause. The comparison uses scheduler records, so two adjacent samples
on different CPUs are insufficient.

For a measured interval, `process_start_record` locates the reported
process generation, if available. Check `image_load_phase` and
`clr_load_phase` separately. Each compares a load covering the sampled
address with the two switches, using both record order and raw ticks.
`before_departure`, `while_off_cpu` and `after_arrival` locate the
load relative to the gap. A tie or disagreement gives `clock_unqualified`.
Image rundown gives `rundown_bracket` because it cannot date the load.
`no_lifetime` means the reader could not bind a qualifying lifetime.
Without a measured interval both phases are `unqualified`.

Keep both the report and its source private. Repeat the original options
with `--check-page` to [reproduce the saved page](#query-and-reproduce-a-saved-etl-profile-page).
Neither a matching digest nor a load record identifies the exact bytes
executed at the sample.
[Validation results](VALIDATION.md#cpu-changes-before-a-sample)

### Locate image records for a sampled IP

Add `--image-evidence` to request `kn.etl_profile.v3`. This includes the
thread evidence and uses its `paired_record_pid` to look up classic Image
version-2 and version-3 records in the same ETL. Load (10) and unload (2)
report changes. DCStart (3) and DCEnd (4) report the images present during
collection startup and shutdown. An image range covers its base through the
byte before base plus size. The reader rejects zero or overflowing sizes and
requires a complete, terminated UTF-16LE name field.
[Windows image events](https://learn.microsoft.com/en-us/windows/win32/etw/image-load)

For each PID and base, the reader finds the closest image records before and
after the sample ordinal. `reported_rva` is the sampled IP minus the recorded
base. It requires one candidate, two enclosing records with strictly ordered
raw timestamps, consistent transitions and matching size, pointer width,
preferred base, PE checksum, PE timestamp, version and nonempty file name.
Version-3 signature level and type must also agree. The clock and loss checks
used for thread evidence apply here. `load_unload` identifies two change
events. `rundown_bracket` indicates that at least one endpoint is a snapshot.
One boundary, conflicting records, an unusable paired PID or overlapping
ranges leave the RVA null. A kernel address has no implicit fallback to a
different process. Process generation, authenticated execution and the bytes
at that RVA still require independent evidence.

`image_evidence.candidate_ranges` counts all candidate bases. `witnesses`
holds the before/after record ordinals for up to two candidates, highest base
first. `image_records` contains each referenced record once in original
ordinal order. It preserves raw ticks, payload PID, image and preferred
bases, size, PE metadata, version-3 signature fields and the exact recorded
file name. These names can expose private paths. The reader treats them as
data and never opens them.

`image_source` reports decoded, retained and unsupported counts. An
unsupported image boundary withholds paired RVAs. The index retains at most
65,536 events and 16 MiB of UTF-16 name data. When either limit is exceeded,
`retention` identifies the exhausted limit, the command returns `partial`
and all image lookups report `index_limit`.

### Match a CPU sample to a CLR method

`--etl-profile <local.etl> --sha256 <digest> --clr-evidence` requests
`kn.etl_profile.v8` and includes thread and process evidence. Use `--after`
and `--limit` to select sample ordinals. The reader compares the sampled IP
with half-open address ranges declared by the .NET runtime and rundown
providers. The header PID and original record ordinal locate each declaration
in the ETL. A process start ordinal distinguishes successive uses of a PID.
[CLR method events](https://learn.microsoft.com/en-us/dotnet/framework/performance/method-etw-events) · [ETW record and buffer context](https://learn.microsoft.com/en-us/windows/win32/api/evntcons/ns-evntcons-event_record)

| `clr_evidence.relation` | What can be recovered from the page |
| --- | --- |
| `load_unload` | Exactly one method range contains the IP. A matching load and unload bracket the sample inside its recorded process generation. The row gives the process start ordinal and the byte offset from the declared start. |
| `preceding_declaration`, `unload_only`, `rundown_bracket` | The original records show one boundary or inventory. The method offset and process-start claim are null. |
| `overlapping_ranges`, `conflicting_declarations` | The reader retains the candidate count and witnesses for up to two ranges. Overlapping ranges or inconsistent transitions at a start address within this process generation prevent attribution. |
| `no_covering_declaration`, `process_generation_unavailable` | The examined declarations leave the sample unattributed. The latter also covers samples without usable thread or process boundaries. |

A paired result requires strictly ordered raw timestamps and ordinals, matching
logger IDs, comparable buffer coverage and usable thread and process records.
The declarations must agree on method and module IDs, token, flags, extent
and optional CLR instance and ReJIT IDs. Inventory observed during a matching
load/unload interval preserves those two original endpoints. A malformed CLR
record with a known PID fences its process generation. A missing PID, observed
loss, ambiguous clocks or the 65,536-record limit can withhold associations
across the file. The page reports the corresponding reason and any witnesses.

`clr_source` reports file-wide counts. `clr_records` contains the original
method records cited on this page in ordinal order. Opening the page with
`!kmon trace` preserves the reported relation. A paired row also exposes the
checked method fields under `reported_clr_method`. The code version stays null
and the verified level stays `unqualified`. A CLR declaration supplies an
address range and identity at the time of the event. The ETL inputs used here
carry no runtime method bytes.

### Inspect CLR lifetimes at the same start address

Add `--clr-history` for a v11 page. This includes the
[scheduling and migration fields](#check-whether-a-sampled-thread-changed-cpus).
A recording with CPU samples but no context switches can still have CLR
lifetimes. Check the two results separately.

```powershell
$etl = Get-Item -LiteralPath .\capture.etl
$pin = (Get-FileHash -LiteralPath $etl.FullName -Algorithm SHA256).Hash
$page = .\KnLiveDbg.exe --etl-profile $etl.FullName --sha256 $pin --clr-history --limit 128 | ConvertFrom-Json
$page.samples | Where-Object { $null -ne $_.clr_history } | Select-Object sample_ordinal, clr_history
```

For a sample between a matching load and unload, `ticks_since_load`
and `ticks_to_unload` measure the distance to each endpoint in raw QPC
ticks. The native reader also searches outside the selected page for
the previous and next declarations at **the same method start in the same
process generation**. Use the source ETL hash and the record ordinals
to distinguish lifetimes even when the runtime reused every identifier.

| Fields under `clr_history` | How to read them |
| --- | --- |
| `previous_load_record`, `previous_unload_record` | Nearest earlier lifetime. Follow these ordinals into `clr_records`. |
| `next_load_record`, `next_unload_record` | Corresponding later records. A missing endpoint stays null. |
| `previous_same_method_id`, `next_same_method_id` | Compare the numeric method ID only. Equal IDs can belong to distinct lifetimes. |
| `previous_covers_ip`, `next_covers_ip` | Whether the adjacent range would include this IP. Its end address is excluded. |

A single endpoint cannot supply either comparison. A rundown snapshot
cannot create an endpoint. An absent neighbor means none was reported
by this lookup. The reader withholds the whole history for an unpaired
sample, a partial page, unsupported CLR events or an unsuitable clock.
Use `clr_evidence` and `clr_source` to inspect the reason.

The [offline query](#query-and-reproduce-a-saved-etl-profile-page) returns
`reported_clr_history`. Reproduce the page with the same arguments and
`--check-page` to check for omitted records. The declarations do not
establish executable bytes, uninterrupted mapping or execution of a
particular instruction. Keep the ETL, pages and excerpts private.
[Validation results](VALIDATION.md#clr-lifetimes-at-a-sampled-address)

### Compare two CPU samples across CLR lifetimes

Use `--clr-pair A B` to keep two [history rows](#inspect-clr-lifetimes-at-the-same-start-address)
from the same ETL. Supply increasing, one-based **sample ordinals**.
They can be more than 128 samples apart. Omit `--after` and `--limit`
on the native command. The example uses ordinals from the
[scheduling fixture](VALIDATION.md#comparing-two-sampled-clr-lifetimes).

```powershell
$etl = Get-Item -LiteralPath .\capture.etl
$pin = (Get-FileHash -LiteralPath $etl.FullName -Algorithm SHA256).Hash
$pair = .\KnLiveDbg.exe --etl-profile $etl.FullName --sha256 $pin --clr-pair 3295 3532 | ConvertFrom-Json
$pair.clr_sample_pair
$pair.samples | Select-Object sample_ordinal, clr_evidence, sample_migration
```

The v12 page always has two samples and null source cursors. A missing
ordinal gives `sample_not_observed` and exit 1. In a partial recording
with both rows available, the comparison is `coverage_unqualified`.

| `clr_sample_pair.relation` | What the two samples establish |
| --- | --- |
| `same_lifetime` | Both refer to the same load and unload records. |
| `different_ranges` | The two declared address ranges are disjoint. |
| `range_overlap_only` | The ranges intersect, but at least one sampled IP falls outside the intersection. |
| `range_reused` | Both IPs lie in the intersection. The first unload precedes the second load in both record and QPC order. |
| `order_unqualified` | The ranges cover both IPs but the endpoints lack that strict order. |
| `different_process`, `logger_conflict` | A shared process generation and logger could not be established. |
| `coverage_unqualified`, `clock_unqualified`, `lifetime_unqualified` | The page is partial, the sample clock is unsuitable, or a row lacks usable CLR history. |

Within one recorded process generation, `same_method_id` compares the
numbers and `same_start` compares the start addresses. Only matching
thread IDs **and** boundary records give `same_thread_bracket=true`.
`same_scheduled_cpu` requires two measured runs and comparable CPU
fields. A false value alone cannot show how a thread migrated.

`ticks_between_samples` measures the two samples in raw QPC ticks.
For reuse, `ticks_unload_to_load` measures the separation of the cited
endpoints. Other loads may intervene. At an identical start,
`adjacent_at_start` checks whether both rows name each other as immediate
neighbors. These results describe declarations. The bytes executed at
either sample remain unknown.

The [offline query](#query-and-reproduce-a-saved-etl-profile-page)
recomputes `reported_clr_sample_pair` against both rows before applying
`/limit`. Replay with the original ETL digest, both ordinals and
`--check-page` to test whether the file reproduces the whole page.
The receipt includes `first_sample_ordinal` and `second_sample_ordinal`
with `after=null` and `limit=2`. Inspect `source_status` on a missing
sample to distinguish a partial recording from a completed read.
Keep these records and their excerpts private.

### Find CPU samples around arithmetic address reuse

The [Windows checker](../tools/check-etl-clr-windows.py) selects sample
ordinals for the .NET 10 arithmetic workload. It reads **one ETL**.
Each of six completed calculations writes a marker containing the run ID,
sequence number, PID, TID, QPC window, frequency, call count and result.
The checker matches those fields to the event header and the named CLR
JIT start, load and unload records. The finalizer can emit the unload
from another thread.

Build the workload in a private directory and inspect the
[WPR profile](../tools/ClrHistoryWorkload/ClrReuse.wprp) from the
repository root. Set `$work` to a fresh local directory. The inspection
commands do not start recording.

```powershell
dotnet publish tools/ClrHistoryWorkload/ClrHistoryWorkload.csproj -c Release --artifacts-path "$work\obj" -o "$work\workload"
$wprProfile = (Resolve-Path -LiteralPath tools/ClrHistoryWorkload/ClrReuse.wprp).Path
wpr.exe -profiles $wprProfile
wpr.exe -profiledetails "$wprProfile!ClrReuse" -filemode
```

For a CPU comparison, use an approved, isolated profiling host.
The profile records system-wide process, thread, context switch and
sampled profile events, CLR JIT events and the arithmetic markers.
Use the host's WPR workflow to start `ClrReuse` in file mode before
launching the workload. Keep the recording brief. Stop it after the
workload exits and save the merged ETL separately. Leave other
recordings alone. The private workload can also run without WPR.

```powershell
$run = [guid]::NewGuid().ToString('N')
$private = Join-Path $work "$run.etl"
& "$work\workload\ClrHistoryWorkload.exe" $private $run sample-reuse
```

Retain the run ID separately. Check the exit code, six window lines
and the final loss counters. Keep both recordings and all excerpts
private. The private file contains CLR and window records. It has no
kernel CPU samples. Use it as a partial control or set `$source` to
the merged ETL for a CPU comparison. Set `$exe` to the approved CLI.
Retain the source and executable hashes when acquiring the inputs.

```powershell
$source = $private
$pin = (Get-FileHash -LiteralPath $source -Algorithm SHA256).Hash
$binary = (Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash
python -I -B tools/check-etl-clr-windows.py --exe $exe --exe-sha256 $binary --etl $source --sha256 $pin --run-id $run
```

Use 64-bit Python 3.11 or later on Windows. The checker holds the input
files while the CLI and Windows `tracerpt -rts` reopen them. Allow
temporary disk space for the XML export. Inputs are limited to 512 MiB
and two million records. The export has a 240-second deadline. XML over
4 GiB is rejected after export.

| Exit | How to interpret the result |
| --- | --- |
| 0 | Every repeated start in the six named lifetimes had a matched sample pair. At least one reuse was required. In code observation mode all six windows also had stable observations and every reused range had equal lengths. |
| 1 | The report is partial. Inspect `gaps`, `withheld_profile_samples` and the individual windows and pairs. Missing markers, losses, clock conflicts and missing CPU evidence can all leave gaps. |
| 2 | No usable comparison. Check file pins, reader results and contradictions between the records. |

For each repeated start the checker takes the last scheduled candidate
from the earlier window and the first from the later one within the
common address range. It calls [`--clr-pair`](#compare-two-cpu-samples-across-clr-lifetimes)
and checks the page hash, offline query, three switches per sample and
the method endpoints. A gap for that selection remains visible even if
some other pair might work. Use the reported ordinals to reproduce the
page. A match cannot establish producer authenticity, continuous mapping,
or the exact bytes at either sample.
[Validation scope](VALIDATION.md#arithmetic-windows-and-cpu-sample-selection)

### Compare code at a reused arithmetic address

Use the [same build and collection setup](#find-cpu-samples-around-arithmetic-address-reuse).
For a new private recording run the following from the repository root.
Keep the run ID and both SHA-256 values with the private evidence.

```powershell
$run = [guid]::NewGuid().ToString('N')
$private = Join-Path $work "$run.etl"
& "$work\workload\ClrHistoryWorkload.exe" $private $run sample-reuse-code
if ($LASTEXITCODE) { throw "Arithmetic capture failed" }
$source = $private
$pin = (Get-FileHash -LiteralPath $source -Algorithm SHA256).Hash
$binary = (Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash
python -I -B tools/check-etl-clr-windows.py --exe $exe --exe-sha256 $binary --etl $source --sha256 $pin --run-id $run --require-code
```

The private control exits 1 because it lacks CPU samples. For a system
recording, run the workload inside the approved WPR interval and use the
merged ETL as `$source` before hashing. Keep the two files separate.

The x64 workload waits up to five seconds for its own runtime to report
the named JIT body. It reads at most 1,024 bytes of that method before
and after the timed calculation. The region must cover the method and
remain unchanged across each read. The markers carry a digest, selected
memory region fields and timing. They omit the original code bytes.
No process handle or read address is accepted from a caller or trace.

The checker recognizes the version 2 window marker even if all code
markers are missing. `--require-code` also requests `kn.etl_clr_windows.v2`
on a version 1 input. Without the option an ordinary `sample-reuse` trace
still returns version 1.

| Report field | Interpretation |
| --- | --- |
| `window_code_observations` | Before and after record numbers, read times, digests and comparisons. A missing read leaves the comparison empty. |
| `code_compared_reused_starts` | Equal-length bodies observed at the same start in two successive lifetimes there. Both windows must have matching hashes and matching region fields internally. |
| `code_changed_reused_starts` | Comparisons with different reported digests across lifetimes. `reuse_mappings_equal` separately compares the recorded regions. |
| `bracketed_reuse_pairs` | Matched CPU pairs with both samples between their respective observations and comparable code ranges. |

An absent read, a change within a window or unequal body lengths leaves
a gap. CPU pair checks remain visible separately. A conflicting actor,
method declaration or marker order invalidates the input. Source loss
withholds comparisons. The workload reports its own readings. Neither
the source hash nor matching observations authenticate that producer or
rule out a change and restoration between reads. `sample_time_bytes_verified`
and `execution_independently_verified` remain false.
[Validation scope](VALIDATION.md#code-observations-around-arithmetic-windows)

### Match a sample to a recorded process generation

Add `--process-evidence` to `--etl-profile` to get a `kn.etl_profile.v4`
page. This includes thread evidence. Add `--image-evidence` to check the
image range in the same process instance. All modes use the original
sample ordinals, digest and pagination.

The reader follows the sampled payload TID to thread records, then looks
up their shared payload PID in classic Process v2, v3 and v4 events.
Opcodes 1 and 2 record process start and end. Opcodes 3 and 4 enumerate
processes at the start and end of collection. Opcode 39 records a defunct
process. Versions 2 through 5 of that event are recognized. A defunct
record encountered at a sample boundary leaves the generation unresolved.
The decoder follows the `Process_V2_TypeGroup1`, `Process_V3_TypeGroup1`,
`Process_V4_TypeGroup1` and `Process_Defunct_TypeGroup1` definitions in
Windows Kit `wmicore.mof`.
[Windows Process events](https://learn.microsoft.com/en-us/windows/win32/etw/process)
[Process event fields](https://learn.microsoft.com/en-us/windows/win32/etw/process-typegroup1)

`process_evidence.before_record` and `after_record` reference the nearest
records for the candidate PID. `process_records` lists the referenced
records once per page in original order. It includes their raw timestamps,
provider version, pointer width, logger ID, payload PID, parent PID, session
and exit status. Version-5 defunct records also preserve the original
unsigned `ExitTime` value in `defunct_exit_time_raw`. The report keeps it
separate from the ETL clock. The decoder checks the extent
of the SID, ANSI image label and UTF-16 strings. It retains numeric fields
and compares opaque process keys within the source. Only the comparison
outcome appears in the report.
[Windows MOF encoding for SIDs](https://learn.microsoft.com/en-us/windows/win32/etw/event-tracing-mof-qualifiers)

A `start_end` result requires an actual process start and end that enclose
the sampled thread's two records in both callback order and raw ticks.
The process records must agree on parent PID, session and layout. Two
reported nonzero keys must agree. Missing keys stay visible in
`opaque_key_comparison`. Process and thread witnesses must share the
sample's logger. The digest, payload PID and
`recorded_generation.start_record` identify this instance within the file.
A later process reusing the PID receives its own start ordinal.
`rundown_bracket` preserves an observed snapshot interval and leaves
`recorded_generation` null. A conflicting key, repeated transition, clock
reversal, unsupported boundary or capture gap also withholds the generation.
A structurally matching thread PID can still point to raw process records
when the thread association lacks coverage.

When both evidence options are present, `image_process_evidence` checks the
paired loader records against the qualified process generation. A nonnull
`reported_rva` requires the image load/rundown and unload/rundown endpoints
to lie strictly inside the process endpoints, with consistent loggers and
clocks. `image_evidence` retains the original range comparison for the numeric
PID. Binding these records to an OS creation FILETIME, an authenticated
collector or retained code bytes requires separate evidence.

`process_source` records input versions, decoded and unsupported counts,
defunct count and clock reversals. The process index holds up to 65,536
records. An overflow returns `partial` and `index_limit` for process lookups.
File and event limits also apply. Keep the reports with the private ETL.

### Compare a recorded image with a pinned PE

`--reference-image <local.pe> <pe-sha256>` adds a second, explicitly named
input to the saved CPU profile. It enables process and image evidence and
returns `kn.etl_profile.v5`. Repeat both file names and digests when paging.
The reference must be a resident file on a fixed local volume, up to 64 MiB.
The reader parses its PE headers through a leased file handle, keeps both
directory chains pinned through the scan and checks the reference bytes again
before publishing the page. The report preserves file names from the loader records.

`reference_image` gives the reference SHA-256, size, supplied leaf name, PE
machine, optional-header magic, image size, COFF stamp, header checksum and
preferred base. Each sample's `reference_evidence` starts from the loader
pair admitted by `image_process_evidence`. `loader_fields` compares the
Windows leaf names without case sensitivity, the image sizes, and any usable
stamp or checksum. A zero or all-ones recorded stamp and a zero recorded
checksum each yield `null` for that comparison. The event header's pointer
width describes the event layout.

| Reference relation | Evidence |
| --- | --- |
| `process_image_unavailable` | The trace could not bind a loader pair to the sampled process generation. |
| `loader_field_conflict` | At least one comparable name, size, stamp or checksum differs. |
| `build_fields_unavailable` | Both recorded build fields are unavailable. |
| `default_base_unresolved` | The reported nonzero default base differs from both the recorded load base and the file's preferred base. |
| `recorded_fields_agree` | The comparable fields agree, including at least one build field. |

`default_base_relation` records which base values agree. A loader can report
its load base in the ETL default-base field. When the file comparison
succeeds, `file_location` describes the sampled RVA in the supplied PE.
An RVA in an executable section can yield a `reference_window` with the
file offset, byte count and SHA-256 of up to 32 bytes starting at that RVA.
The window ends at the earlier of the section's declared virtual and raw
extent. Headers, section gaps, raw padding, virtual zero-fill and sections
without execute permission have no window. The digest describes the raw
file before relocation or runtime modification. The page keeps
`qualification.code_version` null and `runtime_bytes_observed` false.

A missing reference, a reference digest mismatch or invalid PE returns exit 1
with a status and no sample rows. A partial ETL still reports its observed
sample rows and withholds their reference windows. [Windows PE format](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format) · [ETW image fields](https://learn.microsoft.com/en-us/windows/win32/etw/image-load)

### Compare merge-time build identifiers

Add `--build-evidence` to `--etl-profile` for `kn.etl_profile.v6`. It enables
the process and image evidence used to locate a sample. It works with or
without an explicitly pinned reference PE. The Windows trace merger can add
ImageID and native RSDS records by inspecting files during the merge.
`build_source.origin` records that provenance. Capture-time memory contents,
the producer's authenticity and the sampled code version remain unknown.
[Microsoft PerfView merge-event parser](https://github.com/microsoft/perfview/blob/ea4e78e0e363a0838c963338619221f3e211ddb5/src/TraceEvent/Parsers/SymbolTraceEventParser.cs)

Each returned image record has a `merge_build` object. The reader looks
for one loader at the same raw timestamp, logger, payload PID and image base.
It counts ImageID (opcode 0), the observed v2 no-debug-ID marker (32) and
native RSDS (36) separately. Each role lists up to two original callback
ordinals. `build_records` contains those referenced events once, including
raw image sizes, COFF stamps, RSDS GUIDs and unsigned PDB ages as applicable.
The reader discards the embedded original-image and PDB names. Other opcodes
have a separate count, including managed and portable debug records.

A qualified endpoint requires one ImageID and one native RSDS, matching
pointer widths and image size, consistent available stamps, a nonzero GUID,
and no competing marker. Malformed supported records, conflicting marker
header and payload PIDs, source loss, unusable clocks and incomplete indexes
withhold qualification. The build index retains up to 131,072 decoded
records. A sample receives `paired_merge_build` only when both boundaries
of its process-bound image agree on the merge stamp, GUID and age.

With `--reference-image`, `reference_build` reports whether the supplied
file has one readable RSDS CodeView record. Mapped entries must agree on
their RVA and file offset, and fit within the headers or a section's declared
virtual and raw extents. A raw-only entry may reference data outside the
mapped image. The reader accepts up to 1,024 debug directory entries and up
to 65,536 bytes in the single CodeView record. Multiple CodeView entries,
invalid extents and a missing
usable identity withhold the file window. `build_evidence.reference_comparison`
exposes the GUID, age and available merge-stamp comparisons even if a loader
checksum conflicts. A matching build pair can distinguish the supplied PE
when neither loader checksum nor loader stamp is available. Every comparable
loader field must still agree. [Microsoft PE debug directory](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format#debug-directory-image-only)

## Read saved disk I/O response times

Use `--etl-disk-io` to find the read, write and flush completions with the
longest reported response times in a pinned Windows ETL. The reader also
counts the initiation events present in the file. It runs before driver or
symbol initialization.

```powershell
$etl = (Get-Item -LiteralPath .\case.etl).FullName
$pin = (Get-Content -LiteralPath .\case.etl.sha256 -Raw).Trim()
$page = & KnLiveDbg.exe --etl-disk-io $etl --sha256 $pin --limit 8 | ConvertFrom-Json
$page.operations | Select-Object operation, initiations, completions, transfer_bytes, longest_response_ties
$read = ($page.operations | Where-Object operation -eq read).first_longest_response
if ($null -ne $read -and $null -ne $page.response_ticks_per_second) {
    $ms = 1000 * [decimal]$read.high_res_response_ticks / [decimal]$page.response_ticks_per_second
    "Read at record $($read.record_ordinal) reported $ms ms"
}
```

The `kn.etl_disk_io.v1` page accepts classic DiskIo versions 2 and 3.
Opcodes 10 and 11 report reads and writes, and 14 reports flushes.
Opcodes 12, 13 and 15 are the corresponding initiations. Each row gives the
original one-based `record_ordinal`, raw ETW timestamp, CPU, event version
and pointer width. Version 3 supplies a numeric issuing thread ID.
Completion rows carry the disk number and `HighResResponseTime`. Reads and
writes also carry the transfer size in bytes. Initiations have null disk
number, transfer size and duration. Flushes have null transfer size.
[Windows read and write fields](https://learn.microsoft.com/en-us/windows/win32/etw/diskio-typegroup1) · [Initiation fields](https://learn.microsoft.com/en-us/windows/win32/etw/diskio-typegroup2) · [Flush fields](https://learn.microsoft.com/en-us/windows/win32/etw/diskio-typegroup3)

`high_res_response_ticks` measures the response interval reported by the
storage stack. `response_ticks_per_second` comes from the file header's
positive performance-counter frequency. Both are decimal strings. When the
frequency is unavailable, the counter remains readable in ticks. A measured
zero is preserved. The separate event timestamp uses the trace clock.
Queueing, hardware service time, I/O status, a particular waiting thread and
the identity of the request across providers need other evidence.
[Trace header frequency](https://learn.microsoft.com/en-us/windows/win32/api/evntrace/ns-evntrace-trace_logfile_header) · [WPA disk response and service times](https://learn.microsoft.com/en-us/windows-hardware/test/wpt/optimizing-performance-and-responsiveness-exercise-2)

Each page scans the complete file, up to 512 MiB and two million ETW records.
The per-operation totals count initiations and completions independently.
The longest-response entry points to the first completion at the maximum
counter and gives the number tied there. When there are no completions,
the entry is null and the tie count is zero. These totals remain visible
on the empty final page. `--after` counts decoded disk events, and
`--limit` accepts 1 through 128, with a default of 64. Use `next_after`
to continue and `--check-page` to reproduce the exact bytes of a retained
page. The replay also accepts a signed capture statement.
[Capture statement verification](#verify-a-signed-capture-statement)

Check `status` before interpreting the totals. A buffer mismatch, missing
buffer accounting, a recorded loss or an unsupported DiskIo layout returns
`partial` and exit 1. Totals then describe the records that could be decoded.
A complete scan can return `read` with zero disk events. The capability
probe reports the observed record count, original ordinal and payload hash
for this family. Keep source traces, evidence pages and replay receipts private.
[Validation on saved traces](VALIDATION.md#saved-disk-io-response-times-on-2026-11-22) · [Pair requests during a thread activity](#disk-requests-during-a-thread-activity)

## Read saved hard page faults

`--etl-hard-faults <local.etl> --sha256 <digest>` returns a
`kn.etl_hard_faults.v1` page for classic PageFault version 2, opcode 32.
The event's pointer width determines where the payload thread ID and byte
count occur. Each row retains that ID, the read offset, the initial time
in the payload and the raw completion timestamp from the event header.
The header thread ID is a separate field. The source digest and one-based
record ordinal identify the original event. [Windows hard page fault fields](https://learn.microsoft.com/en-us/windows/win32/etw/pagefault-hardfault)

For a QPC log with positive frequency, `elapsed_qpc_ticks` is the raw
completion timestamp minus the positive initial timestamp. Equal endpoints
give zero. An unavailable QPC clock, a nonpositive start, or a reversed
interval leaves the duration null and supplies a reason in `timing_status`.
To obtain milliseconds, multiply the tick difference by 1,000 and divide by
`clock.header_perf_frequency`. The numeric TID and read offset alone cannot
identify a thread generation, a file, a disk request or an application's
critical path. [Microsoft TraceEvent duration calculation](https://github.com/microsoft/perfview/blob/ea4e78e0e363a0838c963338619221f3e211ddb5/src/TraceEvent/Parsers/KernelTraceEventParser.cs#L7413-L7433)

`fault_summary` counts timed and untimed decoded events and adds the
reported bytes from both. Every page retains the first event sharing the
longest measured interval and the total number of ties. The byte sum can
include repeated reads of the same range. Loss, an unsupported hard-fault
layout, or incomplete buffer accounting returns `partial` and exit 1.
The summary then covers the available records. A completed scan with zero
faults returns empty rows, zero bytes and a null longest fault.

When a source file or its parent cannot be opened, `source_unavailable`
includes the measured `win32_status` if Windows returned one. A rejected
path with no Windows error leaves the field null. This diagnostic also
applies to the CPU, switch and disk page readers.

Use `--after` and `--limit` for paging, `--check-page` for exact replay, and
`--capture-statement` with the trusted key and role to verify a signed
statement about the ETL. The capability probe reports the first decoded
payload's digest and extent. Keep the trace, pages and test-reader output
private. [CLI example](COMMAND_REFERENCE.md#inspect-hard-page-faults-from-a-saved-etl)

### Scheduling during a hard page fault

`--schedule-of N` selects one decoded fault by its one-based ordinal and
returns a `kn.etl_hard_faults.v2` page. The reader reopens the pinned
file to find switches for the thread named in the fault payload. The
surrounding classic Thread v3 start/end or rundown records must agree on the
thread ID, process ID and logger. Both the fault window and each contributing
switch pair must fit strictly inside that bracket. A rundown bracket supplies
a file-local association. The original source and event ordinals identify
the witnesses. [Windows hard fault fields](https://learn.microsoft.com/en-us/windows/win32/etw/pagefault-hardfault) · [Context switches](https://learn.microsoft.com/en-us/windows/win32/etw/cswitch)

`fault_schedule.status` is `covered` when consecutive switch intervals
cover the QPC fault window exactly once. The two totals then sum to
`elapsed_qpc_ticks`. Each interval identifies its original enclosing
switches and clips its duration to the fault window. An off-CPU interval
also gives the outgoing thread's recorded state and wait reason. When a
qualified dispatchable ReadyThread event occurs between the switches, the
interval reports how many of the overlapping ticks fell before and after
that event. Missing or ambiguous readiness leaves this split null while
preserving a qualified off-CPU interval. [Windows ReadyThread fields](https://learn.microsoft.com/en-us/windows/win32/etw/readythread)

Missing switches or lifetime records, incompatible loggers, clock conflicts,
loss and incomplete switch coverage leave the full-window totals null. The
reader retains up to 65,536 thread boundary records and 128 intersecting
switch intervals for the selected fault. A limit leaves the reason visible
and withholds the totals. A zero-duration fault has no schedulable interval.
The page's top-level status describes the ETL read. A selector beyond the
observed faults returns exit 1 with `fault_not_observed` and `source_status`.
An observed overlap measures thread scheduling during a fault. Disk-request
identity, the cause of an off-CPU interval and application critical-path
impact still require separate evidence.

### Hard faults inside an activity window

`--activity-markers` produces a `kn.etl_activity_markers.v1` page of
keyed Start and Stop events. Add `--thread-id` to select an emitting
header thread. `marker_ordinal` counts eligible markers across the file.
`--after` counts matches in the selected view. The nested event's
`record_ordinal` identifies the original record across all providers.
The page counts excluded nonclassic, non-string Start and Stop headers.
Missing keys, missing descriptor IDs, XML or legacy Event Log properties
and headers carrying a decoding GUID disqualify a marker. The numeric TID filter applies across
thread lifetimes. The capability probe checks the hard-fault family.
Marker discovery shows which activity boundaries the file contains.

`--activity-window <start-record> <stop-record>` returns a
`kn.etl_hard_faults.v3` page. Select the original record ordinals in the
supplied ETL. The endpoints must have standard Start and Stop opcodes,
nonzero event and task IDs, and matching provider, activity ID, task,
channel, process, thread and logger. The reader uses nonclassic event
headers with a nonzero activity ID. The two event IDs may differ. The page
retains both descriptors and both header timestamps.
[Windows event descriptors](https://learn.microsoft.com/en-us/windows/win32/api/evntprov/ns-evntprov-event_descriptor) · [Event header activity IDs](https://learn.microsoft.com/en-us/windows/win32/api/evntcons/ns-evntcons-event_header)

Both endpoints must fall strictly inside one recorded thread lifetime
bracket with the same process and logger. `thread_evidence` identifies
the bracket at the opening record. The query checks that it still applies
at the closing record. An intervening Start or Stop with the same process
and activity key makes the selection ambiguous, including a boundary on
another thread. A matching boundary with an unknown process also withholds
the measurement. The file-wide boundary count shows how often the same
activity key and numeric PID appear in the recording.

For an ordered QPC window, `overlaps` clips each observed hard fault on the
selected thread to the two marker ticks. A fault can begin before the
opening or complete after the closing record. `fault_union_ticks` counts
each covered tick once, including when one fault interval encloses another.
Divide it by `window_ticks` for the fraction of recorded elapsed time
covered by the observed faults. The file-wide `fault_summary` and each
fault's original duration remain available separately.

A qualified window with evidence of the fault family on its logger can
report zero overlapping ticks. Missing family evidence, unassignable or
untimed candidate faults, conflicting logger or lifetime evidence, and more
than 128 candidates leave the union null. Incomplete buffer coverage,
reported loss, clock conflicts and ambiguous activity boundaries also
withhold the window timing. Missing requested records produce
`activity_record_not_observed` and exit 1. The page describes observations
on a reported thread. Logical work identity across threads, collection
policy and the cause of application latency require additional evidence.
[CLI and marker discovery](COMMAND_REFERENCE.md#measure-hard-faults-during-a-recorded-activity)

### Comparing activity windows across recordings

`tools/compare-etl-activities.py` runs the same pinned executable against
two separately pinned files. Each side of its private JSON report retains the
selected original ordinals, source hash and size, process result, output byte
counts and hashes, and the decoded native page when available. The page includes
the thread bracket, clock, loss counters and fault witnesses. Repeating the
command with `--check-report` checks the digest of the complete comparison.
For a native `read` or `partial` page, the stdout hash can also be used with
the native `--check-page` query.
[Command and replay example](COMMAND_REFERENCE.md#compare-an-activity-across-two-recordings)

For a difference, both windows must qualify in their own trace, the file
hashes must differ, and the provider, channel, task, Start/Stop event IDs and
their respective versions must match. Activity IDs, loggers, PIDs, TIDs and
raw clock origins are local to each capture. Each duration uses that
capture's own QPC frequency. The report expresses nanoseconds and percentage
change as exact fractions. A positive time difference means the candidate
window took longer. A zero baseline leaves the percentage null.

`duration_only` preserves the elapsed-time difference when fault coverage
is insufficient on either side. `same_recording`, `descriptor_mismatch`
and `window_unavailable` retain any measured side and leave both differences
null. A source or reader failure on one side remains visible alongside the
other attempt. The comparison measures one selected pair. Workload
equivalence, run-to-run variability and the cause of any change require
separate evidence. Different file hashes can also describe two edits of one
recording. The query uses recorded headers and fault payloads without symbol
lookup.

### TraceProcessor marker correspondence

The optional `--traceprocessor` query produces a `kn.etl_activity_comparison.v2`
report. It runs Microsoft.Windows.EventTracing.Events 1.12.10 with the x64
Processing.Toolkit 1.11.0. The caller pins the ZIP containing the adapter,
its CLR binding configuration and its dependencies. Acquisition also checks
the 48 runtime files against the locked distribution and keeps the deployed
files open during the query. The helper hashes the ETL and checks the
locations of the loaded managed event assemblies and native processing
modules. Both loss tolerance and time-inversion tolerance are disabled.
[Microsoft TraceProcessor data sources](https://learn.microsoft.com/en-us/windows/apps/trace-processing/tutorial)

The SDK reads the generic events for the selected provider. A one-based
`table_row` identifies the row in its `IGenericEventDataSource.Events`
result. The projection retains counts for the provider, activity Start/Stop
events, process/thread/channel/task filter and inclusive time range. Rows
with an unavailable or partial raw clock remain candidates. At most 128
rows are retained after these filters. The SDK receives the QPC bounds and
reads the event IDs, versions, timestamps and original table positions
from the ETL. [Generic event fields](https://learn.microsoft.com/en-us/dotnet/api/microsoft.windows.eventtracing.events.igenericevent?view=trace-processor-dotnet-1.0)

Each native endpoint must match exactly one SDK row by provider, activity
ID, channel, task, opcode, event ID, version, PID, TID and raw QPC tick.
The Start must precede the Stop in table order. Missing or duplicate rows,
a possible match with an unqualified clock, a row cap or a reader failure
leave the SDK result unconfirmed. Both source-specific outcomes and any
native timing measurements remain available. Agreement covers the selected
headers. The native thread lifetime and hard-fault overlap have separate
witnesses. [Build and replay](COMMAND_REFERENCE.md#check-the-same-markers-with-microsoft-traceprocessor)

### Paired timing of an owned thread handoff

The handoff recorder measures how long a caller takes to finish when it
must wait for a particular worker thread. A registered plan fixes both
image hashes, the number of iterations, seeds, timer settings and order.
Each pair uses the same inputs in two fresh processes. The starting
condition alternates from pair to pair. Each process starts a private
in-process ETW session with a raw performance-counter clock. A fresh
acquisition ID, the registered plan hash and the slot ticket determine the
activity ID on all ten events. The archive retains the plan, each launch
outcome and the original ETLs identified by successful recorders. A second
acquisition of the same plan has its own activity IDs. [Private logger sessions](https://learn.microsoft.com/en-us/windows/win32/etw/configuring-and-starting-a-private-logger-session)

The caller signals the worker, completes its calculation, then waits on the
worker's thread handle. The worker completes its calculation, arms a relative
waitable timer, waits for the timer and exits. A registered 0 ms uses the
smallest negative relative due time, one 100 ns unit. Both calculations
have independently checked results. The controller records process creation
time and PID. The recorder reads worker creation and exit times from the
same handle used for the join. [Windows wait semantics](https://learn.microsoft.com/en-us/windows/win32/api/synchapi/nf-synchapi-waitforsingleobject) · [Relative timer due times](https://learn.microsoft.com/en-us/windows/win32/api/synchapi/nf-synchapi-setwaitabletimer)

Replay reads the ten original Start and Stop headers for the activity,
caller calculation, worker span, worker timer and caller join. It checks
each header against the producer's QPC readings around that event write,
the expected PID and TID, and the order imposed by the two threads. The
header and the controller must agree on buffer coverage and report zero
loss. Separate QPC readings immediately before and after each Windows wait
call locate the join and timer waits within those markers.

`activity` measures the interval between the outer markers.
`join_timer_overlap` measures the intersection of the two wait-call
intervals. Both can include time when a thread was ready to run.
`work_window_overlap` measures overlap between the two marked calculation
windows. Replay converts each interval using its recording's QPC frequency
and computes candidate minus baseline in exact fractional nanoseconds.
Only pairs with two qualified runs contribute to medians and direction
counts. All registered slots, missing mates and duplicate recording or
process identities remain visible. Kernel scheduler residency, whole-product
latency and producer authenticity require separate evidence.
[Build, capture and replay](COMMAND_REFERENCE.md#measure-a-caller-waiting-for-a-worker)

### Critical path at a joined worker

With `plan --caller-delay-ms N`, both arms request the same caller pause
after their calculation. Zero skips the pause. The recorder checks the
worker thread handle with two zero-timeout waits, one before and one after
the caller's join Start event. Each probe has its own ETW Start and Stop.
The first probe starts at event ID 11 and ends at 12 for a timeout or
16 for a signaled thread. The second uses Start 13 and Stop 14 or 17
respectively. Replay checks that each call lies inside its event pair
and that the recorder's return code agrees with the original Stop
descriptor. The caller uses the same handle for its final join. [Thread termination](https://learn.microsoft.com/en-us/windows/win32/procthread/terminating-a-thread) · [Windows wait results](https://learn.microsoft.com/en-us/windows/win32/api/synchapi/nf-synchapi-waitforsingleobject)

`last_prerequisite` identifies which occurred last, the caller reaching
the join marker or the worker thread terminating. A signaled first probe
establishes caller arrival last. A timeout on the second establishes
worker termination last. When the state changes between probes, the
worker's last event write may still establish the order. If the evidence
permits both orders, the result is `unresolved`.

The report bounds the worker's signal time using its last completed write,
the caller's successful join, and each observed probe. A timeout supplies
its call start as a lower bound. A signaled result supplies its call end as
an upper bound. Comparisons with the worker's QPC readings allow one tick
of cross-thread ordering uncertainty. The file times used to identify the
worker retain their original clock. [Windows QPC ordering](https://learn.microsoft.com/en-us/windows/win32/sysinfo/acquiring-high-resolution-time-stamps#guidance-for-acquiring-time-stamps)

Each of `at_earliest_signal` and `at_latest_signal` accounts for the entire
marked activity in four successive intervals.

| Interval | Elapsed time |
| --- | --- |
| `start_to_caller_ticks` | Activity Start to the caller's join Start marker. Includes the observed caller pause when requested. |
| `exposed_worker_ticks` | Time after caller arrival for which the worker still had to terminate. Zero when the worker had already exited. |
| `join_return_delay_ticks` | Time from the later prerequisite to return from the Windows join. Can include instrumentation and scheduling. |
| `return_to_stop_ticks` | Join return to the outer activity Stop marker. |

Use the four values from the same endpoint when adding intervals.
`worker_after_join_call_start_ticks` bounds how long the worker still
had to terminate after the QPC reading immediately before the final
wait call. This excludes both handle probes. A worker can terminate
after the caller's marker and still finish before that wait begins.
`worker_timer_after_arrival_ticks` bounds the part of the worker's timer
wait within the second interval. It is already included there. The
measured `caller_delay_call` reports how long the requested pause took.
These timings describe wall time in the recorded dependency. CPU residency
and the time a different implementation could save require other evidence.

For each complete pair, `join_path_change_ns` compares the candidate's
range with the baseline's range at their respective QPC frequencies.
The summary gives bounds on the median paired difference, direction
counts, and results by which arm ran first. These bounds come from the
observed signal intervals. Sampling uncertainty is a separate question.
Unavailable arms retain their places in the study. For older ten-event
archives, `replay --join-path` uses the worker's last write and the
successful join, with no probe observations. [Capture and replay](COMMAND_REFERENCE.md#identify-the-last-prerequisite-at-a-thread-join)

### Timer signal on the caller's join path

Register `--observe-timer` to measure how much of the caller's exposed
dependency on the worker occurred while its one-shot timer was pending.
In this mode the recorder creates a manual-reset timer. The worker arms
it once, waits on it successfully and then exits. An independent thread
can read the same handle without consuming the signal. Both study arms
use the same probe schedule. [Windows waitable timers](https://learn.microsoft.com/en-us/windows/win32/sync/waitable-timer-objects)

The first zero-time probe observes the unarmed timer before the caller
releases the worker. The observer issues at most 40 probes and exits
after its first successful one. Worker events 22 and 23 bracket the successful
timer set. Each observer probe starts at event 24 and ends at 25 for
a timeout or 26 for a signaled timer. Replay checks the activity,
producer process, thread roles, sample count and original record order.
A timeout sets a lower bound at its **Start** marker because the timer can
signal before the observer writes its Stop. The successful probe's Stop
and the worker's successful wait return each supply an upper bound.
Cross-thread comparisons allow one QPC tick of uncertainty.
[QPC ordering](https://learn.microsoft.com/en-us/windows/win32/sysinfo/acquiring-high-resolution-time-stamps#guidance-for-acquiring-time-stamps)

In each `measurement.timer_path`, the three phase ranges start at the
caller's join Start marker and end at worker termination.

| Field | Portion of this interval |
| --- | --- |
| `before_timer_set_ticks` | Elapsed before the worker armed the timer. |
| `timer_pending_ticks` | Elapsed while the armed timer had yet to signal. |
| `after_timer_signal_ticks` | Elapsed after the signal while the worker still had to exit. |

Each phase is clipped at caller arrival. If the worker had exited by
then, all three ranges are zero. Each endpoint is bounded separately
under the order set → signal → worker exit, so adding upper bounds can
overstate the elapsed time. Probe spacing and delayed observer execution
can widen a range. CPU residency and the worker's ready-to-run delay
require separate scheduling evidence. Replay keeps the original markers
and qualified join timings when timer evidence is incomplete.
[Capture and replay](COMMAND_REFERENCE.md#measure-timer-pending-time-at-a-thread-join)

### Caller time off CPU during a pending timer

Use [joint replay](COMMAND_REFERENCE.md#measure-caller-time-off-cpu-during-a-worker-timer)
when both probes were enabled in the same recording. The v6 report
keeps the [timer bounds](#timer-signal-on-the-callers-join-path)
and the [dispatch and wait-chain measurements](#scheduler-evidence-at-a-thread-join).
Each observation adds `measurement.timer_residency` when basic timing
is available. It cites the caller and worker profile Stop records, timer
set markers, last timeout Start, first successful probe Stop and the
direct wait-chain results. Resolve their ordinals in the same arm's
`marker_page`. With TraceProcessor enabled, also follow `marker_links`
to the corresponding SDK table rows. The SDK checks the marker headers.
The dispatch and wait-chain payloads come from the native reader.

The interval of interest starts at the caller's final wait call and
ends when that call returns. It excludes the preceding handle probes.
Clip both timer intervals to this call. The interval from the latest
possible set to the earliest possible signal is certain. The interval
from the earliest possible set to the latest possible signal includes
every possible pending instant. Either can be empty.

| Field in each bounded observation | Bounds in this recording's QPC ticks |
| --- | --- |
| `pending_in_join_ticks` | Time the worker timer was pending within the caller's join call. |
| `off_cpu_while_pending_ticks` | Caller time off CPU while the timer was pending. |
| `off_cpu_outside_pending_ticks` | Caller time off CPU in the rest of the join call. |

The [reader](../tools/etl_handoff_residency.py) allows one tick on
either side of each direct wait-chain query. It groups successive
sightings into at most as many intervals as the dispatch counter allows.
Equal positive WCT counts keep observations together. Different
positive counts split them. Within each group, only time from the
first query's latest endpoint to the last query's earliest endpoint
is guaranteed off CPU. For each grouping, count the portion inside
the certain timer interval and the portion outside the possible
interval. Minimize those two totals separately across groupings.

Each upper bound is limited by both the available wall time and what
remains of the caller's off-CPU budget after the other lower bound.
The two upper bounds may come from different schedules. Adding them
can overstate total time. A zero lower bound can leave overlap
possible. No dispatch switch during the enclosing profile sets both
off-CPU upper bounds to zero.

The combined measurement requires two different observers, usable
dispatch and timer evidence, and no contradictory wait state inside
the join. If requested, SDK marker correspondence must also match.
A missing arm or an unavailable measurement keeps the pair in the
denominator and leaves `timer_residency_change_ns` empty. Each clock
is converted separately. The summary retains exact candidate minus
baseline bounds and medians overall and by first arm. These intervals
cannot identify why Windows switched the caller out or how long it
spent ready to run.

### Scheduler evidence at a thread join

`plan --observe-scheduling` records how often Windows switched the caller
and worker out around their respective waits. Each thread enables dispatch
profiling on itself, reads its counters, calls the Windows wait, reads
again and disables profiling. The caller waits for the worker thread to
terminate. The worker waits for its timer. Each Stop event retains both
read intervals, the wait's QPC endpoints and the Win32 status of each
profiling operation. Cycle counts and the interval wait-reason bitmap
retain their Windows units and semantics. [Windows thread profiling](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-enablethreadprofiling) · [Dispatch counters](https://learn.microsoft.com/en-us/windows/win32/api/winnt/ns-winnt-performance_data)

A third thread can query the caller's Windows wait chain up to eight
times. Each query has its own ETW Start and Stop, QPC interval, and two
zero-timeout probes of the retained worker handle. Replay counts a
sighting when the query fell wholly inside the final join, the worker
was alive at both probes, and the successful, noncyclic chain connected
the blocked caller through a thread wait to this worker. The observer
also records queries that overlapped the end of the wait, found a
different state or failed. [Wait-chain traversal](https://learn.microsoft.com/en-us/windows/win32/api/wct/nf-wct-getthreadwaitchain) · [Wait-chain node fields](https://learn.microsoft.com/en-us/windows/win32/api/wct/ns-wct-waitchain_node_info)

With zero switches between the caller's own reads, the thread stayed
scheduled throughout the inner call, assuming the 32-bit counter did
not make a full turn. With one switch and two sightings, the thread
was off CPU for at least the gap between those queries. Replay expands
each query interval by one QPC tick for cross-thread clock ordering.
For multiple switches it finds the smallest total gap consistent with
grouping the sightings into at most that many descheduled intervals.
Repeated positive switch counts on the blocked wait-chain root also
bound a single interval. The two counters have different origins.
Decreasing or incompatible readings withhold the comparison.
[QPC ordering across threads](https://learn.microsoft.com/en-us/windows/win32/sysinfo/acquiring-high-resolution-time-stamps#guidance-for-acquiring-time-stamps)

`caller_residency` and `worker_residency` give complementary ranges for
time on and off CPU during each wait. A positive switch count with no
direct sightings permits the full range from zero to the call's duration.
The worker has no independent wait-chain observer. Scheduled time can
include interrupts. A complete switch and ready-thread timeline requires
a separate scheduler trace. The paired summary gives candidate minus
baseline off-CPU bounds and their medians, including results by arm order.
`timing_status` and `scheduling_summary.measured_pairs` show which
wall-time and scheduling comparisons survived replay.

To inspect the original rows, use `--etl-hard-faults` with
`--handoff-markers`. The page retains the header and original record
ordinal of each keyed Start or Stop. Only the owned provider's version-2
Stop events for the worker timer, caller join, wait-chain query and
observer session carry a scheduling payload. The page includes its byte
count and up to 1,024 bytes in hex. An oversized payload retains its
length with a null hex field. The study retains these rows in its private
report. [Capture and replay](COMMAND_REFERENCE.md#measure-scheduling-during-a-thread-join)

### Independent table rows and phase timing for a thread handoff

With `replay --traceprocessor <adapter.zip> <sha256>`, the handoff
reader holds each original ETL open while KnLiveDbg and Microsoft
TraceProcessor read it. The SDK queries the owned provider and the
activity ID derived from the registered slot. It selects Start and Stop
events across all threads and tasks. It also reads the trace clock,
performance-counter frequency and loss counts. The private v4 report
retains the full projection, the filter, the SDK and adapter hashes and
the processing modules. Symbol lookup is disabled. SDK metadata reporting
lost events or buffers, a partial clock, or an unusable QPC frequency
withholds the timing and the unique row claims. [Adapter query](../tools/TraceProcessorMarkers/TraceProcessorMarkers.cs) · [Microsoft TraceProcessor data sources](https://learn.microsoft.com/en-us/windows/apps/trace-processing/tutorial)

Each `marker_links` entry connects a native `record_ordinal` to a
one-based row in the provider's `IGenericEventDataSource.Events` table.
The readers must agree on provider, activity, PID, TID, descriptor and
raw QPC timestamp. Duplicate candidates and unknown clocks keep their
row numbers and a reason. Unlinked SDK rows stay in the report. The SDK
returns at most 128 rows and the total match count. A truncated query
withholds unique links because an unseen row could duplicate a candidate.

For the outer activity, caller calculation and worker span, the SDK
uses the two boundary rows to compute elapsed QPC ticks. Each recording's
SDK frequency converts those ticks to an exact fraction of a nanosecond.
The report compares candidate minus baseline per pair and summarizes the
differences by arm order. A compared pair needs all three intervals
from the expected recorder PIDs. `native_frequency_matches`,
`native_elapsed_matches` and `native_changes_match` show where the
native results allow a cross-check. These intervals include wall time
between the marked boundaries. The dispatch counts and wait-chain
payloads have their own evidence in the native report.

An unreadable recorder receipt can leave a usable original ETL. The SDK
can still time its marked phases and retain their rows. A missing ETL
leaves the registered arm and pair in the report with their missing
evidence. Use `study_status` for the native result, `traceprocessor_status`
for correspondence and `traceprocessor_pairs` for the independent timing
denominator. [Replay and inspect the rows](COMMAND_REFERENCE.md#retain-independent-table-rows-for-a-thread-handoff)

## Saved Windows context switches

`KnLiveDbg.exe --etl-switches <local.etl> --sha256 <digest> [--after N] [--limit N]`
reads classic Thread provider opcode 36 from a saved ETL. The
`kn.etl_switches.v1` page uses the same pinned input, raw clock, file and
event limits, buffer accounting and exit codes as the CPU profile reader.
`switch_ordinal` counts decoded switches. `record_ordinal` locates the
original event among all callbacks. Use `next_after` with the same digest to
page in original order. A trace can contain context switches even when CPU
sampling was disabled. [Windows CSwitch class](https://learn.microsoft.com/en-us/windows/win32/etw/cswitch)

The decoder accepts the 24-byte version-2, version-3 and version-4 layouts.
Each row contains the outgoing and incoming thread IDs and priorities,
previous C-state, spare byte, outgoing wait reason, state and ideal processor,
incoming wait-time field and reserved value. Byte 13 is the signed
`old_wait_mode` in version 2 and the raw `thread_flags` byte in versions 3
and 4. The other field is null. The event header supplies CPU, timestamp,
logger ID, descriptor, stack-extension count and separate header PID/TID.

The 28-byte CSwitch v5 layout requires a 64-bit event header. Its rows expose
both thread IDs and priorities, the outgoing wait reason, state and ideal
processor, and the incoming wait-time field. They also retain all 28 bytes in
`raw_payload_hex`. The remaining named payload fields are null. Pages list v5
in `versions` or `switch_versions` when the file contains a decoded v5 record.
Other payload lengths and a 32-bit v5 header count as unsupported.
The live comparison uses Microsoft's typed CSwitch accessors to check the
named fields against the original callback coordinates. [TraceEvent CSwitch parser](https://github.com/microsoft/perfview/blob/v3.2.6/src/TraceEvent/Parsers/KernelTraceEventParser.cs#L4188-L4209) · [Windows validation](VALIDATION.md#named-mutex-waits-in-a-live-kernel-trace)

`decoded_switches` and `unsupported_switch_records` count the supported
and unsupported records for this provider and opcode. A valid trace with
zero decoded switches returns an empty page. The raw `new_wait_time` has
no assigned time unit in this report. A thread's wait duration, creation
identity and process generation require more evidence. Keep the ETL and
its switch reports private.

### Reconstruct scheduler intervals

Add `--intervals` to `--etl-switches` for a `kn.etl_switches.v2` page. To
follow a numeric thread ID, use `--thread-id N`. This selects switches where
either the outgoing or incoming TID equals `N` and enables intervals.
`match_ordinal` and `next_after` count matching switches. `switch_ordinal`
and `record_ordinal` retain their positions in the original trace. Keep the
thread filter and input digest when continuing a page.

| Field | Source of the elapsed ticks |
| --- | --- |
| `on_cpu` | The outgoing TID must match the immediately preceding switch-in on this CPU. For a nonzero TID its most recent thread transition must be that same switch-in. TID zero measures idle residency separately on each CPU. |
| `off_cpu` | The incoming nonidle TID must have a preceding switch-out with no intervening switch or decoded lifetime boundary for that TID. Its two endpoints can lie on different CPUs. |
| `off_cpu.readiness` | A classic Thread/ReadyThread v2 record (opcode 50) for the **payload** TID must lie strictly between those endpoints. Exactly one dispatchable record must end the sequence. `switch_out_to_ready_ticks` and `ready_to_switch_in_ticks` measure the two parts. |

`previous_switch`, `previous_thread_event` and `other_thread_event` identify
the original records, including conflicting transitions and thread start,
end or rundown boundaries. `first_ready` and, for sequences of two or more,
`last_ready` preserve the raw ready flags, adjustment fields and reserved
byte. Flag 1 marks a DPC ready. Flag bits 2 and 4 describe swapped-out state
that requires a further ready event. Unknown bits, multiple dispatchable
records, a deferred final record or ambiguous timestamps leave both parts
null. `waiting_ready_switch_in` additionally requires outgoing state 5
(Waiting). Other outgoing states use `ready_switch_in`. The interval identifies
when a recorded TID became ready. The wait object and cause remain unknown.
[Windows ReadyThread definition](https://learn.microsoft.com/en-us/windows/win32/etw/readythread)
[Windows CPU analysis](https://learn.microsoft.com/en-us/windows-hardware/test/wpt/cpu-analysis)

The reader makes two passes over the same leased file and checks file
identity and SHA-256 after each. It tracks all reported processors and the
TIDs appearing on the selected page. Late conflicts can therefore invalidate
an earlier pair. Sequential buffer accounting, reported loss, unsupported
records, CPU numbering, logger identity, thread transitions and clock
ordering qualify the result. Legacy processor numbers with more than 64
reported processors have ambiguous scope. An unsupported readiness record
suppresses subdivision. Unsupported thread boundaries suppress nonidle
durations. A missing ready record leaves a qualified off-CPU interval whole.
The relation on each field gives the reason for a null duration.

Elapsed values and raw timestamps are exact decimal strings. Use
`interval_source.ticks_per_second` for a QPC or system-time clock. Processor
cycle clocks and unknown clock types have no qualified rate here. On-CPU
time measures scheduler residency, which may include interrupt or DPC
activity. Instruction attribution and authenticated thread generations
require separate evidence. The incoming `new_wait_time` payload keeps
its original, unspecified unit. Store both full pages and extracted intervals
with the private trace.

With `--thread-id T --wait-process P`, the `kn.etl_switches.v7` page also
retains up to 128 process and thread boundary records for the selection.
The process-start command digest covers the UTF-16LE bytes before the
terminating NUL. `key_record` identifies an equal nonzero native process
key by its original ordinal. The count of omitted boundaries and counts of
unsupported records accompany every page. Two such streams can establish
simultaneous Waiting intervals and, with matching launch witnesses, relate
them to recorded mutex calls. [Two-thread command and evidence](COMMAND_REFERENCE.md#measure-simultaneous-scheduler-waits)

### Thread scheduling inside an activity

`--etl-switches --schedule-activity` joins two selected ETW activity
markers to context switches in the same pinned ETL. The first traversal
finds the original markers and recorded thread lifetime. The second
checks both endpoints, looks for other boundaries of the same activity,
and follows switch-in, switch-out and ReadyThread records. The markers
must share a provider, activity ID, PID, TID, channel, task and logger.
The entire window and the switches that bound each interval must lie
within one recorded lifetime. The reader uses the QPC frequency in the
trace header. [Activity marker selection](#hard-faults-inside-an-activity-window)

The `kn.etl_switches.v4` page includes both marker headers, lifetime
witnesses, totals, and clipped switch intervals. `on_cpu_ticks` and
`off_cpu_ticks` are available only when the switch intervals cover
the whole window once with no gaps or overlaps. Each on-CPU interval
requires the same CPU at both ends. A thread may resume on a different
CPU after an off-CPU interval. The totals include every qualifying
interval even when the witnesses span multiple pages.

| Off-CPU field | Interpretation |
| --- | --- |
| `before_ready_ticks` | Time before the dispatchable ReadyThread event in intervals with a qualified readiness sequence. |
| `waiting_before_ready_ticks` | Portion of the preceding total where the outgoing thread had state 5 (Waiting). |
| `after_ready_ticks` | Time from dispatchable readiness to the next switch-in, clipped to the activity. |
| `unclassified_off_cpu_ticks` | Off-CPU time with missing or ambiguous readiness evidence. |

Before-ready, after-ready and unclassified ticks sum to the measured
off-CPU total. The waiting-state subset is already included in before-ready
time. With an unsupported ReadyThread record or an unassigned ready TID,
the reader assigns the off-CPU total to the unclassified field. Loss, incompatible clocks,
ambiguous lifetimes and conflicting scheduler histories withhold timing
totals. The markers describe one emitting thread. Identifying a wait
object or a dependency on another thread requires separate evidence.
[CSwitch fields](https://learn.microsoft.com/en-us/windows/win32/etw/cswitch) · [ReadyThread fields](https://learn.microsoft.com/en-us/windows/win32/etw/readythread) · [Query example](COMMAND_REFERENCE.md#measure-scheduling-inside-an-activity)

### CPU context at a ReadyThread event

The `--ready-origin` selector follows one classic Thread/ReadyThread v2
event in a SHA-256-pinned ETL. Its payload identifies the thread that
became ready. The `kn.etl_switches.v5` page preserves that event and the
original header PID and TID, including unreported values. Replay locates
the switches immediately before and after the event on its CPU, the
target's most recent transition, and its next switch-in on any CPU.
Each endpoint retains its original record ordinal, logger, CPU and raw
timestamp. The source and target include their own thread-lifetime
witnesses. [Microsoft ReadyThread event fields](https://learn.microsoft.com/en-us/windows/win32/etw/readythread)

A `readying_thread_context` relationship requires a single scheduler
context between the source switches and a target that switched out in
state 5 (Waiting). Both intervals must fit inside their recorded thread
lifetimes on the same logger and a comparable QPC clock. The selected
event must be the final, uniquely dispatchable ready event between
switch-out and switch-in. With both header IDs unreported, the switch
and lifetime records can still identify the CPU context. A conflicting
or partly populated header withholds attribution. Capture loss, an
unresolved transition, an unknown ready flag or a nonzero reserved field
also withholds the relationship.

The two target durations cover the elapsed ticks before and after this
ready event. They cover the whole off-CPU interval, including time
outside any selected application marker. DPCs and idle contexts have no
attributed source thread. The direct-switch bit records an attempt.
The page leaves wait-object identity, the reason for the wait and its
contribution to application latency unresolved. [Microsoft CPU analysis](https://learn.microsoft.com/en-us/windows-hardware/test/wpt/cpu-analysis) · [Direct-switch event flag](https://learn.microsoft.com/en-us/dotnet/api/microsoft.windows.eventtracing.cpu.readythreadevent.isdirectswitchattempt?view=trace-processor-dotnet-1.0) · [Reader command](COMMAND_REFERENCE.md#find-the-cpu-context-of-a-readythread-event)

### Recorded stack at a ReadyThread event

`--ready-stack <record>` reads one original ReadyThread ordinal and returns
its CPU context, target dispatch and stack evidence. The classic v2 StackWalk
event carries the triggering event's QPC, a PID and TID, and up to 192
pointer-sized instruction addresses. The reader looks for that QPC in the
payload. The selected event must be the only non-StackWalk record at that
time on its logger. A match requires one inline stack, compatible CPU and
header IDs, and a loss-qualified QPC trace. A conflicting thread identity
in a measured CPU interval also withholds attribution.
The payload PID and TID describe the stack context. The target TID comes
from the selected ReadyThread payload. [Windows StackWalk event layout](https://learn.microsoft.com/en-us/windows/win32/etw/stackwalk-event)

Each candidate retains its record number, logger, CPU, payload length and
the original trigger QPC. Decoded payloads include a SHA-256 and the byte
offset of every frame. If two inline records share the trigger QPC, both
remain visible. The page retains at most four records and reports the total.
It leaves split stacks, stack-key references and extended stack data unresolved.

The basic directory-rename capture can record these stacks in the same
session as the native wait. Its closing file marker binds the requested
trace flags, the file provider result and the stack configuration result.
Replay compares the logger, target TID, original ordinals and QPC of all three scheduler
transitions before it attaches stack evidence to the wait. A qualified
manifest completion contributes its own record, payload digest and signed
tick distance from ReadyThread. The report shows whether the PID and TID
recorded in the stack match the rename caller.
[Capture options](COMMAND_REFERENCE.md#capture-a-kernel-trace-of-an-ntfs-rename)
· [Windows stack collection](https://learn.microsoft.com/en-us/windows/win32/api/evntrace/nf-evntrace-tracesetinformation)

For each qualified frame, the reader checks image ranges on both sides of the
trigger. A process-local range requires a matching thread lifetime. A high
64-bit kernel address can use a PID-zero image range recorded on the same
logger. Overlapping ranges withhold the mapping. The image basename and RVA
come from those loader records. A PDB GUID and age require matching ImageID
and RSDS records at both boundaries. The product needs neither symbols nor
network access. A DPC stack can identify the sampled completion path while the
kernel wait object and causing IRP remain unknown. [Command example](COMMAND_REFERENCE.md#read-the-stack-at-a-readythread-event) · [Recorded DPC stacks](VALIDATION.md#storage-completion-stacks-at-six-readythread-events)

For a captured basic directory wait, an image-ID merge can supply build
records for the kernel and NTFS. Replay finds both original file markers,
both request histories and the same scheduler interval in the supplied
ETL. It compares the original stack payload digest and every mapped frame
before using the merged build records. The recorded GUID, PDB age and
image size must agree with the pinned reference PE. Names come from an
export at the start of an x64 runtime-function entry or a matching local
public PDB symbol at that start. For a return frame, the PC and preceding
byte must belong to the same range. A name on the readying stack
identifies sampled code. The signaled object needs its own witness.
[Directory wait symbol replay](COMMAND_REFERENCE.md#identify-functions-on-the-recorded-directory-wait-stack) · [Windows x64 function tables](https://learn.microsoft.com/en-us/cpp/build/exception-handling-x64)

The original report retains its loader and stack records. The supplementary
report gives both recordings' loader ordinals and the merge's image and
CodeView record ordinals. Those build IDs describe the image available at
merge time. Merge on the capture host before its image files change.
The two file digests and matching events let a later reader repeat the
comparison. Verifying the identity of the host that produced the merge
requires separate provenance.

### Waits across one activity

The activity-wait report follows all switch intervals between two original
marker records of one thread in a pinned ETL. For each off-CPU interval,
it locates the last ReadyThread witness and checks the source CPU, target
dispatch and thread lifetimes against the same recording. The reader
batches up to 128 ready records per query. The report retains the native
pages, selectors, reader output digests and the classification of each
off-CPU interval. Adjacent intervals must share the original switch at
their boundary, including across pages.

| Off-CPU field | Time counted inside the activity window |
| --- | --- |
| `thread_wait_ticks` | Time before a qualified ready event for a waiting thread, when an observed source thread and its lifetime can be identified. |
| `dpc_wait_ticks` | Time before a qualified ready event that occurred during a DPC. DPC execution duration is a separate measurement. |
| `unattributed_wait_ticks` | Waiting time before a qualified ready event with an unresolved source thread. |
| `other_before_ready_ticks` | Time before a qualified ready event when the outgoing thread reported a state other than Waiting. |
| `ready_to_dispatch_ticks` | Time from the qualified ready event until the target ran again. |
| `unclassified_off_cpu_ticks` | Off-CPU time with missing or ambiguous dispatch evidence. |

The six fields sum to the full off-CPU total. Adding on-CPU time gives
the marker duration. `source_running_overlap_ticks` is a subset of
`thread_wait_ticks`. It intersects the last source CPU interval ending
after the ready event with the target's pre-ready wait and the marker
window. It measures scheduled residency, which can include interrupts.
CPU instructions, the wait object and the part of the delay caused by
a particular thread require further evidence. The per-source breakdown
uses the two original lifetime boundaries as well as logger, PID and TID.

With the optional locked CPU adapter, each selected ready event has a
TraceProcessor comparison keyed by target TID, readying CPU and raw QPC
timestamp. The report preserves the original one-based ReadyThread,
ThreadActivity and CpuTimeSlices row numbers. A positive source match
requires agreement on the target dispatch and the source switch endpoints
and identity. A DPC or missing source lifetime can still have a matched
target dispatch. Missing or nonunique SDK rows leave the requested scope
unconfirmed. Report replay checks exact bytes using the same source,
reader, options and adapter archive. [Microsoft CPU analysis](https://learn.microsoft.com/en-us/windows-hardware/test/wpt/cpu-analysis) · [Command and replay](COMMAND_REFERENCE.md#account-for-waits-across-one-activity)

### Interrupt handling during a marked thread's CPU residency

With `--interrupt-overlap`, the activity wait report measures how much of
the marked thread's scheduled time coincided with recorded DPC or ISR
execution on the same processor. It uses the original ETL, the native
switch records and the optional Microsoft CPU adapter. Each native
switch-in and switch-out must match one `CpuTimeSlices` row on processor,
PID, TID and both full QPC timestamps, including switches outside the
marker window. The report retains the native record numbers and SDK row.

The interrupt table supplies exclusive execution fragments. A DPC that
an ISR preempts can have a fragment on either side of that ISR. For
every positive intersection the report records the one-based interrupt
activity row, fragment number, CPU slice row and clipped endpoints.
The calculation uses half-open intervals in trace-relative nanoseconds.
The SDK exposes fragment times at this precision and can omit their raw
QPC values. Its clock context converts the native window bounds. The
comparison checks the QPC frequency, reference point, normalized switch
times and trace loss before adding durations. [Microsoft CPU analysis](https://learn.microsoft.com/en-us/windows-hardware/test/wpt/cpu-analysis) · [TraceProcessor interrupt table](https://learn.microsoft.com/en-us/dotnet/api/microsoft.windows.eventtracing.cputracesourceextensions.useinterrupthandlingdata)

| Summary field | Time inside the marker window |
| --- | --- |
| `residency_ns` | Time the scheduler assigned the target thread to a CPU. |
| `observed_dpc_ns`, `observed_isr_ns` | Exclusive fragments of each kind overlapping that same CPU residency. |
| `residency_outside_observed_fragments_ns` | Scheduled time left after subtracting those two observations. |

The query retains up to 2,048 matching CPU slices and 2,048 interrupt
fragments on those processors within the marker window. Reaching a
larger count, missing either interrupt family throughout the source,
unplaced rows, overlapping exclusive fragments or inconsistent switch
evidence withholds the overlap summary. A measured zero means the
recorded fragments had no intersection with the target's residency.
Coverage depends on the capture and the SDK table. In the public
TaskbarLatency trace this table included ordinary and timer DPCs and
excluded threaded DPCs. Identifying a handler, measuring the target's
instructions or attributing application delay requires other evidence.
[Commands and replay](COMMAND_REFERENCE.md#measure-interrupt-handling-during-a-thread-activity) · [Measured coverage](VALIDATION.md#interrupt-overlap-during-thread-residency-on-2026-11-23)

### Disk requests during a thread activity

With `--disk-requests`, the v3 activity wait report measures how long
disk reads, writes and flushes issued by the marked thread were pending
in each scheduler state. A request can start before the first marker or
complete after the last. Its full endpoints identify it. Only the time
between the markers contributes to the totals.

The Microsoft disk adapter reads `IDiskActivityDataSource.Activity` and
the original classic DiskIo events from the pinned ETL. It follows each
selected packet value through reuse by other issuers. The private report
identifies the value by the first disk-event ordinal where it appeared.
A pair needs one initiation and one completion for the same operation,
issuing TID, logger and pointer width, both inside the recorded lifetime
of the marked thread. The SDK activity must match the PID, TID, packet,
operation and both trace-relative times. The native disk pages supply the
original record numbers, completion counter and transfer fields. A full scan
checks every native event naming the TID against the SDK history.
[TraceProcessor disk activity fields](https://learn.microsoft.com/en-us/dotnet/api/microsoft.windows.eventtracing.disk.idiskactivity) · [DiskIo completion fields](https://learn.microsoft.com/en-us/windows/win32/etw/diskio-typegroup1)

| Summary field | Recorded time in QPC ticks |
| --- | --- |
| `request_union_ticks` | Time during which at least one selected request was pending. Concurrent requests contribute once. |
| `on_cpu_ticks` | Pending while the scheduler assigned the issuing thread to a CPU. |
| `waiting_before_ready_ticks` | Pending between a switch-out in the Waiting state and its qualified ReadyThread event. |
| `ready_to_dispatch_ticks` | Pending between the qualified ReadyThread and switch-in. |
| `other_off_cpu_ticks` | Pending during the remaining off-CPU time, including intervals without a qualified ReadyThread. |

Each intersection names the contributing SDK rows and original scheduler
records. For a completion inside a qualified wait, `following_ready_in_wait`
gives the gap to the subsequent ReadyThread when both are inside the marker
window. A null value means that sequence was unobserved. The completion
event's response counter and the elapsed time between the two original
events are available separately. The trace establishes temporal overlap.
Identifying the wait object, physical device service time or the cause of
application delay requires other evidence.

Missing endpoints, ambiguous reuse, unmatched SDK activities, missing
issuer IDs, a non-QPC clock or recorded loss prevent a numerical result.
The query admits at most 8,192 original disk events, 2,048 selected packet
values, 2,048 selected history records, 2,048 selected activity rows and
8,192 request-to-state intersections. A measured zero requires observed
disk events in the source and a qualified scheduler window.
[Commands and replay](COMMAND_REFERENCE.md#measure-disk-requests-during-a-thread-activity) · [Measured coverage](VALIDATION.md#disk-requests-during-marked-thread-waits-on-2026-11-23)

### File operations enclosing disk requests

Add `--file-operations` to an activity wait query with the disk adapter to
see which file operations enclose the selected disk requests. For each
qualified request, the adapter searches the SDK Read, Write or Flush table
for the same operation and issuing PID/TID. The full disk interval must
fall inside the file operation, even when one endpoint lies outside the
activity markers. The report retains every qualifying pair. A file write
can enclose several disk writes, and several file writes can enclose one
disk write. [TraceProcessor File I/O tables](https://learn.microsoft.com/en-us/dotnet/api/microsoft.windows.eventtracing.disktracesourceextensions.usefileiodata)

A second pass follows the selected file packet values across the recording
and identifies their original FileIo starts and OperationEnd records. Each
generation needs a unique start and end in the same logger and pointer
width. A still-open prior generation, a conflicting record inside the
interval, an unplaced row or an unsupported endpoint withholds the
comparison. The Windows TDH reader checks the four original record
numbers and QPC values against both SDK rows and the marked thread's
recorded lifetime. The supported endpoints are classic FileIo v3
Read/Write/Flush and OperationEnd and the corresponding DiskIo v3 events.
[FileIo transfer fields](https://learn.microsoft.com/en-us/windows/win32/etw/fileio-readwrite) · [OperationEnd fields](https://learn.microsoft.com/en-us/windows/win32/etw/fileio-opend)

Each pair reports the QPC ticks before, during and after the disk request.
For file reads and writes it retains the starting file offset, requested and
completed bytes, the original `IoFlags` and the SDK's defined flag bits.
A flush has no transfer-size
or transfer-flag fields. Each completion retains its unsigned NTSTATUS.
Packet and file-object comparisons across layers give `equal`, `different`
or `unreported`. The report uses local record numbers for within-page
identity. Establishing shared ownership, the backing file or the cause of
a wait requires other evidence.

The query accepts at most 128 selected disk rows, 128 file rows and 128
pairs. Each native pass checks up to 128 distinct source records.
`disk_rows_without_file_context` lists qualified disk requests with no
enclosing SDK row. `no_disk_requests` means that the earlier disk query
measured zero in the selected window. The file query leaves the original
disk and scheduler results available when its own evidence is incomplete.
[Command and replay](COMMAND_REFERENCE.md#compare-enclosing-file-operations) · [Measured coverage](VALIDATION.md#file-operations-enclosing-disk-requests-on-2026-11-23)

### File and disk completions around a wait

The [v7 activity query](COMMAND_REFERENCE.md#place-file-and-disk-completions-around-a-wait)
checks each enclosing file operation against the [native packet histories](#file-and-disk-request-lifetimes).
It compares source digest, coverage on all three passes, issuer lifetime,
four endpoints, transfer fields and the adjacent uses of the disk packet
value. When the name comparison succeeds it also checks the FileKey
comparison. An unobserved Create or Close stays visible in the native
page. It does not erase an observed I/O completion.

For each overlap between a disk request and Waiting before Ready, the
reader tests this order in both original record numbers and QPC ticks.

1. The file operation and then the disk request start before switch-out.
2. The disk request completes after switch-out and before ReadyThread.
3. The thread returns to a CPU before the file operation ends.

`request_wait_records` identifies all seven events. A strict match gives
`observed` and six durations in `segment_ticks`. A different strict order
gives `other_order`. Ties, conflicting clocks or missing lifetime evidence
leave the order `unresolved`. A full match cannot prove IRP identity,
the waited object, the cause of a wake or time attributable to a device.

`waiting_fragments` points into the disk overlaps and the list of
comparisons using zero-based indices. `interval_ordinal` is one-based
across all schedule pages. A comparison can cover several fragments.
Count each fragment once in `request_wait_ticks`. A single matching pair
places the fragment in `observed`. Otherwise an unresolved or missing
pair takes precedence over `other_order`. The three totals add up to
`disk_requests.summary.waiting_before_ready_ticks` within the activity.
The six durations describe whole intervals, which can extend beyond the
markers or overlap other comparisons. Do not sum them across pairs.

The query allows 128 file and disk pairs, 16 MiB of native lifetime
output and 8,192 pair references across waiting fragments. A limit or
contradiction leaves the new summary unavailable. A missing native
answer keeps that pair unresolved and permits the remaining pairs to
be checked. A matching report digest preserves that partial result.
[Measurements and controls](VALIDATION.md#file-and-disk-completions-around-a-wait)

### Disk completions in the ReadyThread DPC

The [v8 activity query](COMMAND_REFERENCE.md#compare-disk-completions-in-the-readythread-dpc)
asks which recorded disk completions shared the DPC that ran when the
thread became ready. It starts with waiting dispatches whose ReadyThread
falls strictly between the activity markers in both QPC and ETL order.
`selection` separates ordinary ReadyThread events, DPC events, events
outside the window and uncertain marker order.

The reader compares original PerfInfo records with TraceProcessor
activities on the same logger and processor index. It reconstructs
exclusive DPC and ISR intervals from their nesting. A disk completion
before an intervening ISR and a ReadyThread after it can belong to the
same DPC. An event inside the ISR belongs to neither DPC fragment.
Threaded DPC records (opcode 66) have a separate count and are outside
this comparison.

For each selected ReadyThread, inspect the episode in `wake_completions`.

- `ready_dpc` identifies a one-based interrupt record in the filtered
  PerfInfo table, an SDK activity row and an exclusive fragment. The
  interrupt record number differs from the original ETL record number.
- `dpc_completions` covers every issuer. Each entry points to a zero-based
  disk page and event index, including completions before switch-out
  and after ReadyThread. `reported_tid_matches` compares numeric IDs only.
- `waiting_completions` lists original ETL ordinals strictly between
  switch-out and ReadyThread. A tie, conflicting order or ambiguous DPC
  boundary leaves the count unresolved and the list null. An empty list
  means no such completion was observed. Counts describe one dispatch
  at a time. Multiple dispatches can share a DPC.
- `ordered_file_pairs` identifies v7 comparisons with observed order by
  zero-based index. Each link reports `same_dpc`, `outside_dpc` or
  `unresolved`. The reader retains all alternatives.
- `stack_query` indexes the native ReadyThread stack replay. The selected
  event, source CPU context, target dispatch and trace coverage must agree.
  A missing stack and a missing interrupt table have independent gap
  fields. Neither a matching stack nor a unique completion establishes
  the wait object, signaling IRP or cause of a wake.

Limits are 128 DPC wake events, 16 MiB of stack output, eight interrupt
pages of 2,048 rows and 8,192 disk links. A missing interrupt page
leaves DPC membership unresolved. Exceeding the wake, stack or link
budget withholds the summary. [Measurements and controls](VALIDATION.md#disk-completions-in-the-readythread-dpc)

### Recorded file names during a thread activity

`--file-names` starts with the file operations that enclose the marked
thread's disk requests. For each pair, the reader compares the file
operation's `FileKey` with the disk completion's `FileObject`. The
existing `file_object_value` comparison uses the file operation's
`FileObject`, which identifies an opened instance. Windows documents
`FileKey` as the field to look up in file name events.
[File reads and writes](https://learn.microsoft.com/en-us/windows/win32/etw/fileio-readwrite) · [File flushes](https://learn.microsoft.com/en-us/windows/win32/etw/fileio-simpleop) · [Disk completions](https://learn.microsoft.com/en-us/windows/win32/etw/diskio-typegroup1)

The native helper holds the pinned ETL through two passes. It reads the
selected operands, then searches the recording for classic FileIo v2
Name, FileCreate, FileDelete and FileRundown records. A match uses the
same logger, pointer width and nonzero value. A zero or absent operand
gives `unreported`. Each sighting cites its original event ordinal, QPC
and opcode. The private native page includes the recorded UTF-16LE bytes
up to the terminator. Page-local labels refer to the first selected
record with the value. [File name event fields](https://learn.microsoft.com/en-us/windows/win32/etw/fileio-name)

The context lists `before`, `inside` or `after` only when both ordinal
and QPC strictly agree about position relative to the **file** operation.
A tie or conflicting order gives `boundary_or_unordered`. Each sighting
identifies which operand matched. An empty list means the completed scan
found no matching name event. A later rundown records the spelling at
rundown time. Inferring a path at the earlier read requires evidence of
the key's lifetime and intervening name changes. `path_at_io` remains null.

Each native query retains up to 128 matching name records, 8,192 spelling
bytes per record and 65,536 bytes overall, excluding terminators.
Missing properties, incomplete scans and exceeded bounds leave the
comparison unavailable. The report preserves the native reply and the
preceding scheduler, disk and file evidence.
[Command and replay](COMMAND_REFERENCE.md#look-up-recorded-file-names) · [Measured coverage](VALIDATION.md#recorded-file-names-on-2026-12-02)

### File and disk request lifetimes

The [native comparison](COMMAND_REFERENCE.md#compare-file-and-disk-request-lifetimes)
reuses the three passes of the file lifetime reader. It accepts classic
v3 read, write and flush records. Every comparison is local to one pinned
ETL, logger and pointer width. Select a disk initiation by its original
record number even when several packet values repeat in the trace.

1. Select both starts. Preserve the payload digest, timestamp and record
   number. Check the DiskIo initiation packet and issuing TID with TDH.
   If the file start cannot be selected, the reader stops after this
   pass. A valid disk start then has `disk_packet_status` set to
   `history_not_scanned`.
2. Follow that packet value through the disk stream. Require a matching
   operation and issuer at completion. Save the nearest prior completion
   and next initiation when observed. Competing starts, an extra completion,
   clock reversals into the interval or unplaceable disk records prevent a
   confirmed pair. Index thread boundaries in the file logger.
3. Check the FileIo packet through OpEnd, recheck the disk completion
   and verify both thread boundaries against the original events. The
   thread bracket must cover the whole file interval in ordinal and QPC
   order. Either missing boundary keeps the relation open.

The `kn.etl_file_disk_lifetime.v1` report identifies the file, disk and
thread providers. Its `file_disk_lifetime.relation_status` is
`temporal_candidate` only when both orders are strict from file start
through disk init, disk completion
and file end. The edge shows the four record numbers and the three elapsed
times in QPC ticks. The independent file object lifetime can still lack a
Create or Close. A failed operation can have an observed completion.

The reader reports equality of the two packet values, the two file object
values, and the file start's FileKey against the disk completion's file
object. A missing or zero operand gives `unreported`. Addresses stay out
of the report. Equality alone cannot establish a shared IRP generation.
The selection is pairwise and makes no claim of uniqueness, storage
dependency, a wait cause or the identity of a signaling actor.

### Opened file objects in a saved trace

The `--etl-file-lifetime` reader uses `--record` to select one classic FileIo v3 read, write
or flush by its original record number. It holds the SHA-256-pinned ETL for
the query. A second pass finds Create (64), Cleanup (65) and Close (66)
records with the selected start's `FileObject`, logger and pointer width.
Cleanup marks the last handle closing. Close marks the file object being
freed. The boundary list includes earlier and later uses of the same
recorded value. [Create](https://learn.microsoft.com/en-us/windows/win32/etw/fileio-create) · [Cleanup and Close](https://learn.microsoft.com/en-us/windows/win32/etw/fileio-simpleop)

Between the preceding and following Close, a single Create must precede the
selected I/O. The third pass follows the two operations' `IrpPtr` values to
their OpEnd records. A prior outstanding packet, overlapping starts, duplicate
ends or ambiguous ordering can prevent attribution. An unknown FileIo event
inside an outstanding operation can also prevent pairing. The reader checks
each start against its original ordinal, timestamp and payload digest. The
end contributes its recorded NTSTATUS and, for transfers, the reported byte
count. [Read and write fields](https://learn.microsoft.com/en-us/windows/win32/etw/fileio-readwrite) · [Operation end fields](https://learn.microsoft.com/en-us/windows/win32/etw/fileio-opend)

`bracketed` requires strict ordinal and QPC order from Create through its
successful completion, the I/O start and completion, and Close. The I/O
completion retains its own outcome, including failure. A Cleanup can fall
before, during or after the I/O, or be absent. When no bracket qualifies,
the private page still reports each independently observed endpoint and its
packet status. `open_path_utf16le` preserves the bytes in Create's OpenPath
up to its terminator. A rename, link or reparse can affect the spelling seen
by another operation. `path_at_io` and `wait_cause` remain null.

The query reads a maximum of 512 MiB and two million records per pass.
Qualification requires matching sequential buffer accounting, a QPC clock
and zero recorded losses. The result describes the events preserved by the
recording. Operations during a gap in provider enablement can be invisible.
The reader retains up to 128 matching object boundaries
and counts excess matches. A missing or unplaceable boundary, competing
creates or an exceeded boundary limit leaves the lifetime unresolved.
The open spelling has a separate 8,192-byte limit. A missing, malformed or
oversized spelling leaves the other object and I/O evidence available.
[Command and replay](COMMAND_REFERENCE.md#check-the-lifetime-of-an-opened-file-object) · [Validation](VALIDATION.md#opened-file-object-lifetimes-on-2026-12-02)

### Directory requests in a saved trace

`--directory-driver-records <begin-create-record> <end-create-record>`
reads driver I/O between the collector's two file markers in one SHA-256
pinned ETL. It selects major function 12 with minor function 2 (basic) or
3 (extended). Within each recorded IRP it pairs a dispatch (34) with its
return (35) by match ID. A later complete request (52) and return (53)
have their own match ID, which can also identify a completion routine (37).
The page identifies packets by first record ordinal. [Microsoft driver I/O events](https://learn.microsoft.com/en-us/windows/win32/etw/drivermajorfunctioncall)

The rename replay verifies both marker payloads and the original admissions
of the two directories. It checks each pair of dispatch and return records
against its native call interval, allows for the measured clock bounds when
checking for competing notifications, and reads each dispatch's CPU again
from the pinned source. A unique inline stack can identify the issuer even
when the driver event header omits its thread ID. An interval between two
switches identifies the scheduled thread on that CPU. Replay distinguishes
a packet with direct issuer evidence from one supported only by that interval.
[Controlled driver dispatch validation](VALIDATION.md#driver-dispatch-for-controlled-directory-notifications)

`--directory-driver-terminals <begin-create-record> <end-create-record>`
reads the same driver groups and counts classic FileIo v3 opcode 76 and
manifest Kernel-File v0 event 24 between the two marker opens. For a
matching packet it retains the original event ordinal, QPC, payload digest,
NTSTATUS and information that fits the submitted 4 KiB buffer. Replay
checks both logger and pointer width. An address seen again after a driver
completion can belong to another operation. Qualifying an end requires
its place inside the paired driver completion or a separately established
manifest request history. The two providers can record thousands of ends
in this interval even when neither records the watched IRP.
[Terminal results for controlled directory notifications](VALIDATION.md#terminal-results-for-controlled-directory-notifications)

`--directory-threads <issuer-tid> <actor-tid>` searches one pinned ETL for
the issuer's directory notifications and both threads' file opens. Each
row includes the original record ordinal, issuing TID, QPC and payload
digest. For an open, it also hashes the UTF-16 path bytes. The reader checks
the file path field against the payload before hashing it. A partial result
reports unplaced records or matches beyond the 512-row limit. The same-run
comparison uses these rows to find the two file opens around the live wait.
[NTFS capture and replay](COMMAND_REFERENCE.md#capture-a-kernel-trace-of-an-ntfs-rename)

The same index lists version 1 events from `Microsoft-Windows-Kernel-File`
for the actor's rename (19) and rename path (27), and the issuer's directory
notification (25). It counts notifications from both providers across the
trace. The index's `source_status` covers the trace and the classic
selection. Manifest coverage also requires zero `manifest_unplaced` and a
row for every `manifest_matches` entry, up to the 512-row limit. A path
match requires the recorded UTF-16 bytes to agree with a name
derived from the held directory and the observed file, inside the rename
call on the issuing thread. The capture records Windows' provider-enable
result separately from the session-start result.

`--typed-directory-record` checks additional classic FileIo layouts while
following a directory packet. Windows TDH must agree with the raw fields
of a file name, mapped view or path operation. The reader compares the IRP
in a path operation with the selected request. It records the first
unresolved opcode and version seen while waiting for the end. Such an
event prevents a confirmed completion. The original directory reader and
its saved page format remain available. [Controlled rename validation](VALIDATION.md#basic-and-extended-directory-notification-apis)

Add `--manifest-start <record>` to select a DirNotify (event 25) from
`Microsoft-Windows-Kernel-File` in the same ETL. Windows TDH must confirm
that both providers recorded the same IRP, file object, issuing thread,
length and information class on the same logger. The reader then follows
the manifest IRP through OperationEnd (event 24). A competing use, an
unreadable intervening record or a pending terminal status leaves this
history unconfirmed. The page retains both sources' original record
numbers, clocks, payload digests and terminal results.

`--directory-record` selects a classic FileIo v3 directory enumeration (72)
or change notification (77). Windows TDH reads the issuing TID, requested
length, information class, file index and final FileName field. The private
page preserves the original UTF-16LE query pattern, including an empty
pattern. It accepts up to 8,192 bytes of spelling. The changed name or
directory entries returned to the application require separate output
records. [Windows directory event fields](https://learn.microsoft.com/en-us/windows/win32/etw/fileio-direnum)

The reader checks outstanding and reused IRP values against file events in
the same logger and pointer width. A unique terminal OpEnd yields the
original NTSTATUS, the operation-specific ExtraInfo value and elapsed QPC
ticks since submission. A conflict leaves the candidate OpEnd available for
inspection and withholds the completion claim. The object lifetime requires
its own Create and Close evidence. [Windows operation-end fields](https://learn.microsoft.com/en-us/windows/win32/etw/fileio-opend)

For a confirmed packet, the reader traverses the same ETL again and
rechecks the start and end headers and payload hashes. It compares the
issuing TID's last switch-out and next switch-in across all CPUs with
the ReadyThread sequence between them. Ordered records can establish a
tick interval for that numeric TID. Attributing the interval to the
request's thread generation also requires an opening before the request
and a closing after the selected interval, with consistent PID, TID and
logger. Duplicate dispatchable ReadyThread events, an intervening thread
boundary or a clock conflict can prevent the corresponding measurement.

The completion context compares the OpEnd header PID, TID and processor
with the recorded thread lifetime and both switches on that CPU. When
ReadyThread falls inside the same CPU interval, the reader can report
`same_scheduled_thread_context`. The ReadyThread header can omit both
IDs. A conflicting header, a DPC-ready flag or a different CPU withholds
this association. Identifying the code or dispatcher object that caused
the wake requires further evidence. [Command example](COMMAND_REFERENCE.md#follow-a-directory-request-to-completion) · [Recorded cases](VALIDATION.md#directory-requests-and-scheduler-records-on-2026-12-02)

A controlled `--wait-objects` recording also retains the original directory
wait inputs. Its closing file marker binds the application and observer bytes
to the ETL. The combined report links the selected event's admission and
wait-line digests to the scheduler record ordinals and the matching driver
completion. Importing the ETL alone supplies only the recorded kernel events.
[Retained wait inputs](COMMAND_REFERENCE.md#identify-the-event-selected-by-a-directory-wait)

With `--ready-stack --wait-objects`, the original and the image-ID merge can
use different record ordinals. Replay compares each generation's driver payload
digests, opcodes, CPUs and QPC values as well as the marker and wake evidence.
It accepts function names only for the selected event's original stack. The
report retains the source CPU switches even if attribution to a thread fails.
[Combined trace](COMMAND_REFERENCE.md#trace-the-thread-that-readied-the-directory-issuer)

### Hard faults and reads during a thread activity

`--fault-io` compares each timed hard fault with each pending disk read
issued by the marked thread. The native fault window must reproduce the
scheduler's markers, recorded thread lifetime, clock and loss accounting.
Each comparison requires a positive QPC intersection inside the markers.
The report includes all such disk reads, including those with no enclosing
file read. It also lists the faults and disk rows with no overlap.
[Hard-fault event fields](https://learn.microsoft.com/en-us/windows/win32/etw/pagefault-hardfault)

Windows TDH decodes the selected original records together so their
reported file-object values can be compared within one logger and pointer
width. Raw addresses stay inside the reader. The report preserves the
disk result separately from each enclosing file result.

| Field | Evidence required for a match |
| --- | --- |
| `disk_read_fields_match` | The complete disk read fits inside the fault interval and its completion record precedes the fault record. The reported object values and positive transfer byte counts agree. |
| `file_read_fields_match` | The complete file read fits inside the fault interval and ends before the fault record. It has paging and synchronous-paging flags, NTSTATUS zero, an equal reported object value and the same nonempty file offset range using bytes actually read. |

`file_byte_range` distinguishes equal, containing, partially overlapping
and disjoint byte ranges. Missing or unusable evidence gives a null match
when no other field establishes a difference. Distinct pointer widths are
reported explicitly. The disk byte offset describes a physical disk
location. This comparison uses the FileIo offset and the hard fault's read
offset for the logical range. [DiskIo transfer fields](https://learn.microsoft.com/en-us/windows/win32/etw/diskio-typegroup1) · [FileIo transfer fields](https://learn.microsoft.com/en-us/windows/win32/etw/fileio-readwrite)

`disk_overlap_ticks` gives the union of the fault/disk intersections.
`fault_ticks_without_disk_read` gives the rest of the marked thread's
observed hard-fault time inside the markers.
`matching_disk_ticks` and `matching_file_ticks` give the respective unions
for confirmed field matches. Each total is partitioned by scheduler state.
Concurrent reads, nested file reads and overlapping faults contribute once
to each applicable total. An unavailable file query leaves the file total
null and preserves qualified disk comparisons. A missing scheduler window
retains the separate hard-fault query and its source records. These observations locate
I/O during waits. Attributing a wait to a specific object or measuring
its effect on application completion requires additional evidence.

The native fault window admits up to 128 faults. The comparison admits
128 overlapping disk/file combinations across those faults, counting a
disk-only comparison once. Each TDH batch selects up to 128 distinct
source records. A measured zero still requires complete native coverage.
[Command and replay](COMMAND_REFERENCE.md#compare-hard-faults-with-disk-and-file-reads) · [Measured coverage](VALIDATION.md#hard-faults-and-reads-during-marked-waits-on-2026-11-23)

## Managed thread samples from a separate process

On current `main`, [managed-samples.py](../tools/managed-samples.py)
starts a pinned collector. The collector launches a second copy of its own
executable for a fixed workload. It uses the [.NET diagnostics client](https://learn.microsoft.com/en-us/dotnet/core/diagnostics/diagnostics-client-library)
to record [EventPipe](https://learn.microsoft.com/en-us/dotnet/core/diagnostics/eventpipe)
thread samples, method loads and two markers for that child only. There is
no option to select an existing process. This experiment needs no kernel
session or change to machine permissions.

Use x64 Windows, PowerShell 7, Python 3.12 and the x64 .NET 10 SDK and
runtime. The [project](../tools/ManagedSamples/ManagedSamples.csproj) uses
a locked restore. See the [tested versions](VALIDATION.md#managed-thread-samples-from-an-owned-process).
Use a trusted runtime, environment, dependencies and build directory.
The example takes the executable pin from your own reviewed build.
Set `$private` to an existing private directory on a fixed local volume.
Use paths without junctions or symbolic links. Run at the repository root.

```powershell
$publish = Join-Path $PWD '.build/managed-samples/publish'
dotnet publish tools/ManagedSamples/ManagedSamples.csproj -c Release -o $publish --disable-build-servers
if ($LASTEXITCODE) { throw 'Publish failed' }
$exe = Join-Path $publish 'ManagedSamples.exe'
$approved = (Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash
$out = Join-Path $private ([guid]::NewGuid().ToString('N'))
$line = python -B tools/managed-samples.py capture --collector $exe --collector-sha256 $approved --output $out
if ($LASTEXITCODE) { throw 'Check capture status' }
$run = $line | ConvertFrom-Json
$trace = Join-Path $out 'capture.nettrace'
$receipt = Join-Path $out 'controller.knmanaged'
$again = python -B tools/managed-samples.py replay --trace $trace --sha256 $run.nettrace_sha256 `
    --receipt $receipt --receipt-sha256 $run.managed_receipt_sha256
if ($LASTEXITCODE -or $line -cne $again) { throw 'Check replay status' }
$run.sample_relations
```

The result and both files are private. They can reveal command lines,
process identities, timestamps, addresses and stacks. Keep the two SHA-256
values separately for later replay. Replay needs Python, the original bytes
and the two pins. The files may move. Keep stdout and stderr on a console
or pipes. The CLI refuses regular file redirects, including for help.
A failed run can leave a directory or incomplete evidence. Use a fresh
destination and secure any existing files before retrying.

| Exit | Status | Meaning |
| --- | --- | --- |
| 0 | `matched` | At least one eligible leaf falls inside the one reported JIT range. |
| 1 | `partial` | No eligible match. Inspect the counts, loss and unresolved transitions. |
| 1 | `unavailable` | Input, launch, publication or comparison failed. The only diagnostic is the stage. |
| 2 | No usable result | Check invocation, redirection and output delivery. |

For `partial`, the example stops before replay. Inspect `$line` privately.
The same replay options accept both pins from that result. A match says
nothing about the other rows. Inspect `sample_relations` for the counts and
`samples` for individual reasons. The recording is unsigned. Replacing
both the files and their trusted pins can change what is reported.
[How the two decoders compare samples](ARCHITECTURE.md#managed-thread-sampling)

### Compare the JIT code around managed samples

Use `--verify-code` on a new capture to compare the bytes of the fixed
`ComputeSample` method. Use `$exe`, `$approved` and `$private` from the
[managed sample setup](#managed-thread-samples-from-a-separate-process).
The collector records a short JIT preparation session alongside the main
session and observes the method before, between and after three 250 ms
work intervals. No PID or memory address is accepted.

```powershell
$out = Join-Path $private ([guid]::NewGuid().ToString('N'))
$line = python -B tools/managed-samples.py capture --verify-code `
    --collector $exe --collector-sha256 $approved --output $out
if ($LASTEXITCODE) { throw 'Inspect code capture status' }
$run = $line | ConvertFrom-Json
$trace = Join-Path $out 'capture.nettrace'
$jit = Join-Path $out 'jit.nettrace'
$receipt = Join-Path $out 'controller.knmanaged'
$again = python -B tools/managed-samples.py replay --trace $trace --sha256 $run.nettrace_sha256 `
    --jit-trace $jit --jit-sha256 $run.jit_trace_sha256 `
    --receipt $receipt --receipt-sha256 $run.managed_receipt_sha256
if ($LASTEXITCODE -or $line -cne $again) { throw 'Check code replay status' }
$run.code_window_status
$run.sample_relations
```

Retain all three pins separately. The private v2 receipt includes the
method bytes. The result exposes hashes, addresses and timing, and omits
the byte strings. Replay requires both preparation options for v2.
Omitting them cannot downgrade a capture. Default v1 recordings still
use the original two-file replay.

Each matched sample has a `code_read_pair` of zero-based indices into
`code_reads`. For example, `[1,2]` identifies the observations on either
side of the second work interval. During a checkpoint the target waits
for the collector and those samples receive no offsets. Read
`code_window_status` alongside the overall status.

| Window status | What the reader found |
| --- | --- |
| `consistent` | The four observations agree. A sample must still qualify independently. |
| `mapping_changed` or `code_changed` | A mapping field or byte sequence differed. No interval receives offsets. |
| `preparation_loss` or `recording_loss` | The reader found a sequence gap or reported loss. |
| `preparation_ambiguous` or `recording_ambiguous` | A conflicting method or unresolved transition prevents attribution. |

A failed read or inconsistent evidence returns `unavailable`. A complete
comparison without eligible matches returns `partial`. For either outcome
inspect `$line` privately before retrying. An unchanged observation on
both sides of a sample leaves changes and restoration between reads
possible. See [the checks](ARCHITECTURE.md#observing-the-owned-jit-method)
and [the measured limits](VALIDATION.md#managed-code-observations-around-samples).

### Verify a signed managed collector launch

Use this option to have a trusted Python supervisor check the collector
image and observe the target process and main thread itself. A v3
`controller.knmanaged` contains the signed record. There is no command for
signing an existing recording.

Use [the managed build](#managed-thread-samples-from-a-separate-process)
and its `$exe`, `$approved` and `$private`. Set `$supervisorPython` to a
trusted Python 3.12 interpreter with the `cryptography` version pinned in
[the event reader requirements](../tools/requirements-native-event-reader.txt).
Set `$keyFile` to an access-controlled local unencrypted Ed25519 private
PEM outside the repository and the capture directory. Keep it private.
Set `$keyPin` to the independently approved SHA-256 of the 32 raw public
key bytes in hexadecimal. Use a fresh 32-byte challenge per acquisition.
Keep the original policy values and the returned file pins separately
from the evidence. Do not use values from an untrusted receipt as policy.

```powershell
$challenge = [Convert]::ToHexString([Security.Cryptography.RandomNumberGenerator]::GetBytes(32))
$policy = @('--collector-sha256', $approved, '--supervisor-key-sha256', $keyPin, '--challenge', $challenge)
$out = Join-Path $private ([guid]::NewGuid().ToString('N'))
$line = & $supervisorPython -B tools/managed-samples.py capture --collector $exe --output $out `
    --verify-code --signing-key $keyFile @policy
$exit = $LASTEXITCODE
$run = $line | ConvertFrom-Json
if ($run.supervisor_signature_verified -ne $true -or $exit -notin 0,1) { throw 'No verified receipt' }
$trace = Join-Path $out 'capture.nettrace'
$jit = Join-Path $out 'jit.nettrace'
$receipt = Join-Path $out 'controller.knmanaged'
$again = & $supervisorPython -B tools/managed-samples.py replay @policy `
    --trace $trace --sha256 $run.nettrace_sha256 --jit-trace $jit --jit-sha256 $run.jit_trace_sha256 `
    --receipt $receipt --receipt-sha256 $run.managed_receipt_sha256
if ($LASTEXITCODE -ne $exit -or $line -cne $again) { throw 'Signed replay disagrees' }
$run | Select-Object status, supervisor_signature_verified, collector_launch_verified, target_lifetime_verified
```

For basic sampling omit `--verify-code` and both JIT replay arguments.
The supervisor key file is needed only during capture. Signed replay needs
the public key pin, original challenge and approved executable hash.
An incomplete policy, signature mismatch or conflicting lifetime evidence
returns `unavailable`. The [launch checks](ARCHITECTURE.md#signed-managed-collector-launches)
can succeed for a `partial` recording. Inspect the status, gaps and sample
relations before using the result.

The signature authenticates the supervisor's observations on a trusted
host. It does not establish runtime integrity or prevent replay under a
reused challenge. The supervisor and the collector share a host security
boundary. Use a trusted interpreter, modules and runtime. Keep the
receipt, both traces and the JSON result private.
[Validation and key limits](VALIDATION.md#supervised-managed-sample-captures)

### Compare sampled JIT versions

Use `--track-versions` to check whether samples of the same owned method
fall in different native code bodies over time. This mode requires the
[supervisor and key setup](#verify-a-signed-managed-collector-launch).
Use the same trusted build, paths and public key pin. Choose this mode
or `--verify-code` for a capture. Keep the returned file hashes, fresh
challenge and approved pins separately.

```powershell
$challenge = [Convert]::ToHexString([Security.Cryptography.RandomNumberGenerator]::GetBytes(32))
$policy = @('--collector-sha256', $approved, '--supervisor-key-sha256', $keyPin, '--challenge', $challenge)
$out = Join-Path $private ([guid]::NewGuid().ToString('N'))
$line = & $supervisorPython -B tools/managed-samples.py capture --track-versions --collector $exe `
    --output $out --signing-key $keyFile @policy
$exit = $LASTEXITCODE
$run = $line | ConvertFrom-Json
if ($run.supervisor_signature_verified -ne $true -or $exit -notin 0,1) { throw 'No verified receipt' }
$trace = Join-Path $out 'capture.nettrace'
$archive = Join-Path $out 'versions.knmanaged'
$receipt = Join-Path $out 'controller.knmanaged'
$again = & $supervisorPython -B tools/managed-samples.py replay @policy `
    --trace $trace --sha256 $run.nettrace_sha256 --receipt $receipt --receipt-sha256 $run.managed_receipt_sha256 `
    --versions $archive --versions-sha256 $run.version_archive_sha256
if ($LASTEXITCODE -ne $exit -or $line -cne $again) { throw 'Version replay disagrees' }
$run | Select-Object status, version_status, version_witness, sample_relations
```

The child repeatedly calls `ComputeVersion` under its inherited runtime
settings. [Tiered compilation](https://learn.microsoft.com/en-us/dotnet/core/runtime-config/compilation#tiered-compilation)
can produce more than one native body. The number and timing vary.
Inspect `jit_versions` and the five `version_rounds` for load records,
read hashes, memory regions, gaps and the four work intervals.
The private archive preserves all five original JIT sessions.
The signed receipt contains code bytes. Keep all three files and the
JSON result private.

For a match, use the two sample ordinals in `version_witness` to look up
rows in `samples`. The first precedes both recorded load times of the
second body. The second follows both. Each row identifies the reported
ReJIT ID, method offset and two reads enclosing its work interval.
The ranges must be disjoint and the bytes must differ between bodies.
A single body or too few qualifying samples gives `partial` and exit 1.
Partial results can retain individual range matches without a witness.
See [the comparison rules](ARCHITECTURE.md#sampled-jit-versions) and
[the controls and limits](VALIDATION.md#managed-jit-version-comparisons).

### Check address reuse after module unload

Use `--track-reuse` to see whether an address sampled in one collectible
.NET module is sampled again after that module is gone. Use the
[signed launch setup](#verify-a-signed-managed-collector-launch), including
the approved executable hash, supervisor interpreter and key. Publishing
the collector embeds a fixed [two-method workload](../tools/ManagedSamples/Bodies/Bodies.cs).
The command accepts no target path, PID or address.

```powershell
$challenge = [Convert]::ToHexString([Security.Cryptography.RandomNumberGenerator]::GetBytes(32))
$policy = @('--collector-sha256', $approved, '--supervisor-key-sha256', $keyPin, '--challenge', $challenge)
$out = Join-Path $private ([guid]::NewGuid().ToString('N'))
$line = & $supervisorPython -B tools/managed-samples.py capture --track-reuse --collector $exe `
    --output $out --signing-key $keyFile @policy
$exit = $LASTEXITCODE
$run = $line | ConvertFrom-Json
if ($run.supervisor_signature_verified -ne $true -or $exit -notin 0,1) { throw 'No verified receipt' }
$trace = Join-Path $out 'capture.nettrace'
$archive = Join-Path $out 'reuse.knmanaged'
$receipt = Join-Path $out 'controller.knmanaged'
$again = & $supervisorPython -B tools/managed-samples.py replay @policy `
    --trace $trace --sha256 $run.nettrace_sha256 --receipt $receipt --receipt-sha256 $run.managed_receipt_sha256 `
    --reuse $archive --reuse-sha256 $run.reuse_archive_sha256
if ($LASTEXITCODE -ne $exit -or $line -cne $again) { throw 'Address reuse replay disagrees' }
$run | Select-Object status, reuse_status, reuse_issues, reuse_witness
```

Keep the original policy values and the three file hashes separately.
The archive contains eight raw sessions. The private receipt includes
code bytes. Keep the archive, main trace, receipt and JSON output private.

Inspect `method_generations` in order. Each entry includes the method,
paired loader records, work interval, two reads and the memory state
after release. Use `method_generation` on a sample to select its entry.
A repeated address or numeric ID alone cannot identify a generation.

The workload alternates two methods across four collectible contexts.
A match requires adjacent generations with the same start address,
different bytes in their overlap and a sample from each in that overlap.
`reuse_witness` points to the two sample ordinals. `same_leaf` says
whether those exact sample addresses agree. No address placement is
forced. A run without reuse or enough samples may still contain
individual matches and returns `partial`. An unresolved lifetime clears
all associations. See [the evidence checks](ARCHITECTURE.md#collectible-module-generations)
and [live results](VALIDATION.md#managed-module-unload-and-address-reuse).

### Check individual dynamic method unloads

Use `--track-unload` when a code page can stay committed across a method
unload. The [fixed workload](../tools/ManagedSamples/UnloadTarget.cs)
compiles four arithmetic expressions while keeping a fifth delegate
alive in their module. Follow the [signed launch setup](#verify-a-signed-managed-collector-launch)
for the executable, interpreter, key and private directory. Generate a
fresh challenge for each run.

```powershell
$challenge = [Convert]::ToHexString([Security.Cryptography.RandomNumberGenerator]::GetBytes(32))
$policy = @('--collector-sha256', $approved, '--supervisor-key-sha256', $keyPin, '--challenge', $challenge)
$out = Join-Path $private ([guid]::NewGuid().ToString('N'))
$line = & $supervisorPython -B tools/managed-samples.py capture --track-unload --collector $exe `
    --output $out --signing-key $keyFile @policy
$exit = $LASTEXITCODE
$run = $line | ConvertFrom-Json
if ($run.supervisor_signature_verified -ne $true -or $exit -notin 0,1) { throw 'No verified receipt' }
$trace = Join-Path $out 'capture.nettrace'
$archive = Join-Path $out 'unload.knmanaged'
$receipt = Join-Path $out 'controller.knmanaged'
$again = & $supervisorPython -B tools/managed-samples.py replay @policy `
    --trace $trace --sha256 $run.nettrace_sha256 --receipt $receipt --receipt-sha256 $run.managed_receipt_sha256 `
    --unload $archive --unload-sha256 $run.unload_archive_sha256
if ($LASTEXITCODE -ne $exit -or $line -cne $again) { throw 'Dynamic method replay disagrees' }
$run | Select-Object status, unload_status, unload_issues, unload_witness
```

Keep the three files and the JSON private. Save the policy and the
three SHA-256 values separately. The signed v6 receipt includes code
bytes and live process observations.

For a match, look up the two sample ordinals in `unload_witness`.
Adjacent generations share a method ID, module ID, CLR instance and
start address. The observed bytes differ within the overlap. Each
generation has a sample there. Check `same_leaf` to see whether the
sampled addresses are identical. In `method_generations`, `unload`
identifies the continuous recording's method unload. `auxiliary_unload`
identifies the same event in a separate recording. Each ordinal is
local to its stream. `release_state` describes the later page query.

No particular allocation or sample is guaranteed. Without a pair,
`partial` can still include individual offsets. A missing unload, lost
records, conflicting mappings or a writer clock reversal clears **all**
offsets. A signature failure or contradictory event identity returns
`unavailable`. Both outcomes return exit code 1. See the
[matching rules](ARCHITECTURE.md#dynamic-method-lifetimes) and
[recorded checks](VALIDATION.md#individual-dynamic-method-unloads).

### Cross-check arithmetic thread samples with ETW

Use `--track-arithmetic` for two observations of the same six JIT bodies.
The Python supervisor verifies the collector and follows its child through
exit. The child records its own [code markers](#compare-code-at-a-reused-arithmetic-address)
in a private ETL. The collector gets the method ranges independently
from EventPipe and reads the child while it waits at each checkpoint.
The profiler samples managed threads. This command starts no kernel session.

Follow the [signed launch setup](#verify-a-signed-managed-collector-launch)
for the managed collector, key and private directory. Set `$native` to the
approved x64 KnLiveDbg CLI and `$nativePin` to its SHA-256. Use a fresh
challenge and retain the original policy, reader pin and output pins
separately. Run at the repository root.

```powershell
$challenge = [Convert]::ToHexString([Security.Cryptography.RandomNumberGenerator]::GetBytes(32))
$policy = @('--collector-sha256', $approved, '--supervisor-key-sha256', $keyPin, '--challenge', $challenge)
$reader = @('--exe', $native, '--exe-sha256', $nativePin)
$out = Join-Path $private ([guid]::NewGuid().ToString('N'))
$line = & $supervisorPython -B tools/managed-samples.py capture --track-arithmetic --collector $exe `
    --output $out --signing-key $keyFile @policy @reader
$exit = $LASTEXITCODE
$run = $line | ConvertFrom-Json
if ($run.supervisor_signature_verified -ne $true -or $exit -notin 0,1) { throw 'No verified receipt' }
$again = & $supervisorPython -B tools/managed-samples.py replay @policy @reader `
    --trace "$out\capture.nettrace" --sha256 $run.nettrace_sha256 `
    --receipt "$out\controller.knmanaged" --receipt-sha256 $run.managed_receipt_sha256 `
    --arithmetic "$out\arithmetic.knmanaged" --arithmetic-sha256 $run.arithmetic_archive_sha256 `
    --etl "$out\arithmetic.etl" --etl-sha256 $run.arithmetic_etl.etl_sha256
if ($LASTEXITCODE -ne $exit -or $line -cne $again) { throw 'Arithmetic replay disagrees' }
$run | Select-Object status, matching_observer_reads, sample_count, unload_issues
$run.thread_reuse_pairs
```

Keep all four files and the output private. The signed receipt includes
the collector's observations of native code bytes. The ETL contains the
child's digests. `matching_observer_reads` counts agreements on both the
digest and the region fields, with twelve possible agreements.

A match requires an [adjacent reuse witness](#check-individual-dynamic-method-unloads)
inside the timed calculation windows. Inspect `thread_reuse_pairs` for
coverage of each repeated start. The two EventPipe ordinals refer to the
last in-range thread sample in one calculation and the first in the next
at that address. A witness can exist even if other pairs lack samples.
The ETL has no kernel CPU samples. Its nested `arithmetic_etl.status`
therefore remains `partial` even when the thread comparison matches.

Missing observations, divergent reads or loss withhold offsets for the
run. A contradiction in the recorded identities or a signature failure
returns `unavailable`. Both partial and unavailable reports exit 1.
See the [cross-check rules](ARCHITECTURE.md#arithmetic-observations-in-two-processes)
and [measured results](VALIDATION.md#signed-arithmetic-observations-in-etw-and-eventpipe).

### Compare a signed arithmetic run with a merged ETL

For this comparison use the [ClrReuse recording procedure](#find-cpu-samples-around-arithmetic-address-reuse)
on an approved, isolated host. Start the profile before the
[signed arithmetic capture](#cross-check-arithmetic-thread-samples-with-etw).
Use the signed workload for the six calculations. Stop your recording
after that workload exits. Keep the system-wide ETL private and separate
from the four signed inputs. An unrelated run cannot supply missing CPU
samples.

Set `$merged` to the separately saved ETL and `$mergedPin` to its
independently retained SHA-256. Use the original `$run`, `$out`, policy
and reader from the signed example. The supervisor signs the original
capture. Its signature does not cover the additional ETL.

```powershell
$profileLine = & $supervisorPython -B tools/managed-samples.py replay @policy @reader `
    --trace "$out\capture.nettrace" --sha256 $run.nettrace_sha256 `
    --receipt "$out\controller.knmanaged" --receipt-sha256 $run.managed_receipt_sha256 `
    --arithmetic "$out\arithmetic.knmanaged" --arithmetic-sha256 $run.arithmetic_archive_sha256 `
    --etl "$out\arithmetic.etl" --etl-sha256 $run.arithmetic_etl.etl_sha256 `
    --merged-etl $merged --merged-etl-sha256 $mergedPin
$profileExit = $LASTEXITCODE
$comparison = $profileLine | ConvertFrom-Json
if ($comparison.schema -ne 'kn.managed_sample_replay.v8' -or $comparison.status -notin 'matched','partial' -or
    $profileExit -ne [int]($comparison.status -eq 'partial')) { throw 'Profile comparison unavailable' }
$comparison | Select-Object managed_status, status
$comparison.merged_profile | Select-Object matching_arithmetic_events, profile_clock_checked,
    shifted_event_timestamps, max_event_delta_qpc, signed_reused_starts, gaps
$comparison.merged_profile.matched_profile_pairs
```

`managed_status` retains the v7 thread result. `merged_etl` describes the
additional file on its own. Use `merged_profile` for the comparison between
files. Count its pairs against `signed_reused_starts`. Each side lists
separate EventPipe and CPU sample ordinals, ticks and method offsets.
The two samples need only fall in the same generation and calculation.

A match requires a managed match, at least one repeated start, every
repeat covered by both sample sources, a changed code digest and no
gaps. A partial comparison can retain individual pairs. Missing kernel
lifetimes or source loss withhold the entire comparison. A wrong hash,
unrelated run or contradictory observation returns `unavailable`.
Only a match exits 0. Keep the [clock and lifetime rules](ARCHITECTURE.md#matching-two-arithmetic-recordings)
and [validation limits](VALIDATION.md#arithmetic-replay-with-a-separate-etl)
with the result.

## Saved V8 CPU profiles

The trace query reads the Windows V8 profiler log emitted by Node.js
24.22.3, V8 13.6.233.17-node.63. The optional x64 low-level log contains
the bytes V8 wrote for each code-creation record. Each input has its own
SHA-256. One isolate per log gives the records a common file scope.
[V8 sample-based profiler](https://v8.dev/docs/profile) · [Node's V8 log writer](https://github.com/nodejs/node/blob/v24.22.3/deps/v8/src/logging/log.cc)

From PowerShell, run a single-isolate workload called `workload.js` in the
current directory and pass the two resulting files to KnLiveDbg.

```powershell
node --prof --ll-prof --no-logfile-per-isolate --no-log-source-code --logfile=workload.log .\workload.js
$profilePin = (Get-FileHash .\workload.log -Algorithm SHA256).Hash
$codePin = (Get-FileHash .\workload.log.ll -Algorithm SHA256).Hash
$exe = 'x64/Release/KnLiveDbg.exe'
& $exe --offline '!kmon' trace .\workload.log /v8 $profilePin /code-log .\workload.log.ll $codePin /limit 32 /json
```

Use the same digests and limit with `/cursor <next_cursor>` for the next
page. A query of the text log alone omits `/code-log`. Restricted offline and
observe launches accept a single resident local file redirected to standard
input, for example `KnLiveDbg.exe --mode offline trace - /v8 <sha256>` with
file redirection in `cmd.exe`. The named offline query accepts both files.

| Result field | Meaning |
| --- | --- |
| `sampled_pc`, `logger_time_us`, `record_ordinal` | Original PC, logger elapsed microseconds and one-based physical line. V8 takes this timestamp when its profiler thread drains a queued sample. The row also preserves the VM state, external-callback flag, TOS or callback address, reported stack depth and overflow marker. |
| `log_order_range` | Most recent code-map entry at that PC in file order. It retains the creation and location ordinals, original and mapped addresses, extent, offset, V8 kind, tier marker and reported shared-function-info address at creation. The escaped name is retained up to 1,024 printable bytes. The source line identifies longer names. |
| `code_record_bytes` | SHA-256 and file offset of the complete low-level body plus a separate hash and offset for up to 32 bytes beginning at the sampled PC's offset. A matching binary record supplies the bytes. |
| `range_relation`, `byte_relation` | Why a row has a reported JS range or recorded bytes. External callbacks, interpreter bytecode, reused locations, relocations, deoptimizations, incomplete mapping history and sample overflow retain distinct outcomes. |

The code map applies creation, overlap replacement, move and deletion in
file order. A byte match requires a qualified baseline, Maglev or TurboFan
JS range at its original address. The reader compares the entire ordered
creation/move sequence from both logs and the individual code label. The
binary logger may truncate long names. An unconfirmed label leaves the
hash fields null. Code-creation records can also enumerate existing code.
The producer's authenticity, isolate/process lifetime and the bytes at the
actual sample instant remain unverified. [V8 dynamic code map](https://github.com/nodejs/node/blob/v24.22.3/deps/v8/tools/codemap.mjs)

The query accepts up to 64 MiB per input, one million text lines, 65,536
retained mappings or binary records, and 128 samples per page. An incomplete
final line, missing profiler boundary, unresolved mapping change or mismatched
companion yields `partial` and exit 1 with available rows. Unsupported text
versions, malformed recognized records, exhausted text mapping budgets and
incorrect pins yield `unavailable` and exit 1. A complete page returns
`ok` and exit 0. [V8 validation](VALIDATION.md#v8-cpu-samples-and-recorded-code-bytes-on-2026-11-22)

## Single segment Intel PT input

The [optional offline tool](COMMAND_REFERENCE.md#replay-a-saved-intel-pt-segment)
consumes an original binary PT stream and a separate UTF-8 manifest
without a BOM. Retain both privately, for example as `.knpt` and
`.knptmeta`. The manifest digest pins the recording, CPU declaration and
sideband together. The stream limit is 64 KiB and the manifest limit is
2 MiB. A [controlled example generator](../tools/test-intel-pt.py)
constructs both inputs from known instructions and branch outcomes.

The v1 manifest describes one enabled interval and has exactly five
fields. For a disable followed by a new enable inside the same stream
see [resumed recordings](#code-versions-across-intel-pt-disable-and-enable).

| Field | Required value |
| --- | --- |
| `schema` | `kn.intel_pt_segment.v1` |
| `pt_stream_sha256` | Lowercase SHA-256 of all original packet bytes |
| `pt_cpu` | Object containing `vendor`, `family`, `model` and `stepping`. The three unsigned decimal strings have widths 16, 8 and 8 bits. |
| `pt_vm_mode` | `root` or `non_root` matching the paging packet |
| `context` | A complete [normalized execution trace](#input-contract) with two `saved_context` samples |

Use one address space, a page-aligned recorded CR3 as `root_identity`
and a known acquisition epoch. Both samples identify the same CPU,
process, thread generation and code version. The first IP is the start
of the enabled interval. The last IP is the asynchronous disable point,
excluded from the instruction list. Both IPs must be inside the retained
version. Its validity must cover the whole interval. A second version
overlapping that range in space and time leaves the code unresolved.
The two boundary ticks are the increasing 56-bit TSC values in the
packets. Use `intel_pt_tsc` as the clock domain. There is no host clock
conversion or wrap inference.

The v1 decoder accepts a single amd64 interval for a declared
`GenuineIntel` CPU recognized by libipt, with VTL 0, zero reported loss,
consecutive sample sequences and no overlapping loss interval. A PSB
starts the stream. The header supplies PIP, TSC, MODE.Exec and a full
or sign-extended FUP before PSBEND. The body carries short or long TNT
packets and target IP packets (TIP) in execution order. The closing TSC
and FUP precede a suppressed-IP TIP.PGD and STOP. Padding can occur
between packets. The closing FUP identifies the last visit to the
disable IP. Earlier jumps to that address can still be part of the path.
Far transfers, mode changes, overflow and additional segments cannot
qualify within one segment. Use an [ordered series](#ordered-intel-pt-series)
for separately delimited segments. Keep unsupported recordings for
future replay.

The private `kn.intel_pt_replay.v1` receipt hashes the exact UTF-8
`report` object. The report binds the raw stream, manifest and decoder
image digests. Its nested `sideband` is the existing normalized import
of the embedded context. Its file hash covers that JSON value including
internal whitespace. A step's `pt_code_offset` is relative to the retained
code base. `pt_decision` is the zero-based TNT decision or null. The time
bracket applies to the segment. Individual instructions have no assigned
timestamps.

Only agreement between both decoders yields `pt_reported_level` X3.
The bytes and mapping history came from the producer. The independent
readers cannot authenticate those inputs. `verified_level` stays
`unqualified` and execution, writes and actor attribution remain unverified.
A partial result keeps its gap and emits no steps. Keep reports in
private storage such as a `.knptreport` file.

### Code versions across Intel PT disable and enable

Use `kn.intel_pt_segment.v2` for one stream containing two to eight
enabled intervals separated by explicit trace disable and enable
packets. The [replay command](COMMAND_REFERENCE.md#inspect-code-changes-after-intel-pt-resumes)
uses the same arguments. This manifest has the same five fields as v1.
Its `context.samples` array holds an ordered pair of snapshots for
each enabled interval. The first pair is at indexes 0 and 1.

All snapshots must agree on CPU, thread and process lifetimes, address
space and epoch. Ticks must strictly increase. The zero-loss rule covers
the entire recording. Within each pair both endpoints must identify
the same code version and its validity must cover the whole enabled
interval. Across pairs the same address may refer to different bytes.
Even a brief overlapping version inside an enabled interval leaves
the code unresolved. A time-stamped version change alone cannot
establish which instruction used the new code.

The first interval starts with the v1 header. Each interval ends with a
TSC, FUP and suppressed-IP TIP.PGD. Between intervals the next TSC
must match the following start sample, followed by a full-IP TIP.PGE
for that sample's address. Padding is allowed between packets. Only
the last disable is followed by STOP. An extra synchronization header,
a missing transition or a compressed enable IP leaves no usable path.

All intervals share the limits of 8,192 packets and 4,096 instructions.
Each version may supply up to 4,096 bytes. The selected versions must
fit in 7,776 bytes together. Repeated use of one version consumes its
size once. Exceeding the combined input limit produces `decoder_limit`.

The `kn.intel_pt_replay.v3` receipt contains a `kn.intel_pt_flow.v3`
report. The top-level result is always partial and its `pt_steps`
array is empty. When the decoders agree on every window, the gap is
`tracing_disabled`. The `pt_windows` array then contains one row per
pair. On a failed check it is empty. `pt_window_count` counts declared
pairs even when no paths survive.

| Window field | Meaning |
| --- | --- |
| `index`, `pt_from_tick`, `pt_to_tick` | Zero-based pair index and its two raw TSC readings |
| `pt_code_version`, `pt_code_sha256` | Version ID and digest of its full retained bytes |
| `pt_resume_offset`, `pt_disable_offset` | Byte offsets of TIP.PGE and TIP.PGD from the start of this stream. The first window has no resume offset. |
| `pt_unobserved_ticks` | Time from the preceding disable to this enable, null on the first window |
| `pt_steps` | Local path with code offsets relative to this version. TIP offsets and TNT decision numbers remain relative to the whole stream. |

Only a checked window reports X3. The recording and its windows remain
unqualified. A [member signature](#signed-intel-pt-controller-statement)
binds the complete v2 manifest and embedded context. A signed v3 report
includes `pt_statement`. In an [ordered series](#ordered-intel-pt-series)
the member counts as partial even when every window decoded.

### Intel PT branch targets

The reader resolves near indirect calls, jumps and returns inside the
same retained code version. The unsigned v1 and signed v2 reports use
the same step fields. Values for addresses, offsets and lengths are
decimal strings.

| Step kind | Evidence used for the next IP |
| --- | --- |
| `indirect_call`, `indirect_jump` | A TIP for a register or memory operand |
| `return_tip` | An explicit TIP for a near return |
| `return_tnt` | A taken TNT bit and the top of the enabled interval's return compression stack |

Each of these steps includes `pt_target_ip`. The target must equal
the next step's IP or the final disable IP. For explicit targets,
`pt_tip_offset` counts bytes from the beginning of the recording and
`pt_tip_bytes` includes the packet header. TIP steps have a null
`pt_decision`. A compressed return consumes one TNT decision and omits
both TIP fields. Direct branches and ordinary instructions keep their
previous fields.

The [two readers](ARCHITECTURE.md#isolated-intel-pt-replay) must consume
every outcome in order. A suppressed target in the body, missing return
history, a destination outside the version or disagreement between
readers leaves an empty path. An indirect destination cannot establish
the value of an operand in memory or prove a runtime call stack.

### Signed Intel PT controller statement

An operator can [require a signed statement](COMMAND_REFERENCE.md#require-a-controller-signature-for-intel-pt)
for a specific recording. Obtain the authorized controller's public point,
expected session UUID and manifest digest independently of the supplied
files. The reader has no key enrollment, expiry or revocation service.
Replaying the same session is intentional. The caller must check freshness
and key authorization against the capture log.

Keep the compact JWS in a private `.knptstatement` file. Use the
[ES256 encoding and public point format](#verify-a-signed-capture-statement)
with exactly two protected header fields, `alg` set to `ES256` and
`typ` set to `kn.intel_pt_statement.v1+jws`. Use unpadded base64url.
The file limit is 8 KiB including an optional final LF or CRLF. The
decoded header and payload are UTF-8 objects starting with an opening
brace, limited to 512 and 4,096 bytes respectively. The signature is
64 bytes. Duplicate or extra keys invalidate the statement.

The controller signs all 13 fields as strings.

| Fields | Required values |
| --- | --- |
| `schema`, `role` | `kn.intel_pt_statement.v1` and `capture_controller` |
| `session_id` | The expected nonzero, lowercase, hyphenated UUID |
| `source_id`, `producer`, `target_id`, `boot_id`, `vm_id` | Exact values from the embedded context's `source` object. Use its `id` for `source_id`. |
| `segment_sha256`, `pt_stream_sha256` | Lowercase SHA-256 of the complete manifest and raw stream, respectively |
| `segment_bytes`, `pt_stream_bytes` | Exact file lengths in decimal without leading zeros |
| `context_sha256` | Lowercase SHA-256 of the embedded context from its opening brace through its closing brace, preserving all internal whitespace and escapes |

For a single enabled interval, signed mode returns `kn.intel_pt_replay.v2` with a
`kn.intel_pt_flow.v2` report. Its `pt_statement` records the expected
session, SHA-256 of the full statement file, SHA-256 of the 65 public
point bytes and `capture_controller_statement_authenticated`. The report
digest covers these fields. Changing only the final newline changes the
statement file hash. Preserve the original bytes for replay.

The signature binds the controller's declaration to these inputs.
It cannot establish which binary ran, the hardware state, uninterrupted
capture or the actual mapping at execution time. The reader keeps
`collector_authenticated` and `runtime_mapping_verified` false.

## Ordered Intel PT series

The [series commands](COMMAND_REFERENCE.md#replay-an-ordered-intel-pt-series)
use a private `.knptseries` index. Preserve the exact UTF-8 bytes without
a BOM and pin their SHA-256. The limit is 8,192 bytes. The index contains
exactly three fields.

| Field | Meaning |
| --- | --- |
| `schema` | `kn.intel_pt_series.v1` |
| `pt_stream_sha256` | Lowercase SHA-256 of the original streams concatenated in order |
| `pt_segments` | Two to eight objects. Each has a distinct lowercase `segment_sha256` for its complete manifest and `pt_stream_bytes` as a decimal string from 1 through 65,536 without leading zeros. |

The caller supplies all file paths. Each [segment manifest](#single-segment-intel-pt-input)
still pins its own stream. In packed mode the lengths partition the
whole recording starting at offset zero. Extra bytes, changed ordering
or a missing member invalidate the request. The maximum packed size
is 524,288 bytes. Split and packed storage produce the same report
for the same index and inputs.

Use a single source ID, producer, target, boot, VM, clock domain and
tick frequency. Sample sequence numbers must use the same counter
across the series. Signed mode requires every [controller statement](#signed-intel-pt-controller-statement)
to match one external key and session UUID. A valid statement covers
its own segment. The index pin protects the operator's selection and
order. Only a separate [signed inventory](#signed-intel-pt-series-inventory)
can establish the controller's declared order and slot count.

The receipt `kn.intel_pt_series_replay.v1` hashes a
`kn.intel_pt_series_flow.v1` report with the same exact UTF-8 rule as a
single replay. Each `pt_segments` entry includes its zero-based index,
`pt_stream_offset` in the concatenation, report and report digest.
When all evidence agrees the member report matches a standalone replay.
A loss interval reported anywhere in the series can withhold a member's
path. Conflicting versions of the same mapping produce
`code_version_conflict`. Distinct address-space epochs keep their own
bytes. A failed member never supplies code or return history to another.

Each `pt_boundaries` entry compares consecutive members. The earlier
disable IP and tick must match the next start IP and tick, with
consecutive sample numbers, the same CPU, thread lifetime, mapping and
code version. Time or sequence differences, changed identities, loss
and partial paths appear in `pt_boundary_issues`. The tick difference
and number of missing samples are decimal strings or null when their
order cannot be established. A boundary issue makes the series partial
while retaining separately decoded paths. Even matching endpoints
cannot establish execution between recordings.

### Signed Intel PT series inventory

The [controller inventory command](COMMAND_REFERENCE.md#verify-the-controllers-intel-pt-series-order)
requires the original index pin, an independently pinned series statement
and all individual statements. Use the same external P-256 controller
point and expected session for all signatures. The series statement
uses the [member statement encoding and limits](#signed-intel-pt-controller-statement)
with protected type `kn.intel_pt_series_statement.v1+jws`. Its seven
claims are mandatory. Digests cover exact file bytes including line
endings. Use lowercase hexadecimal for SHA-256.

| Claim | Value |
| --- | --- |
| `schema`, `role` | `kn.intel_pt_series_statement.v1` and `capture_controller` |
| `session_id` | Same nonzero lowercase UUID as the member statements |
| `pt_series_sha256` | Digest of the complete ordered index |
| `pt_capture_stop` | `completed` or `interrupted` |
| `pt_capture_segment_count` | Number of slots assigned by the controller, including ones without a retained stream |
| `pt_capture_members` | One object per index entry in order, each containing only `pt_capture_ordinal` and `statement_file_sha256` |

A slot is a one-based position assigned before collection. Its ordinal
is independent of the two sample sequence numbers in a segment. Counts
and ordinals are positive decimal strings up to 2^64 − 1 without leading
zeros. Ordinals must increase strictly and fit the declared count.
The corresponding digest binds each complete member statement. Thus
replacing a valid statement with a new signature over the same claims
requires a fresh controller inventory.

A successful binding returns `kn.intel_pt_series_replay.v2` with a
`kn.intel_pt_series_flow.v2` report. It sets
`pt_series_order_authenticated` and records the series signature file,
public key digests and session in `pt_series_statement`. The original
`pt_capture_ordinal` appears beside each zero-based replay index.
Member reports retain their own hashes.

The report includes the controller's stop status and slot count.
`pt_missing_segments` counts unrepresented slots. `pt_missing_ranges`
lists their inclusive `first` and `last` ordinals as decimal strings,
including leading and trailing omissions. A hole between retained
members adds `capture_segment_gap` to that boundary, independently of
`pt_missing_samples`. Any hole or interrupted stop makes the series
partial. For an interruption, the count describes only slots already
assigned. The number of later events is unknown.

The signature identifies the controller's declaration. Even a completed
inventory covering every declared slot cannot establish the running
collector's identity, the absence of hardware loss or continuous
execution. Independent checks of clocks, mappings and code versions
still apply.

## Normalized execution trace import

The trace query reads a local normalized trace or a saved CPU profile page.
Use `KnLiveDbg.exe --offline !kmon trace capture.kntrace /limit 64 /json`.
A continuation uses the same file and limit with `/cursor <next_cursor>`.

### Read process and image records for a saved sample

When saving an `--etl-profile` page, add `--process-evidence` to retain
process endpoints. Add `--image-evidence` as well to relate the IP to an
image during that process lifetime. Keep both options on later pages and
during `--check-page`. The [offline query](#query-and-reproduce-a-saved-etl-profile-page)
returns these fields on each sample with the corresponding evidence.

| Query field | What to check |
| --- | --- |
| `reported_process_relation` | Only `start_end` supplies a generation. A process rundown pair leaves it null. |
| `reported_process_generation` | Read the payload PID and process start record together with `source.reported_etl_sha256`. The end record, thread endpoints, thread relation and opaque key comparison describe the limits of the match. |
| `reported_mapping_relation` | Only `inside_process_generation` supplies a mapping. A numeric PID and an in-range address alone leave it null. |
| `reported_image_mapping` | Follow the process start record and the two image record numbers. `image_relation` distinguishes load/unload from a bracket using rundown. Base, size and RVA are decimal strings. |

For a mapping, the reader checks that the two image records enclose the
sample in both callback order and raw time, agree on the image metadata
and fit inside the same process lifetime. It recomputes the RVA from the
sampled IP. The saved page retains the recorded name. The query compares
the names without opening either path or copying it to the output.

The reader checks the entire saved page before applying the query limit.
A broken reference or contradictory positive match makes the query
`unavailable`. A supported gap leaves the affected object null and keeps
its reason. The report can omit relevant ETL events. Use exact replay
against the pinned recording to verify the original selection. These
record numbers do not establish OS creation time, address space, collector
identity or the bytes in memory when the sample was taken. See the
[validation results](VALIDATION.md#process-and-image-records-for-saved-cpu-samples).

### Query and reproduce a saved ETL profile page

The trace query accepts the JSON produced by `--etl-profile`, from
`kn.etl_profile.v1` through `v12`, within the same 2 MiB input limit.
The output schema is `kn.execution_trace_query.v2`. Each normalized sample
retains its sampled TID, instruction pointer, CPU field, signed raw tick,
descriptor, stack-extension count, header PID/TID and both original
ordinals. An event's pointer width describes its own header. Timestamp
reversals within a page remain in record order. The log header's FILETIMEs
and event/buffer loss counters stay in their original units.
[Windows sampled profile](https://learn.microsoft.com/en-us/windows/win32/etw/sampledprofile) · [ETW event header](https://learn.microsoft.com/en-us/windows/win32/api/evntcons/ns-evntcons-event_header)

`file_sha256` identifies the exact report bytes read by this query.
`source.reported_etl_sha256` identifies the ETL named by digest inside that
report. The query checks the profile event type, envelope layout, record and
sample ordinals, buffer comparison and pagination. Optional evidence tables
remain in the saved report. Its hash and the sample ordinal locate the
original witnesses for thread, process, image, build and capture settings.
For pages with CLR evidence, the query checks the CLR record references, process and thread
boundaries, method identity, extent and offset before exposing a reported
method. Replaying the page against the pinned ETL checks its actual source
records.

For v9 through v12, `reported_sample_schedule` carries the relation, switch record
numbers and any conflict record. A measured row also retains its thread
boundary ordinals, reported PID, bracket type and both durations. The
query checks the supporting fields and page-local contradictions. It
cannot inspect records absent from the report. Use exact ETL replay to
check the source behind the page.

For v10 through v12, [`reported_sample_migration`](#check-whether-a-sampled-thread-changed-cpus)
adds the previous CPU and switch-out record, conflict record, off-CPU
ticks, process start and both load phases. The query checks all visible
rows before applying a cursor or output limit. Samples sharing an arrival
must agree on the departure and any conflicting sample.

For v11 and v12, [`reported_clr_history`](#inspect-clr-lifetimes-at-the-same-start-address)
uses the sample's QPC tick and the neighboring declarations. A lifetime
cited anywhere on the page can invalidate another row's method attribution
if it covers that row's address at the time of its sample.

For v12, [`reported_clr_sample_pair`](#compare-two-cpu-samples-across-clr-lifetimes)
stays visible on both cursor pages. The source cursors are null because
the two ordinals select individual samples.

`reported_level=X2` describes the CPU sample type reported by the source.
`qualified_reported_level` and `verified_level` remain `unqualified`.
Target, boot, VM, VTL, address space and runtime code identity remain unknown.
The file's decoded sample ordinal supplies no hardware loss sequence.
`records_lost`, `sequence_gaps` and `loss_intervals` are null. A partial native
page retains its rows and returns status `partial` and exit 1.

`next_cursor` continues inside the saved JSON page. `query_complete` marks
its end. Use `source_page.source_next_after` with the original ETL to obtain
the next native page. Both restricted launch modes can read a saved page
from a resident fixed-local file redirected to standard input.

To check the report against the original, repeat the native profile or
switch command with the same ETL digest, options, page boundary, limit and
any pinned PE. Add `--check-page <file_sha256>`. The reader regenerates the
full native page, including optional witnesses, and hashes its UTF-8 bytes
and final LF. The compact `kn.etl_page_replay.v1` receipt returns both hashes.
`matched` records byte-for-byte reproduction under those inputs. A different
digest returns `page_mismatch` and exit 1. A matching partial page retains
`source_status=partial` and exit 1. An unavailable source leaves
`page_bytes_match` null. Formatting, re-encoding or changing the line ending
also changes the digest. Capture-time producer authentication remains open.
[CLI example](COMMAND_REFERENCE.md#query-a-saved-etl-profile-page)

### Verify a signed capture statement

An operator can supply a JWS Compact file, an authorized signer role and a
trusted P-256 public point when replaying a page. The reader verifies the
ES256 signature over the original protected-header and payload segments.
The trusted point comes from the operator's provisioning record. It uses
the uncompressed SEC 1 form, byte `04` followed by 32-byte big-endian X
and Y coordinates, encoded as 130 hex digits. The receipt fingerprints
those 65 bytes with SHA-256. [JWS signing input](https://www.rfc-editor.org/rfc/rfc7515#section-5.2) · [ES256 encoding](https://www.rfc-editor.org/rfc/rfc7518#section-3.4)

The protected header has exactly `alg` (`ES256`) and `typ`
(`kn.etl_capture_statement.v1+jws`). The header and payload are UTF-8
JSON objects starting with an opening brace. The three segments use
unpadded base64url. The file may end with one LF or CRLF. Limits are
8 KiB for the file, 512 bytes for the decoded header and 4 KiB for the
decoded payload. The signature contains 32-byte R and S values.

The payload requires every field below. Unknown fields, duplicate keys
and ambiguous encodings fail verification.

| Field | Signed value |
| --- | --- |
| `schema`, `role` | `kn.etl_capture_statement.v1` and either `capture_controller` or `archive_witness`. The operator must authorize that exact role for this key. |
| `etl_sha256`, `etl_bytes` | Lowercase SHA-256 and the positive file length as a decimal string. Both must match the leased ETL. |
| `session_id`, `target_id`, `boot_id` | Lowercase, nonzero, hyphenated UUIDs in the signer's namespace, or null. A capture controller must identify the session. |
| `se_system_profile_privilege_enabled` | Boolean reporting the controller token's privilege state, or null when unknown. |
| `system_trace_enable_flags` | Unsigned 32-bit ETW enable mask reported by the controller, or null. |
| `sampled_profile_stack_requested`, `context_switch_stack_requested` | Separate boolean requests for the named event classes, or null. Actual stack delivery remains a per-event observation. |

An archive witness signs the identity of saved bytes and supplies null for
all capture context. A controller can sign the settings it used. These
claims stay scoped to the signed artifact, including for a merged ETL.
The reader projects the claims into `kn.etl_page_replay.v2` only when the
signature, authorized role, ETL hash and length, and regenerated page all
match. A partial source keeps its partial status and exit 1. A wrong key,
wrong role or ETL mismatch returns exit 1 with distinct evidence in
`capture_statement`. A stale page hash retains its own comparison result.
The exact statement file digest includes its optional line ending.

The signature covers the ETL identity and the issuer's claims. Local
replay supplies the link from those signed bytes to an individual page.
The signing key identifies the author of the assertion. Historical key
provisioning, independent capture time, OS event origin and runtime code
identity require other evidence. The normalized samples keep their existing
qualification. [CLI example](COMMAND_REFERENCE.md#verify-the-author-of-an-etl-capture-statement)

## Input contract

`kn.execution_trace.v1` has exactly six top-level fields: `schema`, `source`,
`address_spaces`, `code_versions`, `samples` and `loss_intervals`. Member order
and ordinary whitespace are insignificant. Unknown/duplicate fields, malformed
UTF-8, a BOM, unpaired Unicode surrogates, invalid references and over-limit
inputs are rejected. Unsigned integers are decimal **strings**, without a sign,
leading zeroes or exponents. Addresses are decimal strings too. IDs, names and
reasons contain 1..128 UTF-16 code units and no control characters.

Limits are 2 MiB per file, 64 address spaces, 128 code versions, 4,096 samples,
128 loss intervals and 4,096 retained bytes per code version. A result page
contains 1..128 samples (default 64), plus the bounded source/context tables.
The importer requires a regular local file and rejects the final reparse point,
UNC/device/alternate-stream paths and concurrent ordinary writer leases. It is
not a filesystem sandbox; parent-directory redirection and existing mapped
writers are not authenticated by this contract. Hashes identify bytes read.

`source.kind` is `cpu_sample`, `saved_context` or `pointer_reference`.
`architecture` is `amd64`; the normalized address container is 64 bits. Raw
instruction decoding and WOW64-specific context interpretation are not supplied.
Target, boot and VM IDs are required opaque producer identifiers. VTL is `"0"`,
`"1"` or null. A VTL1 label from an imported producer does not grant native VTL1
access. `ticks_per_second` must be nonzero. Capture, sample, code and loss ticks
use the same declared source clock; clocks are not aligned to the local host or
other sources. Process/thread creation times use Windows FILETIME units.

Each address space declares `user` or `kernel`, a PID/creation-time pair,
root identity, acquisition epoch and paging depth 4 or 5. Zero lifetime/root/
epoch values are retained as unknown qualification. No live address format is
inferred from the analysis host. Each code version binds an ID to an address
space, base, nonempty lowercase `bytes_hex`, lowercase SHA-256 and an inclusive
validity interval within the capture. The importer checks the supplied bytes'
hash and range. Runtime mapping and original code acquisition remain producer
claims. The source file retains the bytes; result pages expose their identity
and size without copying the bytes again.

Samples have strictly increasing nonzero sequence numbers and nondecreasing
ticks inside the capture interval. CPU is an unsigned 32-bit decimal string or
null. Code version is a known ID or null. IP must fit the declared address-space
shape. Declared code context that does not cover the sample, or conflicting
retained code bytes at that time, makes its reported grade unqualified. Missing
CPU/VTL for a CPU sample, or unavailable process/thread/root/epoch identity,
also stays unqualified. A missing code version is preserved and cannot support
instruction decoding, even when the CPU sample metadata is consistent.

`records_lost` is an unsigned decimal string or null. It cannot be smaller than
the sequence gaps inside the supplied sample list. Leading/trailing missing
samples cannot be counted from that list. Loss intervals are inclusive, within
the capture, and retain an explicit reason. Overlap with a retained sample is
reported. Neither zero reported loss nor a completed page query establishes a
continuous execution history.

The following is synthetic input for one sample:

```json
{
  "schema": "kn.execution_trace.v1",
  "source": {
    "id": "synthetic-source",
    "producer": "synthetic \"sampler\"",
    "kind": "cpu_sample",
    "target_id": "fixture-target",
    "boot_id": "fixture-boot",
    "vm_id": "fixture-vm",
    "vtl": "0",
    "architecture": "amd64",
    "clock_domain": "fixture-clock",
    "ticks_per_second": "1000",
    "first_tick": "10",
    "last_tick": "10000",
    "records_lost": "0"
  },
  "address_spaces": [
    {
      "id": "as0",
      "domain": "user",
      "pid": "100",
      "process_create_time": "1000",
      "root_identity": "4096",
      "epoch": "1",
      "paging_levels": "4"
    }
  ],
  "code_versions": [
    {
      "id": "c0",
      "space": "as0",
      "base": "1048576",
      "bytes_hex": "909090c3",
      "sha256": "97e3bfad17932f638a894351239ca24cb76467e080c5b268307547d36366fe10",
      "first_tick": "10",
      "last_tick": "10000"
    }
  ],
  "samples": [
    {
      "sequence": "1",
      "tick": "20",
      "cpu": "0",
      "space": "as0",
      "tid": "104",
      "thread_create_time": "1100",
      "ip": "1048576",
      "code_version": "c0"
    }
  ],
  "loss_intervals": []
}
```

## Output and trust

`kn.execution_trace_query.v1` retains source identity, architecture, clock,
address-space tables, checked code hashes and loss fields. Each sample's
`qualified_reported_level` is X0, X1, X2 or `unqualified`, and `qualification`
explains the scope check. These are qualified **producer claims**. The importer
keeps `collector_authenticated`, `execution_independently_verified`,
`execution_observed`, `control_flow_observed`, `write_observed`,
`actor_attributed` and `continuous_execution` false. It cannot emit X3/X4.
Saved contexts and pointer registrations never become X2 samples.

The exact input SHA-256 and page limit bind the cursor. A changed byte, changed
limit, invalid offset or malformed token fails; a new process can continue an
unchanged file. `query_complete` only marks the end of that sample list. Output
uses UTF-8, including redirected output. Exit 0 is a successful page, exit 1
returns an unavailable report, and exit 2 rejects command arguments. Library
cancellation is checked before loading and between bounded parsing stages; it
does not interrupt a synchronous file read or impose a hard elapsed deadline.
No input file is modified and no imported sample is joined to live observations.
Keep actual trace files and query exports private; the publication scanner
rejects `.kntrace` and both trace schemas.

## Verification scope

Run `tools/validate-execution-trace.ps1 -Sanitize`, then
`python tools/test-execution-trace.py --exe x64/Release/KnLiveDbg.exe`.
The tests independently generate source records and SHA-256 values, inspect
UTF-8 output, exercise paging across processes, conflicting code, missing
identity, loss, malformed formats and boundary sizes. The image-recipe harness
covers the shared artifact reader. These tests cover the normalized v1 input. The saved-page comparison in
`tools/test-etl-trace-import.py` uses Windows `tracerpt`, the native ETL reader
and the normalized query on the same pinned file.
[Results for five saved ETLs](VALIDATION.md#normalize-and-replay-saved-etl-pages)
