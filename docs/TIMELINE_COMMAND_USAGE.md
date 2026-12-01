# Timeline Command Usage

This guide documents the simplified `!timeline` workflow. The goal is to keep
operator muscle memory small: use plain `!timeline` to collect/refresh evidence,
then use the dashboard to inspect it visually.

## Simple Workflow

```text
!timeline
!timeline dashboard
```

Plain `!timeline` is the normal operator path. It asks whether to enable:

1. Threat-Intelligence ETW capture.
2. Kernel live process/image/thread callbacks.

If the operator answers yes, KnLiveDbg attempts to enable the requested
collector. TI may require PPL Antimalware; the guided path tries the existing
`set-ppl-antimalware` flow before starting `!ti start`. If write mode, symbols,
or the driver device are unavailable, the command prints the failure and still
refreshes whatever evidence is already available.

After the prompts, `!timeline` refreshes:

- recent TI ring records using the timeline TI cursor;
- the current snapshot baseline when one exists;
- queued live callback events when live callbacks are active.

When live callbacks are enabled, KnLiveDbg also starts a user-mode auto-drain
worker. The worker periodically drains the kernel ring into the in-memory
timeline store so short process/thread activity is not left waiting in the
driver until the next manual refresh.

`!timeline dashboard` opens the fixed self-contained HTML dashboard. Filtering
for source, domain, PID, image/driver/DLL, TI task, risk, and text happens
inside the dashboard, not through command parameters. Use the dashboard export
button when the current filtered view must be preserved as JSONL. The dashboard
refreshes recent TI ring records and queued kernel-live events into the
timeline store immediately before writing the HTML, so a separate
`!timeline update` is not required before opening it. The left-side Analyst
Focus panel first tells the operator whether the current filters show only
baseline rows or contain TI memory, cross-process, or remote-thread evidence.
The dashboard also shows generation-time live/auto-drain status, matched
live-analysis rules, semantic relationships, and nearby related events for the
selected process, thread, driver, DLL, TI record, host, file, registry key,
service, scheduled task, WMI entity, memory/VAD transition, or snapshot-diff
milestone.

## Verify an image load against its original

On current `main`, a `mapped_from` edge in `!timeline graph` identifies the file object supplied by Windows for that image load. In a session with retained image callbacks, copy the edge's decimal `first` event ID and `original_event_sha256`. Save the receipt while that event is still retained. The JSONL export must contain the same row.

To collect file IDs, run `!timeline live on /image-files` before the image loads. An explicit start resets the ring. Each drain can query the file objects retained from those callbacks. A complete 24-byte response with a nonzero volume serial, nonzero 128-bit ID and consistent observation times gives a `volume-file` node scoped to the original event. The original row records the query’s NTSTATUS, byte count and both FILETIMEs. The path can change before the drain. [Windows image file object](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/ns-ntddk-_image_info_ex)

The ring holds up to 32 image-load references. Drain during capture to reduce evictions. `reference_not_retained` means the reference was released before measurement. `file_cleanup_completed` means the original file object had already completed cleanup. A failed or short query leaves the callback’s file-object evidence available. A driver without this capability reports an error before starting the requested capture.

To compare loads against one known file, start with `!timeline live on /reference reference.dll` before the load. This also enables file ID collection. The client hashes a local file of 1 byte to 64 MiB and keeps that handle open for its automatic and manual drains. The open denies writes to the stream and deletion through the selected name until capture stops, another start replaces it, or the connection closes. NTFS can remove another hard link while the handle stays open. Drain any pending loads before stopping if you need their stream comparisons. Supply `/retain` to save the reference during capture, or keep an independent copy for replay.

```text
!timeline graph /source kernel-live /domain image
!timeline export timeline.jsonl /jsonl
!timeline mapped-from <decimal-event-id> <original-event-sha256> load.knimagemap
KnLiveDbg.exe --offline !timeline mapped-from timeline.jsonl load.knimagemap
```

Add `/reference retained.dll` to the offline command to check a saved copy. Read `reference_stream.recorded_comparison` for the capture result and `supplied_bytes_match` for the copy's length and SHA-256 check. Exit code 0 covers both `same_stream` and `different_stream` with matching reference bytes. Only `same_stream` adds the edge to the compared stream. A missing comparison or different reference bytes returns 1. A hard link can identify the same stream, while two NTFS data streams can have the same file ID and identical bytes. The comparison describes the load's file stream at the recorded times. Checking the contents of a mapped page needs its own observation. [Windows file stream identity](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/ns-wdm-_section_object_pointers)

The receipt needs a new local file. Replay works under the issuing Windows account and machine after the debugger exits. A successful result gives the original line number, SHA-256 of both input files and the same edge as the graph. The edge identifies the reported image base, virtual image size and file-object fields in the private original. A partial-view flag qualifies the reported size. Keep both files private. A name is optional. Missing extended information, a zero backing object or a supplied timeline record leaves the load without this edge.

The reader accepts a local export up to 512 MiB and a selected row up to 1 MiB. It checks the export's increasing event IDs and LF framing. An unreadable receipt, a duplicate ID, or changed source bytes produce a status and a null edge. Matching a later memory page to the observed file requires a separate observation. [Image load fields](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/ns-ntddk-_image_info)

### Retain the compared file during capture

Choose an initialized private store. To create one, run `KnLiveDbg.exe --offline !kmon init-store private-evidence /json` in PowerShell. In the debugger, run `!timeline live on /reference reference.dll /retain private-evidence` before the load. The client reads the held reference, publishes one file named by its SHA-256, verifies the copy and prints its path. Repeated captures reuse matching bytes. A conflict or a failed protection check stops the request before the ring is reset. An encrypted source requires an EFS store. A verified copy may already exist if the subsequent driver start fails.

Keep the store, JSONL export and event receipt. After the debugger exits, use the printed blob path with `/retained`, or derive it from the event in PowerShell.

```powershell
$loadReport = .\KnLiveDbg.exe --offline !timeline mapped-from timeline.jsonl load.knimagemap | ConvertFrom-Json
$retainedFile = Join-Path private-evidence ($loadReport.edge.evidence.stream_comparison.reference_sha256 + '.knstreamref')
.\KnLiveDbg.exe --offline !timeline mapped-from timeline.jsonl load.knimagemap /retained $retainedFile
```

`reference_stream.retention_verified` confirms the saved length and SHA-256 and the recorded store policy for this Windows principal and physical directory. A copy in a different store can still be checked by content with `/reference`. The stream result has its own status. For example, `reference_not_retained` can accompany verified reference bytes if the callback's file object was evicted before the drain. That comparison returns exit code 1.

### Archive one image load for replay

On current `main`, `pack-mapped-from` saves the selected JSONL row, its original event receipt, the capture store's policy file and the retained reference bytes in one `.kntimeline` file. The packer checks the whole export's hash, event order and line framing. A separate Windows protection statement records that export's SHA-256 and the selected line number. Other events stay in the source export.

In PowerShell, use the `$retainedFile` from the preceding example and a new private store. Save the returned `package_sha256` separately for later replay.

```powershell
.\KnLiveDbg.exe --offline !kmon init-store case-archive /json
$caseFile = Join-Path case-archive 'load.kntimeline'
$packed = .\KnLiveDbg.exe --offline !timeline pack-mapped-from timeline.jsonl load.knimagemap $retainedFile $caseFile | ConvertFrom-Json
if ($LASTEXITCODE -ne 0) { throw $packed.reason }
.\KnLiveDbg.exe --offline !timeline replay-mapped-from $caseFile $packed.package_sha256
```

Once packed, the file can be replayed after the capture export and original store are gone. Place the package directly in an initialized private store on the issuing machine and use the issuing Windows account. An EFS package requires an EFS store. Replay checks the package digest, both protection statements, and the four members in memory. `current_store_policy_sha256` identifies the directory holding this copy. The capture store's digest is under `observation.edge.evidence.stream_comparison.retention`. `observation.line` and `observation.archive_sha256` come from the check of the source export at packing time.

An exit code of 0 means the package was verified. Read `observation.reference_stream.status` for the stream result, which can still be unresolved. Packing requires verified retention at capture. Repeating the same pack reuses a matching final file. A different event at the destination is a conflict. If the writer stops before rename, repeat the pack with the original inputs. The reader accepts the final `.kntimeline` name.

### Compare the archived reference with a publisher release

Use this check to ask whether the exact reference retained for one load appears at a named path in an approved distribution. Keep the `.kntimeline` and the offline publisher metadata envelope with their SHA-256 values. Obtain the publisher's root digest through an independent channel and the debugger digest from a trusted build record. Choose a UTC instant at which to evaluate the metadata. [Prepare the TUF envelope](BENCHMARK_CORPUS.md#verify-a-file-against-a-publishers-release)

Run this from the repository with Python and the packages in `tools/requirements-publisher-truth.txt`. Set `$debugger` and `$caseFile` to the local executable and case, and `$publisherReference` to the saved envelope. Use the three saved file digests, the independent root digest, the exact publisher target path and the UTC instant in `YYYYMMDDTHHMMSSZ` format.

```powershell
$publisherArgs = @(
    '--debugger', $debugger, '--debugger-sha256', $debuggerPin,
    '--archive', $caseFile, '--package-sha256', $casePin,
    '--publisher-reference', $publisherReference, '--publisher-reference-sha256', $publisherPin,
    '--trusted-root-sha256', $rootPin, '--target', $targetPath, '--verification-time', $verifyAt
)
$assessment = python -B tools/assess-timeline-publisher.py @publisherArgs | ConvertFrom-Json
$assessment | Select-Object status, reason, reference_trust, signed_target_stream_edge
```

The specified time controls metadata expiry checks. Dating when the publisher first distributed those bytes requires a separately dated release record.

| Result | Reading the evidence |
| --- | --- |
| `matched` | The retained file has the signed length and every signed SHA-256 or SHA-512 digest. Its reference trust is `R-approved` for this publisher, path and evaluation time. |
| `different` | A verified target descriptor differs in length or digest. The saved file retains its `R-retained` status. |
| `unresolved` | Read `reason` and, when available, `publisher_proof`. An absent target, missing delegated role, expired metadata or wrong root can leave the comparison open. |
| `rejected` | The inputs could not establish an admissible case for assessment. |

Both resolved results return exit code 0. An unresolved or rejected assessment returns 1. Argument syntax errors and unsafe output return 2. The report is private. `observation.stream_status` preserves the callback's own comparison. A `signed_target_stream_edge` requires both `matched` and a verified `same_stream` edge. `observation.event_filetime` records the event clock. Deployment approval at that time, the contents of mapped pages and execution each need separate evidence. To enforce a minimum terminal root version or a previously retained history checkpoint, add `--minimum-root-version` or `--previous-checkpoint-sha256` to the arguments. [Publisher history and delegation](BENCHMARK_CORPUS.md#verify-a-file-against-a-publishers-release)

### Check the deployment rule at the recorded load time

A release publisher can distribute a file that an operator approves for only one group or period. Supply the deployment authority's own offline TUF envelope, its retained SHA-256, its independently trusted root, its target path and the group to check. Both authorities must sign a descriptor matching the entire retained file. Their target paths and signing roots can differ. Begin with the `$publisherArgs` from the release example above.

```powershell
$deploymentArgs = @(
    '--deployment-reference', $deploymentReference, '--deployment-reference-sha256', $deploymentPin,
    '--deployment-root-sha256', $deploymentRootPin, '--deployment-target', $deploymentTarget,
    '--deployment-scope', $scope
)
$decision = python -B tools/assess-timeline-publisher.py @publisherArgs @deploymentArgs | ConvertFrom-Json
$decision | Select-Object status, reason, requested_scope, policy_covered_stream_edge
```

The deployment authority puts `kn_image_deployment` in the target's signed `custom` object. The verifier reads the rule from the exact target selected in delegation order. The rule has the eight fields below. Other publisher information can occupy separate `custom` entries. [TUF target format and delegations](https://theupdateframework.github.io/specification/latest/#file-formats-targets)

| Signed field | Value |
| --- | --- |
| `schema`, `policy_id`, `policy_epoch` | `kn.image_deployment_rule.v1`, the policy's identifier and a positive decimal epoch string |
| `scope` | Case-sensitive group ID, 1–128 ASCII letters, digits, periods, underscores or hyphens, starting with a letter or digit |
| `publisher_root_sha256`, `publisher_target` | The approved release publisher's root digest and exact target path |
| `not_before_filetime`, `not_after_filetime` | Decimal Windows FILETIME strings. The first 100 ns tick is included and the last bound is excluded. |

`covered` applies to the reference for the requested group at the original row's recorded FILETIME. The tool checks both sets of metadata, including the expiry of delegated roles visited during lookup. A measured difference or a rule for another release, group or time yields `not_covered`. A role that expired by the event time, a missing rule or an unauthenticated input leaves the decision `unresolved`. The nested `release_assessment` preserves the original file comparison. Only a covered reference with a verified `same_stream` relation gets a `policy_covered_stream_edge`. Both resolved decisions exit 0, unresolved or rejected inputs exit 1, and incomplete arguments or unsafe output exit 2.

Deployment metadata uses the release evaluation time by default. Supply `--deployment-verification-time` to use another UTC instant, `--deployment-minimum-root-version` or `--deployment-previous-checkpoint-sha256` for the administrator's trust history, and `--minimum-deployment-epoch` for a required policy revision. A deployment decision in either direction requires a signed rule meeting the requested epoch. The group is an operator input. Evidence of host enrollment, the latest policy published before the load and installation on that host must come from deployment records. [Release comparison and replay](#compare-the-archived-reference-with-a-publisher-release)

### Verify the Windows signer of an archived image

Use `windows-signature` to check the PE retained in a `.kntimeline` against an expected Windows signer. Obtain the SHA-256 of the signer's DER leaf certificate from a trusted distribution record. For a catalog-signed file, also retain the catalog and its independent whole-file SHA-256. Enter the digests in lower-case hexadecimal. The original PE and capture directory can be removed after packing. The command needs write access to the private store holding the archive.

```powershell
$signingArgs = @(
    '--debugger', $debugger, '--debugger-sha256', $debuggerPin,
    '--archive', $caseFile, '--package-sha256', $casePin,
    '--signer-sha256', $signerPin, '--revocation', 'cached_chain'
)
$catalogArgs = @('--catalog', $catalogFile, '--catalog-sha256', $catalogPin)
$signature = python -B tools/assess-timeline-publisher.py windows-signature @signingArgs @catalogArgs | ConvertFrom-Json
$signature | Select-Object status, reason, signature_verified_stream_edge
```

Omit `@catalogArgs` to check the primary embedded signature. `cached_chain` checks revocation from the replay host's cache. `none` explicitly skips revocation. Both choices use cache-only URL retrieval. Windows reads the verified member through an exclusive temporary file with the store's ACL and encryption policy. Closing the handle removes the copy.

`verified` means Windows accepted the selected signature and its leaf matched the pin. `different_signer` identifies another successfully verified leaf. Both return 0. `unresolved` preserves the Windows status when available. It and `rejected` return 1. Usage or unsafe output returns 2. Keep the JSON private.

`observation.reference_sha256` identifies every retained byte. Authenticode covers the portions defined by the Windows PE signing format. Reference trust remains `R-retained`. The original same-stream comparison is also required for `signature_verified_stream_edge`. Historical trust, deployment approval and the bytes executed in memory each require additional evidence. [Windows executable signing](https://learn.microsoft.com/en-us/windows/win32/secbp/understanding-pe-signatures)

## Identify the file used to create a process

On current `main`, save the raw stdout and case from `--verify-process-image`, then pin the report's SHA-256. Running `--offline !kmon replay-image-source` with that report, digest and case returns `primary_image_file` when the capture recorded a comparison. A `bound` result identifies the process creation executable by its volume serial and 128-bit file ID, even if the supplied path was a hard link. The file node also names the specific recipe so that a reused ID cannot join unrelated observations. A failed or unavailable comparison leaves the edge empty and preserves the byte comparison for independent replay. An arbitrary DLL or a later KMON page needs its own source evidence. [Capture and replay commands](COMMAND_REFERENCE.md#identify-the-file-used-to-create-the-process)

## Identify the target of a KMON allocation query

To compare the targets after exit, supply the image report, its SHA-256 and its retained image case to `replay-image-source`, then add `/kmon-query <file.kncase> <receipt-directory>`. The two KMON receipts normally reside in `case-mapping-generations` under the log root. A `supported` result in `kmon_process_context.status` identifies the same local boot, PID and process creation time on both handles. A conflict reports `contradicted`. If either source lacks evidence, inspect `reason` and the individual receipt statuses. A free-memory query can still identify its target process. File backing for the queried page requires mapping evidence. [Command example](COMMAND_REFERENCE.md#identify-the-process-behind-a-kmon-allocation-query)

Before moving both acquisition trees, archive the original comparison stdout and its cited files. The private archive can reproduce the same supported, contradicted or unfulfilled result after the standalone originals are gone. Keep the native comparison digest and archive digest separately. [Pack, replay and recover a comparison](COMMAND_REFERENCE.md#archive-and-replay-a-kmon-process-comparison)

Use `/kmon-query-inputs` to inspect a failed comparison. Each file records its measured and transferred byte counts, its native error when available and whether the reader reached it. Keep an independent digest to archive a file rejected by the native size limit. [Input read receipts](COMMAND_REFERENCE.md#check-which-kmon-input-files-the-reader-could-read)

## Evidence Families

Timeline ingestion normalizes common analyst evidence into stable keys and
relationship edges. The command surface does not change; these families appear
through dashboard filters, relationship rows, matched rules, JSONL export, and
`graph.query`:

- P0: process identity (`process_instance_id`) and cross-process manipulation
  (`cross_process_operation`, source PID to target PID).
- P1: network/DNS endpoints, executable file artifacts, and registry
  persistence keys.
- P2: service, scheduled task, WMI persistence, executable memory/VAD
  transitions, and snapshot-diff milestones.

Network/DNS activity is not automatically suspicious by itself. It is promoted
to matched rules when the event is already risk-tagged or correlated with
higher-risk evidence. File, registry, service/task/WMI, memory/VAD, and
snapshot-diff events carry higher analyst priority when their normalized keys
match executable drops, persistence paths, executable memory, or high-risk
diffs.

## Main Commands

```text
!timeline
!timeline dashboard
!timeline reset
```

`!timeline reset` clears the user-mode timeline store. It does not clear the TI
ring. Use `!ti clear` separately when the TI ring itself must be cleared.

Manual live callback status/off/clear/drain controls are intentionally kept out
of the main surface. Use `!timeline help advanced` only when explicit live
callback control is required.

Command-line JSONL export is also kept out of the main surface. Use the
dashboard export button for analyst-driven export, or advanced `!timeline export`
for scripts.

For continuous code and driver observations use [KMON](KMON_DETECTION_COVERAGE.md).
Its [fixture guide](KMON_TEST_TARGET.md) documents controls and remaining scope.
Detaching a live tail does not stop collection. Timeline remains the evidence
graph/dashboard; collection and comparison gaps remain visible.

## Scenario: Fast Triage

```text
!timeline
!timeline dashboard
```

Use the dashboard filters first. This is the preferred path for process, DLL,
driver, TI task, and risk review.

When no snapshot process baseline exists yet, `!timeline dashboard` captures a
lightweight current process baseline before generating the HTML. This makes
already-running processes visible even if live callbacks were enabled after the
processes started.
Memory operations such as RWX VAlloc/AllocVM against an already-running process
are not produced by the process/image/thread live callbacks. They require TI
ETW delivery. If TI is active but has received zero events, the dashboard shows
that state as a warning and in Analyst Focus.

## Scenario: TI-Focused Analysis

```text
!timeline

Answer yes to TI when prompted.

... reproduce or observe the activity ...

!timeline
!timeline dashboard
```

TI events are copied without clearing the TI ring or log. Repeated recent
refreshes use the TI cursor, while advanced `!timeline ingest ti all` remains
available for deliberate ring rescans. TI risk is a triage priority
(`info`/`warning`/`critical`), not a final verdict.
TI events such as `AllocVM`, `VAlloc`, `ProtectVM`, `WriteVM`, `QueueUserApc`,
and `SetThreadContext` appear through the target-process filter and relationship
rows as cross-process or memory pivots when the provider emits them.
The selected TI event's TDH payload is preserved in the dashboard detail panel
as `payload.<field>` / `payload_type.<field>`, while common fields such as
address, size, protection, access, and start address are also promoted to stable
keys such as `memory_address`, `allocation_size`, `protection`,
`desired_access`, and `start_address`.

### Check coverage of recent TI reads

`!timeline status` and `!timeline reconcile snapshot` report
`tiRecentRing` in structured output. The first recent read establishes the
baseline, even when the ring is empty. `missingSequences` counts assigned
sequences that disappeared before a later recent read could consume them.
`generationChanges` counts observed changes of subscriber generation.
`cursorResets` counts times the saved cursor exceeded the last assigned
sequence. The next read then starts from the retained range.

`lastReaderGap` gives the first and last sequence of the most recent gap.
For the last 256 removals the subscriber keeps the cause and the processor
context from the delivered ETW header. Each `byProcessor` row gives the
subscription generation, logger ID, processor index or legacy processor
number, and the counts removed by ring `overflow` and by an explicit clear
(`cleared`). `withoutHeader` counts removals that have a known cause but no
header. `outsideHistory` counts missing sequences whose removal details
have expired. These counts describe events that already reached the local
subscriber. ETW reports upstream loss separately at session level.

A successful read with no new gap preserves the previous report. A reader
that kept up with the writer has a null report even if the ring overflowed.
KMON tracks its own cursor and queues a `sensor.ti` event with
`ti_ring_reader_gap_json` for each gap it encounters. At shutdown the last sequence
in its report is bounded by the tail KMON sampled when it stopped collecting.

`!timeline ingest ti all /limit 1` copies the newest retained record and
preserves the recent cursor. A subsequent `recent` continues from its
previous position. Dashboard refresh and `!timeline update recent` share
that position. `!timeline clear` resets the cursor and its coverage counters.
When a reconciliation includes TI, a missing sequence qualifies a negative
finding as `loss-limited`. A generation change or cursor reset alone gives
`source-discontinuous`. A live-only query keeps its own coverage.

### Read the kernel ring loss count

In a snapshot reconciliation, `kernelRingLoss.status` is `sampled` when the
driver supplied a counter. A sampled `dropped` value of zero means the
ring reported zero at query time. With `unavailable`, the value is JSON
`null` and `error` retains the reason. A caller that supplied no status
gets `not_sampled` and `null`. The console prints `live_dropped=unknown`
for both cases. The older numeric JSON field `liveDropped` uses zero
as its fallback.

Kernel loss affects missing-event findings when the search includes
`kernel-live` rows in the process, thread or image domains. A missing
counter yields `coverage-unknown` for an unmatched record unless the
selected evidence already shows loss or a TI discontinuity. For example,
with `/source ti` the kernel count is still visible in the report. TI
session loss, missing TI sequences and timeline eviction limit that
search. A single kernel status query covers the ring at the time of
that query. It cannot verify callback coverage throughout the snapshot interval.

### Read TI session loss

`KnLiveDbg.exe --etl-canary <local-directory> --probe-loss` measures
write failures by CPU for an owned test provider and compares them with a
closed ETL. This is a separate session from the TI subscriber.
[Run the ETW canary](TRACE_IMPORT.md#measure-delivery-from-an-owned-etw-provider)

For a retained delivery, `!ti recent` prints the ETW descriptor ID and
either `cpu_index` or `cpu_number`. The rotating log, `!ti save` and
structured TI event queries include an `etwHeader` object with the provider
GUID, descriptor ID and version, header flags, logger ID, processor field
and subscription generation. The ETW processor-index flag selects a 16-bit
`processorIndex`. Other headers supply an 8-bit `processorNumber`. CPU zero
is a recorded value. An absent or null header means that the record supplied
no such context. The logger ID identifies the recording session and the
generation counts starts in this subscriber instance. Timeline events and
direct KMON classifications carry the object as `ti_etw_header_json`.
[Windows ETW buffer context](https://learn.microsoft.com/en-us/windows/win32/api/evntrace/ns-evntrace-etw_buffer_context)

`received` in `!ti status` counts callbacks with the TI provider GUID in a
modern ETW event header, including TI events later excluded by PID.
Only these deliveries update the last-event time used by `!etw ti-cross`.
The `records` field in `tiExcludedCallbacks` counts other callbacks, including
trace metadata. Three fields count classic ETW loss notifications within
that total. `rtLostEvent` reports notifications about lost events,
`rtLostBuffer` about lost buffers and `rtLostFile` about a lost backing file.
Each field counts delivered notifications. One notification can cover
multiple items. [Windows callback records](https://learn.microsoft.com/en-us/windows/win32/api/evntrace/nc-evntrace-pevent_record_callback)
[Real-time loss notifications](https://learn.microsoft.com/en-us/windows/win32/etw/rt-lostevent)

`!ti status` reads the counters through the session handle and checks the
returned GUID. In `tiSessionLoss`, `eventsLost` counts events,
`logBuffersLost` counts buffers lost from the log and `realTimeBuffersLost`
counts buffers lost during real-time delivery. Each is null until the
controller obtains a complete response for this subscription generation.
The `sample` field identifies a query or a stop. `lastRequest`, `lastWin32`
and `identityMismatch` describe the latest attempt, even if the last usable
sample is older. Both times are UTC FILETIME values encoded as decimal strings.
[Windows session counters](https://learn.microsoft.com/en-us/windows/win32/api/evntrace/ns-evntrace-event_trace_properties)

Background reads share a sample for up to one second. KMON adds increases
after its first sampled count in a generation to its event-loss total.
Buffer counts and missing TI ring sequences have their own units and scope.
Attributing a missing write to a CPU requires independent producer evidence.

In `!timeline status` and `!timeline reconcile snapshot`, the recent reader
records `tiRecentRing.tiSessionLoss` with the generation of its page.
`lastPositiveTiSessionLoss` keeps the last sample with a nonzero event or
buffer count. A later zero leaves that earlier sample and its generation
available until `!timeline clear`. The `all` rescan leaves both samples
untouched. `generationFirstSequence` is the start of the latest page's
generation. `readEarlierGeneration` stays true after any recent read
consumes a row below the generation start recorded on that page.

`tiRecentRing.lastTiCallbackLoss` keeps the latest recent-read counts
that included a loss notification and the generation where it arrived.
An active consumer reports `loss_observed` on such a notification even
when its controller reported zero. KMON keeps the notification counts
outside its numeric event-loss total.

A missing matching event in a TI search gets `loss-limited` when the
session or the reader has reported loss. A generation boundary can yield
`source-discontinuous`. With no other gap, an unmeasured or failed latest
query yields `coverage-unknown`. Kernel-only searches and positive event
matches retain their own evidence. These totals cannot identify a missing
event's PID, CPU or time.

### Inspect this controller's TI requests

```text
!timeline ingest observer
!timeline query /source observer /domain observer_action
```

The controller keeps its latest 64 ETW lifecycle requests across subscription
attempts. Dashboard refresh and explicit ingest copy new receipts to the
timeline. The ingest reports how many requests were evicted before it could
copy them. Each receipt identifies the controller PID and creation time, session
generation, request and return times, native Win32 status and outcome. The
possible effect describes what the request could change. `effect_verified=false`
means the controller did not independently measure that effect.

A session name or GUID collision records `collision` and leaves the existing
logger running. After a partial start, `!ti status` shows whether trace resources
still need cleanup. Use `!ti stop` to retry. Locally captured receipts carry
`ingest_origin=local_controller`. An observer row submitted through generic
event ingestion carries `ingest_origin=supplied_record`.

### Inspect process handle ownership

`!timeline ingest observer` also copies the last 64 recorded process handle
calls. The shared identity lookup, the handle-backed observation source and
the collectors below use one retention window. Dashboard
refresh and `!timeline update` use the same cursor. Repeating the ingest
copies only later calls. If calls have already been evicted, the ingest
reports how many it missed. Using a caller's borrowed identity handle creates
no ownership record.

| `handle_site` | Reason for opening the process | Requested access |
| --- | --- | --- |
| `ti_image_lookup` | Resolve an image name for a TI event or the printer. Cache hits recheck the process generation and liveness. | Limited query and synchronize (`0x101000`) |
| `kmon_user_inventory` | Resolve the generation and image path for a PID admitted to KMON's user-process inventory. | Limited query (`0x1000`) |
| `hunt_public_details` | Check the public image and session for a process in the hunt inventory. The handle stays open during the session lookup. | Limited query (`0x1000`) |
| `hunt_package_identity` | Look up package metadata for a snapshot with a known creation time. | Limited query and synchronize (`0x101000`) |
| `layout_collection` | Open the process for one slice of a layout sweep. A continuation carries the creation time from the unfinished sweep. | Query and VM read (`0x410`), then query only (`0x400`) if the first open fails |
| `layout_verification` | Recheck a queued layout candidate against its original process and mapping. A candidate already past its 30-second window produces an expired scheduler outcome and zero handle calls. | Query and VM read (`0x410`) |
| `image_sweep` | Open the process for an image verification slice. A handle-backed source records its duplicate under `observation_source` with the original acquisition ID. | Query and VM read (`0x410`), then limited query (`0x1000`) on failure |
| `reference_verification` | Check the process named by a queued execution reference. | `0x410`, then `0x1000` on failure |
| `page_capture` | Open the process for an ordinary user-mode page capture. | `0x410`, then `0x1000` on failure |
| `diagnostic_identity` | Look up the current creation time for a PID-only diagnostic key when the PID is greater than 4. | Limited query (`0x1000`) |
| `watch_maintenance` | Check a watched process during one pass over promoted watches and logging records. Entries for the same PID share one sample. | Limited query (`0x1000`) |
| `watch_promotion` | Look up the process generation when adding a name-matched watch. | Limited query (`0x1000`) |
| `logging_identity` | Hold the process identity while KMON attempts to change its logging or release a prior successful request. | Limited query (`0x1000`) |
| `logging_control` | Request the existing user-mode control handle for that process generation. | Set information (`0x200`) |
| `handle_snapshot_before` | Sample the owner before collecting a watched file-handle snapshot. | Limited query (`0x1000`) |
| `handle_snapshot_after` | Recheck the same generation after the snapshot. | Limited query (`0x1000`) |
| `handle_graph_owner` | Hold the owner through one handle-graph scan and check that it is still running. | Limited query and synchronize (`0x101000`) |

For watch cleanup, find the `coverage.logging` event in KMON's event log.
`cleanup_decision` gives the reason for skipping a control or records
`control_attempted`. Its `control_outcome` is `not_attempted`,
`unconfirmed` or `success_reported`. A successful identity open has an
`identity_acquisition_id` in the cleanup event when that open checked the
release. The handle timeline shows the control open and its Win32 outcome
separately. A returned success reports the backend's response. Confirmation
of the final target settings requires separate evidence.
If the controller cannot bind a generation before enabling logging,
`enable_decision` in `coverage.logging` records the reason it skipped the
control paths. Repeated failures for the same subject and reason share a diagnostic.

Compare `requested_create_time` with `observed_create_time` on the open row.
When both are present and differ, the image sweep skips the duplicate, reference
verification skips the expected-PEB query, and page capture skips the region
query. On failure, reference and capture diagnostics expose the corresponding
`expected_peb_query_attempted` or `process_region_query_attempted` field.
An expired reference or one with a future observation time keeps its queued
identity in the diagnostic and makes no process-handle calls.

If an explicit PID watch is withdrawn before the slice runs and there are no
name watches, the collector reports `process_outside_scope` without opening
the process. If a layout slice falls back to query-only access, the timeline
keeps both open results. The close refers to the successful open. Windows permits
region metadata queries with this access. [VirtualQueryEx access requirements](https://learn.microsoft.com/en-us/windows/win32/api/memoryapi/nf-memoryapi-virtualqueryex)

An open can succeed for a process that has exited while another owner still
holds a reference. The row reports that acquisition. Each collector applies
its own checks before using an image, session or package value. [Windows process ID lifetime](https://devblogs.microsoft.com/oldnewthing/20110107-00/?p=11803)

Filter on `/source observer /domain observer_action` and look for
`process.handle.open`, `process.handle.duplicate` and `process.handle.close`.
Each row gives the controller PID, site, UTC request and return times, and
Win32 result. The private evidence retains the requested PID and any supplied
creation time. A successful acquisition gets an ID. The close refers to that
ID even when it fails. A duplicate links to the original acquisition when the
caller supplied that ID. A separate status records any Windows error from
querying the identity. If the handle yields a different PID, the row keeps
that PID and the controller skips the creation-time query.
Overlapping calls receive sequence numbers as the journal records them. Use
the request and return times to compare their intervals.

The open carries its requested access mask. A duplicate records
`access_mode=same_as_source`. Windows ignores the requested mask in this mode.
The rows appear as controller activity during investigation. Snapshot
reconciliation and live anomaly analysis use target events. The one-shot
self-read exports its own four calls in `process_handle_timeline.events` on
success. Other collectors that call `OpenProcess` directly have separate
coverage. [Windows DuplicateHandle](https://learn.microsoft.com/en-us/windows/win32/api/handleapi/nf-handleapi-duplicatehandle)

### Trace a watched handle scan

Run `!timeline ingest observer` and `!timeline query /source observer /domain observer_action`.
The three handle sites above identify the controller's opens and closes. A KMON
file lifecycle row carries the acquisition IDs from the snapshot that established
the change in `snapshot_before_acquisition_id` and `snapshot_after_acquisition_id`.
A row delivered on a later pass keeps those original IDs. A failed open has no
acquisition ID. The file scanner can still obtain the creation time through its
existing device lookup. The failed Windows call remains visible in the timeline.

For a graph record or a scan diagnostic produced while the owner was pinned,
match `owner_acquisition_id` to the same controller's handle row. Use
`controller_pid` and `controller_create_time` to identify the controller when
combining logs. An acquisition ID can repeat after a restart. The graph pin
holds the owner process only. Object lifetime and the origin of handles in the
snapshot require separate evidence. A promoted watch with no recorded creation
time defers both scans. Removing and re-adding a PID starts a new file history
and graph cursor.

### Inspect KMON process logging requests

Run `!timeline ingest observer` and `!timeline query /source observer /domain observer_action`.
Look for `process.logging.enable` and `process.logging.cleanup`. The controller
retains the latest 64 logging attempts separately from handle calls. The
identity acquisition ID joins all attempts for the same request to the held
process handle. The PID at the top of the row belongs to the controller.
The requested PID, creation time and available boot ID identify the subject
in the evidence.

| Outcome | What the controller observed |
| --- | --- |
| `control_open_failed`, `api_unavailable` | The user-mode request stopped before the native setter. The record carries the Win32 error. |
| `not_submitted` | The expected device connection closed or was replaced. The row records the controller's decision and the available connection epochs. |
| `success_reported`, `failure_reported` | A native call or a matching driver reply supplied an NTSTATUS. Each native call has its own time interval, information class and submitted mask. A driver row keeps the transport result and the mask it reported. |
| `transport_failed`, `invalid_reply`, `inconsistent_reply`, `pending`, `status_unconfirmed` | The controller could not confirm completion. KMON records `retry_decision=held_unconfirmed` for an enable and holds further attempts while this generation remains watched. |

The legacy information class covers only read/write VM logging. A successful
legacy reply carries `reported_scope=read_write_vm_only`, including when the
driver echoes the full request mask. Every row carries `effect_verified=false`.
A later view of target settings or delivered ETW events requires separate evidence.
For cleanup, the KMON summary can report success when one backend returned success.
Use the individual rows to see how the other backend returned.
KMON's `coverage.logging` diagnostics also give the reason when the identity check prevents a request.

### Inspect live callback control results

After `!timeline live start`, `stop` or `clear`, use `!timeline ingest observer`
and `!timeline query /source observer /domain observer_action`. The controller
keeps the latest 64 live control requests in a separate queue with its own loss
count. Dashboard refresh and `!timeline update` also copy the receipts.

For a matching driver, each row contains the request ID, device-open epoch,
Win32 transport result, operation NTSTATUS, and registration flags before and
after the control. `call.1`, `call.2` and later fields retain each process,
image or thread registration or removal in order, including its kernel UTC
request and return times and any rollback calls. For
example, a failed thread registration can leave a process callback registered
if its rollback also fails. The row preserves both errors and the residual
mask. A subsequent stop retries the remaining registrations.

An explicit start prepares the event ring before callback registration.
Preparing an existing ring clears queued events and resets its sequence and
drop counters. This can already have happened when registration later fails.
Use `!timeline live status` to inspect an existing collection.

Guided timeline startup and `!kmon start` read the status before submitting
a start. They reuse an active collection. They start an idle one only when
it has no registrations, the queue and loss counters are zero, and the next
event sequence is one. If the status read fails or reports inconsistent fields,
prior events or pending cleanup, the controller skips the start. This check
and any resulting control run in order with this
controller's other live controls, including those on a second device handle.

When KMON startup fails after enabling live collection, automatic rollback
requires the detailed receipt for a fresh start on the same device-open epoch.
If this controller submits another live timeline control first, the receipt
expires for rollback. A guided or KMON caller that adopts the running
collection also retires that rollback authority. After a legacy acknowledgment, inspect
`!timeline live status` before explicit cleanup.

An older ABI 17 driver can return `legacy_acknowledged`. A malformed reply
records `outcome_unconfirmed`. Callback masks and per-callback statuses are
available only in a validated detailed reply. A transport failure preserves
the Win32 code. The flags describe the driver's own registration state. Host
request and return times bound the transaction. `effect_verified=false` means
the controller did not measure the effect on a target process. Last-handle
close and unload clean up inside the driver and have no returning controller
transaction.

For thread and image removal, Windows defines `STATUS_PROCEDURE_NOT_FOUND` as
an absent registration. The receipt retains that raw code. An unresolved
process removal retains its registration bit. If removal repeatedly fails at
final unload, the driver waits between retries before releasing its code and
ring. [Thread removal](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-psremovecreatethreadnotifyroutine)
[Image removal](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-psremoveloadimagenotifyroutine)

## Scenario: Live Process/Thread/Image Tracking

```text
!timeline

Answer yes to live callbacks when prompted.

... run the target process, create activity, or load the DLL/driver ...

!timeline
!timeline dashboard
```

If the live `dropped` counter increases or the dashboard shows high ring
pressure, treat the timeline as partial evidence. For long-running sessions,
auto-drain keeps copying live records into the timeline store until live
callbacks are turned off. Use the advanced live controls only when explicit
callback stop/clear/drain is required.

## Scenario: Snapshot Comparison

```text
!snapshot baseline /all /name before-test
!timeline

... reproduce the activity ...

!timeline
!timeline dashboard
```

The dashboard is the first inspection surface. When you run `!diff baseline`,
the diff findings are also copied into the timeline as `snapshot-diff`
milestones, so the next dashboard can show them beside live/TI evidence:

```text
!diff baseline /domain drivers /limit 50
!timeline dashboard
```

Use advanced reconcile only when you need text findings:

```text
!timeline reconcile snapshot /domain process /limit 50
!timeline reconcile snapshot /domain image /limit 50
```

The summary shows the snapshot's boot evidence and how many selected local
target events could be compared. A saved snapshot needs a verified local
receipt for the running boot. Importing the snapshot or its diff into the
timeline leaves those rows visible in queries and adds to `snapshot_events`.
Only the local kernel ring and qualified ETW headers contribute target events.

A `same-boot-generation` finding identifies an ETW header process by PID
and creation time. An event past a known exit produces a conflict. A
`candidate-only` finding reports matching endpoint
labels. When a snapshot endpoint has both a PID and an image, a single
observed endpoint must supply both. Image basenames can match across paths.
An unassessed record reports a coverage gap. A missing candidate applies
to the selected, retained rows. Check both loss counters and the snapshot's
domain warnings before interpreting it.

### Order captures from different collectors

Use two or more original v2 `.kncase` bundles and a clock witness signed by
their capture controller. Each decision gives the order of the two captures
when the controller's time bounds are disjoint. Overlap yields `unresolved`.

```powershell
$point = (Get-Content -Raw -LiteralPath $controllerPointFile).Trim()
$report = & $exe --offline '!kmon' relate @cases /clock-witness $witness $point /json | ConvertFrom-Json
$report.decisions | Select-Object left, right, witnessed_capture_order
```

`$cases` contains the bundle paths. `$witness` names the signed statement.
The order refers to the capture windows. The target relation and event times
remain separately available. [Witness fields and acquisition procedure](ARCHITECTURE.md#witnessed-capture-order)

### Check when original bundles were published

Set `$cases` to 2–32 original paths in the log root's `cases` directory.
Use the Windows user and installation that published the files.

```powershell
$receipts = Join-Path $logRoot 'case-publication-times'
$report = & $exe --offline '!kmon' relate @cases /publication-times $receipts /json | ConvertFrom-Json
$report.observations | Select-Object source_path, publication_receipt_status, publication_time
$report.decisions | Select-Object left, right, recorded_order, publication_order
```

A `bound` receipt matches the original file's identity and bytes. Its QPC
interval bounds the rename that assigned the final name. A missing receipt
or a copy with a different file ID leaves the time null. Compare
`recorded_order` for capture order and `publication_order` for the writer's
file publications. [Publication time and verification](ARCHITECTURE.md#original-bundle-publication-time)

### Check when observations reached the KMON index

Select 2–32 case paths in `$cases` and set `$logRoot` to their collection
directory. Run the query on the collecting Windows installation and account.

```powershell
$arrivals = Join-Path $logRoot 'case-arrival-times'
$report = & $exe --offline '!kmon' relate @cases /arrival-times $arrivals /json | ConvertFrom-Json
$report.observations | Select-Object source_path, arrival_basis, arrival_receipt_status, arrival_sequence
$report.decisions | Select-Object -Property left, right -ExpandProperty arrival_order
```

`local_admission_sample` gives the QPC interval around the collector's tick
read. Older originals distinguish `supplied_tick` from `index_fallback` even
when no timing receipt exists. After an index reset, `different_index_clock`
explains why two observations in the same collection can both have sequence 1.
[Arrival fields and comparison rules](ARCHITECTURE.md#kmon-index-arrival-time)

### Compare executable page generations

Use 2–32 original `.kncase` paths in `$cases`. For cases in separate log
directories, put copies of their `<original-name>.knmapping` receipts in one
directory and point `$mappings` there. Keep each receipt's original filename.
Run under the collecting Windows account and installation.

```powershell
$mappings = Join-Path $logRoot 'case-mapping-generations'
$report = & $exe --offline '!kmon' relate @cases /mapping-generations $mappings /json | ConvertFrom-Json
$report.observations | Select-Object source_path, mapping_receipt_status, mapping_key_conflict
$report.decisions | Select-Object left, right, mapping_comparison
```

`same_observed_generation` and `different_observed_generations` compare two
assignments for the same page range. A KMON restart can yield
`different_catalogs` even when both files record generation 1. A missing or
unverified receipt leaves the original available and the comparison
`unestablished`. [Catalog and receipt rules](ARCHITECTURE.md#executable-region-mapping-generations)

### Compare the recorded page bytes

Use the same originals and mapping receipt directory. Add `/page-content` to
get the byte differences for each comparable pair in the result page.

```powershell
$report = & $exe --offline '!kmon' relate @cases /mapping-generations $mappings /page-content /json | ConvertFrom-Json
$report.decisions | Where-Object { $null -ne $_.page_content } | Select-Object -Property left, right -ExpandProperty page_content
```

Follow `left_span_pointer` and `right_span_pointer` in the respective
originals. Each `differing_ranges` entry gives a zero-based byte offset from
`range_base` and a length. Equal pages have `differing_byte_count` of zero and
an empty list. A page with a difference at every other byte has 2,048 runs.
A null `page_content` means the pair lacks verified assignments for the same
range. A difference establishes what the two reads returned. Its writer,
the time of the write and any execution between reads remain unknown.

### Compare observed allocation bases

For a case named `one.kncase`, place `one.kncase.knmapping` and
`one.kncase.knallocation` in the same receipt directory. Using the same `$cases` and `$mappings`
as above, inspect each query and compare its allocation base across captures.

```powershell
$report = & $exe --offline '!kmon' relate @cases /mapping-generations $mappings /allocation-bases /json | ConvertFrom-Json
$report.allocation_assignment_policy
$report.observations | Select-Object source_path, allocation_receipt_status, reference_allocation_base, allocation_observation
$report.decisions | Select-Object left, right, mapping_comparison, allocation_comparison
```

`allocation_observation` contains the queried address, region base and length,
state, allocation base and time interval. A `MEM_FREE` observation has a null
base. `reference_allocation_base` comes from the case's original reference and
can still hold an earlier value. Missing allocation receipts leave
`allocation_comparison` at `unestablished`. With both receipts verified, a
pair can report equal bases, different bases or `free_region_observed`.
Equal endpoint bases leave the lifetime between the queries unresolved.

With `kn.allocation_read_assignment.v3`, a missing reference base stays null.
Two reads can share a generation while their later queries show
`different_observed_allocation_bases`. A changed base observed by the later
query closes that generation for subsequent reads. If two original references
claim different bases for the same catalog key, `mapping_key_conflict` flags
both even when the optional allocation receipts are missing. A query supplies
timing evidence for a conflict when an earlier read was verified before the
call and a later capture began after it ended. Older captures
display their originally assigned labels. Start a fresh `/allocation-bases`
query after upgrading to this policy.

### Find mapping observations between two page reads

Include the intermediate `.kncase` files in `$cases` before running the allocation-base
command above. For each pair, `mapping_history.queries` lists the qualifying native calls.

```powershell
foreach ($edge in $report.decisions) {
    $edge.mapping_history.queries | Select-Object @{n='left';e={$edge.left}}, @{n='right';e={$edge.right}},
        observation_id, begin_tick, end_tick, state, overlap_base, overlap_bytes
}
$report.observations | Select-Object id, source_path
```

Match `observation_id` to `id` to locate the original. `allocation_receipt_sha256`
identifies its `.knallocation` file and `receipt_pointer` locates the statement inside.
The native call must fall strictly between the two complete capture intervals. A query on a
neighboring page qualifies when its returned region covers the entire compared page.

`interruption_observed` means that Windows reported `MEM_RESERVE` (8192) or
`MEM_FREE` (65536) during that interval. Either contradicts continuous commitment.
Only `MEM_FREE` also contradicts continuous reservation. `committed_observed`
means all qualifying calls reported `MEM_COMMIT` (4096). A null contradiction field
leaves continuity unknown. `no_qualifying_query` means that none of the selected
calls qualified. `endpoint_order_unresolved` means the capture intervals touch or
overlap. Equal endpoint generation labels or bases can coexist with a verified interruption.

`endpoints_unqualified` means the two original page assignments could not be compared.
`conflicting_capture_records` marks an endpoint whose capture ID carries incompatible
session facts. Use `capture_identity_conflict` on the observations to find the affected originals.
[Windows memory states](https://learn.microsoft.com/en-us/windows/win32/api/winnt/ns-winnt-memory_basic_information)

### Check when a reference was observed and verified

Set `$exe` to the development executable, `$cases` to 2–32 retained originals
and `$logRoot` to their collection directory. Run on the collecting Windows
installation under the collecting account.

```powershell
$eventTimes = Join-Path $logRoot 'case-event-times'
$report = & $exe --offline '!kmon' relate @cases /event-times $eventTimes /json | ConvertFrom-Json
$report.observations | Select-Object source_path, reference_filetime, event_filetime, event_clock_receipt_status,
    @{Name='reference_origin'; Expression={$_.event_clocks.reference_clock_origin}}
$report.decisions | Select-Object -Property left, right -ExpandProperty event_clock_order
```

For an execution reference, `event_filetime` is the verifier's clock read.
A bound `etw_event_header` supplies the originating event's timestamp, and a
bound `local_surface_scan_start` supplies the beginning of a scan. Two
references can be queued in one order and verified in the opposite order.
A true `left_source_before_right_verifier` means the left event had already
reached the collector before the right verifier's clock read. A null leaves
that order unknown. [Clock origins and comparison rules](ARCHITECTURE.md#kmon-reference-and-verifier-clocks)

### Find references from one ETW delivery

Use the collecting account and installation. Set `$cases` to the originals
you want to compare and `$logRoot` to their collection directory.

```powershell
$eventTimes = Join-Path $logRoot 'case-event-times'
$report = & $exe --offline '!kmon' relate @cases /event-times $eventTimes /etw-deliveries /json | ConvertFrom-Json
$report.observations | Select-Object id, source_path, etw_delivery_receipt_status, etw_delivery_key_conflict
$report.decisions | Select-Object -Property left, right -ExpandProperty etw_delivery_relation
```

`same_ring_record` identifies references from one admission. For distinct
records, `ring_order` gives the subscriber's order within one generation.
A receipt from another subscriber or a restart has its own comparison scope.
If a key has conflicting native headers, check all flagged observations in
the report. [Delivery identity and verification](ARCHITECTURE.md#etw-ring-delivery-identity)

## Advanced Compatibility

Advanced commands remain available for scripting, text output, and explicit
source control:

```text
!timeline help advanced
```

The advanced surface includes:

```text
!timeline update [recent|all] [/limit <n>] [/snapshot] [/live]
!timeline status
!timeline clear
!timeline ingest ti [recent|all] [/limit <n>]
!timeline ingest observer
!timeline ingest snapshot [baseline|<path>]
!timeline live on|off|status|start|stop|clear|drain [/capacity <n>] [/limit <n>]
!timeline query [/source <name>] [/domain <name>] [/pid <PID>] [/limit <n>] [/oldest|/newest]
!timeline graph [/source <name>] [/domain <name>] [/pid <PID>] [/image <name>] [/limit <n>] [/oldest|/newest]
!timeline reconcile snapshot [baseline|<path>] [/source <name>] [/domain <name>] [/pid <PID>] [/limit <n>]
!timeline export <path> [/jsonl]
```

Prefer the simple surface unless a script, report, or automation specifically
needs the advanced text output.
