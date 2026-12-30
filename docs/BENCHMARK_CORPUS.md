# Corpus evaluation contract

`tools/evaluate-corpus.py` supports imported case-level declarations, replay
of Windows module-observation workloads, and a paired reading of a saved ETL. An imported
report records the hashes supplied by its author. A retained corpus checks
the bytes behind those hashes and can recover individual originals. For
whole-file cases it can also check the registered label against signed
release metadata. [Original retention](#retain-and-recover-imported-originals)
[Publisher file comparison](#verify-a-file-against-a-publishers-release)

The workload adapter reads
the retained files, checks controller and observer records against each other,
and calculates metrics for the two measured populations. The evidence layers
are `synthetic`, `owned_fixture`, `authorized_sample` and `independent_comparison`.

## Evaluate recorded model choices

On Windows, `tools/evaluate-claim-cohort.py` compares one or two local
model configurations on the same predeclared questions. It reads the
native files and the output of the
[wait](COMMAND_REFERENCE.md#review-a-local-model-proposal-for-a-wait),
[directory](COMMAND_REFERENCE.md#review-a-local-model-proposal-for-a-directory-request)
and [WCT](COMMAND_REFERENCE.md#review-a-local-model-proposal-for-a-wait-chain)
proposal commands. It never runs a model or opens a recorded target.
The evaluator covers file inputs. It cannot replay an enclosing lab
operation store, an image package or an IRP package.

### Register questions before inference

Keep the plan, private inputs, results and both digests outside the
checkout. Use an access-controlled directory on a fixed local volume.
Give each attempt a fresh directory and keep failed attempts. Freeze
the SHA-256 of the UTF-8 plan with an independent reviewer before
asking any questions. The evaluator cannot establish when a plan was
made, whether a worker ran or whether the labels are true.

Use `kn.claim_cohort_plan.v1` with two ordered arrays. Each entry in
`arms` specifies three lowercase SHA-256 values for the approved broker,
worker and model. Supply one or two distinct triples. Each entry in
`cases` identifies a question by `family`, `source_sha256`, `claim` and
the selection below. Register 1–64 questions. Repeating a question
with a different budget, policy or label is an error. Each original
digest belongs to one family.

| Family | Required selection and budget |
| --- | --- |
| `wait` | `slot` 0–15 and `max_lines` 0–32 |
| `io` | `generation` 1–8, Boolean `completion_port` and `max_lines` 0–128 |
| `wct` | Exact `policy`, `mutex_slot` 0–15 for mutexes or JSON null otherwise, and `max_views` 0–16 |

For every question, set `reference` to `supported`, `refuted` or
`unknown`. In `basis`, record the independent fixture observation or
why the label is unknown (1–1024 UTF-8 bytes). Keep this evidence out
of the model input. The unit is a claim about a particular selection.
Slots can alias and multiple questions can share an observation.

For example, suppose your fixture kept a manual-reset event signaled
through both samples and checked its state separately. Use the paths
and approved hashes from the
[wait command](COMMAND_REFERENCE.md#review-a-local-model-proposal-for-a-wait).
Set `$file` to the absolute journal path and `$pin` to its lowercase
SHA-256. Set `$work` to a new, empty private directory by absolute path.
Run from the repository root.

```powershell
$records = (New-Item -ItemType Directory -Path (Join-Path $work 'records') -ErrorAction Stop).FullName
$plan = Join-Path $work 'plan.json'
$package = Join-Path $work 'results.knclaims'
$utf8 = [Text.UTF8Encoding]::new($false)
function Save-ClaimRecord([string]$path, [string]$text) {
    $bytes = $utf8.GetBytes($text)
    $stream = [IO.File]::Open($path, [IO.FileMode]::CreateNew)
    try { $stream.Write($bytes, 0, $bytes.Length) } finally { $stream.Dispose() }
}
$arm = @{ exe_sha256=$exeSha256; worker_sha256=$workerSha256; model_sha256=$modelSha256 }
$case = @{ family='wait'; source_sha256=$pin; claim='first_snapshot_ready'; slot=0
           max_lines=32; reference='supported'; basis='Fixture held the manual event signaled throughout.' }
$study = @{ schema='kn.claim_cohort_plan.v1'; arms=@($arm); cases=@($case) }
Save-ClaimRecord $plan ($study | ConvertTo-Json -Depth 6 -Compress)
$hash = [Security.Cryptography.SHA256]::Create()
try { $planPin = [BitConverter]::ToString($hash.ComputeHash([IO.File]::ReadAllBytes($plan))).Replace('-', '').ToLowerInvariant() }
finally { $hash.Dispose() }
[IO.File]::Copy($file, (Join-Path $records "$pin.source"))
$planPin
```

### Exclude development originals from claim evaluation

Use this option on the recorded-choice path when you have development
plans. Before any evaluation attempts, gather the exact private v1 plans
used for development and their independently retained hashes. Include
plans with missing or failed attempts. Keep the development plans outside
the records directory. For signed execution, [bind this split to the
controller registration](#bind-a-development-split-to-signed-trials).

Set `$developmentPlan` to an absolute path and `$developmentPin` to its
lowercase SHA-256. Repeat the entire `--development-plan PATH SHA256`
group in `$prior` for each additional plan. Use 1–64 distinct plan
digests. Order does not matter.

```powershell
$evaluate = 'tools/evaluate-claim-cohort.py'
$prior = @('--development-plan', $developmentPlan, $developmentPin)
$registration = python -I -B $evaluate register-split --plan $plan --plan-sha256 $planPin @prior | ConvertFrom-Json
if ($LASTEXITCODE -ne 0 -or !$registration.split_sha256) { throw 'Check plans, hashes and overlapping originals' }
$registration
```

Check the evaluation digest, sorted development digests and distinct
original counts. Keep the returned `split_sha256` independently before
collecting answers. A source digest shared between plans on the same
side counts once. Any overlap across the two sides stops registration,
even if the family, selection, question, budget, arm or label changes.
Unknown labels and missing records do not remove a registered digest.

After [retaining decisions](#retain-each-decision), use the commands
below in place of the ordinary [seal and replay](#seal-and-replay)
commands. Set `$splitPin` from the independent record. Both commands
require the original development plans and their hashes. Keep them
available even after removing the evaluation directory.

```powershell
$screen = $prior + @('--split-sha256', $splitPin)
$sealed = python -I -B $evaluate seal --plan $plan --plan-sha256 $planPin --records $records --package $package @screen | ConvertFrom-Json
if ($LASTEXITCODE -gt 1 -or $sealed.split.split_sha256 -cne $splitPin) { throw 'Could not confirm screened publication' }
$sealed.package_sha256
```

Retain the package hash separately. Set `$packagePin` to that value on
the reviewing system and restore the other pins from the same study.

```powershell
$replayed = python -I -B $evaluate replay --plan-sha256 $planPin --package $package --package-sha256 $packagePin @screen | ConvertFrom-Json
if ($LASTEXITCODE -gt 1 -or $replayed.split.split_sha256 -cne $splitPin) { throw 'Screened replay unavailable' }
$replayed.scores
```

The v2 package carries the split hash. Sealing and replay both recheck
the declared sources and the bytes of each present original against the
development digests. A reused original filed under another name stops
the operation. Other missing or damaged evidence stays in the report
under the [usual scoring rules](#read-the-denominators). Running both
commands without split options selects v1, which has no exclusion check
and cannot read a v2 package.

With the development plans alone, this check covers byte identity. It cannot
detect an omitted development plan at first registration, related captures
with different bytes or tuning on similar workloads. It does not establish
the registration date or the independence of the labels.

### Exclude related claim sources across partitions

A new capture of a development scenario can have different bytes.
Before collecting answers, assign the sources to sample families and
independence groups. Keep variants of one sample in the same family.
Use one group for related runs even when their tasks or families
differ. Use stable identifiers with consistent spelling and case.

Prepare a private [benchmark corpus](#imported-input-schemas) in
`kn.benchmark_corpus.v1` with one case per distinct original in the
development and evaluation plans combined. Include originals that are
missing and those whose questions have unknown answers. Repeated
questions and repeated uses of the same original on one side need
only one case. The limits are 4,096 cases and 8 MiB for the whole file.

| Case field | Value for this check |
| --- | --- |
| `id` | A unique case identifier |
| `artifact_sha256` | The plan's `source_sha256` |
| `holes_sha256` | SHA-256 of the two ASCII bytes `[]` without a newline |
| `partition` | `development` for prior plans or `heldout` for the evaluation plan |
| `family`, `independence_group` | The sample family and the group of related runs |
| `task` | The source type in the plan's `family` field, one of `wait`, `io` or `wct` |
| `layer` | The corpus layer of that source. All heldout originals must share a layer |
| `unit`, `truth`, `truth_ref_sha256` | `case`, `unknown`, `null`. The roster supplies no answer key |

A sample family, independence group or source digest appearing in
both partitions stops registration. Cases with the wrong task or
partition, unlisted sources and extra cases also stop registration.
The check cannot discover undeclared relationships or omitted plans.
Group counts describe the supplied roster. They do not establish
statistical independence.

Use the variables from [development exclusion](#exclude-development-originals-from-claim-evaluation).
Start with only the development plan arguments in `$prior`. Set
`$corpus` to the absolute path and `$corpusPin` to its separately
retained lowercase SHA-256. Run this in place of the original
registration command.

```powershell
$prior += @('--split-corpus', $corpus, $corpusPin)
$registration = python -I -B $evaluate register-split --plan $plan --plan-sha256 $planPin @prior | ConvertFrom-Json
if ($LASTEXITCODE -ne 0 -or $registration.schema -ne 'kn.claim_cohort_split.v2' -or $registration.claim_corpus_sha256 -cne $corpusPin) { throw 'Check claim source groups' }
$registration | Format-List claim_evaluation_layer, development_originals, evaluation_originals, development_sample_families, evaluation_sample_families, development_independence_groups, evaluation_independence_groups, split_sha256
```

Verify the counts and layer before accepting the split digest. Keep
the corpus and plans outside the records directory and trial store.
Retain this extended `$prior` when building `$screen` for sealing,
replay and [signed execution](#bind-a-development-split-to-signed-trials).
The v2 package and signed registration bind the corpus through the
split digest. Omitting the corpus or changing its bytes breaks that
binding. Keep the corpus and all reports private.
[Validation and limits](VALIDATION.md#claim-corpus-partitions-on-2026-12-21)

### Score whole claim groups

A source with several correct answers can share a group with a source
that has a missing answer. To see how many groups passed in full,
add `--group-results` to a replay with the [registered corpus](#exclude-related-claim-sources-across-partitions).
Use the same package, hashes and `$screen` as above.

```powershell
$grouped = python -I -B $evaluate replay --plan-sha256 $planPin --package $package --package-sha256 $packagePin @screen --group-results | ConvertFrom-Json
if ($LASTEXITCODE -notin 0,1 -or $grouped.schema -ne 'kn.claim_group_results.v1' -or $grouped.split.split_sha256 -cne $splitPin) { throw 'Group results unavailable' }
$grouped.claim_independence_groups.scores
$grouped.claim_sample_families.scores
```

The option selects one private summary. The same option works with
`record-claim-cohort.py replay` on a signed snapshot and
`compare-claim-references.py adjudicate` on a [mixed reference archive](#freeze-references-for-a-mixed-cohort).
Check `claim_group_reference` before comparing scores. The two replay
commands use the plan's `reference`. Adjudication uses
`independent_reference`, retains the archive digest and counts conflicts
with submitted labels. A conflict never changes the replayed evidence.

The summary retains the original `complete` flag and exit code. Exit 0
can include wrong answers. Exit 1 returns a partial report with
the full roster. An invalid request returns 2 and unavailable output.
For detailed failures, repeat the command without the option.
`claim_report_sha256` covers the exact output of that command,
including its final LF, before any shell conversion.

Read `claim_independence_groups` and `claim_sample_families` separately.
Each view lists its groups in order of first appearance with one-based
`cases`, distinct source counts, known answers, conflicts with native
verdicts and per-arm question counts. The case list identifies membership
against the private roster. A question with a missing choice in one
order and an abstention in the other counts once in both diagnostics.
Only A and B count as answers. A correct answer must match a known
label. Verification also requires the evidence check to pass.
For [two orders](#compare-two-models-in-both-orders) the condition
must hold in both.

| Fraction | What the numerator counts |
| --- | --- |
| `fully_known` | Groups with labels for every question |
| `fully_answered` | Groups with answers to every question |
| `fully_correct` | Groups with every answer correct |
| `fully_verified` | Groups with every answer correct and verified |
| `fully_cpu_verified` | Fully verified groups with replayed CPU worker receipts for every answer |
| `fully_verified_known` | Same successes as `fully_verified`, restricted to groups with all labels known |

The denominator is every registered heldout group in the selected
view except for `fully_verified_known`, which uses only fully known
groups. A zero denominator gives a null value. A forced probe can
exercise verification but cannot earn CPU credit. Grouping depends on
declared relationships. These counts alone cannot establish independence
or forecast performance on other data. [Windows results](VALIDATION.md#whole-claim-groups-on-2026-12-21)

### Retain each decision

Preserve one `<source_sha256>.source` per distinct original. Save the
unchanged compact ASCII line from each proposal command with one LF.
Do not round-trip the output through a JSON formatter. Use
`<case>-<arm>.preview` and `<case>-<arm>.result` with plain one-based
decimal positions. The records directory accepts only these names.

```powershell
$tool = 'tools/propose-wait-claim.py'
$options = @('--exe', $exe, '--exe-sha256', $exeSha256, '--worker-sha256', $workerSha256,
             '--model', $modelPath, '--model-sha256', $modelSha256, '--journal', $file,
             '--sha256', $pin, '--slot', '0', '--claim', $case.claim, '--max-lines', '32')
$preview = python -I -B $tool preview @options
$rc = $LASTEXITCODE
if ($preview) { Save-ClaimRecord (Join-Path $records '1-1.preview') "$preview`n" }
if ($rc -eq 0) { $review = $preview | ConvertFrom-Json; $review | ConvertTo-Json -Depth 12 }
```

Read the request and its citations. Only run the next block after a
successful preview and explicit approval of this exact request.
For a deferral, error or declined review, skip to sealing.

```powershell
if ($rc -ne 0 -or !$review.review_sha256) { throw 'No review' }
$result = python -I -B $tool run @options --approve $review.review_sha256
if ($result) { Save-ClaimRecord (Join-Path $records '1-1.result') "$result`n" }
```

### Seal and replay

Stop all writers. Do not fill in missing files. Use a new package path
outside the records directory. Seal retains the exact plan and record
bytes, including malformed output, and records each absence as JSON
null. It refuses unexpected filenames, unreadable inputs, oversized
records and replacement of an existing destination. Limits are 128 KiB
for the plan, 128 KiB / 256 KiB / 1 MiB for wait / I/O / WCT originals,
64 KiB per preview, 2 MiB per result and 12 MiB total for records.
Keep the package private. Its base64 encoding provides no encryption.

```powershell
$evaluate = 'tools/evaluate-claim-cohort.py'
$sealed = python -I -B $evaluate seal --plan $plan --plan-sha256 $planPin --records $records --package $package | ConvertFrom-Json
if ($LASTEXITCODE -gt 1) { throw 'Could not confirm publication' }
$packagePin = $sealed.package_sha256
$packagePin
$sealed.scores
```

Retain the package digest independently. With both saved pins the next
command needs only the package and the matching replay tools. Both
commands accept private pipes or a console for stdout and stderr.
Exit 0 means complete replay with all assessments present. That
includes a rejected proposal or an abstention. Exit 1 returns a report
with gaps. Exit 2 means the operation was unavailable. Exit 3 means
an output failure. After a lost reply a package can already exist.
Preserve it for review before trusting any new digest.

```powershell
$replayed = python -I -B $evaluate replay --plan-sha256 $planPin --package $package --package-sha256 $packagePin | ConvertFrom-Json
if ($LASTEXITCODE -gt 1) { throw 'Replay unavailable' }
$replayed.questions
```

### Read the denominators

Each row reports the reference, the verdict from original evidence
and each arm's decision. A conflict stays visible. The checker cannot
change a reference. The following fractions give counts and a null
value when their denominator is zero.

| Metric | Numerator | Denominator |
| --- | --- | --- |
| `original_retention` | Nonempty originals matching their pins | Distinct registered original digests |
| `complete_replay` | Questions with complete original replay | All registered questions |
| `known_answer_accuracy` | Correct A or B answers | Valid A or B answers with known labels |
| `known_correct_yield` | Correct A or B answers | All known labels |
| `verified_correct_yield` | Correct answers also verified on complete replay | All known labels |
| `known_positive_precision` | Correct A answers | A answers with known labels |
| `positive_recall` | A answers to supported claims | All supported labels |
| `observed_positive_recall` | A answers within the observable subset | Supported labels with complete replay and a reviewable question |

The last measure still counts a missing answer on a reviewable question.
`paired_correct` partitions the same questions into both correct, first
only, second only, neither and unknown. C, errors, deferrals and missing
attempts earn no credit. A recorded A or B can match a reference even
when the checker rejects it. Inspect `verified_correct_yield` and the
individual [replay results](VALIDATION.md#recorded-model-choice-evaluation)
before interpreting raw agreement.

## Record signed local broker executions

Use `tools/record-claim-cohort.py` on Windows when a reviewer needs to
check which broker processed a question. It uses the same
[plan and labels](#register-questions-before-inference) and
[scoring rules](#read-the-denominators) as the recorded-answer evaluator.
Use a dedicated controller with a private Ed25519 signing key. Reserve
a new challenge for each registration. The verifier must obtain both
the plan digest and the SHA-256 of the controller's 32 raw public-key
bytes independently.

Start with the preceding manual event example **after** writing its
plan and copying the journal, **before** asking the model. The records
folder supplies only the files named `<source_sha256>.source`. The
controller ignores other names. A missing original becomes a permanent
gap in this registration. A present file must match its expected digest.
The selected trial uses the registered bytes even if the original files
are gone.

Use the Python environment for the
[Windows event reader](#capture-and-verify-a-windows-event-reader-run)
with `cryptography==50.0.2`. Set `$python` to its interpreter.
Use a dedicated, access-controlled, unencrypted Ed25519 PKCS#8 PEM
file at `$signingKey`, outside the source, program and store directories.
Keep the key on the controller. Set `$controllerPin` to the independently
approved public-key digest and `$challenge` to the verifier's new
32-byte random challenge. All digests and the challenge use lowercase
hex. Keep the private store and snapshots on a local fixed volume.

```powershell
$tool = 'tools/record-claim-cohort.py'
$store = Join-Path $work 'controller'
$snapshot = Join-Path $work 'trial.knclaims'
$trust = @('--plan-sha256', $planPin, '--controller-sha256', $controllerPin, '--challenge', $challenge)
$local = @('--store', $store)
$sign = @('--signing-key', $signingKey)
$registration = & $python -I -B $tool register @trust @local @sign --plan $plan --sources $records | ConvertFrom-Json
if ($LASTEXITCODE -gt 1) { throw 'Registration unavailable' }
$registration
```

Check the number of questions, arms and missing originals. Save
`registration_sha256` with the verifier before proceeding. If the
registration reply was lost, `status` can recover the digest under the
same plan, public key, user and challenge. The status report includes every
registered question, including those with no recorded answer.

### Bind a development split to signed trials

When development plans exist, [register the split](#exclude-development-originals-from-claim-evaluation)
before recording any trials. Use the same evaluation plan for both
registrations. Have the verifier retain the split digest, exact
development plans and their pins outside the trial store. Include
failed and unanswered cases when assembling the plans.

Set `$splitPin` from the verifier's record and `$prior` to the same
development plan arguments used for `register-split`. Include the
[corpus path and digest](#exclude-related-claim-sources-across-partitions)
if you registered related sources. Build the following array once.
Pass `@screen` after the action in **every**
`record-claim-cohort.py` command for this study. For example, to
register the broker with the variables from the preceding example,
replace its registration command with this one. Use a fresh store.

```powershell
$screen = $prior + @('--split-sha256', $splitPin)
$registration = & $python -I -B $tool register @screen @trust @local @sign --plan $plan --sources $records | ConvertFrom-Json
if ($LASTEXITCODE -gt 1 -or $registration.split.split_sha256 -cne $splitPin) { throw 'Check signed registration' }
$registration.registration_sha256
$registration.split
```

The same options work with worker receipts, cost accounting and two
orders. Keep the usual role and order arguments on `register`. Check the
returned counts and pins before approving any question. Use the signed
registration digest for trial approvals. The split digest cannot serve
as approval.

Use `@screen` on `preview`, `run`, `status`, `seal` and `replay`. Restore
the development files on the verifying system if needed. Paths may
change. With both snapshot pins, a reviewer can run the following
command without the controller store or signing key.

```powershell
$replay = & $python -I -B $tool replay @screen @trust @registered --package $snapshot --package-sha256 $snapshotPin | ConvertFrom-Json
if ($LASTEXITCODE -gt 1 -or $replay.split.split_sha256 -cne $splitPin) { throw 'Check signed replay' }
$replay.split
$replay.confirmed_brokers
```

Also pass `@screen` to the `adjudicate` action of the wait, I/O, WCT
and mixed reference tools. Only mixed adjudication accepts the
two-order snapshot. The checked split is in `execution.split` in each
reference comparison. Reference preparation and standalone reference
replay take no split arguments.

A missing development plan or required corpus, a changed digest or
any shared original stops the operation. Leave existing reservations
in place. Omitting the split options selects the original registration
formats. Those formats cannot replay a screened registration. These
checks cover only the plans that the reviewer included at initial
registration.

### Approve a single registered trial

Set `$registrationPin` to the digest accepted by the verifier. Supply
the broker and model paths explicitly. The selected arm fixes the
three approved hashes. A preview never asks the model a question.

```powershell
$registered = @('--registration-sha256', $registrationPin)
$trial = @('--case', '1', '--arm', '1', '--exe', $exe, '--model', $modelPath)
$offer = & $python -I -B $tool preview @trust @local @registered @trial | ConvertFrom-Json
if ($LASTEXITCODE -ne 0) { throw 'No executable offer' }
$offer | ConvertTo-Json -Depth 16
```

Check the registration, question, source identity, observation budget,
artifacts and proposed witnesses. Only after approving this exact
offer, pass the outer `approval_sha256`. The approval is specific to
one registration, question and arm.

```powershell
$reply = & $python -I -B $tool run @trust @local @registered @trial @sign --approve $offer.approval_sha256 | ConvertFrom-Json
if ($LASTEXITCODE -gt 1) { throw 'Check status before taking further action' }
$reply.execution
$reply.assessment.outcome
```

A private admission file reserves the slot before broker launch.
A second run for the same slot is refused. The store serializes calls
and snapshots. A busy store can be inspected after the active operation
ends. If the reply was lost, use the following read command. Never
delete or replace a reservation to retry a question.

```powershell
$status = & $python -I -B $tool status @trust @local | ConvertFrom-Json
if ($LASTEXITCODE -gt 1) { throw 'Status unavailable' }
$status.registration_sha256
$status.questions[0].attempts[0].execution
```

`not_recorded` means no admission was found. `unknown` means there was
an admission but no signed return. Neither one establishes whether a
broker ran. A failed launch, unusable reply or timeout earns no credit.
`answered` includes abstentions and answers rejected by the evidence
checker. Keep every attempt when assessing a new registration.

### Verify a signed snapshot

Seal a snapshot to a new file outside the store. This operation can
include unknown outcomes and unfilled slots. It leaves the store open
for other registered questions. Each snapshot has its own digest.

```powershell
$sealed = & $python -I -B $tool seal @trust @local @registered @sign --package $snapshot | ConvertFrom-Json
if ($LASTEXITCODE -gt 1) { throw 'Snapshot unavailable' }
$sealed.package_sha256
$sealed.confirmed_brokers
```

Use the independently retained `$snapshotPin`, `$registrationPin` and
`$trust` values for replay. It needs the snapshot and matching tools.
For a screened registration, also supply the development plans and
split pin [as above](#bind-a-development-split-to-signed-trials).
The signing key, source directory, live targets, store and broker are
all unnecessary on the verifier.

```powershell
$replay = & $python -I -B $tool replay @trust @registered --package $snapshot --package-sha256 $snapshotPin | ConvertFrom-Json
if ($LASTEXITCODE -gt 1) { throw 'Invalid or unavailable snapshot' }
$replay.confirmed_brokers
$replay.scores
```

Exit 1 records gaps in registration, a deferred preview, a run without
a fully verified answer or an incomplete evaluation. Exit 0 indicates
success for that operation. A complete evaluation may contain incorrect
answers. Exit 2 indicates invalid or unavailable input or operation.
Exit 3 indicates an output failure. Keep stdout and stderr on private
pipes or a console. An output failure can occur after publication.

`execution_authenticated` covers the controller's signed evidence of a
matched **broker** process and lifetime for every slot. Inspect
`confirmed_brokers` for partial coverage. This is separate from the
model's answer, verification of the cited evidence and the accuracy
of the reference. The default registration pins worker and model
bytes. [Worker registration](#record-a-worker-decision) adds a
process record and a replayable decision. These checks assume a trusted
controller, key custody and preservation of the store. They cannot
detect a dishonest signer, a rollback before sealing or a false label.
[Recording checks and limits](VALIDATION.md#signed-local-broker-executions)

## Compare two models in both orders

Use a new [signed trial store](#record-signed-local-broker-executions).
The two arms must pin different GGUF files and the same broker and
worker. For independent scoring, [freeze the references](#freeze-references-for-a-mixed-cohort)
first and use the resulting plan, sources and challenge. Set the same
Python environment, controller pin and private paths as for signed
trials. The following example starts with arm 1.

```powershell
$tool = 'tools/record-claim-cohort.py'
$store = Join-Path $work 'controller'
$snapshot = Join-Path $work 'trial.knclaims'
$trust = @('--plan-sha256', $planPin, '--controller-sha256', $controllerPin, '--challenge', $challenge)
$local = @('--store', $store)
$sign = @('--signing-key', $signingKey)
$roles = @('--worker-receipt', 'cpu', '--worker-receipt', 'cpu', '--cost-first-arm', '1', '--reverse-repeat')
$registration = & $python -I -B $tool register @trust @local @sign @roles --plan $plan --sources $records | ConvertFrom-Json
if ($LASTEXITCODE -gt 1) { throw 'Repeat registration unavailable' }
$registration.registration_sha256
$registration.repeat_order
$registration.slots
```

Retain the approved registration digest separately. For each dispatch,
[preview and approve the slot](#approve-a-single-registered-trial) with
the matching model file. Include `--round 1` or `--round 2` on both
`preview` and `run`. Check the case, arm, round, position, gaps and
the exact approval digest each time. An admission closes earlier
gaps and an interrupted admission remains occupied.

| Question | Round 1 arms | Round 2 arms |
| --- | --- | --- |
| 1, 3, 5 and subsequent odd questions | 1 then 2 | 2 then 1 |
| 2, 4, 6 and subsequent even questions | 2 then 1 | 1 then 2 |

Complete both rounds for a question before starting the next.
Choosing `--cost-first-arm 2` exchanges the two rows. The two
`--worker-receipt` values must match. Two probe roles exercise the
test fixture and earn no CPU execution credit.

[Seal and retain the snapshot digest](#verify-a-signed-snapshot).
The verifier uses the approved trust arguments and these pins.

```powershell
$check = @('--registration-sha256', $registrationPin, '--package', $snapshot, '--package-sha256', $snapshotPin)
$report = & $python -I -B $tool replay @trust @check | ConvertFrom-Json
if ($LASTEXITCODE -gt 1) { throw 'Repeat replay unavailable' }
$report.replayed_cpu_choices
$report.repeated.overall.arms
$report.repeated.overall.paired_costs
$report.rounds[0].costs.overall.arms
$report.rounds[1].costs.overall.arms
```

`replay` uses the submitted labels. To use the independent labels,
run `compare-claim-references.py adjudicate` with the frozen archive
and the same snapshot. Its `repeated.reference` is
`independent_reference`. See `round_scores` for each round and
`repeated.by_family` for the grouped comparison. Keep the reports,
costs and archives private.

Read `both_receipts`, `same_choice`, `changed_choice` and
`missing_pair` together. Two abstentions agree but earn no correct
answer. `both_correct_known` uses all known labels as its denominator.
`both_verified` includes all registered questions in its denominator.
`all_claims_verified_twice` counts distinct originals. A missing
measurement leaves the comparison incomplete even if the answer
receipts survive.

For each [dispatch metric](#measure-dispatch-costs), subtract arm 1
from arm 2 within each round and average the two differences for the
question. Only questions with all four costs and matching prompts
enter `paired_costs.both_orders`. The mean and median across those
questions use exact numerator and denominator strings. Both are null
when no question qualifies. Review the individual rounds for spending
on failures. Repeated questions share evidence and do not supply
independent samples. See the [two-model observations](VALIDATION.md#repeated-model-comparisons).

## Measure dispatch costs

Use this option with [worker receipts](#record-a-worker-decision)
when the question is how much work a local dispatch consumed.
Start with the plan, private directory, controller key, challenge and
approved hashes from [signed trials](#record-signed-local-broker-executions).
Keep the full store and reports private. The following example
registers one CPU arm in a new store.

```powershell
$tool = 'tools/record-claim-cohort.py'
$store = Join-Path $work 'controller'
$snapshot = Join-Path $work 'trial.knclaims'
$trust = @('--plan-sha256', $planPin, '--controller-sha256', $controllerPin, '--challenge', $challenge)
$local = @('--store', $store)
$sign = @('--signing-key', $signingKey)
$roles = @('--worker-receipt', 'cpu', '--cost-first-arm', '1')
$registration = & $python -I -B $tool register @trust @local @sign @roles --plan $plan --sources $records | ConvertFrom-Json
if ($LASTEXITCODE -gt 1) { throw 'Cost registration unavailable' }
$registration.registration_sha256
$registration.cost_plan
```

For two CPU arms supply `--worker-receipt cpu` twice in plan order.
Choose the first arm before seeing answers. Starting with arm 1
gives order 1 then 2 on odd questions and 2 then 1 on even questions.
Starting with 2 reverses that order. Retain the registration digest
independently. [Preview and approve](#approve-a-single-registered-trial)
one slot at a time, on the registration boot with the same runtime.
Check `offer.order`, including the position, prefix digest and counts
of skipped slots and lost replies. Approving a later slot closes the
earlier gaps. Refresh a stale preview after intervening work. An
admission without a reply remains occupied.

[Seal the snapshot](#verify-a-signed-snapshot) and retain its digest.
On the verifier, use the approved pins and the same trust arguments
to replay the package.

```powershell
$check = @('--registration-sha256', $registrationPin, '--package', $snapshot, '--package-sha256', $snapshotPin)
$report = & $python -I -B $tool replay @trust @check | ConvertFrom-Json
if ($LASTEXITCODE -gt 1) { throw 'Cost replay unavailable' }
$report.costs.complete
$report.costs.overall.arms
$report.costs.overall.paired
$report.costs.overall.by_first_arm
$report.costs.by_family
```

Read the arm totals with their metric coverage. Each denominator
includes every registered question in the group. A measured launch
failure or timeout contributes to actual spending. A skipped trial or
lost reply supplies no measurement. A failed peak query can leave CPU
and I/O available. Missing costs keep the report incomplete and give
exit 1 even when every answer was recorded. Accounting completeness
alone says nothing about answer quality.

| Metric | Interpretation |
| --- | --- |
| `elapsed_ns` | Time from broker launch attempt through the broker result or failure |
| `window_ns` | Enclosing interval including job samples and the wait for remaining members |
| `user_100ns`, `kernel_100ns` | Job CPU time consumed between samples in units of 100 ns |
| Operations and bytes | Read, write and other job I/O counter differences, including cached and pipe activity |
| `peak_job_bytes` | Highest job commit observed across attempts, including the controller |

The job includes the recording process, broker, worker and any console
hosts. Avoid adding the broker or worker CPU times a second time.
Registration, prompt review, pre-dispatch file hashing and snapshot
publication fall outside the sampled interval. The job peak is an
absolute high-water mark. It does not measure incremental resident
memory. I/O counters cannot isolate physical disk traffic.

For two arms, `paired.eligible` counts questions with matching prompts,
the same worker role, both worker receipts and complete costs on both
sides. Correctness and abstention do not filter the pairs. Probe
differences describe the controlled fixture only. Different roles
have no paired deltas. For each metric, `arm2_minus_arm1` gives the
sum of paired differences and twice their median as signed decimal
strings. Divide the latter by two. An empty comparison has null
statistics. Check each starting order separately. Alternation cannot
eliminate cache, scheduling or load effects. See [Windows checks](VALIDATION.md#signed-dispatch-costs).

## Record a worker decision

Use this option for a new [signed registration](#record-signed-local-broker-executions)
when each trial must carry a worker receipt. Use a broker and worker
built with receipt support. Check the approved worker digest and its
role before registration. The CPU worker runs a local decode. The
separate test probe supplies controlled choices. Keep the receipt,
scores, process identities and both archives private.

From the repository root use the same Python environment, plan, pins,
sources, key, challenge and private work directory as for signed trials.
For a [mixed cohort](#freeze-references-for-a-mixed-cohort), first
prepare and replay the frozen references and use the resulting
challenge. Run the following registration once in a fresh store. The
example uses one CPU arm.

```powershell
$tool = 'tools/record-claim-cohort.py'
$store = Join-Path $work 'controller'
$snapshot = Join-Path $work 'trial.knclaims'
$trust = @('--plan-sha256', $planPin, '--controller-sha256', $controllerPin, '--challenge', $challenge)
$local = @('--store', $store)
$sign = @('--signing-key', $signingKey)
$roles = @('--worker-receipt', 'cpu')
$registration = & $python -I -B $tool register @trust @local @sign @roles --plan $plan --sources $records | ConvertFrom-Json
if ($LASTEXITCODE -gt 1) { throw 'Worker registration unavailable' }
$registration.registration_sha256
$registration.worker_receipts
```

For two arms, supply the flag twice in plan order. For example,
`--worker-receipt cpu --worker-receipt probe` assigns the second arm
to a separately pinned test probe. Without this option the controller
uses the original broker-only registration. A registered slot cannot
switch modes. Older tools that lack receipt support cannot service a
witnessed trial.

Independently retain the returned registration digest as
`$registrationPin`. [Review each trial](#approve-a-single-registered-trial),
including `offer.worker_receipt`. Approve only the exact offer and
[seal the answers](#verify-a-signed-snapshot). On the verifier supply
the approved snapshot digest as `$snapshotPin` and the matching
`$trust`, `$registrationPin` and `$snapshot` values.

```powershell
$check = @('--registration-sha256', $registrationPin, '--package', $snapshot, '--package-sha256', $snapshotPin)
$report = & $python -I -B $tool replay @trust @check | ConvertFrom-Json
if ($LASTEXITCODE -gt 1) { throw 'Worker replay unavailable' }
$report.confirmed_brokers
$report.confirmed_workers
$report.replayed_cpu_choices
$report.questions[0].attempts[0].execution.worker
```

`execution_authenticated` always refers to broker coverage.
`worker_execution_authenticated` requires a matching process and
decision receipt for every registered slot, including probe slots.
`confirmed_workers` counts both roles. `replayed_cpu_choices` counts
only CPU choices whose scores reproduce the returned token. An
abstention still records a worker execution. Missing returns, invalid
frames or the wrong role earn no worker credit. The admission remains
occupied after interruption. Inspect `status` before taking any
further action.

For an independent comparison, each arm's
`replayed_cpu_verified_over_registered` additionally requires that
the answer agree with the independent reference and pass native
verification. The denominator includes every registered question
for that arm in the selected scope. See the [frame format](ARCHITECTURE.md#evidence-from-a-model-worker)
and [development checks](VALIDATION.md#recorded-worker-decisions)
for trust limits and replay controls.

## Check wait answers against parent probes

A signed answer can agree with the journal and still describe the
wrong slot. On Windows, `tools/wait-claim-references.py` checks the
effect on the parent's own objects after the child exits. It can
[explain a disagreement](VALIDATION.md#owner-probes-and-model-answers)
between the submitted label, the journal and the answer. None of
these commands runs a model or performs another wait.

### Retain an independent wait reference

Start with the [local lab wait](COMMAND_REFERENCE.md#recover-a-local-lab-wait-operation)
example with `any`, `auto:1` and `sem:2:3`. Keep the lab store path
in `$labStore`. Obtain the operation ID, approved request digest and
the final head and journal digests from a trusted record of that run.
Use `$id`, `$requestPin`, `$headPin` and `$journalPin` for those values.
The parent checked both objects after the child exited. The request
allowed those checks to consume the remaining signals and permits.

Use a fresh private directory `$work` on a local fixed volume. Set
`$exeSha256`, `$workerSha256` and `$modelSha256` to the approved
[model configuration](COMMAND_REFERENCE.md#review-a-local-model-proposal-for-a-wait)
and `$python` to the [signed controller interpreter](#record-signed-local-broker-executions).
The following example leaves the submitted label unknown. Keep the
plan, manifest, outputs and hashes private.

```powershell
$refTool = 'tools/wait-claim-references.py'
$records = Join-Path $work 'references'
$manifest = Join-Path $work 'bindings.json'
$plan = Join-Path $work 'plan.json'
function Save-WaitStudyFile([string]$path, $value) {
    $bytes = [Text.Encoding]::UTF8.GetBytes(($value | ConvertTo-Json -Compress -Depth 8))
    $stream = [IO.File]::Open($path, [IO.FileMode]::CreateNew)
    try { $stream.Write($bytes, 0, $bytes.Length) } finally { $stream.Dispose() }
    $hash = [Security.Cryptography.SHA256]::Create()
    try { [BitConverter]::ToString($hash.ComputeHash([IO.File]::ReadAllBytes($path))).Replace('-', '').ToLowerInvariant() }
    finally { $hash.Dispose() }
}
$arm = @{ exe_sha256=$exeSha256; worker_sha256=$workerSha256; model_sha256=$modelSha256 }
$question = @{ family='wait'; source_sha256=$journalPin; slot=0; max_lines=32
               claim='slot_selected_by_wait'; reference='unknown'; basis='Check owner probes separately.' }
$planPin = Save-WaitStudyFile $plan @{ schema='kn.claim_cohort_plan.v1'; arms=@($arm); cases=@($question) }
$binding = @{ operation=$id; request_sha256=$requestPin; head_sha256=$headPin; journal_sha256=$journalPin }
$manifestPin = Save-WaitStudyFile $manifest @{ schema='kn.wait_reference_manifest.v1'
                                              plan_sha256=$planPin; bindings=@($binding) }
$planPin
$manifestPin
```

Check the two files and retain their digests independently before
evaluating answers. The manifest must bind at least one distinct wait
journal from the [cohort plan](#register-questions-before-inference).
Use one binding per operation and journal, even for several questions
on that wait. Each manifest covers one store. The plan and manifest
can each occupy 128 KiB. The combined checkpoint limit is 12 MiB.

```powershell
$roster = @('--manifest-sha256', $manifestPin)
$collected = & $python -I -B $refTool collect @roster --manifest $manifest --plan $plan --store $labStore --out $records | ConvertFrom-Json
if ($LASTEXITCODE -gt 1) { throw 'Reference collection failed' }
$collected.archive_sha256
$collected.operations
$collected.questions
```

The command creates a new private folder outside the lab store.
It publishes a `<source_sha256>.source` file for each recovered journal
and publishes `references.knclaims` last. Keep its approved digest
as `$archivePin`. An interrupted folder without this archive is
incomplete. Use a fresh folder to read the same pinned records again.
A missing operation leaves an explicit gap. A broken chain or a
different head fails the read. A partial operation needs a pinned
journal starting with the recorded offer.

### Compare parent probes with a signed answer

Use the preceding `$plan`, `$planPin` and `$records` directly in the
[signed registration](#record-signed-local-broker-executions). Review
and approve each question separately, then [seal the answers](#verify-a-signed-snapshot).
The reference archive alone suffices for `replay`. For `adjudicate`,
also supply the signed snapshot and the independently retained controller,
challenge, registration and snapshot values. Neither reader requires
the lab directory, signing key, model or executables.

```powershell
$archive = Join-Path $records 'references.knclaims'
$evidence = @('--archive', $archive, '--archive-sha256', $archivePin, '--manifest-sha256', $manifestPin)
$owner = & $python -I -B $refTool replay @evidence | ConvertFrom-Json
if ($LASTEXITCODE -gt 1) { throw 'Reference replay failed' }
$owner.adjudicated_claims
$checks = @('--controller-sha256', $controllerPin, '--challenge', $challenge,
            '--registration-sha256', $registrationPin, '--package', $snapshot, '--package-sha256', $snapshotPin)
$comparison = & $python -I -B $refTool adjudicate @evidence @checks | ConvertFrom-Json
if ($LASTEXITCODE -gt 1) { throw 'Signed comparison failed' }
$comparison.questions
$comparison.execution.scores
$comparison.owner_scores
```

For an operation prepared with [one parent signal](COMMAND_REFERENCE.md#signal-one-object-during-a-lab-wait),
include the same request, final checkpoint and child journal digests.
The owner reader adds one available unit at the approved slot only
when the parent's call succeeded and its handle checks passed.
It then tests for actual consumption in the final probes. A failed or
unconfirmed call leaves the effect unknown. A manual event by itself
still gives no independent success label. The native timing conclusion
does not enter the decrement calculation.

The [owner rule](ARCHITECTURE.md#checking-the-effect-of-an-owned-wait)
can adjudicate `wait_satisfied`, `slot_selected_by_wait` and
`wait_consumed_signal_or_permit`. Other claims, sources outside the roster,
inconclusive probes and missing records keep their positions as unknown.
The `execution` member preserves the original signed evaluation.
`owner_scores` and `paired_owner_correct` use only the independent
labels. Missing answers earn no credit. `verified_over_registered`
counts verified correct answers over **all** registered questions,
including unknowns. A zero denominator yields null.

Exit 0 requires coverage of every question, agreement of the available
labels with complete native evidence, verified lab operations and,
for adjudication, a complete signed evaluation. Wrong model answers
can occur in a complete evaluation. Exit 1 retains a valid report with
gaps or conflicts. Exit 2 indicates invalid input or an unavailable
operation. Exit 3 indicates an output failure. Keep both output streams
on a console or private pipes. The checks rely on independent custody
of the unsigned checkpoint hashes and a trusted lab parent. They
cannot authenticate the lab host or establish what happened on other
objects or in another process.

## Check directory completions

Use `tools/io-claim-references.py` on Windows to compare a final Win32
result with the original status block and a second thread's completion
packet. The tool reads existing evidence. It requires no live directory,
broker, model or signing key. Run it from the repository root with a
private console or pipes. Keep the journals, digests and reports private.

### Read a single journal

Set `$python` to the interpreter, `$journal` to the retained file and
`$journalPin` to its separately recorded SHA-256. Use the original JSONL
bytes from `--io-lifecycle` with either `--basic-change-witness` or
`--timed-change-witness`, followed by `--terminal-port`, the wait budget
and two distinct owned directories. The requests must both have been
pending at the initial probe. The `--terminal-event` variant preserves
the status words alone. The separate `--completion-port` protocol does
not provide this pair of observations.

```powershell
$ioTool = 'tools/io-claim-references.py'
$original = @('--journal', $journal, '--journal-sha256', $journalPin)
$observed = & $python -I -B $ioTool journal @original | ConvertFrom-Json
if ($LASTEXITCODE -gt 1) { throw 'I/O journal unavailable' }
$observed.coverage
$observed.requests
```

`coverage` counts requests with a qualified outcome from both channels.
A Win32 mismatch leaves that outcome visible and marks the journal
incomplete. Check `win32_matches` for differences including a wrong
byte count. A missing packet, repeated key or mismatched context
disqualifies the port. When the port is bound but a packet disagrees
with its status block, only that request loses its outcome. Treat an
event-only observation as insufficient for this comparison.

### Compare signed directory answers

In a [claim plan](#record-signed-local-broker-executions), use family
`io`, `generation` 1 or 2, `completion_port` false and the exact source
digest. The issuer waited on events. The private port provided a second
observation. Only `final_io_succeeded` and `final_io_aborted` can receive
a reference here. Choose the original line budget before collection.

After [sealing the answers](#verify-a-signed-snapshot), supply the
approved plan, controller, registration and snapshot digests and the
original challenge. The signed path needs the same Python environment
as signed replay. All journals come from the snapshot.

```powershell
$ioTool = 'tools/io-claim-references.py'
$checks = @('--plan-sha256', $planPin, '--controller-sha256', $controllerPin,
            '--challenge', $challenge, '--registration-sha256', $registrationPin,
            '--package', $snapshot, '--package-sha256', $snapshotPin)
$comparison = & $python -I -B $ioTool adjudicate @checks | ConvertFrom-Json
if ($LASTEXITCODE -gt 1) { throw 'Signed I/O comparison failed' }
$comparison.corroborated_io_sources
$comparison.adjudicated_claims
$comparison.questions
$comparison.execution.scores
$comparison.terminal_scores
```

Read `execution` for the original signed evaluation. Each question
shows its separate `terminal_reference`, `submitted_conflict` and
`native_conflict`. Questions about the same result share one
`terminal_evidence_id`. The source fraction counts distinct I/O digests
with both requests corroborated and matching Win32 results. The claim
fraction uses every registered question, including other families.
`terminal_scores` and `paired_terminal_correct` keep unknown references
and missing attempts visible. `verified_over_registered` counts only
answers that match the new reference and passed original verification.
An independent label cannot repair a deferred or refused answer.

Exit 0 means the observations agree and the requested check is complete.
An incorrect answer can still occur in a complete evaluation. Exit 1
retains gaps, unsupported cases or disagreements. Exit 2 means invalid
or unavailable input. Exit 3 means output failed. Both channels rely on
the same collector and host. A controller signature binds the retained
bytes and execution records. It cannot certify the collector or explain
the cause of cancellation.

## Check wait paths against participant journals

For a [cooperative mutex capture](COMMAND_REFERENCE.md#measure-overlapping-mutex-waits-and-their-outcomes),
keep the complete capture file alongside the WCT bytes used for the
model. The two participants record which mutex they held and when they
entered and returned from each wait. The reference check uses those
records to test the direct paths in the original Windows Wait Chain
Traversal (WCT) queries.

### Inspect one captured run

From the repository root, set `$python` to the interpreter, `$file`
to the private capture and `$pin` and `$readerPin` to the independently
retained capture and collector SHA-256 values. Use a private console or
pipes. Both commands below read saved data and never run the collector
or the model.

```powershell
$wctTool = 'tools/wct-claim-references.py'
$study = @('--collector-sha256', $readerPin, '--capture', $file, $pin)
$reference = & $python -I -B $wctTool check @study | ConvertFrom-Json
if ($LASTEXITCODE -gt 1) { throw 'Participant evidence unavailable' }
$reference.sources[0].references
$reference.sources[0].scope_gaps
```

The reader checks three questions in `kn.wait_process_claim_policy.v1`.

| Question | Independent support |
| --- | --- |
| `primary_wait_path_to_selected_peer` | A direct mutex wait within the participant's call and the peer's ownership |
| `reciprocal_wait_paths_in_overlapping_calls` | Both directions observed with blocked endpoints in overlapping parallel queries |
| `reciprocal_wait_paths_in_consecutive_rounds` | The same two wait attempts qualify in adjacent rounds with the requested pause |

A participant that never called a peer wait can rule out its direction
only if all planned rounds have successful root-only observations for
that participant during its ownership. This can refute both reciprocal
claims in a one-way run. A missing query, a timeout alone or a failed
actor cannot establish absence. Unresolved questions remain unknown.
A new attempt after a timeout cannot extend the preceding pair.

### Register and check signed answers

Use the source digest returned by the check for the original WCT source
in the claim plan. To prepare one file in a private records directory
`$records`, choose a new path and extract the original bytes.

```powershell
$sourcePin = $reference.sources[0].source_sha256
$sourceFile = Join-Path $records ($sourcePin + '.source')
$extract = @('extract', '--capture', $file, '--sha256', $pin, '--source', 'wct', '--output', $sourceFile)
$saved = & $python -I -B tools/measure-mutex-waits.py @extract | ConvertFrom-Json
if ($LASTEXITCODE -gt 1 -or $saved.source_sha256 -ne $sourcePin) { throw 'Different WCT source' }
```

Use family `wct`, that process policy, `mutex_slot` null and a view
budget of 16 to cover eight paired rounds. Register each question and
its original label before dispatch. Keep labels unknown when no
separate answer was submitted. [Approve and seal the signed trials](#record-signed-local-broker-executions)
and retain their trust values independently. On the verifier, use the
same Python environment as signed replay. For several registered WCT
sources, repeat the `--capture` file and digest pair in `$study` for
each matching capture. Use one pinned collector, at most 64 captures,
1 MiB per capture and 12 MiB in total.

```powershell
$checks = @('--plan-sha256', $planPin, '--controller-sha256', $controllerPin,
            '--challenge', $challenge, '--registration-sha256', $registrationPin,
            '--package', $snapshot, '--package-sha256', $snapshotPin)
$comparison = & $python -I -B $wctTool adjudicate @study @checks | ConvertFrom-Json
if ($LASTEXITCODE -gt 1) { throw 'Signed WCT comparison failed' }
$comparison.matched_wct_sources
$comparison.adjudicated_claims
$comparison.questions
$comparison.execution.scores
$comparison.actor_scores
```

`matched_wct_sources` counts byte matches across distinct registered WCT
sources. `adjudicated_claims` covers all registered questions, including
other families and missing observations. `fully_adjudicated_captures`
counts supplied captures that answer all three questions. Signed
comparison checks only the questions in the signed roster.

Read `actor_reference` alongside `submitted_conflict` and `native_conflict`.
The latter is null when the original policy could not decide or the
participant evidence is inconclusive. An answer can match the actors
and still lack original verification. Only answers passing both checks
count in `verified_over_registered`. The original report remains in
`execution`. Two configurations also receive `paired_actor_correct`.

Exit 0 means complete coverage with no unresolved comparison or
conflict for the requested check. Exit 1 preserves gaps, unresolved
comparisons and disagreements. Exit 2 means invalid or unavailable
input. Exit 3 means output failure. Keep the reports private.
The collector and actors share a host. Neither the file digests nor
a controller signature can attest to that host or prove a deadlock.

## Freeze references for a mixed cohort

Use a single [question plan](#register-questions-before-inference) to
compare one or two arms on owned waits, directory changes and wait
chains. Interleave questions in any order. Up to 64 questions may
share recordings. Each source digest belongs to one family. Use the
original journal or WCT digest in the plan, even when the reference
comes from a larger archive.

### Prepare before signing

From the repository root, set `$python`, `$work`, `$plan`, `$planPin`
and `$controllerPin` as for [signed trials](#record-signed-local-broker-executions).
Have the verifier supply a fresh 32-byte random value `$nonce` in
lowercase hexadecimal. Use a private console or pipes and a new
directory on a local fixed volume. Keep all outputs private.

The example uses one of each input. Retain the following approved
SHA-256 values independently.

* Collect an [owner archive](#check-wait-answers-against-parent-probes)
  for the **same mixed plan**. Use `$ownerArchive`, its digest
  `$ownerPin` and the wait manifest digest `$manifestPin`. Questions
  outside that reader's scope can give exit 1 during owner collection.
* Supply the original [directory journal](#check-directory-completions)
  as `$journal` with `$journalPin`.
* Use the complete [mutex capture](#check-wait-paths-against-participant-journals)
  as `$capture` with `$capturePin` and the approved collector digest
  `$readerPin`.

```powershell
$mixed = 'tools/compare-claim-references.py'
$records = Join-Path $work 'mixed'
$scope = @('--plan-sha256', $planPin, '--controller-sha256', $controllerPin)
$inputs = @('--wait-archive', $ownerArchive, $ownerPin, $manifestPin,
            '--source', $journal, $journalPin,
            '--collector-sha256', $readerPin, '--wct-capture', $capture, $capturePin)
$frozen = & $python -I -B $mixed prepare @scope --plan $plan --nonce $nonce --out $records @inputs | ConvertFrom-Json
if ($LASTEXITCODE -gt 1) { throw 'Reference preparation failed' }
$frozen.sources
$frozen.questions
$frozen.archive_sha256
$frozen.challenge
```

Omit unused inputs. Repeat `--source` for additional originals and
`--wct-capture` for additional captures from the same collector. Supply
one copy of each source. A loose wait or WCT recording allows native
replay but provides no owner or participant reference. The tool accepts
32 MiB of inputs in addition to the plan, including up to 12 MiB of
mutex captures. The recovered originals together must fit in 12 MiB.
The reference archive limit is 44 MiB.

The output directory receives `plan.json`, one `<sha256>.source` per
retained original and finally `references.knclaims`. If the archive
is absent after an interruption, repeat preparation in a new directory.
Review the sources and decisions. Have the verifier retain the accepted
archive digest as `$referencePin` and its challenge as `$challenge`.
Replay them with the original verifier nonce before registering any
trials.

```powershell
$mixed = 'tools/compare-claim-references.py'
$plan = Join-Path $records 'plan.json'
$archive = Join-Path $records 'references.knclaims'
$trust = @('--plan-sha256', $planPin, '--controller-sha256', $controllerPin, '--challenge', $challenge)
$evidence = @('--archive', $archive, '--archive-sha256', $referencePin)
$checked = & $python -I -B $mixed replay @trust @evidence --nonce $nonce | ConvertFrom-Json
if ($LASTEXITCODE -gt 1) { throw 'Frozen references unavailable' }
$checked.reference_complete
$checked.adjudicated_claims
$checked.decisions_sha256
```

Use this `$challenge` in [signed registration](#record-signed-local-broker-executions)
with the exported `$plan` and `$records`. The challenge already binds
the verifier's random value, the controller, the raw evidence and the
replayed decisions. Keep the approved registration digest before
dispatch. Review each trial and [seal the snapshot](#verify-a-signed-snapshot).

### Compare both arms on the same questions

Use the previous `$trust` and `$evidence` with the signed snapshot
and its independently approved digests. Only the two archives, pins,
challenge and readers are needed on the verifier. Use a Python
environment with the signed reader's `cryptography` dependency.

```powershell
$signed = @('--registration-sha256', $registrationPin, '--package', $snapshot, '--package-sha256', $snapshotPin)
$comparison = & $python -I -B $mixed adjudicate @trust @evidence @signed | ConvertFrom-Json
if ($LASTEXITCODE -gt 1) { throw 'Signed comparison unavailable' }
$comparison.overall.independent_scores
$comparison.overall.paired_verified
$comparison.overall.paired_fully_verified_sources
$comparison.by_family
```

Read `execution` for the signed results against submitted labels.
`overall` counts each registered question once. `by_family` uses
disjoint subsets of those same attempts. `paired_correct` counts
agreement with the independent decision, `paired_verified` also
requires successful evidence verification, and
`confirmed_verified_over_registered` additionally requires a
confirmed broker. Inspect [worker coverage](#record-a-worker-decision)
separately when registered.

A source earns one `fully_verified_sources` credit per arm only if
every question on it was correct and verified. The denominator includes
every distinct registered digest. An unknown reference on any question
puts the whole source in the unknown column of the paired source table.
Distinct digests do not establish independent samples.

If an original is absent at registration, a positive decision frozen
earlier still counts toward `positive_recall`. It cannot contribute to
`observed_positive_recall` or earn verified credit. An original supplied
only at registration cannot turn a frozen unknown into a known answer.
`positive_exclusions` counts the reasons for the difference between
the two positive denominators. For [one measured example](VALIDATION.md#mixed-reference-comparisons),
these two recall fractions were 1/2 and 1/1.

Exit 0 means the requested comparison was complete. Wrong answers can
still appear. Exit 1 retains missing evidence, conflicts, inconclusive
native checks or incomplete broker coverage. Exit 2 indicates invalid
or unavailable input. Exit 3 indicates an output failure, possibly
after publication. Trust still depends on the acquisition host, the
controller and independent custody of the approved values. The tool
cannot enforce one-time issuance or attest when a challenge was created.

## Time a private claim review

Use `tools/review-claim-evidence.py` on Windows to measure the time
between presenting saved evidence and recording a verdict and next
step. Start with the [mixed comparison](#compare-both-arms-on-the-same-questions).
No model or collector runs during review.

Choose a view before exposing any answers. `unaided` shows the question,
rules and selected observations. `arm-1` and `arm-2` also show the
recorded choices of the selected configuration, in round order.
Missing replies appear as unavailable. The screen omits the submitted
label, independent reference, native verdict and model identity.
The standard `capture` command opens the reference archive and returns
the answers in its final report. For paired studies where reviewers
must not receive the references, [isolate the review hosts](#isolate-the-review-hosts).
Previous access to the inputs or reports can compromise either study.

### Capture decisions

Use the same `$python`, `$trust`, `$evidence` and `$signed` as for
mixed adjudication. For a registered split, keep [the exact
`$screen` arguments](#bind-a-development-split-to-signed-trials),
including the corpus when applicable. Otherwise set `$screen = @()`.
Use a private, unencrypted Ed25519 PEM signing key at `$reviewKey`.
Protect the key separately from the evidence and the controller's key.
Set `$reviewerPin` to the independently accepted SHA-256 of the
reviewer's raw public key. The controller cannot sign as reviewer.

Have the verifier provide a fresh `$reviewSession` of 32 random bytes
encoded as 64 lowercase hex digits. Record it with the chosen view,
input channel and public key digest. Use a new output directory
under an existing private `$work` directory on a local fixed volume.

```powershell
$tool = 'tools/review-claim-evidence.py'
$reviewDir = Join-Path $work 'review'
$reviewScope = @('--reviewer-sha256', $reviewerPin, '--review-session', $reviewSession, '--view', 'unaided', '--review-mode', 'console')
$review = & $python -I -B $tool capture @trust @evidence @signed @screen @reviewScope --signing-key $reviewKey --out $reviewDir | ConvertFrom-Json
if ($LASTEXITCODE -notin 0,1 -or $review.review_session -cne $reviewSession) { throw 'Review capture unavailable' }
$review.states
$review.review_receipt_sha256
```

Keep standard input and standard error on the console. Standard error
carries the private questions and checkpoint digests. Enter a verdict,
one space and a next step, then press Enter.

| Input | Meaning |
| --- | --- |
| `A`, `B`, `C` | Supported, refuted, insufficient evidence |
| `N`, `F`, `R`, `M` | No follow-up, recheck facts, seek counterevidence, obtain more observations |
| `S` alone | Skip this question and continue |
| `Q` alone | End this session and retain the remaining questions as pending |

For example, `C M` records an abstention and a request for more
observations. The tool only records the request. Invalid input or
end of input stops the session. Use `--review-mode scripted` with
piped input for automated controls. Console mode checks for console
handles. Neither mode proves who entered the responses.

### Replay a review checkpoint

Capture publishes `review-00.knclaims` before the first question
and a new signed file after every timed response, skip or stop.
Each checkpoint includes all preceding events. Keep the file name and
SHA-256 from the corresponding checkpoint message independently.
After an interruption choose a retained checkpoint explicitly.
The signer does not overwrite the original directory.

Set `$receiptName` and `$receiptPin` from that separate record.
Use the original input digests, session, mode and view. Replay needs
the public key digest and the original records. Keep the signing key
off the replay host.

```powershell
$receipt = Join-Path $reviewDir $receiptName
$checked = & $python -I -B $tool replay @trust @evidence @signed @screen @reviewScope --receipt $receipt --receipt-sha256 $receiptPin | ConvertFrom-Json
if ($LASTEXITCODE -notin 0,1 -or $checked.review_receipt_sha256 -cne $receiptPin) { throw 'Review replay unavailable' }
$checked | Format-List registered, eligible, timed, states, next_steps, review_elapsed_ns, correct_over_known, correct_over_registered
```

Each interval starts just before the prompt write and ends after
reading the response. `review_elapsed_ns` sums these intervals in
decimal nanoseconds. It includes display and input overhead, idle time
during a question, skips and recorded stops. It excludes initial
verification, checkpoint signing and publication. A question in
progress at the last retained checkpoint has no recorded duration.
A pending or unavailable question has a null time.

Only matched originals with complete, relevant evidence are eligible.
The full denominator includes every registered question.
`correct_over_known` uses all independent labels that are known,
including unanswered questions. A zero denominator has a null value.
`correct_and_native_agreement` requires the independent and native
decisions to agree with the reviewer's answer. Next steps are recorded
intentions. Their usefulness needs a separate assessment.

Exit 0 requires complete adjudication and a recorded verdict and
next step for every question. An abstention is a verdict. Exit 1
retains partial results, including skipped or unpresentable questions.
Exit 2 indicates unavailable or invalid inputs. Direct file redirects
of stdout or stderr return 3. Keep displays, receipts and reports
private. [Windows controls and limitations](VALIDATION.md#timed-claim-reviews-on-2026-12-21)

## Compare two assigned claim reviews

Use this workflow to compare two reviewers on exactly the same questions.
One sees only the evidence. The other also sees the recorded choices of
one arm. The evaluator chooses the assignments before either session and
retains the assignment digest separately. Do not select partners after
seeing the answers. For a study on separate hosts, use the
[isolated workflow](#isolate-the-review-hosts) in place of the standard
assignment and capture commands.

### Freeze the two roles

Start with the [review inputs](#capture-decisions) and the independently
accepted public key digests `$unaidedPin` and `$assistedPin`. Each reviewer
needs a different key, separate from the execution controller. Choose
`$reviewMode` as `console` for both participants or `scripted` for automated
controls. Use `arm-1` or, when registered, `arm-2`.

Set `$grading = @()` to compare choices without grading them. To evaluate
the next steps, [prepare a private rubric](#grade-follow-up-choices)
before running this block. Use the same `$grading` for comparison.

```powershell
$tool = 'tools/review-claim-evidence.py'
$directory = Join-Path $work 'assignment'
$roles = @('--unaided-reviewer-sha256', $unaidedPin, '--assisted-reviewer-sha256', $assistedPin)
$issued = & $python -I -B $tool assign @trust @evidence @signed @screen @roles @grading --review-mode $reviewMode --view arm-1 --out $directory | ConvertFrom-Json
if ($LASTEXITCODE -notin 0,1 -or !$issued.review_assignment_sha256) { throw 'No assignment' }
$issued.review_assignment_sha256
```

The command writes `assignment.knclaims` once in a new private directory.
It records fresh session IDs, the reviewers, the mode, the chosen view,
the adjudication digest and the digest of each ordered set of questions
and displays. Retain the approved assignment file and digest. The digest
alone cannot establish when the evaluator made this choice.

### Use the assignment during capture and replay

Set `$assignmentFile` to the private file and `$assignmentPin` to its
separately approved lowercase digest. On each review host set `$role`
to `unaided` or `assisted`. Use a separate signing key and fresh output
directory for each participant. Construct the scope for that reviewer.

```powershell
if ((Get-FileHash -LiteralPath $assignmentFile).Hash.ToLowerInvariant() -cne $assignmentPin) { throw 'Different assignment' }
$bound = @('--assignment', $assignmentFile, $assignmentPin)
$slot = (Get-Content -LiteralPath $assignmentFile -Raw | ConvertFrom-Json).$role
$reviewScope = $bound + @('--reviewer-sha256', $slot.reviewer_sha256, '--review-session', $slot.review_session, '--view', $slot.view, '--review-mode', $slot.review_mode)
```

Use this `$reviewScope` in place of the standalone scope for both
[capture](#capture-decisions) and [replay](#replay-a-review-checkpoint).
The signer commits to both assignments in each v2 checkpoint. A standalone
v1 checkpoint still replays individually. It cannot join a pair.

### Compare the retained checkpoints

For each role supply one independently retained checkpoint path and
digest, or explicitly declare that the checkpoint is missing. Keep the
original `$bound` arguments. Comparison requires no private keys.

```powershell
$left = @('--unaided-receipt', $unaidedFile, $unaidedDigest)
$right = @('--assisted-receipt', $assistedFile, $assistedDigest)
$paired = & $python -I -B $tool compare @trust @evidence @signed @screen @bound @left @right @grading | ConvertFrom-Json
if ($LASTEXITCODE -notin 0,1 -or $paired.review_assignment_sha256 -cne $assignmentPin) { throw 'Review comparison unavailable' }
$paired | Format-List registered, eligible, known, paired_reviews, paired_answers, paired_known_answers, paired_review_times
```

Replace an absent side with `$left = @('--missing-unaided')` or
`$right = @('--missing-assisted')`. A missing side leaves the full
denominator intact. The field `adjudication_complete` still reports the
status of the original comparison. A supplied file that fails verification
stops the comparison. Exit 1 retains incomplete results, including a declared absence.
Exit 0 means both sessions and adjudication are complete. The same
[output and failure rules](#replay-a-review-checkpoint) apply.

| Result | Interpretation |
| --- | --- |
| `paired_reviews` | Both signed a verdict and next step, including abstentions, over all registered questions. |
| `paired_answers` | Both chose A or B, over all registered questions. |
| `paired_known_answers` | Counts where both answered and the independent reference is known. Only these rows can credit one reviewer alone. |
| `paired_followup_changes` | Different next steps over all pairs with two verdicts. Usefulness requires a separate assessment. |
| `paired_review_times` | Sums on matched questions and the assisted total minus the unaided total in decimal nanoseconds. An empty subset has null times. |

Time subsets include all paired verdicts, those with at least one available
recorded choice, those where both were correct and the intersection of the
last two. Individual totals in `reviews` still include timed skips and stops.
The comparison describes these two sessions. Reviewer differences, previous
exposure, missing checkpoints and input overhead can all affect the results.
[Windows controls and limitations](VALIDATION.md#assigned-claim-review-comparisons-on-2026-12-21)

### Isolate the review hosts

Run `assign --isolated` on the evaluator host. Use the [same inputs and
roles](#freeze-the-two-roles), including `$grading` (an empty array or
the optional private rubric arguments). For people choose `console`
or [verify the console before timing a response](#verify-the-console-before-timing-a-response)
with `console-readback`. Choose a fresh directory and use the registered arm.

```powershell
$tool = 'tools/review-claim-evidence.py'
$directory = Join-Path $work 'isolated-assignment'
$roles = @('--unaided-reviewer-sha256', $unaidedPin, '--assisted-reviewer-sha256', $assistedPin)
$issued = & $python -I -B $tool assign --isolated @trust @evidence @signed @screen @roles @grading --review-mode $reviewMode --view arm-1 --out $directory | ConvertFrom-Json
if ($LASTEXITCODE -notin 0,1 -or $issued.schema -cne 'kn.claim_review_assigned.v3') { throw 'No isolated assignment' }
$assignmentFile = Join-Path $directory 'assignment.knclaims'
$assignmentPin = $issued.review_assignment_sha256
$bound = @('--assignment', $assignmentFile, $assignmentPin)
```

Retain the assignment, its independently recorded digest and the entire
command result on the evaluator host. A failed export can leave one or
both packet files. Discard that export and start in a new directory.
Never distribute a packet based solely on its presence.

Give each reviewer **only their own file**, `unaided.knclaims` or
`assisted.knclaims`. Communicate the corresponding values separately
using a trusted channel. The following names are local to each reviewer.

| Reviewer variable | Value from the evaluator for this role |
| --- | --- |
| `$packetPin` | `$issued.review_packets.$role` |
| `$reviewerPin` | `$issued.assignment.$role.reviewer_sha256` |
| `$reviewSession` | `$issued.assignment.$role.review_session` |
| `$reviewMode` | `$issued.assignment.$role.review_mode` |
| `$view` | `$issued.assignment.$role.view` |

On the reviewer host set `$packetFile` to the received file,
`$reviewKey` to the reviewer's own private signing key and `$work`
to a private local directory. Use the [same response keys](#capture-decisions).
Keep the assignment, reference archive, trial package, rubric and all
evaluator reports off this host.

```powershell
$tool = 'tools/review-claim-evidence.py'
$reviewDir = Join-Path $work 'responses'
$scope = @('--reviewer-sha256', $reviewerPin, '--review-session', $reviewSession, '--review-mode', $reviewMode, '--view', $view)
$response = & $python -I -B $tool respond --packet $packetFile $packetPin @scope --signing-key $reviewKey --out $reviewDir | ConvertFrom-Json
if ($LASTEXITCODE -notin 0,1 -or $response.review_packet_sha256 -cne $packetPin) { throw 'Review unavailable' }
$response | Format-List registered, eligible, timed, reviewed, review_elapsed_ns, review_receipt_sha256
```

Exit 0 from `respond` means every registered question has a verdict and
next step. Exit 1 retains partial responses, including unavailable
questions. The local summary cannot establish adjudication completeness
or correctness. Return the [selected signed checkpoint](#replay-a-review-checkpoint)
to the evaluator and record its digest independently.

On the evaluator host, use the retained `$bound` to [compare the
checkpoints](#compare-the-retained-checkpoints) with the original inputs.
For individual replay, reconstruct `$reviewScope` from the retained
assignment as in [the standard workflow](#use-the-assignment-during-capture-and-replay).
Only the evaluator sees scores. The packets are unnecessary during
replay. Preserve them privately if needed for an audit.

The packet contains every eligible question for its role. It cannot
prevent early reading, coaching, disclosure by another participant or
changes to the reviewer's clock. Record who had access to the files and
how the evaluator verified the transfer. [Windows controls](VALIDATION.md#isolated-review-packets-on-2026-12-23)

### Verify the console before timing a response

Set `$reviewMode = 'console-readback'` on the evaluator host before
[issuing isolated packets](#isolate-the-review-hosts). Use this same
mode for both participants and for individual replay. The standard
`console` mode measures the whole interval from the start of the write
and can accept lines that were already waiting. A prior recording
cannot supply the extra timestamps.

Use a dedicated Windows console for `respond`. Keep input and standard
error attached to it and use line input. Size the window to fit a whole
question including instructions and the answer prompt. Leave the view at
the left edge. Enter one response at a time. Avoid typing ahead or pasting
multiple lines. The tool checks for pending key presses and leaves the
input queue intact.

This mode wraps the approved ASCII text within the window. Before reading
each answer it verifies the question rows against the console buffer,
checks the cursor and visible region and rejects pending key presses.
If these checks fail, the command exits with code 2. The current question
has no signed response. Use the last independently retained checkpoint
for partial replay. Do not reuse a failed session as a new observation.

| Field | Interval |
| --- | --- |
| `review_setup_ns` | From the start of presenting the question through the buffer and input checks. |
| `review_response_ns` | From completion of those checks through reading the answer. |
| `review_elapsed_ns` | Sum of both intervals, including timed skips and stops in the individual totals. |

For matched questions compare `paired_setup_times` and
`paired_response_times` alongside `paired_review_times`. All three
use the same subsets and signed direction of subtraction. With a rubric,
`followup_agreement` also splits times for pairs where both next steps
were acceptable. A question without a timed response has null durations.
An empty paired subset has null totals.

A console buffer check cannot establish when pixels reached a monitor,
whether a reviewer had already read the question, or how long they spent
thinking. The packet itself permits advance reading. The measured response
interval includes input overhead. [Windows controls](VALIDATION.md#console-review-timing-on-2026-12-23)

### Grade follow-up choices

Have an independent evaluator specify acceptable next steps before
either reviewer sees a question. Use the frozen archive digest
`$referencePin` and one entry for each registered question in order,
including questions that may prove unavailable. Cases start at 1.
Use `null` when the evaluator cannot judge a next step. Choosing
`none` means the reviewer recommends no further investigation.

This PowerShell 7.2+ example describes the six synthetic questions in
the [Windows test](VALIDATION.md#graded-follow-up-choices-on-2026-12-23).
Replace the rows with the evaluator's decisions for your archive.
Run it in a private evaluator directory under `$work`. Keep the file
off both review hosts.

```powershell
$rubricFile = Join-Path $work 'followups.knclaims'
$salt = [Convert]::ToHexString([Security.Cryptography.RandomNumberGenerator]::GetBytes(32)).ToLowerInvariant()
$questions = @(
    [ordered]@{case=1; acceptable_followups=@('none','recheck_facts')}
    [ordered]@{case=2; acceptable_followups=@('seek_counterevidence')}
    [ordered]@{case=3; acceptable_followups=@('more_observations')}
    [ordered]@{case=4; acceptable_followups=@('none')}
    [ordered]@{case=5; acceptable_followups=$null}
    [ordered]@{case=6; acceptable_followups=@('recheck_facts')}
)
$data = [ordered]@{
    schema='kn.claim_review_followups.v1'
    archive_sha256=$referencePin
    followup_nonce=$salt
    questions=$questions
}
$bytes = [Text.Encoding]::UTF8.GetBytes(($data | ConvertTo-Json -Depth 6 -Compress))
$file = [IO.File]::Open($rubricFile, 'CreateNew', 'Write', 'None')
try { $file.Write($bytes, 0, $bytes.Length) } finally { $file.Dispose() }
$rubricPin = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($bytes)).ToLowerInvariant()
$grading = @('--followup-rubric', $rubricFile, $rubricPin)
```

Retain the approved digest separately for `assign` and `compare`.
Keep the exact UTF-8 bytes (up to 32 KiB). Use each action at most once
per list. Empty lists are invalid. Generate a fresh private nonce for
every rubric so the digest does not reveal a short list of predictable
choices. Only the digest goes into the assignment. Never pass `$grading`
to `capture` or `replay`. A different or missing rubric stops a graded
comparison. An earlier ungraded assignment cannot be graded retroactively.

Read `$paired.followup_agreement` separately from verdict accuracy.

| Field | How to read it |
| --- | --- |
| `known` and `unknown` | Counts of registered questions with and without a grading rule. Session completion does not imply full coverage. |
| Each role's `over_known` and `over_registered` | Accepted next steps over questions with a rule and over all questions, respectively. A verdict abstention can still include an acceptable next step. |
| Each role's `with_correct_verdict` | Both an accepted action and a correct verdict, over all questions with both references known (`known_with_verdict`). |
| `paired` | For questions with a rule and two recorded responses, count matches by both, either alone or neither. |
| `paired_times` | Total review time for each role and the assisted minus unaided difference, only where both actions were acceptable. They may have chosen different actions. |

A missing or skipped response earns no credit and stays in the applicable
denominators. The per-role `followup_match` is null for those responses
and for questions without a rule. An empty denominator has a null rate.
Agreement with the evaluator cannot establish whether an investigation
would have succeeded.

### Sign follow-up decisions before assignment

Use this option to retain who signed the criteria, when the evaluator
says they chose them and why each case permits its listed actions. Start
from the [frozen references](#freeze-references-for-a-mixed-cohort) and the `$trust`
and `$evidence` arrays used to replay `references.knclaims`. The evaluator
needs no trial package or reviewer answers. Independently approve the
SHA-256 of the evaluator's raw Ed25519 public key as `$evaluatorPin`.
Keep the private PEM file `$evaluatorKey` on the evaluator host. Use
different keys for the controller, evaluator and each reviewer.

For the six synthetic rows in `$questions` above, this example replaces
the unsigned file and its `$grading` arguments. For a study, choose the
actions from the evidence and write a reason for every row, including
each deferral. Record the actual decision time in UTC to whole seconds.
The example assumes the decision is made when the draft is created.

```powershell
$reasons = @(
    'The observation answers the question. Rechecking the same facts is also acceptable.'
    'Check the competing explanation against an independent source.'
    'The observation window ends before the relevant event.'
    'The retained observation resolves this question.'
    'The available evidence does not identify a preferred next step.'
    'Confirm the order of the two recorded observations.'
)
$rows = foreach ($q in $questions) {
    [ordered]@{
        case = $q.case
        acceptable_followups = $q.acceptable_followups
        followup_rationale = $reasons[$q.case - 1]
    }
}
$draft = [ordered]@{
    schema = 'kn.claim_review_followup_draft.v1'
    archive_sha256 = $referencePin
    challenge = $challenge
    followup_decided_utc = [DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture)
    questions = @($rows)
}
$draftPath = Join-Path $work 'decision.knclaims'
$bytes = [Text.Encoding]::UTF8.GetBytes(($draft | ConvertTo-Json -Depth 6 -Compress))
$file = [IO.File]::Open($draftPath, 'CreateNew', 'Write', 'None')
try { $file.Write($bytes, 0, $bytes.Length) } finally { $file.Dispose() }
(Get-FileHash -LiteralPath $draftPath).Hash.ToLowerInvariant()
```

Review the exact draft and keep its approved digest separately as
`$draftPin`. A draft may contain up to 128 KiB of UTF-8. Each reason must
contain 1 to 512 printable characters with at least one non-space
character. Use one line per reason.

```powershell
$tool = 'tools/review-claim-evidence.py'
$sealDir = Join-Path $work 'signed-followups'
$signer = @('--evaluator-sha256', $evaluatorPin)
$record = & $python -I -B $tool seal-followups @trust @evidence @signer --signing-key $evaluatorKey --followup-draft $draftPath $draftPin --out $sealDir | ConvertFrom-Json
if ($LASTEXITCODE -notin 0,1 -or !$record.followup_rubric_sha256) { throw 'No signed decisions' }
if ($record.followup_attestation.followup_draft_sha256 -cne $draftPin) { throw 'Draft changed' }
$record.reference_complete
$record.followup_attestation
$record.followup_rubric_sha256
```

Exit 1 retains a record for incomplete references. Keep those limitations
in the report. Exit 2 means the command could not verify or publish the
record. After checking the output, retain its approved digest as
`$rubricPin` and use the following arguments for both `assign` and
`compare` on the evaluator host.

```powershell
$rubricFile = Join-Path $sealDir 'followups.knclaims'
$grading = @('--followup-rubric', $rubricFile, $rubricPin, '--evaluator-sha256', $evaluatorPin)
```

Keep the draft, signed file, grading arguments and comparison private.
Use [isolated packets](#isolate-the-review-hosts) for the reviewers.
Comparison v5 reports the key digest, draft digest and both times in
`followup_attestation`. Inspect the retained draft for the reasons.
The signature covers the local recording time and the decision time
declared by the evaluator. Neither is an independent timestamp. See
[validation limits](VALIDATION.md#signed-follow-up-decisions-on-2026-12-23).

### Record the results of follow-up work

Use `investigate` after [isolated review](#isolate-the-review-hosts) to
measure what happens when a reviewer follows through on a recommendation.
Retain the approved first-pass checkpoint as `$reviewFile` with its
separately recorded digest `$reviewPin`. Use the same packet, scope,
reviewer key and review mode. Use a new private directory on the reviewer
host. No reference answers, model execution or evaluator key are needed.

```powershell
$followDir = Join-Path $work 'follow-through'
$follow = & $python -I -B $tool investigate --packet $packetFile $packetPin @scope --receipt $reviewFile --receipt-sha256 $reviewPin --signing-key $reviewKey --out $followDir | ConvertFrom-Json
if ($LASTEXITCODE -notin 0,1 -or $follow.review_receipt_sha256 -cne $reviewPin) { throw 'Follow-up unavailable' }
$follow | Format-List requested, timed, states, investigation_elapsed_ns, investigation_sha256
```

For each selected action, the reviewer sees the original question, prior
answer and requested work. The timer covers the prompt, investigation
and input. Perform the work in the approved study environment. The
command records the reviewer's account and never runs a proposed action.

| Input | Meaning |
| --- | --- |
| `A retained event confirms the order` | Reassessed as supported. |
| `B records show the reverse order` | Reassessed as refuted. |
| `C observations remain inconclusive` | Reassessed with an explicit abstention. |
| `U source unavailable` | Attempt failed. Give a reason without a verdict. |
| `S` or `Q` | Skip this question or end the session. |

Use one space after the letter and a single line of 1 to 512 printable
characters, including a non-space character. Enter only material approved
for retention. The text may be visible on the console and is stored in
the private signed file. Keep the underlying evidence separately. Record
a study-local evidence identifier in the note if available. An invalid
line ends the session without retaining its text.

The reviewer writes `investigation-00.knclaims` before the first prompt
and a numbered cumulative checkpoint after each response. A decision of
`none` requires no second prompt. Even a session with no requested actions
has a signed initial checkpoint. Keep the chosen file and digest for each
role. A first-pass prefix only supplies the choices already signed at
that point. A later first-pass checkpoint needs a new follow-up session.

On the evaluator host, start with the [original comparison arguments](#compare-the-retained-checkpoints).
Supply both follow-up records or explicitly declare any missing side.
Do not replace an invalid record with a missing declaration.

```powershell
$nextLeft = @('--unaided-investigation', $unaidedFollowFile, $unaidedFollowPin)
$nextRight = @('--assisted-investigation', $assistedFollowFile, $assistedFollowPin)
$result = & $python -I -B $tool compare @trust @evidence @signed @screen @bound @left @right @grading @nextLeft @nextRight | ConvertFrom-Json
if ($LASTEXITCODE -notin 0,1 -or $result.schema -cne 'kn.claim_review_comparison.v6') { throw 'Follow-up comparison unavailable' }
$result.investigation_outcomes
```

For a missing side use `$nextLeft = @('--missing-unaided-investigation')`
or `$nextRight = @('--missing-assisted-investigation')`. Omit both sets of
follow-up arguments to reproduce the original first-pass comparison.
Exit 0 with follow-up arguments requires complete first-pass reviews,
adjudication and both follow-up checkpoints with all requested actions
reassessed. Exit 1 preserves partial results. Exit 2 rejects unverified
inputs. The comparison is private and includes note digests in place of
the text.

| Field under `investigation_outcomes` | Interpretation |
| --- | --- |
| Each role's `states` | Includes no review, no action, missing checkpoint, pending, failed and reassessed questions. |
| `attempted_over_requested` and `attempted_ns` | Include failed attempts. Missing, skipped and stopped work receives no credit. The checkpoint also reports time for all recorded prompts. |
| `known_transitions` | Changes in correctness on reassessed questions with independent answers. An abstention earns no credit. |
| `correct_over_known_requested` | Correct reassessments over all requested actions with known answers, including failed and missing work. |
| `final_correct_over_registered` | Correct final answers over every registered question. Only an explicit no-action decision carries the original answer forward. |
| `paired_times` | Follow-up time on shared attempts, shared reassessments and two correct reassessments. Readback mode also reports setup and response intervals. |
| `paired_combined_times` | Sum the original and follow-up intervals on the same questions with two final choices, then on those with two correct final answers. This includes cases where only one reviewer needed further work. |

These durations exclude the gap between passes. Missing paired intervals
remain null. [Windows controls](VALIDATION.md#follow-up-work-and-reassessment-on-2026-12-23)
use scripted answers and hidden consoles. A signature cannot establish
that a reported observation was true or that a person performed the work.

### Check readings against retained observations

Use this option when the study permits additional measurements **after**
the [isolated first pass](#isolate-the-review-hosts). It changes the
evidence available to the reviewer. Keep these sessions separate from
[note-only follow-up](#record-the-results-of-follow-up-work). Freeze the
first-pass checkpoint and its digest before releasing the measurements.

On the evaluator host, use the original `$trust`, `$evidence`, `$signed`,
`$screen` and `$bound` arguments. For each role reconstruct `$scope`
from the assigned reviewer key digest, session, mode and view. Set
`$reviewFile` and `$reviewPin` to that role's first checkpoint and approved
digest. Use a different output directory for each role.

```powershell
$measureDir = Join-Path $work ("observations-" + $role)
$measure = & $python -I -B $tool observations @trust @evidence @signed @screen @bound @scope --receipt $reviewFile --receipt-sha256 $reviewPin --out $measureDir | ConvertFrom-Json
if ($LASTEXITCODE -notin 0,1 -or $measure.review_receipt_sha256 -cne $reviewPin) { throw 'Measurements unavailable' }
$measure | Format-List requested, available, complete, review_observations_sha256
```

The evaluator reconstructs the approved displays and checks the first
signature. Only signed requests for additional work receive entries.
Exit 1 can still publish a packet for a partial first pass or missing
measurements. Keep those limitations in the study. Inspect the packet
before transferring it. Send only that role's `observations.knclaims`
and confirm its digest independently. The packet contains measurements
that may inform the verdict. It omits reference labels, scoring rules,
file names and process or thread identifiers.

On the reviewer host, retain the original packet and first checkpoint.
Set `$measureFile` and `$measurePin` to the new packet and approved
digest. Enter the verdict, one space, the requested value, one space
and a private note. For example, `A 0 probe timed out` records zero
successful probes. The signature covers separate fields for the note and value.

```powershell
$followDir = Join-Path $work 'measured-follow-up'
$follow = & $python -I -B $tool investigate --packet $packetFile $packetPin @scope --receipt $reviewFile --receipt-sha256 $reviewPin --observations $measureFile $measurePin --signing-key $reviewKey --out $followDir | ConvertFrom-Json
if ($LASTEXITCODE -notin 0,1 -or $follow.review_observations_sha256 -cne $measurePin) { throw 'Measurement review unavailable' }
$follow | Format-List requested, timed, states, investigation_sha256
```

| Retained observation | Value to enter |
| --- | --- |
| Parent probes of the selected wait object | Count zero results. For `[0, 0, 258]` enter `2`. The count describes the probe calls. A manual event can stay signaled across both calls. |
| Directory request generation | Enter the common block and completion packet status as eight lowercase hex digits, then a colon and decimal Information, for example `00000000:32`. Information on cancellation need not be a byte count. |
| Cooperating mutex participants | Each round shows forward and reverse observations. Count rounds whose first letter is `D` for a confirmed direct path. `R` means root only without a call. A question mark indicates a gap. Never infer overlap from the count. |

Use decimal counts without leading zeros. Use `?` for a missing or
unreadable value, for example `C ? no second channel`. A missing
measurement accepts only `?`. Use `U reason` for a failed attempt, `S`
to skip or `Q` to stop. The reviewer summary reports completion of input.
The evaluator checks the readings.

On the evaluator host, use the same first-pass files and the chosen
second-pass checkpoints in `$nextLeft` and `$nextRight` as in the
[follow-up comparison](#record-the-results-of-follow-up-work). Add
`--check-observations` for the whole pair.

```powershell
$checked = & $python -I -B $tool compare @trust @evidence @signed @screen @bound @left @right @grading @nextLeft @nextRight --check-observations | ConvertFrom-Json
if ($LASTEXITCODE -notin 0,1 -or $checked.schema -cne 'kn.claim_review_comparison.v7') { throw 'Observation comparison unavailable' }
$checked.investigation_outcomes.unaided.observation_checks
$checked.investigation_outcomes.assisted.observation_checks
$checked.investigation_outcomes.paired_observations
```

The evaluator regenerates the measurement packets from the frozen archive.
A substituted packet or first checkpoint fails verification. A valid
but incorrect reading counts as a mismatch. An unavailable measurement,
omission or unfinished request leaves the comparison incomplete. The
original first-pass score and the follow-up verdict score remain separate.

`matched_over_available` includes missed opportunities where the
measurement exists. `matched_over_requested` also includes unavailable
measurements. `matched_and_correct_over_registered` requires both a
matching value and a correct reassessment and keeps every registered
question in the denominator. Paired observation times use only questions
where both reviewers met both requirements. See the [Windows controls](VALIDATION.md#follow-up-observation-checks-on-2026-12-23).
A matching reading does not validate the prose in a note or prove that
a reviewer made a new acquisition.

### Compare review groups with and without measurements

Use `assign-contrast` to commit to two [isolated pairs](#isolate-the-review-hosts)
before distributing the first question. Use the same reference archive,
execution package, review mode and assisted arm for everyone. Use four
separate reviewer keys. Select the reviewers and record the allocation
method independently. The tool does not randomize or verify their identities.

| Group | Unaided first pass | Assisted first pass | Follow-up material |
| --- | --- | --- | --- |
| `standard` | Evidence | Evidence and recorded choices | Original display |
| `observed` | Same evidence | Same evidence and choices | Original display and the requested retained measurements |

On the evaluator host, set the four public key digests below. Reuse
`@trust`, `@evidence`, `@signed`, `@screen`, `$reviewMode` and the optional
`@grading` arguments from the isolated workflow. Use an empty array for
`$grading` if there is no rubric. Set `$assistedView` to the registered
`arm-1` or `arm-2`. Keep this output private.

```powershell
$tool = 'tools/review-claim-evidence.py'
$directory = Join-Path $work 'contrast-assignment'
$reviewers = @(
    '--standard-unaided-reviewer-sha256', $standardUnaidedPin
    '--standard-assisted-reviewer-sha256', $standardAssistedPin
    '--observed-unaided-reviewer-sha256', $observedUnaidedPin
    '--observed-assisted-reviewer-sha256', $observedAssistedPin
)
$issued = & $python -I -B $tool assign-contrast @trust @evidence @signed @screen @reviewers @grading --review-mode $reviewMode --view $assistedView --out $directory | ConvertFrom-Json
if ($LASTEXITCODE -notin 0,1 -or $issued.schema -cne 'kn.claim_review_assigned.v4') { throw 'No contrast assignment' }
$assignmentFile = Join-Path $directory 'assignment.knclaims'
$assignmentPin = $issued.review_assignment_sha256
$bound = @('--assignment', $assignmentFile, $assignmentPin)
```

Retain the assignment digest separately before distribution. For each
`$group` and `$role`, look up the session, key digest, view and mode in
`$issued.assignment.$group.$role`. Send that person only the contents of
`"$group-$role.knclaims"` under a neutral filename. Confirm its digest from
`$issued.review_packets."$group-$role"` independently. A partial export
without a verified assignment must be discarded. Collect all four signed
`respond` checkpoints before releasing measurements to anyone. The evaluator
is responsible for sequencing distribution across reviewers. For a check
that requires the full set of signed first passes, use the
[joint release procedure](#verify-four-first-passes-before-releasing-measurements).

- Both standard reviewers use [the original follow-up procedure](#record-the-results-of-follow-up-work).
- For each observed reviewer, run [the observation procedure](#check-readings-against-retained-observations)
  with this assignment. Their `investigate` command requires the issued
  observations for a valid comparison. The evaluator enforces the condition
  at replay. Even a session with zero requests can sign checkpoint 00.
- Record the path and separately accepted digest of each checkpoint in
  two-element arrays. For example, `$standardUnaidedFirst` contains the path
  and digest of the standard unaided first pass. Use the same four prefixes
  for the follow-ups. Replace a missing flag **and its two values** with
  `--missing-standard-unaided` for a missing first pass or
  `--missing-standard-unaided-investigation` for missing follow-up work,
  changing the group and role as needed. A missing first pass requires both
  declarations for that reviewer.

```powershell
$checkpoints = @(
    '--standard-unaided-receipt'
    $standardUnaidedFirst
    '--standard-unaided-investigation'
    $standardUnaidedNext
    '--standard-assisted-receipt'
    $standardAssistedFirst
    '--standard-assisted-investigation'
    $standardAssistedNext
    '--observed-unaided-receipt'
    $observedUnaidedFirst
    '--observed-unaided-investigation'
    $observedUnaidedNext
    '--observed-assisted-receipt'
    $observedAssistedFirst
    '--observed-assisted-investigation'
    $observedAssistedNext
)
$contrast = & $python -I -B $tool contrast @trust @evidence @signed @screen @bound @grading @checkpoints | ConvertFrom-Json
if ($LASTEXITCODE -notin 0,1 -or $contrast.schema -cne 'kn.claim_review_contrast.v1') { throw 'Contrast unavailable' }
$contrast.complete
$contrast.material_by_role
$contrast.four_reviewer_times
```

Exit 1 preserves incomplete evidence. Exit 2 rejects invalid inputs.
`review_conditions` keeps the standard v6 and observed v7 results separate.
The group describes assigned access. A reviewer can decline further work,
receive an unavailable measurement or supply an incorrect reading. Inspect
`observation_checks` before interpreting the results.

`material_by_role` matches questions across groups for the same role.
It reports first-pass time for two completed reviews and attempt time
for two attempted follow-ups, including failures. Final times add each
reviewer's first pass and completed follow-up, including an explicit
no-action decision. Final abstentions count among these timed pairs.
`known_final_pairs` requires two A/B choices and a known reference.
The counts over registered cases keep unanswered questions.

`four_reviewer_times` uses common questions with four final choices, then
the subset with four correct decisions. On each subset, subtract the
unaided total from the assisted total within each group. Subtract the
standard gap from the observed gap. Times are signed differences of totals
in nanoseconds. A negative value means the observed gap was smaller.
Empty subsets have null totals and differences. These are descriptive
[matched comparisons](VALIDATION.md#review-material-contrast-on-2026-12-23).
They do not isolate the effect of advice or additional measurements from
reviewer differences, selection of follow-ups or prior access to evidence.

### Verify four first passes before releasing measurements

Use this option when all four initial reviews must be complete before
the evaluator prepares any measurements. It changes the assignment, so
choose it before distributing the packets. Keep the same four reviewers,
arm, mode, trust and grading inputs as in the [two-group example](#compare-review-groups-with-and-without-measurements).
Use a fresh directory. The evaluator holds the assignment and all four
first-pass files.

```powershell
$directory = Join-Path $work 'joint-assignment'
$issued = & $python -I -B $tool assign-contrast --joint-release @trust @evidence @signed @screen @reviewers @grading --review-mode $reviewMode --view $assistedView --out $directory | ConvertFrom-Json
if ($LASTEXITCODE -notin 0,1 -or $issued.schema -cne 'kn.claim_review_assigned.v5') { throw 'No joint assignment' }
$assignmentFile = Join-Path $directory 'assignment.knclaims'
$assignmentPin = $issued.review_assignment_sha256
$bound = @('--assignment', $assignmentFile, $assignmentPin)
```

Record the approved assignment digest separately and distribute only
each person's first-pass packet. Run `respond` as before. Collect the
four signed checkpoints and confirm their digests independently. Set
each `First` variable below to its path and digest as a two-element
array. The evaluator runs one command for both observed reviewers.

```powershell
$first = @(
    '--standard-unaided-receipt'
    $standardUnaidedFirst
    '--standard-assisted-receipt'
    $standardAssistedFirst
    '--observed-unaided-receipt'
    $observedUnaidedFirst
    '--observed-assisted-receipt'
    $observedAssistedFirst
)
$releaseDir = Join-Path $work 'joint-observations'
$release = & $python -I -B $tool release-observations @trust @evidence @signed @screen @bound @grading @first --out $releaseDir | ConvertFrom-Json
if ($LASTEXITCODE -notin 0,1 -or $release.schema -cne 'kn.claim_review_observation_release.v1' -or $release.review_assignment_sha256 -cne $assignmentPin) { throw 'No verified release' }
$release.complete
$release.review_set_sha256
$release.observation_packets
```

A first pass needs a decision on every registered question. An explicit
abstention with a next step counts. A missing, unavailable, skipped,
stopped or unfinished response prevents release. The single-reviewer
`observations` command refuses this assignment. If export fails, discard
the whole output directory even if one packet was written. Exit 1 can
report gaps in the independent references or unavailable measurements
after the four first passes have passed verification.

Keep the release result on the evaluator host. Give the observed unaided
reviewer only `unaided-observations.knclaims` and the observed assisted
reviewer only `assisted-observations.knclaims`. Confirm both the shared
`$reviewSetPin` from `review_set_sha256` and the individual `$measurePin`
from `observation_packets.$role.review_observations_sha256` through a
trusted channel. Set `$measureFile` to the received packet. Use the
same [reviewer variables](#check-readings-against-retained-observations)
as before.

```powershell
$followDir = Join-Path $work 'joint-follow-up'
$follow = & $python -I -B $tool investigate --packet $packetFile $packetPin @scope --receipt $reviewFile --receipt-sha256 $reviewPin --observations $measureFile $measurePin --review-set-sha256 $reviewSetPin --signing-key $reviewKey --out $followDir | ConvertFrom-Json
if ($LASTEXITCODE -notin 0,1 -or $follow.review_observations_sha256 -cne $measurePin) { throw 'No joint follow-up' }
$follow.investigation_sha256
```

The standard pair follows the original procedure. Even when there are
no requested actions, retain the signed checkpoint 00. On the evaluator
host use the [eight checkpoint declarations](#compare-review-groups-with-and-without-measurements)
in `$checkpoints`, including explicit missing declarations. For a study
that issued measurements, check the retained release digest against the
one rebuilt from the first-pass files.

```powershell
$contrast = & $python -I -B $tool contrast @trust @evidence @signed @screen @bound @grading @checkpoints | ConvertFrom-Json
if ($LASTEXITCODE -notin 0,1 -or $contrast.schema -cne 'kn.claim_review_contrast.v2') { throw 'Joint comparison unavailable' }
if ($contrast.review_set_sha256 -cne $release.review_set_sha256) { throw 'Different first-pass set' }
$contrast.complete
$contrast.verified_observation_roles
```

The evaluator can still run `contrast` before release. In that case omit
the comparison with `$release`. The set digest is null until every first
review is complete. A digest alone cannot prove delivery. The role list
counts only supplied signed checkpoints that matched reconstructed
packets, including partial second passes. Supplying an observed follow-up
without all four matching first passes is a verification error. See the
[Windows checks](VALIDATION.md#joint-observation-release-on-2026-12-23).

## Replay an owned Windows acquisition

Use Python 3.11 or later on Windows to collect the two workloads. Build the
core with `tools/validate-kmon-core.ps1` first. Choose a new package filename
under `.build` for each run. The runner publishes a completed package and
prints its SHA-256 even when a completed workload misses its coverage gate.
Its exit status reports whether the live gate passed. If two writers choose
the same destination, the first publication owns the file and the other fails.

```powershell
$package = '.build/module-run.knbench'
$run = python tools/test-user-module-workload.py --core-exe .build/kmon-core/Release/kmon-core-Release.exe --benchmark-out $package | ConvertFrom-Json
$acquisitionExit = $LASTEXITCODE
$pin = $run.benchmark_sha256
if (-not $pin) { throw "Acquisition ended without a package (exit $acquisitionExit)" }
python tools/evaluate-corpus.py --owned-module-run $package --sha256 $pin
```

Keep the returned pin separately from the package. Replay needs only Python's
standard library and the two evaluation scripts. It can run after every target
has exited, including on another OS. The evaluator reads the executable images
as data in memory. A mismatched pin, malformed member or
inconsistent witness produces exit 2 with an empty stdout.

The private ZIP stores seven uncompressed members in a fixed order. Collection
holds read handles that deny writing and renaming the executable and controller
inputs. It checks the OS image file identity of each live target and observer
against the held input. The manifest records the measured Windows build, host
architecture, clock, run ID, image file identities and hashes of the six inputs.

| Retained input | What the evaluator checks |
| --- | --- |
| `collector.bin`, `target.bin`, `controller.py` | SHA-256 of the native core, child interpreter and controller bytes |
| `truth.json` | Child readiness, parent handle identity, image binding, census and dispatch request windows, exits, final job counts and interruption witnesses |
| `fixed.jsonl`, `changing.jsonl` | Original observer stdout in order, including census membership, dispatches, generation fences, module counts, executable base, enumeration status and final receipt counts |

Each in-scope child generation contributes one positive ground truth for
observing its own main module. The outside-job child is a scope control. The
fixed cohort contains 12 generations. In a 16-round run the changing cohort contains 22,
including the pre-census exit, the exit after selection, six additions and
three replacements. The evaluator checks these transitions against the 16
inventory rounds, including event order when clock ticks coincide.
For every generation in the final census, replay compares first and last
admission, last attempt, last success and failure status against the terminal
ledger. It also reconciles observation, revisit, service and reservation counts.

An observation requires a live generation, matching before/after fences, a
complete walk through normal enumeration end and the executable base reported
by the child. At least one qualifying walk makes a case positive. For a case
with no qualifying walk, a source error takes precedence over unavailable
attempts. A case with no dispatch is missing. All four outcomes contribute to
end-to-end recall. Each case cites its one-based readiness event, the reply
that justified its outcome and the reply used for timing. A missing case has
only a readiness reference. The recorded exit or cutoff closes its window.
Time starts at child readiness and ends at the first qualifying observation or
the last failed dispatch. A generation with no attempt has unknown latency.

`kn.owned_module_evaluation.v1` reports one development group per run and
separate fixed and changing scopes. SHA-256 ties replay to the caller's
retained bytes. The controller supplies the lifetime witnesses. External
authentication, heldout samples, comparative detection performance and host
overhead remain open. Standalone replay metrics cover completed acquisitions.
Use a registered campaign to count attempts that end before package publication.

The package, original transcripts, controller journal and evaluator report
contain private investigation data. The public-content check recognizes the
package header even when a file has been renamed.

## Register mixed load limits

Use a private directory on a local disk and a trusted current-main x64
Release build. The [campaign tool](../tools/idle_load_campaign.py)
runs only the [owned pressure fixture](COMMAND_REFERENCE.md#check-page-writer-wakeups).
It accepts 1 to 32 attempts. Each starts a new process and gets 300
seconds. Keep the two returned hashes separately from the directory.
Use the same Python interpreter and the same checkout for registration
and acquisition.

Current main registers receipt version 11 by default. For an earlier
build set `--receipt-version` to 4 through 10 on `create` and use a new
directory. Each plan fixes one version.
Existing snapshots keep their original report format. From version
5, `idle_image_waves` includes image admission intervals and deferred
metadata claims. Version 6 also reports [queue arrivals and removals
through shutdown](COMMAND_REFERENCE.md#inspect-analysis-waits) in
`shutdown_timing` for each observed slot. Version 7 adds
`backlog_retry` to distinguish turns started by the remaining
diagnostic work from those started by notifications. Version 8
reports new crossings during the idle interval in `queue_refill`.
Version 9 adds [event ring timings](ARCHITECTURE.md#event-ring-publication)
in `ring_publication` for normal and shutdown work. Version 10 adds
`first_budget_check` in each observed slot. It separates
[time before the first check](ARCHITECTURE.md#first-diagnostic-budget-check)
from time to the first removal or return after an exhausted budget.
Version 11 adds `metadata_application` for the [worker signals and
application intervals](COMMAND_REFERENCE.md#inspect-analysis-waits).
Within version 11, check the idle ledger before comparing retries.
The v4 ledger records eligibility at entry after an ordinary return.
`backlog_retry.entry_without_budget` counts eligible intervals with
no budget exit, including those with no diagnostic call. Earlier
ledgers keep their original eligibility rule. See the
[entry comparison](VALIDATION.md#idle-entry-backlog-on-2026-12-17).
The four limits apply to the same measurements across all versions.

For a v11 recording, check the nested `drain_summary.schema` to
distinguish v2 uptime decisions from [v3 steady decisions](ARCHITECTURE.md#first-diagnostic-budget-check).
The latter records a clock sample before each removal. Compare these
with the assigned budget in the same call. Keep the controller and
reader files pinned with each plan. See the [two-build comparison](VALIDATION.md#steady-diagnostic-budgets-on-2026-12-17).

These example limits match the [16-run study](VALIDATION.md#registered-mixed-load-limits-on-2026-12-16).
The first three use microseconds. The last counts events left for the
shutdown drain. Choose all four before collecting any samples.

```powershell
$ctl = 'tools/idle_load_campaign.py'
$exe = '.\x64\Release\KnLiveDbg.exe'
$series = Join-Path '.build' ('pressure-' + [guid]::NewGuid().ToString('N'))
$registration = python $ctl create --directory $series --exe $exe --attempts 16 --max-poll-gap-us 1000000 --max-page-to-read-us 2000000 --max-writer-wait-us 250000 --max-shutdown-pops 256
if ($LASTEXITCODE -ne 0) { throw "registration failed" }
$plan = ($registration | ConvertFrom-Json).plan_sha256
python $ctl run --directory $series --plan-sha256 $plan --exe $exe
if ($LASTEXITCODE -notin @(0, 2)) { throw "check for interrupted acquisition" }
```

After acquisition stops, freeze the results once. This step also works
after an interruption. Keep the original plan hash. Starting another
run in the same directory or replacing the snapshot is an error.

```powershell
$frozen = python $ctl snapshot --directory $series --plan-sha256 $plan
if ($LASTEXITCODE -ne 0) { throw "snapshot failed" }
$pin = ($frozen | ConvertFrom-Json).snapshot_sha256
$json = python $ctl evaluate --directory $series --plan-sha256 $plan --snapshot-sha256 $pin
$status = $LASTEXITCODE
if ($status -notin @(0, 2) -or !$json) { throw "replay failed" }
$report = $json | ConvertFrom-Json
$report | Select-Object planned, observed, complete, verdict, exceeded_slots, unobserved_slots
$report.idle_load_metrics
$report.idle_content_groups
$report.idle_load_results | Select-Object slot, outcome, shutdown_timing, backlog_retry, queue_refill, ring_publication, first_budget_check, metadata_application
```

A zero exit from `run` means every process produced a recording.
Exit 2 means some attempts failed. Always check `evaluate` to learn
whether the observations are usable. It exits 0 for `within_limits`
and 2 for `exceeded` or `inconclusive`. Require a JSON report as well
as the expected status. Invalid commands can also exit 2.

Read [the counting rules](ARCHITECTURE.md#registered-pressure-runs)
before interpreting an empty group or a partial series. Keep all
files, command output and derived reports private. The hashes bind the
chosen inputs and snapshot. They cannot establish the registration
time, authenticate the producer or detect a replacement of the entire
series together with both trusted hashes.

## Collect a writer wait control

Use an owned x64 Release controller with the driver unloaded.
Use a fresh private directory and keep command output and hashes
private. Run one child at a time. The workloads use synthetic
input and real local workers. The [delayed consumer](ARCHITECTURE.md#writer-wait-control-before-the-first-poll)
is a development control outside the registered pressure series.

```powershell
$ordinary = Join-Path $private 'pressure.json'
$delayed = Join-Path $private 'pressure-wait.json'
foreach ($mode in 'pressure', 'pressure-wait')
{
    $out = Join-Path $private "$mode.json"
    $err = Join-Path $private "$mode.err"
    if ((Test-Path -LiteralPath $out) -or (Test-Path -LiteralPath $err))
    {
        throw 'Use fresh output paths'
    }
    $p = Start-Process -FilePath $exe -WindowStyle Hidden -PassThru -Wait `
        -ArgumentList '--self-test','idle-load',$mode `
        -RedirectStandardOutput $out -RedirectStandardError $err
    if ($p.ExitCode -ne 0 -or (Get-Item -LiteralPath $err).Length)
    {
        throw 'Fixture failed'
    }
}
$ordinaryHash = (Get-FileHash -LiteralPath $ordinary -Algorithm SHA256).Hash
$delayedHash = (Get-FileHash -LiteralPath $delayed -Algorithm SHA256).Hash
```

Save both digests separately. [Replay](COMMAND_REFERENCE.md#check-one-writer-wait-control)
each with its original mode. For the integrated Release checks,
supply either or both pairs of paths and saved digests.

```powershell
.\tools\validate-kmon-core.ps1 -Configuration Release `
    -PressureInput $ordinary -PressureSha256 $ordinaryHash `
    -WaitControlInput $delayed -WaitControlSha256 $delayedHash
```

Without recordings the synthetic boundary checks still run.
Passing the tests means the checks reproduced the expected
accounting. Record missing values and any overrun separately.
See the [development runs](VALIDATION.md#writer-wait-controls-on-2026-12-30).

## Compare two idle-load builds

Use [the paired controller](../tools/paired_idle_load.py) with two distinct, trusted local
KnLiveDbg executables that produce `kn.idle_load_test.v11`. Both run
`--self-test idle-load pressure` on owned inputs without a driver.
Supply a new directory under a private parent. Keep the directory,
digests, output and environment record out of public reports.

Set `$private`, `$baseline` and `$candidate` to local paths first.
Choose all six limits before collecting data. The values below are
diagnostic examples. Supply the same paths for registration and
acquisition. Stop after an input or registration error. If acquisition
stops partway through, retain the files and freeze the series once the
controller and child have exited.

```powershell
$tool = 'tools/paired_idle_load.py'
$dir = Join-Path $private 'pairs-16'
$builds = @('--baseline', $baseline, '--candidate', $candidate)
$limits = @(
    '--max-poll-gap-us', '1000000', '--max-page-to-read-us', '2000000',
    '--max-writer-wait-us', '250000', '--max-shutdown-pops', '256',
    '--max-run-wait-us', '250000', '--max-read-to-close-us', '2000000'
)
$registration = python -I -B $tool create --directory $dir @builds --pairs 16 @limits
if ($LASTEXITCODE) { throw 'Registration failed' }
$plan = ($registration | ConvertFrom-Json).plan_sha256
python -I -B $tool run --directory $dir @builds --plan-sha256 $plan
if ($LASTEXITCODE -notin 0, 2) { throw 'Inspect the interrupted series' }
$frozen = python -I -B $tool snapshot --directory $dir --plan-sha256 $plan
if ($LASTEXITCODE) { throw 'Snapshot failed' }
$snapshot = ($frozen | ConvertFrom-Json).snapshot_sha256
python -I -B $tool evaluate --directory $dir --plan-sha256 $plan --snapshot-sha256 $snapshot
```

Keep the registration and snapshot digests separately. Preserve the
same Python executable, controller and replay files for all four steps.
The plan pins their bytes, both build hashes, the workload, a 300 s
timeout per invocation, the limits and an even count of 2 to 16 pairs.
The baseline runs first in odd pairs and second in even pairs. One
controller claims the entire series. Each attempt uses its original
one-based slot and the plan digest, even after a failed launch. Never
fill gaps with retries. A new series needs a new directory.

`run` returns 2 if any invocation lacks a recorded result. A recording
still needs offline validation. `snapshot` freezes missing positions as
well as completed attempts. `evaluate` checks the pinned roster and
replays each available recording. It counts the first valid copy of a
recording once, even if a later copy uses different JSON formatting.
The digests detect changes relative to the retained pins. They do not
authenticate the machine or establish when a local plan was created.

- `pressure_arms` counts measurements and exceedances by build using
  the original global slot numbers. Equality meets the limit. A run
  without waits contributes zero to `run_wait_us` and no individual
  wait sample. A whole build without wait samples lacks coverage.
- `pressure_pairs` contains candidate minus baseline for intact pairs
  only. `by_first` separates the two orders. Check pair counts and
  lower, equal and higher counts before interpreting nearest-rank
  percentiles. Each read-to-close delta compares two run P99s. The
  build-level P99 pools pages.
- `evaluate` returns 0 for complete coverage within all limits and 2
  for a report with an exceedance or insufficient coverage. An observed
  breach takes precedence even when the other side is missing. Check
  `complete` separately. Invalid pins or documents return 1 without a
  report. Argument errors can also return 2 without a report.

See [how wait time is partitioned](ARCHITECTURE.md#paired-pressure-accounting)
and the [paired results](VALIDATION.md#paired-pressure-on-2026-12-17).

### Compare when the caller rechecks a reference file

Use one executable for both arms. In the [paired procedure](#compare-two-idle-load-builds),
select a fresh directory and replace the build and registration lines with the
following commands. Keep the same six limits and the same snapshot procedure.
For a [registered comparison](#register-a-pressure-comparison), register all
plans before starting any of the runs.

```powershell
$dir = Join-Path $private 'recheck-16'
$builds = @('--baseline', $candidate, '--candidate', $candidate)
$registration = python -I -B $tool create --directory $dir @builds --pairs 16 @limits --recheck
```

The baseline uses `pressure-recheck-direct`. At the first poll with
metadata it checks the cached file identity before requesting any missing
content. The candidate uses `pressure-recheck-routed`. It requests missing
content first and defers the file check if the result is pending. Neither
lookup reads the target. Both arms still run the normal comparison after
content delivery. The mixed trial keeps the initial preparation separate.
Its first and third scheduled requests permit early submission from the
diagnostic drain. Only the second scheduled request reserves submission for
the poll in both arms.

Replay a private recording with `python -I -B tools/analyze-analysis-load.py
--input $recording`. Use `python -I -B tools/test-idle-load.py --input
$directRecording $routedRecording` to check both arms against the raw clocks.
Keep the three controls (pages, capacity and stop during a page) in their
original positions around the mixed trial. The reader rejects missing
diagnostic admissions, missing dispatch records, and additional sampling
from other workloads. Free space readings remain optional.

Each `kn.routed_pressure_test.v1` recording preserves three first lookups.
Check `reference_recheck` for advance submission, actual deferral and
time spent opening the file. A deferred open has no duration. The elapsed
interval from metadata installation through the end of comparison includes
waiting and subsequent work. Compare it alongside the lookup time. A shorter
first lookup alone does not establish a faster comparison.

Use `recheck_poll_lookup_us`, `recheck_poll_compare_us` and
`recheck_poll_elapsed_us` for the second request alone. The corresponding
fields without `poll_` sum all three scheduled requests. A faster first
or last request can hide a slower second one in the sums. Repeated studies
report the second request by pair order and compare the two observations
of each arm within complete blocks. These statistics include every intact
pair, including those where the worker finished during the lookup.

`recheck_deferred_pairs` lists intact pairs where the candidate deferred
the second request. `complete` describes measurement coverage. Even a
complete series stays inconclusive without one such pair, and a measured
limit violation still takes precedence. Repeated comparisons retain that
decision for each series. Do not treat the scheduled request as an estimate
of how often this situation occurs in production. See the
[registered results by series and order](VALIDATION.md#reference-rechecks-under-pressure-on-2026-12-23).

### Observe the writer during a page flush

On development main use the [writer observer](ARCHITECTURE.md#writer-observations-inside-a-page-flush)
with a trusted x64 executable. Use a fresh private directory. From the
repository root the following PowerShell example captures one recording
without changing the encoding of the native output.

```powershell
$exe = (Resolve-Path -LiteralPath $candidate).Path
$recording = Join-Path $private 'writer.raw.kncampaign'
$errors = Join-Path $private 'writer.stderr'
if ((Test-Path -LiteralPath $recording) -or (Test-Path -LiteralPath $errors)) { throw 'Select fresh paths' }
$p = Start-Process -FilePath $exe -ArgumentList '--self-test','idle-load','pressure-recheck-writer' -WindowStyle Hidden -Wait -PassThru -RedirectStandardOutput $recording -RedirectStandardError $errors
if ($p.ExitCode) { throw 'Writer fixture failed' }
$json = python -I -B tools/analyze-flush-observer.py --input $recording
$code = $LASTEXITCODE
if ($code -notin 0, 2 -or !$json) { throw 'Replay failed' }
$report = $json | ConvertFrom-Json
if ($report.receipt_sha256 -cne (Get-FileHash -LiteralPath $recording).Hash.ToLowerInvariant()) { throw 'Recording changed' }
$report | Format-List observation_status, sample_count, usable_flush_views, unassigned_views, late_pages
$report.flush_state_counts | Format-Table
$report.flush_io_queries | Format-List
$report.overdue_state_counts | Format-Table
python -I -B tools/test-flush-observer.py --input $recording
if ($LASTEXITCODE) { throw 'Observation checks failed' }
```

Keep the recording, reports and stderr private. The reader returns 0
for `sampled` with at least one complete view and no query failures or
sample cap. It returns 2 with JSON for `partial` (a cap or failed query
alongside a usable view) or `unobserved` (no usable view). Invalid input
returns 1 without a report. These outcomes describe coverage only.

Check the individual I/O query counts even when no full view fits.
They include both queries from a full view. Do not add the two counts
to the number of views. The overdue subset uses the existing two-second
read-start deadline. `overdue_flush_views` counts qualifying views and
`overdue_observed_flushes` counts the distinct flushes containing them.
See the [separate example run](VALIDATION.md#an-overdue-queue-during-the-command-example). Empty results can mean there were no late pages.
For an uninstrumented control, run `pressure-recheck-routed` with the
same binary and use the [ordinary recheck reader](#compare-when-the-caller-rechecks-a-reference-file).
Keep these diagnostic runs separate from registered evaluations.

### Compare producer progress with consumer cycles

Use the [cycle comparison](#compare-the-cost-of-cycle-sampling) on
one build, then [replay the backlog](#explain-a-page-backlog) with
the original plan and snapshot digests. For each arm, inspect
`consumer_progress`. Check `fill_runs` and `unlock_runs` against
the observed slots before comparing totals.

1. Sum `fill_deadline_counts` across [phases](ARCHITECTURE.md#fill-deadlines).
   The total must match `observed_fills`. Compare `unused_fill_deadlines`
   with the same population restricted to `service` equal to `none`.
   These counts include observations outside notice waits.
2. In each slot, read `fill_observations` alongside the original
   window. Only a non-null `fill_notification.fill_to_wake` gives
   a measured interval. Compare the sign of `notify_minus_deadline_us`
   with that of `wake_minus_deadline_us`.
3. Sum the durations in `unlock_bounds.post_unlock_intervals` and
   compare them with `post_unlock_min_us`. Match each removal and
   admission by their one-based ordinals.
4. In both interval types, verify `writer_insertions` against the
   locked insertion sequence. A traversal result has its own flag.
   In sampled intervals, inspect `cycle_interval.between_cycle_reads`.
   Use `first_sample` to locate both queries in the original recording.
   Only the insertions between queries with zero added cycles contribute
   to `writer_insertions_between_equal_reads`.

Keep the six original limits, both launch orders and all missing
observations in the comparison. The [Windows measurements](VALIDATION.md#producer-progress-on-2026-12-17)
show how coverage and overruns can differ even on one build.

### Check the deferred writer notification

Use [two builds](#compare-two-idle-load-builds) with the ordinary
pressure workload. Keep the same depth threshold, scheduling budget
and six limits. Compare elapsed time from the locked removal to
record entry on both builds. Only trials with the [handoff trace](ARCHITECTURE.md#from-queue-removal-to-record-entry)
can separate the release decision and thread queries.

For each observed slot, open `pop_handoff_metrics` in the page backlog
report. Reconcile each page in `writer_handoffs` with the locked wait
and resume removal numbers. Include waits that resolved without a
deferred notification. Sum the five clipped parts and the remaining
time over the same pages and check the first removal total in
`writer_progress`. The last record in each nonempty extra drain
also has `before_record_parts_us`. Keep those nested durations out
of the outer total.

When the trial has both insertion and handoff clocks, check
`unlock_bounds`. Compare `post_unlock_min_us` with `through_unlock_us`.
Only a producer insertion before the first consumer reading after
unlock contributes a positive lower bound. A null `largest_bound`
means no positive bound was observed. See the [bounded results](VALIDATION.md#deferred-writer-notifications-on-2026-12-17).

### Compare event classification across builds

Follow the [two-build procedure](#compare-two-idle-load-builds) in
ordinary pressure mode. Run both builds through the same replay code.
For each mixed trial, compare the time from the end of `observation`
to the end of `classification`. This interval exists on both builds.
Keep normal and shutdown events separate. Count zero durations and
report the number of records alongside any percentile.

Read `classification_schema` before comparing field times. Version 1
stores all three fields during recording. Version 2 drops overrides for
capture and publication events and computes the fields on output. Check
recording, encoding and writer waits separately, as in the [paired
comparison](VALIDATION.md#classification-during-diagnostic-drains-on-2026-12-20).

On a [marked trial](ARCHITECTURE.md#timing-event-classification),
the page backlog report includes `classification_parts_us` in the
last record of each nonempty extra drain. Match the removal number
to the raw trace. The four values already contribute to the record's
preparation time. A long interval can include clock overhead or time
when the thread did not run. The [December comparison](VALIDATION.md#event-classification-on-2026-12-17)
changed both the evidence assignments and the instrumentation. It
cannot isolate the cost of either change.

### Compare cycle and state sampling

Use the [two-build procedure](#compare-two-idle-load-builds) with one
trusted current main executable, a fresh private directory and the same
six limits. Replace the registration step with the following commands.

```powershell
$dir = Join-Path $private 'consumer-states'
$builds = @('--baseline', $candidate, '--candidate', $candidate)
$registration = python -I -B $tool create --directory $dir @builds --states --pairs 16 @limits
if ($LASTEXITCODE) { throw 'Registration failed' }
$plan = ($registration | ConvertFrom-Json).plan_sha256
```

Use `run`, `snapshot` and `evaluate` as before. The v4 plan fixes A to
`pressure-cycles` and B to `pressure-state` with identical binary hashes.
Only `create` takes `--states`. Select one of `--cycles`, `--states`,
`--early`, `--sampled-early`, `--hold-early`, `--observer-cost`,
`--page-depth`, `--capture-requests`, `--short-arrival`, `--during-write`,
`--during-write-depth`, `--during-write-window`, `--during-write-runtime`,
`--during-write-notify`, `--during-write-workers` and `--midpoint` per
comparison. Keep the pinned readers with the plan.

Both sides wait 5 ms after each observation. Only B adds a state
query and, on current main, a dispatch counter read. In each observed
B slot, inspect `consumer_cycle_observations` in the paired or
[backlog report](#explain-a-page-backlog). Compare the distribution of
state query durations and the gap between cycle queries with the
number of late wakes covered. The [state observations](ARCHITECTURE.md#consumer-state-samples-during-a-late-wake)
do not change the six limits or the verdict. Keep all recordings and
reports private. See the [earlier state measurements](VALIDATION.md#consumer-state-observations-on-2026-12-17).

### Inspect context switches during waits

Use the [state comparison](#compare-cycle-and-state-sampling) and the
private `$backlog` from [the page reader](#explain-a-page-backlog).
Keep the observed, missing and over-limit counts alongside the table.

```powershell
$coverage = $backlog.page_backlog_arms.candidate.dispatch_coverage
$coverage | Format-List profiled_dispatch_runs, disabled_dispatch_runs, dispatch_attempts, failed_dispatch_reads, missing_shutdown_waits
$coverage.fill_wake_intervals | Format-List
$coverage.shutdown_waits | Format-List
$coverage.late_writer_intersections | Format-List
foreach ($slot in $backlog.page_backlog_slots) {
    if ($slot.outcome -ne 'observed' -or $slot.side -ne 'candidate') { continue }
    $slot | Format-List slot, exceeded, shutdown_dispatch
    foreach ($row in $slot.analysis_wait_lag.late_writer_intervals) {
        if (!$row.state_observations.adjacent_dispatch_pairs) { continue }
        $row | Format-List writer_page, reason, lag_part, duration_us
        $row.state_observations.interior_state_samples | Format-Table sample, scheduler_state, counter_status, context_switches
        $row.state_observations.adjacent_dispatch_pairs | Format-Table first_sample, switch_delta, dispatch_bracket_us
    }
}
```

`shutdown_waits` counts only runs over the shutdown limit that have a
comparable wait. The slot also shows the selected wait for runs within
the limit. A negative `first_excess_from_start_us` puts the first
excess admission before the interval. Compare the number of intervals
with at least one pair against all intervals before interpreting the
deltas. See [which samples qualify](ARCHITECTURE.md#context-switches-during-a-queue-wait)
and [the two comparisons](VALIDATION.md#consumer-dispatch-during-waits-on-2026-12-19).

### Compare the cost of cycle sampling

Use the [two-build procedure](#compare-two-idle-load-builds) with
the following registration. Set `$candidate` to one trusted current
main executable. Use a fresh private directory and the same six limits.

```powershell
$dir = Join-Path $private 'cycle-comparison'
$builds = @('--baseline', $candidate, '--candidate', $candidate)
$registration = python -I -B $tool create --directory $dir @builds --cycles --pairs 16 @limits
if ($LASTEXITCODE) { throw 'Registration failed' }
$plan = ($registration | ConvertFrom-Json).plan_sha256
```

Continue with `run`, `snapshot` and `evaluate` using the same inputs.
Only `create` accepts `--cycles`. Use it separately from the other comparison options.
The v3 plan fixes both executable digests to the same value. The
ABBA sequence alternates the order of `pressure` and `pressure-cycles`.
Both use immediate service and the same scheduling limits.

The paired and [page backlog](#explain-a-page-backlog) reports mark
the sampled side in `consumer_sampling_ms`. Inspect each observed
candidate slot's [cycle observations](ARCHITECTURE.md#cycle-samples-during-a-late-wake).
Count failed queries and intervals without a qualifying pair even
when all six performance measures are complete. A missing attempt
has no cycle report. Keep the registered controller and readers with
each series. Their digests are part of the plan.

### Compare two queue depths on one build

Use the same private directory parent, current main executable,
`$tool` and six `$limits` as in the [paired procedure](#compare-two-idle-load-builds).
Register a new directory for this comparison.

```powershell
$dir = Join-Path $private 'fill-early'
$builds = @('--baseline', $candidate, '--candidate', $candidate)
$registration = python -I -B $tool create --directory $dir @builds --early --pairs 16 @limits
if ($LASTEXITCODE) { throw 'Registration failed' }
$plan = ($registration | ConvertFrom-Json).plan_sha256
```

Continue with the same `run`, `snapshot` and `evaluate` commands.
Only `create` accepts `--early`. The v5 plan pins one binary, the
controller and the replay files. A runs `idle-load pressure` at 256.
B runs `idle-load pressure-early` at 128. ABBA reverses which arm
runs first on successive pairs. Both retain the shutdown limit of 256.
Keep the exact registered tools with each series, including earlier
plans. A changed digest prevents replay.

The paired report and [backlog report](#explain-a-page-backlog) give
both values in `diagnostic_fill_depth`. Check the
[admission numbers](ARCHITECTURE.md#earlier-notification-in-the-owned-workload)
in `fill_observations` against the locked entry pop count. A crossing
may expire, lose priority to a notice or start an extra turn. Count
backlogs already present at entry separately. Check the last window
for new admissions after the turn. See the [measured results](VALIDATION.md#earlier-queue-notification-on-2026-12-19).

### Compare queue depths with state samples

Use the same `$private`, `$candidate`, `$tool` and six `$limits` as
in the [two-depth comparison](#compare-two-queue-depths-on-one-build).
Register before recording either mode.

```powershell
$dir = Join-Path $private 'poll-wakes'
$builds = @('--baseline', $candidate, '--candidate', $candidate)
$registration = python -I -B $tool create --directory $dir @builds --sampled-early --pairs 16 @limits
if ($LASTEXITCODE) { throw 'Registration failed' }
$plan = ($registration | ConvertFrom-Json).plan_sha256
```

Continue with the same `run`, `snapshot` and `evaluate` commands.
The v6 plan uses `pressure-state` at 256 and `pressure-early-state`
at 128 in ABBA order. Both sides use the same executable and a
5 ms wait request between attempts. Both must record state queries and
the dispatch profile, including any failed attempts or disabled
counter. The v4 plan still compares cycles with states. Earlier
v4 state recordings can lack the counter profile.

Use the [backlog reader](#explain-a-page-backlog) on the frozen plan
and snapshot. For each observed slot, look up `poll_gaps` by window.
Inspect `past_poll_limit` for the part of each phase past the poll
limit. Match request numbers within that window. Compare its wake
reading with the request deadline, then check any overlapping writer
pages and observations inside the same piece. Use
`observer_phases_us` to distinguish a query crossing a boundary
from a gap between attempts. An empty excess list
can coexist with a late wake. `poll_gap_summary` reports a null
phase breakdown for an arm without observations. See the
[accounting rules](ARCHITECTURE.md#ordinary-poll-gaps-and-wake-times)
and [measured results](VALIDATION.md#poll-gaps-with-consumer-samples-on-2026-12-19).

### Measure state queries and sampling waits

For a new [sampled comparison](#compare-queue-depths-with-state-samples)
on a build with the v2 state profile, use this registration. Keep
the same candidate on both sides and the same six limits.

```powershell
$dir = Join-Path $private 'observer-time'
$builds = @('--baseline', $candidate, '--candidate', $candidate)
$registration = python -I -B $tool create --directory $dir @builds --sampled-early --observer-timing --pairs 16 @limits
if ($LASTEXITCODE) { throw 'Registration failed' }
$plan = ($registration | ConvertFrom-Json).plan_sha256
```

Continue with `run`, `snapshot`, `evaluate` and the backlog reader.
The v7 plan rejects a recording that omits the detailed clocks,
even if the original state and counter series are valid. Both arms
use the same modes as v6. Add `--observer-timing` only to
`create` with `--sampled-early`. Use the original pinned reader
and controller for older registered runs.

Check the [observer timings](ARCHITECTURE.md#time-inside-a-state-observation)
for each observed slot. Compare `system_query`, `response_handling`
and `buffer_clear` with the full state bracket. For a gap between
attempts, compare `past_sampler_period` with `to_sampler_wait`
and `to_next_attempt`. Keep `stop_wait` separate. The
[one-host results](VALIDATION.md#state-queries-and-sampling-waits-on-2026-12-19)
show how to interpret these intervals.

### Check queue depth at a late wake

Run the backlog reader on the same plan and snapshot as the
[comparison with observer clocks](#measure-state-queries-and-sampling-waits).
For each arm, check measured runs and unmeasured slots before comparing
counts by wait reason. In each [late wake](ARCHITECTURE.md#queue-depth-during-a-late-wake),
match the window and request to the recorded deadline. Compare the minimum
and maximum depths at entry, deadline and wake. Keep tied readings separate
from definite crossings.

For a page that exceeded a writer limit, locate the crossing in that
page’s own wait. Compare its offset with the gate wake and the first
notification observed there. Check the state queries and adjacent counter
readings within that phase. If the sampler itself was waiting, retain
the gap as unobserved. [Three recorded examples](VALIDATION.md#three-writer-limits-during-late-wakes)
show why the nearest state sample can fall on either side of the limit.

### Compare consumer sampling at depth 128

To [measure the observer workload](ARCHITECTURE.md#consumer-sampling-at-a-fixed-queue-depth)
on current main, set `$candidate` to a trusted local build and
`$private` to a private parent. Use the controller and [six limits](#compare-two-idle-load-builds) above. Register a fresh series.

```powershell
$dir = Join-Path $private 'observer-cost'
$builds = @('--baseline', $candidate, '--candidate', $candidate)
$registration = python -I -B $tool create --directory $dir @builds --observer-cost --pairs 16 @limits
if ($LASTEXITCODE) { throw 'Registration failed' }
$plan = ($registration | ConvertFrom-Json).plan_sha256
```

Use `--observer-cost` only on `create`, as the sole variant.
Continue with `run`, `snapshot` and `evaluate` from the same procedure.
Keep the original controller and replay files with each plan.
The v9 baseline runs `pressure-early` and the candidate runs
`pressure-early-state`. Both use depth 128 and immediate service.
Only the candidate collects cycle, state and dispatch readings.

Load the private evaluation JSON into `$report`. For each intact
pair, a positive difference means the measured value was larger
with sampling enabled.

```powershell
$pairs = $report.pressure_pairs
foreach ($pair in $pairs) {
    $delta = $pair.candidate_minus_baseline
    [pscustomobject]@{
        Pair = $pair.pair
        First = $pair.first
        WaitDeltaUs = $delta.run_wait_us
        ShutdownDelta = $delta.shutdown_pops
    }
}
```

Compare `overall` with `by_first` to check the two run orders.
Include unmatched slots in each arm's limit check and report their
outcomes. Use [page replay](#explain-a-page-backlog) to inspect an
individual wait. A baseline with no profile supplies no information
about thread state. See the [measured comparison](VALIDATION.md#consumer-sampling-at-depth-128-on-2026-12-20).

### Compare when to use the extra turn

To isolate timing at depth 128, use the same executable and the
[six registered limits](#compare-fill-timing-on-one-build) on both sides.

```powershell
$dir = Join-Path $private 'idle-hold'
$builds = @('--baseline', $candidate, '--candidate', $candidate)
$registration = python -I -B $tool create --directory $dir @builds --hold-early --pairs 16 @limits
if ($LASTEXITCODE) { throw 'Registration failed' }
$plan = ($registration | ConvertFrom-Json).plan_sha256
```

Continue with `run`, `snapshot`, `evaluate` and the backlog reader.
Use `--hold-early` only at registration, on its own. The v8 plan
requires the [observer clocks](#measure-state-queries-and-sampling-waits)
in both modes. It alternates `pressure-early-state` and
`pressure-held-state` in ABBA order. Look for
`diagnostic_fill_depth` of 128 on both sides and
`diagnostic_not_before_ms` of 0 and 100 in the comparison reports.

Count an actual [hold](ARCHITECTURE.md#timing-entry-backlog-and-fresh-fills-together)
when a notice wait targeting the midpoint enters before its deadline.
Keep requests that expired at entry separate. Check whether the queue
was already eligible on entry or crossed during the window. A notice
can consume the turn and a late return can lose it. Retain every slot,
including those with no hold, in the [paired results](VALIDATION.md#timing-the-extra-turn-at-depth-128-on-2026-12-20).

### Compare fill timing on one build

To compare [immediate and midpoint service](ARCHITECTURE.md#timing-a-fresh-fill-in-the-owned-workload),
use one current main executable. Set `$candidate` to its path and
`$private` to a private parent directory. Use the same `$tool` and
six `$limits` as [above](#compare-two-idle-load-builds). Register
the comparison before starting any run in the series.

```powershell
$dir = Join-Path $private 'fill-timing'
$builds = @('--baseline', $candidate, '--candidate', $candidate)
$registration = python -I -B $tool create --directory $dir @builds --midpoint --pairs 16 @limits
if ($LASTEXITCODE) { throw 'Registration failed' }
$plan = ($registration | ConvertFrom-Json).plan_sha256
```

Continue with the same `run`, `snapshot` and `evaluate` commands.
Only `create` takes `--midpoint`. The v2 plan requires identical
binary digests and fixes the order to ABBA. The controller runs
`idle-load pressure` for A and `idle-load pressure-midpoint` for B.
The v1 build comparison still requires distinct binaries and uses
`pressure` for both. Keep the registered controller and replay files
with each series.

Both reports identify the timing comparison with `fill_not_before_ms`
set to 0 for the baseline and 100 for the candidate. All times in that
field are offsets from the start of an idle interval. Count a held fill
only when the recording contains a `notice` request ending at the
midpoint. A late crossing or a pending file can leave the number of
such requests at zero. Keep those runs in the comparison. See the
[measured results](VALIDATION.md#fill-timing-on-one-build-on-2026-12-17).

## Replay repeated pressure comparisons

Keep each [paired comparison](#compare-two-idle-load-builds) in its
own private directory. Register a fresh series for each repetition.
Use the same controller, replay files, Python executable, commands,
binaries in the same roles, limits and attempt count. Keep the original
plan and snapshot digests for each directory.

Pass at least two groups to [the repeat reader](../tools/analyze-pressure-repeats.py).
For the first two groups set `$firstDir`, `$firstPlan`, `$firstSnapshot`
and `$secondDir`, `$secondPlan`, `$secondSnapshot` to the saved directories and digests.
Keep the JSON private.

```powershell
$runs = @(
    '--series', $firstDir, $firstPlan, $firstSnapshot,
    '--series', $secondDir, $secondPlan, $secondSnapshot
)
$raw = python -I -B tools/analyze-pressure-repeats.py @runs
if ($LASTEXITCODE -notin 0, 2 -or !$raw) { throw 'Repeated pressure replay failed' }
$comparison = $raw | ConvertFrom-Json
$comparison | Format-List complete, verdict
$comparison.repeat_summary.by_pair_order.all.signed_changes | Format-List
$comparison.repeat_summary.within_arm_span.read_to_close_p99_us | Format-List
foreach ($run in $comparison.repeat_series) {
    $run | Format-List plan_sha256, complete, verdict, unmeasured_metrics
    $run.repeat_summary.by_pair_order.all.p99_queue_delta_sum_us | Format-List
    $run.repeat_slots | Where-Object { $_.outcome -ne 'observed' -or $_.exceeded.Count } |
        Format-List slot, side, outcome, exceeded, writer_page, p99_phase_us, p99_queue_parts_us
}
```

The reader verifies each manifest and replays the frozen attempts. It
rejects a reused campaign ID, incompatible settings or an observed
recording reused with different spacing or key order. Exit 1 indicates
a rejected input. A report returns 0 for `within_limits` and 2 for
`exceeded` or `inconclusive`. An argument error can also return 2
without a report. Check both `complete` and `verdict`. A measured
breach remains visible when another run is missing. A series with no
writer waits on one side cannot certify that side's wait limit.

Read `by_pair_order.baseline` and `by_pair_order.candidate` for the
two starting orders. `within_arm_span` uses complete blocks only. A
positive `p99_queue_delta_sum_us.flush` means the selected pages on
the candidate side waited longer in total while the writer flushed
earlier pages. That time is already included in the queue component.
See [how the reader selects pages and blocks](ARCHITECTURE.md#comparing-repeated-pressure-runs)
and [the two recorded series](VALIDATION.md#repeated-pressure-comparisons-on-2026-12-19).

### Register a pressure comparison

On current main, [create the paired plans](#compare-two-idle-load-builds)
for at least two evaluation series. Stop before `run`. Set
`$firstDir`, `$firstPlan`, `$secondDir` and `$secondPlan` from
those plans. Use [the development groups](#exclude-development-recordings)
in `$checks` for all previously used series. Use `$checks = @()`
only if there are none.

```powershell
$plans = @(
    '--register-series', $firstDir, $firstPlan,
    '--register-series', $secondDir, $secondPlan
)
$raw = python -I -B tools/analyze-pressure-repeats.py @plans @checks
if ($LASTEXITCODE -ne 0 -or !$raw) { throw 'Registration failed' }
$registration = $raw | ConvertFrom-Json
$rosterPin = $registration.pressure_roster_sha256
```

Check the evaluation plans, development snapshots and planned run
count in `$registration.pressure_roster`. Keep the registration
and its digest outside the acquisition directories. Do this before
starting any evaluation run. Keep all of these records private.

Run and freeze every evaluation series. If acquisition stopped,
freeze its actual remaining evidence after the child has exited.
A snapshot with no observed slots still represents a planned
series. Build `$runs` from the evaluation plans and their new
snapshot digests [as above](#replay-repeated-pressure-comparisons).
Use the original `$checks` and the independently saved `$rosterPin`.

```powershell
$raw = python -I -B tools/analyze-pressure-repeats.py @runs @checks --roster-sha256 $rosterPin
if ($LASTEXITCODE -notin 0, 2 -or !$raw) { throw 'Roster check failed' }
$comparison = $raw | ConvertFrom-Json
if ($comparison.pressure_roster_sha256 -cne $rosterPin) { throw 'Unexpected roster' }
$comparison | Format-List complete, verdict
$comparison.repeat_summary | Format-List planned_pairs, intact_blocks
```

The [roster check](ARCHITECTURE.md#registering-a-pressure-comparison)
accepts the groups in any order. It rejects substitutions, omissions
and role changes with exit 1 and no report. Without `--roster-sha256`
the reader checks the supplied inputs alone. It cannot tell if an
entire series is absent. See [the registered comparison](VALIDATION.md#registered-pressure-comparison-on-2026-12-20).

### Compare page pacing

Use one current-main x64 Release build on an owned host during one
boot. Run a fixed number of four-run blocks (one to eight) with one
process at a time. The [pacing rule](ARCHITECTURE.md#pacing-reads-after-a-diagnostic-drain)
changes when the capture thread may start reading the next page.
It leaves the initial fill and short request trigger unchanged.

Save stdout to a private file per run. Record each lowercase SHA-256
separately. Retain failed attempts and stop the comparison on failure.

| Order | Command | File | SHA-256 |
| --- | --- | --- | --- |
| 1 | `KnLiveDbg.exe --self-test idle-load pressure-short-writing-unpaced` | `$unpaced1` | `$pin1` |
| 2 | `KnLiveDbg.exe --self-test idle-load pressure-short-writing-paced` | `$paced2` | `$pin2` |
| 3 | `KnLiveDbg.exe --self-test idle-load pressure-short-writing-paced` | `$paced3` | `$pin3` |
| 4 | `KnLiveDbg.exe --self-test idle-load pressure-short-writing-unpaced` | `$unpaced4` | `$pin4` |

```powershell
$raw = python -I -B tools/analyze-page-pacing.py `
    --input $unpaced1 $pin1 --input $paced2 $pin2 --input $paced3 $pin3 --input $unpaced4 $pin4
if ($LASTEXITCODE -ne 0 -or !$raw) { throw 'Pacing replay failed' }
$report = $raw | ConvertFrom-Json
if ($report.schema -cne 'kn.page_pacing.v1' -or $report.pacing_pairs.Count -ne 2) {
    throw 'Expected one four-run comparison'
}
foreach ($run in $report.pacing_recordings) {
    $run | Format-List mode, exceeded, pressure_maxima
    $run.page_pacing | Format-List paced_waits, paced_wait_us, capture_backpressure_us, page_close_p99_us
}
foreach ($pair in $report.pacing_pairs) {
    $pair | Format-List unpaced_recording, paced_recording, pacing_delta
    $pair.request_close_delta_us | Format-List long, short
}
```

Use a single `--input` to inspect one run without pairing.
For a comparison, repeat the four arguments in chronological order
for every block. The reader checks digests, order, nonoverlap, page
timestamps and both workload variants. Keep the run log to establish
the host, build, boot and complete attempt list independently.

Each pair gives one-based input positions and paced minus unpaced
differences. A missing maximum writer wait produces a null delta.
Total writer wait includes zero-wait runs. Request differences use
opposite ends of the admission-to-last-close bounds. A negative upper
bound means a shorter elapsed time with pacing. A positive lower bound
means a longer one. An interval containing zero leaves the order open.

`paced_wait_us` sums permit intervals that entered the condition
wait, including time until the thread returned. `permit_elapsed_us`
includes those intervals and checks without a wait. Neither includes
the time spent acquiring the pacing mutex. Inspect the separate
`capture_backpressure_us` for waits on the physical page queue.
Compare these costs with the elapsed time from first read to last
close and the per-run nearest-rank page P99. Keep the raw records
and report private. This [development comparison](VALIDATION.md#page-pacing-on-2026-12-20)
does not replace a registered evaluation.

### Compare flush feedback

Follow the [page pacing protocol](#compare-page-pacing) with the
following four commands per block. Both arms pace reads using
completed diagnostic drains. The fixed arm records the
[flush limit](ARCHITECTURE.md#using-recent-flush-times-to-limit-reads)
and the adaptive arm enforces it after the first 192 pages.
Keep each private stdout file, its lowercase SHA-256 and the full
attempt log. Do not combine this comparison with the earlier modes.

| Order | Command | File | SHA-256 |
| --- | --- | --- | --- |
| 1 | `KnLiveDbg.exe --self-test idle-load pressure-short-writing-flush-fixed` | `$fixed1` | `$pin1` |
| 2 | `KnLiveDbg.exe --self-test idle-load pressure-short-writing-flush-adaptive` | `$adaptive2` | `$pin2` |
| 3 | `KnLiveDbg.exe --self-test idle-load pressure-short-writing-flush-adaptive` | `$adaptive3` | `$pin3` |
| 4 | `KnLiveDbg.exe --self-test idle-load pressure-short-writing-flush-fixed` | `$fixed4` | `$pin4` |

```powershell
$raw = python -I -B tools/analyze-page-pacing.py `
    --input $fixed1 $pin1 --input $adaptive2 $pin2 --input $adaptive3 $pin3 --input $fixed4 $pin4
if ($LASTEXITCODE -ne 0 -or !$raw) { throw 'Pacing replay failed' }
$report = $raw | ConvertFrom-Json
if ($report.schema -cne 'kn.page_pacing.v2' -or $report.pacing_pairs.Count -ne 2) {
    throw 'Expected one four-run comparison'
}
foreach ($run in $report.pacing_recordings) {
    $run | Format-List mode, exceeded, pressure_maxima
    $run.page_pacing | Format-List min_ahead_limit, over_limit_at_entry, both_limits_at_entry, over_limit_at_grant, paced_wait_us, capture_backpressure_us, page_close_p99_us
}
foreach ($pair in $report.pacing_pairs) {
    $pair | Format-List fixed_recording, adaptive_recording, pacing_delta
    $pair.request_close_delta_us | Format-List long, short
}
```

Use one input for inspection or include all four inputs for each
block in chronological order. Pair differences use adaptive minus
fixed. The `producer_wait_us` difference adds pacing and page queue
waits. The request bounds use the same admission and last-close
rules as the page pacing comparison.

Subtract `both_limits_at_entry` from `over_limit_at_entry` to count
checks where only the flush condition would block the next read.
When both conditions block a read, the two snapshots cannot separate
the time spent waiting for each. The fixed reader can exceed the
calculated limit at grant. An adaptive grant above it invalidates
the recording. Compare `late_initial_pages` and `late_permitted_pages`
against the [observed costs](VALIDATION.md#flush-feedback-on-2026-12-20).
The slowest page uses the first maximum in writer order, starting
at one. Its `preceding_flush_us` sums earlier flush intervals within
that page's enqueue-to-dispatch interval. This includes elapsed time
when the writer may have been descheduled.

### Compare initial fills

Use the [page pacing protocol](#compare-page-pacing) with these four
commands per block. Fix the number of blocks before starting, keep
all attempts on one host and boot and use one x64 Release build.
Save stdout to a private file per run and retain its lowercase SHA-256
in the run log. Stop on a failed attempt. Both modes enforce the
[adaptive limit](ARCHITECTURE.md#starting-the-writer-with-fewer-pages).

| Order | Command | File | SHA-256 |
| --- | --- | --- | --- |
| 1 | `KnLiveDbg.exe --self-test idle-load pressure-short-writing-start-192` | `$large1` | `$pin1` |
| 2 | `KnLiveDbg.exe --self-test idle-load pressure-short-writing-start-128` | `$small2` | `$pin2` |
| 3 | `KnLiveDbg.exe --self-test idle-load pressure-short-writing-start-128` | `$small3` | `$pin3` |
| 4 | `KnLiveDbg.exe --self-test idle-load pressure-short-writing-start-192` | `$large4` | `$pin4` |

```powershell
$raw = python -I -B tools/analyze-page-pacing.py `
    --input $large1 $pin1 --input $small2 $pin2 --input $small3 $pin3 --input $large4 $pin4
if ($LASTEXITCODE -ne 0 -or !$raw) { throw 'Pacing replay failed' }
$report = $raw | ConvertFrom-Json
if ($report.schema -cne 'kn.page_pacing.v3' -or $report.pacing_pairs.Count -ne 2) {
    throw 'Expected one four-run comparison'
}
foreach ($run in $report.pacing_recordings) {
    $run | Format-List mode, exceeded, pressure_maxima
    $run.page_pacing | Format-List startup_fill_pages, first_128_max_us, next_64_max_us, after_192_max_us
    $run.page_pacing | Format-List first_128_late, next_64_late, after_192_late, late_initial_pages, late_permitted_pages
}
foreach ($pair in $report.pacing_pairs) {
    $pair | Format-List start_192_recording, start_128_recording, pacing_delta
    $pair.request_close_delta_us | Format-List long, short
}
```

Supply one input for inspection or all blocks in chronological order
for comparison. Keep the report private. Each pair subtracts the
192-page run from the 128-page run. The [flush comparison](#compare-flush-feedback)
explains producer waits and the short and long request bounds.

Use the three fixed ranges to compare the same page positions.
Pages 1–128 belong to both initial fills. Pages 129–192 need permits
only in the smaller queue. Pages 193–1,024 need them in both.
`first_128_elapsed_us` spans the first read through the close of
page 128. Each maximum measures a single page from its own read to
close. The late counts use a strict two-second threshold. The
count `late_initial_pages` covers a different number of pages in each run.

The [development results](VALIDATION.md#initial-fill-on-2026-12-20)
use a separate recording format. The updated workload readers
change the file hashes in new paired plans. Keep the original
controller and reader files with existing plans and use those files
to replay them. Do not replace their pinned hashes.

### Check pipeline delays

Run `KnLiveDbg.exe --self-test idle-load pressure-short-writing-delays`
on current main. It uses the 384-page queue without pacing and
submits the short request while the writer is handling the long
one. No driver is required. Keep stdout and its lowercase SHA-256
private. Stop on an unsuccessful run and retain every attempt.
For multiple inputs use one host and boot, in chronological order
without overlap.

The reader accepts 1–32 recordings. For two successful runs,
set `$file1` and `$file2` to the saved paths and `$pin1` and
`$pin2` to the digests from the run log.

```powershell
$raw = python -I -B tools/analyze-pipeline-delays.py `
    --input $file1 $pin1 --input $file2 $pin2
if ($LASTEXITCODE -ne 0 -or !$raw) { throw 'Delay replay failed' }
$report = $raw | ConvertFrom-Json
if ($report.schema -cne 'kn.pipeline_delay_report.v1' -or $report.delay_recordings.Count -ne 2) {
    throw 'Expected two delay recordings'
}
foreach ($run in $report.delay_recordings) {
    if (!$run.status_verified) { throw 'Expected current status samples' }
    $run.mixed_page_peak.normal.slowest_read | Format-List
    $run.mixed_wait_peak.worst_late_return | Format-List
}
```

The reader replays the ordinary workload checks, then recomputes
the [page and wait peaks](ARCHITECTURE.md#page-and-wait-peaks-in-pipeline-status)
for all four runs in each recording. The report shows the mixed
run. `status_verified` means both snapshots matched the recorded
timelines in all four runs. Use the whole report only after a zero
exit. A positive wait lag measures time past the requested
deadline. It may include time before the consumer entered the wait.

To investigate the [initial fill comparison](#compare-initial-fills),
use a separate invocation with `kn.page_pacing_test.v3` inputs.
Those recordings lack the snapshots. The reader reconstructs the
peaks and sets `status_verified` to false. For a mixed normal
peak after the first batch, `peak_permit` gives the grant time,
published closes and lead limit. `first_tighter_update` is the
first later update before that page closed where the published
close count plus the limit fell below that page number. It is null
if there was no such update. Earlier grants remain valid. See the
[measured examples](VALIDATION.md#pipeline-delays-on-2026-12-20).

### Compare flush windows

Use the [initial fill procedure](#compare-initial-fills) with
a constant 128-page fill and these commands, in order. Fix the
number of four-run blocks in advance, up to eight on one host
and boot. Use one x64 Release binary, retain every attempt and
stop at the first failure. Each file variable below is the path
to a separate private stdout capture. Record its lowercase SHA-256
in the run log before replay.

| Order | Command | File | Digest |
| ---: | --- | --- | --- |
| 1 | `KnLiveDbg.exe --self-test idle-load pressure-short-writing-window-32` | `$mean1` | `$pin1` |
| 2 | `KnLiveDbg.exe --self-test idle-load pressure-short-writing-window-dual` | `$dual2` | `$pin2` |
| 3 | `KnLiveDbg.exe --self-test idle-load pressure-short-writing-window-dual` | `$dual3` | `$pin3` |
| 4 | `KnLiveDbg.exe --self-test idle-load pressure-short-writing-window-32` | `$mean4` | `$pin4` |

```powershell
$raw = python -I -B tools/analyze-page-pacing.py `
    --input $mean1 $pin1 --input $dual2 $pin2 --input $dual3 $pin3 --input $mean4 $pin4
if ($LASTEXITCODE -ne 0 -or !$raw) { throw 'Window comparison failed' }
$report = $raw | ConvertFrom-Json
if ($report.schema -cne 'kn.page_pacing.v4' -or $report.pacing_pairs.Count -ne 2) {
    throw 'Expected a four-run window comparison'
}
foreach ($run in $report.pacing_recordings) {
    $run | Format-List mode, exceeded, pressure_maxima
    $run.page_pacing | Format-List recent_tighter_updates, recent_only_blocks, recent_only_wait_us, recent_excess_at_grant
    $run.mixed_page_peak.normal.slowest_read | Format-List
    $run.mixed_wait_peak.worst_late_return | Format-List
}
foreach ($pair in $report.pacing_pairs) {
    $pair | Format-List mean32_recording, dual_recording, pacing_delta, request_close_delta_us
}
```

Supply one input to inspect an individual run, or all complete
blocks in order for paired differences (dual minus mean32). Keep
other pacing versions in separate invocations. Both conditions
[calculate both limits](ARCHITECTURE.md#checking-a-shorter-flush-window-before-reading)
for each close. Replay checks the posted limits, 896 read permits,
the drain sequence and both status snapshots for all four workloads.

`recent_tighter_updates` counts closes where the last eight
flushes imply a smaller limit than the last 32.
`recent_only_blocks` counts actual waits where only that shorter
window blocked admission at entry. `recent_only_wait_us` sums those
whole waits, including time after later updates. It cannot isolate
the added cost. `recent_excess_at_grant` counts grants that exceed
the short limit at that instant. It must be zero under the dual rule.
Review [the six limits and both request times](VALIDATION.md#flush-windows-on-2026-12-20)
alongside the waiting costs.

### Check analysis progress after waits

Run `KnLiveDbg.exe --self-test idle-load pressure-short-writing-progress`
with the [delay workload](#check-pipeline-delays). The new mode
uses the same 384-page queue, no pacing and no driver. Set `$file`
to the private stdout capture of a successful run and `$pin` to
its lowercase SHA-256 from the run log.

```powershell
$raw = python -I -B tools/analyze-pipeline-delays.py --input $file $pin
if ($LASTEXITCODE -ne 0 -or !$raw) { throw 'Progress replay failed' }
$report = $raw | ConvertFrom-Json
$record = $report.delay_recordings[0]
if ($report.schema -cne 'kn.pipeline_delay_report.v2' -or !$record.resume_verified) {
    throw 'Expected a recorded progress snapshot'
}
$record.mixed_resume.posted_at_wake | Format-List
$record.mixed_resume.no_post_at_wake | Format-List
$record.mixed_resume.expired_at_entry | Format-List
```

Supply up to 32 chronological nonoverlapping captures from the same
workload family, host and boot. The reader matches [the live counters](ARCHITECTURE.md#from-a-wait-return-to-the-next-analysis-poll)
to all four workloads and shows the mixed run. Within one idle
window, an extra poll separates waits before that poll from any
wait for the remainder. Only the last return on each side can
lead directly to a poll. The ordinary completion poll counts even
when it dispatches no work.

For historical comparison, add `--progress` to the analyzer command
with a separate set of original delay, initial-fill or flush-window
recordings. These lack the progress snapshot. The reader sets
`resume_verified` to false and reconstructs the results from the
trace. `status_verified` concerns only the page and wait peaks.
The original delay and initial-fill commands without `--progress`
retain their v1 report. [Results](VALIDATION.md#analysis-progress-after-waits-on-2026-12-20)
separate the three kinds of return.

### Compare page queue depths

Use the same inputs, machine and boot as in the
[flush window procedure](#compare-flush-windows) for each comparison.
Fix one to eight four-run blocks before starting. Use a single
x64 Release build. Retain every attempt and its exit status.
A failed attempt invalidates the block. Keep the stdout files
private and record their lowercase SHA-256 digests before replay.

| Order | Command | File | Digest |
| ---: | --- | --- | --- |
| 1 | `KnLiveDbg.exe --self-test idle-load pressure-short-writing-depth-128` | `$deep1` | `$pin1` |
| 2 | `KnLiveDbg.exe --self-test idle-load pressure-short-writing-depth-16` | `$thin2` | `$pin2` |
| 3 | `KnLiveDbg.exe --self-test idle-load pressure-short-writing-depth-16` | `$thin3` | `$pin3` |
| 4 | `KnLiveDbg.exe --self-test idle-load pressure-short-writing-depth-128` | `$deep4` | `$pin4` |

```powershell
$raw = python -I -B tools/analyze-page-pacing.py `
    --input $deep1 $pin1 --input $thin2 $pin2 --input $thin3 $pin3 --input $deep4 $pin4
if ($LASTEXITCODE -ne 0 -or !$raw) { throw 'Depth comparison failed' }
$report = $raw | ConvertFrom-Json
if ($report.schema -cne 'kn.page_pacing.v5' -or $report.pacing_pairs.Count -ne 2) {
    throw 'Expected a four-run depth comparison'
}
foreach ($run in $report.pacing_recordings) {
    $run | Format-List mode, exceeded, pressure_maxima
    $run.page_pacing | Format-List startup_fill_pages, pages_32_to_128_max_us, pages_32_to_128_late, writer_start_to_128_us, page_128_to_submit_us
    $run.mixed_page_peak.normal.slowest_read | Format-List
    $run.mixed_wait_peak.worst_late_return | Format-List
    $run.mixed_resume.no_post_at_wake | Format-List
}
foreach ($pair in $report.pacing_pairs) {
    $pair | Format-List depth_128_recording, depth_16_recording, pacing_delta, request_close_delta_us
}
```

The reader accepts a single file for inspection or complete blocks
in the order above. It verifies the [queue and permit conditions](ARCHITECTURE.md#limiting-the-page-queue-before-the-first-permit),
the four sets of status counters, all page closes and the two
samples bracketing short submission. The two depths share the
same 960-page and 64-page requests. Both use the smaller of the
eight-flush and 32-flush lead limits.

[Compare](VALIDATION.md#page-queue-depths-on-2026-12-20) pages
1–31, 32–128 and 129–1,024 by the same ordinals in both runs.
Times are in microseconds. Measure from entry to the writer launch
call to writer return for page 128, then to the start of short
submission. Pair differences subtract the 128-slot result from
the 16-slot result regardless of execution order. Compare both
queue-space and permit waits when reporting producer cost.
Use [progress replay](#check-analysis-progress-after-waits) with
`--progress` for the permit at the slowest normal page and the
following analysis polls. These recordings include all three
status snapshots.


### Replay queue depth and writer waits

Use the [offline queue reader](ARCHITECTURE.md#verifying-diagnostic-queue-depth-and-writer-waits)
with the same Python and reader versions used for the source
index or registration. No executable or driver is required.
Keep all inputs, output, digests and logs in private storage.
Direct output to a fresh file outside the acquisition directory
if needed. Opening an input for redirection can truncate it
before Python starts.

For a development group, use the [original index](#register-two-fixed-read-ceilings)
as `$index`, its saved digest as `$indexPin`, and the original
paths in index order as `$paths`. The reader needs every original in
the group, which holds one to 36 recordings. It checks the byte digest and both
page timelines for each recording. Success confirms replay only.

```powershell
$queue = 'tools/analyze-page-queue.py'
$inputs = foreach ($path in $paths) { '--input'; $path }
$raw = python -I -B $queue development --index $index --index-sha256 $indexPin @inputs
if ($LASTEXITCODE -ne 0 -or !$raw) { throw 'Queue replay failed' }
$report = $raw | ConvertFrom-Json
if ($report.schema -cne 'kn.page_queue_evidence.v1' -or $report.scope -cne 'development' -or
    $report.development.exclusion_indexes[0] -cne $indexPin -or
    $report.recorded_slots -ne $paths.Count -or $null -ne $report.verdict) {
    throw 'Unexpected development report'
}
$report.queue_by_mode | Format-Table mode, observed, bound_excludes_runs, threshold_reached_runs, runs_with_writer_wait
```

For a [fixed](#register-two-fixed-read-ceilings) or
[balanced](#balance-both-read-ceilings-across-positions) registration,
reuse its directory, saved plan and snapshot digests, and all
development index pairs in `$checks`. Wait for acquisition to end.
The reader replays the registration, then reopens the inputs under
the campaign lock. It never runs the workload.

```powershell
$queue = 'tools/analyze-page-queue.py'
$raw = python -I -B $queue registered --directory $dir --plan-sha256 $planPin --snapshot-sha256 $snapshotPin @checks
$rc = $LASTEXITCODE
if ($rc -notin 0, 2 -or !$raw) { throw 'No registered queue report' }
$report = $raw | ConvertFrom-Json
if ($report.schema -cne 'kn.page_queue_evidence.v1' -or $report.scope -cne 'registered' -or
    $report.plan_sha256 -cne $planPin -or $report.snapshot_sha256 -cne $snapshotPin -or
    $report.verdict -cnotin 'within_limits', 'exceeded', 'inconclusive' -or
    (($rc -eq 0) -ne ($report.verdict -ceq 'within_limits'))) {
    throw 'Unexpected registered report'
}
$report | Format-List verdict, complete, sealed_by_recorder
foreach ($series in $report.repeat_series) {
    $series | Format-List verdict, planned_slots, recorded_slots
    $series.queue_by_mode | Format-Table mode, observed, bound_excludes_runs, threshold_reached_runs, runs_with_writer_wait
}
```

Each `queue_recordings` entry preserves its slot and outcome.
For a recorded slot, inspect `queue_evidence.writer_wait_episodes`
and the per-run maxima. An empty list gives zero total wait and
no single-wait maximum. Use `bound_excludes_wait` to distinguish
a structural limit from a run whose bound permits the threshold.
An unrecorded slot has no queue evidence. Compare the [archived
measurements](VALIDATION.md#queue-depth-and-writer-waits-on-2026-12-21)
within the same workload and series.

### Balance both read ceilings across positions

Use the [original host and development index procedure](#register-two-fixed-read-ceilings).
Choose one trusted x64 Release executable in `$exe` on one host
and boot, without a driver. Build `$checks` from all earlier
development and evaluation recordings now used for design.
For a prior registered series, verify the saved plan and snapshot
first. Use the original raw files and their independently retained
receipt digests. Split groups at 36 originals or fewer.

Set `$dir` to a fresh path in a private directory and `$expected`
to the number of distinct prior originals. The
[December 21 comparison](VALIDATION.md#balanced-read-ceilings-on-2026-12-21)
used 404 originals across 13 indexes. Choose `$blocks` from 2, 4,
6 or 8 before registration. Eight gives 64 runs in total.
Keep the entire acquisition, indexes, digests and reports private.

```powershell
$tool = 'tools/balanced_page_pacing.py'
$raw = python -I -B $tool register --directory $dir --exe $exe --blocks-per-series $blocks --expected-development-runs $expected @checks
if ($LASTEXITCODE -ne 0 -or !$raw) { throw 'Registration failed' }
$plan = $raw | ConvertFrom-Json
if ($plan.attempts -ne 8 * $blocks -or $plan.development.excluded_runs -ne $expected) {
    throw 'Check registration counts'
}
$planPin = $plan.plan_sha256
$planPin
$plan.pair_order | ForEach-Object { $_ -join ' ' }
```

Check the plan digest, executable, controllers, limits, development
set and both orders before starting. Save the plan and its digest
independently. A means 112 pages and B means 32. The series start
with opposite orders and switch after every four attempts.

```powershell
$raw = python -I -B $tool run --directory $dir --plan-sha256 $planPin --exe $exe @checks
$rc = $LASTEXITCODE
if ($rc -notin 0, 2 -or !$raw) { throw 'No acquisition report' }
$capture = $raw | ConvertFrom-Json
if ($capture.planned -ne $plan.attempts -or !$capture.snapshot_sha256) {
    throw 'Unexpected snapshot'
}
$snapshotPin = $capture.snapshot_sha256
$capture
```

Save the returned snapshot digest separately. Never fill a gap or
repeat an attempt. After an interruption without a snapshot, wait
for the recorder and its child to exit. Only then run
`python -I -B $tool snapshot --directory $dir --plan-sha256 $planPin`
and keep the returned `snapshot_sha256` as `$snapshotPin`. Recovery
cannot pass. Replay with the original pins and index pairs.

```powershell
$raw = python -I -B $tool evaluate --directory $dir --plan-sha256 $planPin --snapshot-sha256 $snapshotPin @checks
$rc = $LASTEXITCODE
if ($rc -notin 0, 2 -or !$raw) { throw 'No balanced evaluation' }
$report = $raw | ConvertFrom-Json
if ($report.schema -cne 'kn.balanced_ceiling_evaluation.v1' -or
    $report.plan_sha256 -cne $planPin -or $report.snapshot_sha256 -cne $snapshotPin -or
    $report.verdict -cnotin 'within_limits', 'exceeded', 'inconclusive' -or
    (($rc -eq 0) -ne ($report.verdict -ceq 'within_limits'))) {
    throw 'Unexpected balanced evaluation'
}
$report | Format-List complete, verdict, sealed_by_recorder
$report.position_cells | Format-Table block_position, ceiling, observed, unobserved_slots, exceeded_slots, unmeasured_metrics
foreach ($series in $report.repeat_series) {
    $series | Format-List block_orders, verdict, intact_blocks
    $series.position_pairs | Format-Table block_position, limit_112_recording, limit_32_recording
}
```

Use the [two pairing rules](ARCHITECTURE.md#balancing-both-ceilings-across-block-positions).
Report intact adjacent pairs and intact same-position pairs separately.
`position_cells` covers all eight position and ceiling combinations,
both in each series and in the pooled result. Its `exceeded_slots`
counts runs over any limit. Each `poll_gap_summary` counts individual
ordinary intervals. Page-only controls remain separate.

### Replay registered poll intervals

After [registering and recording both ceilings](#register-two-fixed-read-ceilings),
reuse the original `$dir`, `$planPin`, `$snapshotPin` and `$checks`.
Keep the raw receipts, report, terminal output and any extracts
private. This reader reopens the originals in the sealed directory.

```powershell
$raw = python -I -B tools/analyze-registered-polls.py --directory $dir --plan-sha256 $planPin --snapshot-sha256 $snapshotPin @checks
$rc = $LASTEXITCODE
if ($rc -notin 0, 2 -or !$raw) { throw 'No interval report' }
$polls = $raw | ConvertFrom-Json
if ($polls.schema -cne 'kn.registered_poll_intervals.v1' -or
    $polls.plan_sha256 -cne $planPin -or $polls.snapshot_sha256 -cne $snapshotPin -or
    $polls.verdict -cnotin 'within_limits', 'exceeded', 'inconclusive' -or
    (($rc -eq 0) -ne ($polls.verdict -ceq 'within_limits'))) {
    throw 'Unexpected interval report'
}
$polls | Format-List verdict, complete, sealed_by_recorder
$polls.poll_gap_summary | Format-List
foreach ($series in $polls.repeat_series) {
    foreach ($run in $series.registered_poll_runs) {
        if ($run.outcome -cne 'recorded') {
            $run | Format-List slot, ceiling, outcome
            continue
        }
        foreach ($gap in $run.poll_gaps) {
            if ($gap.poll_excess_us -gt 0) {
                $run | Format-List slot, ceiling
                $gap | Format-List window, gap_us, poll_excess_us
                $gap.past_poll_limit | Format-Table phase, request, reason, duration_us
                $gap.poll_wait_details | Format-Table wait_ordinal, reason, wake, past_wake_deadline_us, following_step
            }
        }
    }
}
```

The [accounting rules](ARCHITECTURE.md#replaying-registered-poll-intervals)
keep missing attempts in place. An unrecorded slot has null intervals
and a null poll decision. Read `pressure_arms` for missing measurements
across all six limits. A slot can meet the poll limit and exceed
another limit. `wake_lateness_us` counts observed wakes, including
zero lateness when the gate was observed on time or early.
`past_poll_limit` contains only segments beyond the poll limit.
`request` indexes a wait within the window, starting at one.
`wait_ordinal` counts all requests in that recording's mixed run.

### Register two fixed read ceilings

Choose a trusted local x64 Release executable and a private working
directory on one host and boot. Keep the driver unloaded. Use the
[ordinary writer settings](#compare-read-ceilings-without-added-waits).
Each block runs the two fixed ceilings in the order 112, 32, 32, 112.
Choose two to 16 series with one to eight blocks each and at most 64
runs in total. Each attempt has a 300-second timeout. Keep everything
from these commands private, including paths, stdout, stderr, plans,
indexes, digests, snapshots and raw files.

For each group of one to 36 development originals, supply `$paths`,
their previously saved lowercase SHA-256 values in `$pins` and a
fresh private index path in `$index`. Initialize `$checks` to an
empty array **once** before the first group. Append each index and
its printed digest and retain them outside the acquisition directory.

```powershell
if ($paths.Count -lt 1 -or $paths.Count -gt 36 -or $paths.Count -ne $pins.Count) {
    throw 'Expected one to 36 originals with their digests'
}
$inputs = for ($i = 0; $i -lt $paths.Count; $i++) {
    '--input'
    $paths[$i]
    $pins[$i]
}
$raw = python -I -B tools/page_pacing_exclusions.py --output $index @inputs
if ($LASTEXITCODE -ne 0 -or !$raw) { throw 'Development index failed' }
$group = $raw | ConvertFrom-Json
if ($group.excluded_runs -ne $paths.Count) { throw 'Unexpected development count' }
$checks += @('--development', $index, $group.exclusion_sha256)
```

Set `$exe` to the executable path and `$dir` to a new directory
name under an existing private parent. This example registers two
series of eight blocks each. Save the printed plan digest independently
**before** capture. Check the commands, build, counts, indexes and
limits against your intended comparison.

```powershell
$tool = 'tools/registered_page_pacing.py'
$raw = python -I -B $tool register --directory $dir --exe $exe --series-count 2 --blocks-per-series 8 @checks
if ($LASTEXITCODE -ne 0 -or !$raw) { throw 'Registration failed' }
$plan = $raw | ConvertFrom-Json
if ($plan.attempts -ne 64) { throw 'Unexpected attempt count' }
$planPin = $plan.plan_sha256
$planPin
```

Run once and save the returned snapshot digest independently. Keep
the original directory intact. A refusal, timeout or gap remains in
its assigned position. Never retry or fill a missing position.

```powershell
$raw = python -I -B $tool run --directory $dir --plan-sha256 $planPin --exe $exe
$rc = $LASTEXITCODE
if ($rc -notin 0, 2 -or !$raw) { throw 'No acquisition report' }
$run = $raw | ConvertFrom-Json
if ($run.planned -ne 64 -or !$run.snapshot_sha256) { throw 'Unexpected snapshot' }
$snapshotPin = $run.snapshot_sha256
$run
```

Only after an interruption with no published snapshot, stop the
recorder and wait for its child to exit. Use `python -I -B $tool snapshot --directory $dir --plan-sha256 $planPin`
and retain the returned `snapshot_sha256` as `$snapshotPin`. A
recovered acquisition cannot pass. For either snapshot, supply the
original plan and snapshot digests and all registered index pairs.

```powershell
$raw = python -I -B $tool evaluate --directory $dir --plan-sha256 $planPin --snapshot-sha256 $snapshotPin @checks
$rc = $LASTEXITCODE
if ($rc -notin 0, 2 -or !$raw) { throw 'No evaluation' }
$report = $raw | ConvertFrom-Json
if ($report.schema -cne 'kn.page_ceiling_evaluation.v1' -or
    $report.plan_sha256 -cne $planPin -or $report.snapshot_sha256 -cne $snapshotPin -or
    $report.verdict -cnotin 'within_limits', 'exceeded', 'inconclusive' -or
    (($rc -eq 0) -ne ($report.verdict -ceq 'within_limits'))) {
    throw 'Unexpected evaluation'
}
$report | Format-List complete, verdict, planned_pairs, sealed_by_recorder
foreach ($series in $report.repeat_series) {
    $series.pressure_arms | Format-List
    $series.pacing_pairs | Format-List limit_112_recording, limit_32_recording, request_close_delta_us
}
```

Apply the [coverage and pairing rules](ARCHITECTURE.md#registering-fixed-read-ceilings).
Check page-only overruns separately in each recording's
`control_late_closure`. Report both request bounds and the number of
intact pairs in each series, including any adverse results.

### Compare restoration after the short request

Follow the [host and recording procedure](#compare-writer-launch-order)
for one or two complete 18-run cycles. Select the cycle count
before starting. Use one executable, boot and host, without a
driver or added waits. Run each triplet in sequence. Keep every
attempt and stop on errors. Save stdout verbatim and keep the
recordings, stderr and reports private.

| Arm | Ceiling in pages | Command |
| --- | --- | --- |
| A | Fixed at 112 | `KnLiveDbg.exe --self-test idle-load pressure-short-writing-limit-112` |
| B | Fixed at 32 | `KnLiveDbg.exe --self-test idle-load pressure-short-writing-limit-32` |
| C | 32 until the final short close, then 112 | `KnLiveDbg.exe --self-test idle-load pressure-short-writing-restore-112` |

Each cycle runs **ABC, BCA, CAB, CBA, BAC, ACB**. Each arm
appears twice in each position. Supply the complete paths in
execution order in `$paths` and the matching original lowercase
SHA-256 digests in `$pins`.

```powershell
if ($paths.Count -notin 18, 36 -or $paths.Count -ne $pins.Count) {
    throw 'Expected one or two cycles with one digest per recording'
}
$inputs = for ($i = 0; $i -lt $paths.Count; $i++) {
    '--input'
    $paths[$i]
    $pins[$i]
}
$raw = python -I -B tools/analyze-page-pacing.py --compare-restoration @inputs
if ($LASTEXITCODE -ne 0 -or !$raw) { throw 'Restoration comparison failed' }
$report = $raw | ConvertFrom-Json
if ($report.schema -cne 'kn.page_pacing.v10' -or
    $report.pacing_recordings.Count -ne $paths.Count -or
    $report.pacing_pairs.Count -ne 2 * $paths.Count / 3) {
    throw 'Unexpected restoration report'
}
foreach ($item in $report.pacing_recordings) {
    $item | Format-List mode, exceeded, pressure_maxima
    $item.page_pacing | Format-List read_ahead_ceiling, restore_after_close,
        restored_read_ceiling, restored_permits, restored_over_32, restore_crossings,
        fill_to_first_image_read_us, first_read_to_last_close_us, after_short_close_us
}
foreach ($pair in $report.pacing_pairs) {
    $pair | Format-List restore_block, fixed_recording_index, restored_recording, pacing_delta
    $pair.request_close_delta_us.short | Format-List
    $pair.request_close_delta_us.long | Format-List
}
```

Each triplet gives two differences, C minus A and C minus B.
Recording numbers start at one. For each request a negative
upper bound indicates earlier completion under C. A positive
lower bound indicates later completion. A range containing zero
leaves the direction unresolved. Check the [transition](ARCHITECTURE.md#restoring-the-ceiling-at-short-request-completion)
against the actual close order and check all six mixed limits.
Run `tools/analyze-pipeline-delays.py --page-closure` with the
same `--input` pairs for **one cycle at a time** to inspect the
mixed and page-only timelines. Keep these [development results](VALIDATION.md#restoring-the-read-ceiling-on-2026-12-21)
out of the independent evaluation.

### Compare read ceilings without added waits

Follow the [host and recording procedure](#compare-writer-launch-order)
for these driver-free development tests. Fix the executable digest,
boot and number of blocks before starting. Run one to eight blocks
serially. Keep every attempt, stop on errors and exclude incomplete
blocks from comparisons. Each block uses this order.

| Runs | Ceiling | Command |
| --- | ---: | --- |
| 1 and 4 | 112 pages | `KnLiveDbg.exe --self-test idle-load pressure-short-writing-limit-112` |
| 2 and 3 | 32 pages | `KnLiveDbg.exe --self-test idle-load pressure-short-writing-limit-32` |

Save stdout verbatim. Use the paths in execution order in `$paths`
and the original lowercase SHA-256 digests in `$pins`. Keep the
recordings, reports and stderr private. For a single recording
use `--input` once to check it without paired differences.

```powershell
if ($paths.Count -lt 4 -or $paths.Count -gt 32 -or
    $paths.Count % 4 -or $paths.Count -ne $pins.Count) {
    throw 'Expected complete blocks with one digest per recording'
}
$inputs = for ($i = 0; $i -lt $paths.Count; $i++) {
    '--input'
    $paths[$i]
    $pins[$i]
}
$raw = python -I -B tools/analyze-page-pacing.py @inputs
if ($LASTEXITCODE -ne 0 -or !$raw) { throw 'Ordinary ceiling comparison failed' }
$report = $raw | ConvertFrom-Json
if ($report.schema -cne 'kn.page_pacing.v9' -or
    $report.pacing_recordings.Count -ne $paths.Count -or
    $report.pacing_pairs.Count -ne $paths.Count / 2) {
    throw 'Unexpected ordinary ceiling report'
}
foreach ($item in $report.pacing_recordings) {
    $item | Format-List mode, exceeded, pressure_maxima
    $item.page_pacing | Format-List read_ahead_ceiling, injected_writer_waits,
        max_pages_ahead, ceiling_only_permits, ceiling_only_wait_us,
        short_ceiling_only_permits, short_ceiling_only_wait_us,
        fill_to_first_image_read_us, overdue_pages, overdue_wall_us, first_read_to_last_close_us,
        before_short_submit_us, after_short_close_us, pages_after_short_close,
        after_short_permit_us, after_short_flush_us
}
foreach ($pair in $report.pacing_pairs) {
    $pair | Format-List limit_112_recording, limit_32_recording, pacing_delta
    $pair.request_close_delta_us.short | Format-List
    $pair.request_close_delta_us.long | Format-List
}
```

The [ordinary writer comparison](ARCHITECTURE.md#read-ceilings-without-added-writer-waits)
subtracts each 112-page result from the corresponding 32-page result. Recording numbers start
at one. Compare runs 2 and 1, then 3 and 4. A negative upper
bound indicates earlier completion at 32, a positive lower
bound indicates later completion, and an interval containing
zero leaves the direction uncertain.

Run `python -I -B tools/analyze-pipeline-delays.py --page-closure @inputs`
to inspect both page timelines. Check the six limits on the mixed
trial. The page-only trial is a diagnostic control. The [development
results](VALIDATION.md#read-ceilings-without-added-waits-on-2026-12-20)
remain separate from the registered comparison.

### Compare four read ceilings

Use the [writer pause setup](#compare-read-ceilings-during-writer-pauses)
and the same host, boot, binary and private recording procedure.
Before starting, choose one or two complete cycles of 16 runs.
Execute these blocks serially from top to bottom. Repeat the
entire table for a second cycle.

| Block | First | Second | Third | Fourth |
| ---: | ---: | ---: | ---: | ---: |
| 1 | 16 | 32 | 112 | 48 |
| 2 | 32 | 48 | 16 | 112 |
| 3 | 48 | 112 | 32 | 16 |
| 4 | 112 | 16 | 48 | 32 |

Use `KnLiveDbg.exe --self-test idle-load` with the mode matching
each column entry.

| Ceiling in pages | Mode |
| ---: | --- |
| 16 | `pressure-short-writing-hold-16` |
| 32 | `pressure-short-writing-hold-32` |
| 48 | `pressure-short-writing-hold-48` |
| 112 | `pressure-short-writing-hold-112` |

Retain every attempt. Stop on failure and keep the incomplete
cycle out of the comparison. Preserve the stdout paths in
`$paths` and their original lowercase SHA-256 digests in
`$pins`, both in execution order. Check the executable digest
and boot separately. The reader checks recorded times and input
digests but cannot identify the machine from those observations.

```powershell
if ($paths.Count -notin 16, 32 -or $pins.Count -ne $paths.Count) {
    throw 'Supply paths and original digests for one or two cycles'
}
$inputs = for ($i = 0; $i -lt $paths.Count; $i++) {
    '--input'
    $paths[$i]
    $pins[$i]
}
$raw = python -I -B tools/analyze-page-pacing.py --compare-ceilings @inputs
if ($LASTEXITCODE -ne 0 -or !$raw) { throw 'Ceiling comparison failed' }
$report = $raw | ConvertFrom-Json
if ($report.schema -cne 'kn.page_pacing.v8' -or
    $report.pacing_recordings.Count -ne $paths.Count -or
    $report.pacing_pairs.Count -ne 6 * ($paths.Count / 4)) {
    throw 'Unexpected ceiling report'
}
foreach ($item in $report.pacing_recordings) {
    $item | Format-List mode, exceeded, pressure_maxima
    $item.page_pacing | Format-List held_read_ceiling, held_writer_us, fill_to_first_image_read_us,
        overdue_pages, overdue_wall_us, held_overdue_us, unheld_overdue_us, first_read_to_last_close_us
}
foreach ($pair in $report.pacing_pairs) {
    $pair | Format-List ceiling_block, lower_ceiling_recording, higher_ceiling_recording, pacing_delta
    $pair.request_close_delta_us.short | Format-List
}
```

Each [comparison](ARCHITECTURE.md#comparing-four-read-ceilings)
uses one-based recording numbers. For each pair subtract the
smaller ceiling's result from the larger ceiling's result,
regardless of execution order. For example, in block one the
48 versus 112 comparison subtracts recording four from recording
three. A negative upper bound means the larger ceiling finished
earlier. A positive lower bound means it finished later.
Otherwise the direction is unresolved.

Use the same `@inputs` with `tools/analyze-pipeline-delays.py --page-closure`
to check the six mixed limits and both trials' overdue intervals.
Keep all files and reports private. See the [development measurements](VALIDATION.md#four-read-ceilings-on-2026-12-20)
for the limits of this comparison.

### Compare read ceilings during writer pauses

Follow the [writer launch procedure](#compare-writer-launch-order)
for the host, build, boot and retention rules. Plan one to eight
blocks before starting. Run each block serially in this order.
Keep the original stdout files, their lowercase SHA-256 digests,
exit codes and stderr private. Retain failures and stop on error.

| Order | Command | File | Digest |
| ---: | --- | --- | --- |
| 1 | `KnLiveDbg.exe --self-test idle-load pressure-short-writing-hold-112` | `$wide1` | `$pin1` |
| 2 | `KnLiveDbg.exe --self-test idle-load pressure-short-writing-hold-16` | `$tight2` | `$pin2` |
| 3 | `KnLiveDbg.exe --self-test idle-load pressure-short-writing-hold-16` | `$tight3` | `$pin3` |
| 4 | `KnLiveDbg.exe --self-test idle-load pressure-short-writing-hold-112` | `$wide4` | `$pin4` |

Use the paths and original digests for one block below. A single
input checks one recording without producing paired differences.
Pass all complete blocks in order for a combined comparison.

```powershell
$inputs = @('--input', $wide1, $pin1, '--input', $tight2, $pin2,
            '--input', $tight3, $pin3, '--input', $wide4, $pin4)
$raw = python -I -B tools/analyze-page-pacing.py @inputs
if ($LASTEXITCODE -ne 0 -or !$raw) { throw 'Writer hold comparison failed' }
$report = $raw | ConvertFrom-Json
if ($report.schema -cne 'kn.page_pacing.v7' -or $report.pacing_pairs.Count -ne 2) {
    throw 'Expected a four-run comparison'
}
foreach ($record in $report.pacing_recordings) {
    $record | Format-List mode, exceeded, pressure_maxima
    $p = $record.page_pacing
    $p | Format-List held_read_ceiling, max_pages_ahead, held_writer_us, held_at_peak_us, overdue_wall_us, held_overdue_us
    $p | Format-List short_submit_to_first_us, short_read_span_us, short_read_tail_us
    $p | Format-List held_before_short_read_us, held_in_short_span_us, held_in_short_tail_us
}
foreach ($pair in $report.pacing_pairs) {
    $pair | Format-List hold_112_recording, hold_16_recording, pacing_delta
    $pair.request_close_delta_us.short | Format-List
}
```

The [ceiling](ARCHITECTURE.md#bounding-reads-while-the-writer-pauses)
applies only after the initial fill. Compare actual pause durations
before interpreting latency. `held_overdue_us` counts each instant
once within a trial. For the [page closure report](#compare-page-closure-and-consumer-waits),
use `tools/analyze-pipeline-delays.py --page-closure` with the same
input pairs. Check the six mixed limits and both request bounds.

Pair differences subtract the 112-page observation from the
16-page observation. For the short request, an upper bound below
zero shows an earlier close relative to admission. A lower bound
above zero shows a later one. If the interval includes zero the
direction remains uncertain. The [development results](VALIDATION.md#read-ceilings-during-writer-pauses-on-2026-12-20)
do not change production limits.

### Compare writer launch order

Follow the [queue depth procedure](#compare-page-queue-depths)
for build, host, privacy and retention. Plan one to eight
four-run blocks per depth in advance. Capture stdout separately
for each invocation. Record the exit code and lowercase SHA-256
digest of each file. Retain failures and stop on a failed run.

| Order | Command | File | Digest |
| ---: | --- | --- | --- |
| 1 | `KnLiveDbg.exe --self-test idle-load pressure-short-writing-image-first-128` | `$image1` | `$pin1` |
| 2 | `KnLiveDbg.exe --self-test idle-load pressure-short-writing-writer-first-128` | `$writer2` | `$pin2` |
| 3 | `KnLiveDbg.exe --self-test idle-load pressure-short-writing-writer-first-128` | `$writer3` | `$pin3` |
| 4 | `KnLiveDbg.exe --self-test idle-load pressure-short-writing-image-first-128` | `$image4` | `$pin4` |

For 16 slots, use `pressure-short-writing-image-first-16` and
`pressure-short-writing-writer-first-16` in the same order.
Supply the four corresponding paths and digests for each block.

```powershell
$raw = python -I -B tools/analyze-page-pacing.py `
    --input $image1 $pin1 --input $writer2 $pin2 --input $writer3 $pin3 --input $image4 $pin4
if ($LASTEXITCODE -ne 0 -or !$raw) { throw 'Launch comparison failed' }
$report = $raw | ConvertFrom-Json
if ($report.schema -cne 'kn.page_pacing.v6' -or $report.pacing_pairs.Count -ne 2) {
    throw 'Expected a four-run launch comparison'
}
foreach ($run in $report.pacing_recordings) {
    $run | Format-List mode, exceeded, pressure_maxima
    $run.page_pacing | Format-List startup_fill_pages, launch_order, closes_during_image, page_service_during_image_us, fill_to_manifest_us, fill_to_bundle_us, fill_to_short_us
    $run.mixed_page_peak.normal.slowest_read | Format-List
    $run.mixed_wait_peak.worst_late_return | Format-List
    $run.mixed_resume.no_post_at_wake | Format-List
}
foreach ($pair in $report.pacing_pairs) {
    $pair | Format-List image_first_recording, writer_first_recording, pacing_delta, request_close_delta_us
}
```

The reader accepts one recording or complete blocks at one
depth. It pairs runs 1 with 2 and 4 with 3, subtracting image
first from writer first. Times are in microseconds. The
[launch intervals](ARCHITECTURE.md#launching-the-writer-before-the-first-image)
begin at the last initial enqueue. The manifest interval ends
at manifest completion and the bundle interval at writer return.
The short interval ends at submission entry. Use
[progress replay](#check-analysis-progress-after-waits) with
`--progress` at the same depth to check the permit and wait
records. [Report](VALIDATION.md#writer-launch-order-on-2026-12-20)
both page and evidence timing with the six limits.

### Compare page closure and consumer waits

Use the private file and original digest from the
[phase recording](#check-consumer-deadlines-and-admissions).
All inputs accepted by `--phases` can also be checked with
`--page-closure`. The latter includes the phase report and
checks the [order of both trials](ARCHITECTURE.md#page-closure-and-consumer-waits).
Use one host and boot. Keep both the input and the output private.

```powershell
$raw = python -I -B tools/analyze-pipeline-delays.py --page-closure --input $file $pin
if ($LASTEXITCODE -ne 0 -or !$raw) { throw 'Page closure replay failed' }
$report = $raw | ConvertFrom-Json
if ($report.schema -cne 'kn.pipeline_delay_report.v5') { throw 'Expected closure report' }
$pair = $report.delay_recordings[0].page_closure
foreach ($trial in 'pages', 'mixed') {
    $trial
    $pair.$trial.slowest_close | Format-List page_attempt, read_to_close_us, earlier_read_flush_us, own_flush_us
    $late = $pair.$trial.late_closure
    $late | Format-List overdue_pages, peak_overdue_pages, overdue_page_us, overdue_wall_us
    $late.during_page_flush | Format-List
    $late.outside_page_flush | Format-List
}
```

For each trial, compare the peak with the first longest read
in writer order. Add the four counters inside and the four
outside page flushes. Their sum must equal `read_to_close_us`
for the peak and `overdue_wall_us` for the overdue intervals.
Compare `overdue_page_us` with the sum of positive excesses
over the limit across all pages. The control is diagnostic.
Check the mixed limits in `exceeded` even if the control took
longer. Retain all attempts as in the
[development replay](VALIDATION.md#page-closure-and-consumer-waits-on-2026-12-20).

### Check consumer deadlines and admissions

Run `KnLiveDbg.exe --self-test idle-load pressure-short-writing-phases`
under the [work recording conditions](#check-work-after-poll-entry).
Preserve each attempt, exit code and stderr. Keep stdout and the
report private. Set `$file` to a successful recording and `$pin` to
its lowercase SHA-256 digest from the original run log.

```powershell
$raw = python -I -B tools/analyze-pipeline-delays.py --input $file $pin
if ($LASTEXITCODE -ne 0 -or !$raw) { throw 'Phase replay failed' }
$report = $raw | ConvertFrom-Json
$record = $report.delay_recordings[0]
$phases = $record.consumer_phases
if ($report.schema -cne 'kn.pipeline_delay_report.v4' -or !$phases.phase_probes_recorded) {
    throw 'Expected predicate and admission observations'
}
$record | Format-List pressure_maxima, exceeded
$phases.phase_totals_us | Format-List
$phases.writer_slices | Format-List first_wait_us, wait_pops, relief_pop, phase_parts_us
```

The reader accepts one to 32 ordered, nonoverlapping inputs from
the same workload family on a single host and boot. It checks
[the predicate and admission boundaries](ARCHITECTURE.md#consumer-deadlines-and-admission-time)
and the four workload snapshots before emitting the report.
`consumer_wait_slices` and `admission_slices` cover whole consumer
calls. `writer_slices` and `phase_totals_us` cover only writer waits.
Missing categories in a writer row have zero overlap. An empty
list of writer waits has an empty totals object.

For earlier inputs accepted by `--work`, use `--phases` to
reconstruct only the observed intervals. Check
`phase_probes_recorded` before comparing series. Older recordings
report unsplit admission time and unsplit time from deadline to
wake. They cannot distinguish event insertion from submission or
show when the predicate ran. The [development results](VALIDATION.md#consumer-deadlines-and-admissions-on-2026-12-20)
remain outside the registered comparison.

### Check work after poll entry

Run `KnLiveDbg.exe --self-test idle-load pressure-short-writing-work`
under the [progress workload](#check-analysis-progress-after-waits)
conditions. Keep the 384-slot queue and leave page pacing disabled.
Keep each exit code, stderr and private stdout file. Supply the
successful run's stdout path in `$file` and its lowercase SHA-256
digest from the run log in `$pin`.

```powershell
$raw = python -I -B tools/analyze-pipeline-delays.py --input $file $pin
if ($LASTEXITCODE -ne 0 -or !$raw) { throw 'Work replay failed' }
$report = $raw | ConvertFrom-Json
$record = $report.delay_recordings[0]
if ($report.schema -cne 'kn.pipeline_delay_report.v3' -or !$record.work_verified -or !$record.resume_verified) {
    throw 'Expected a recorded work snapshot'
}
$record | Format-List pressure_maxima, exceeded, work_verified
$record.mixed_work.ordinary | Format-List
$record.mixed_work.idle | Format-List
$record.poll_work | Format-Table poll_ordinal, wait_ordinal, poll_kind, outcome, first_stage, first_record_us
```

Repeat `--input` for up to 32 ordered, nonoverlapping recordings
of the same family on the same host and boot. The reader verifies
the [work counters](ARCHITECTURE.md#work-after-analysis-poll-entry)
for all four workloads. It reports the mixed workload with the
six reference limits, the page and wait peaks, and each poll in
order. A wait ordinal identifies the return directly preceding
that poll. A null ordinal means that no return led directly to it.
The final completion check has a poll row and no analysis turn.
It stays outside the resolved poll count.

For older delay, progress, initial-fill, flush-window, depth or
launch recordings, add `--work`. Use separate series for the two
launch depths. This option includes `--progress`. Older recordings
have `work_verified` set to false because the work counters were
absent. Compare [the intervals](VALIDATION.md#work-after-poll-entry-on-2026-12-20)
in microseconds, retaining the missing values and every overrun.
### Compare consumer priority

On current main, choose a fixed number of four-run blocks (one to
eight) before testing. Use one x64 Release build, a single boot and
a normal-priority process. Run one instance at a time. Keep stdout
private and record each file's SHA-256 in lowercase. Retain failed
attempts and stop the comparison if a run fails. This example
uses the four saved paths and their independently recorded digests.

| Order | Command | File | SHA-256 |
| --- | --- | --- | --- |
| 1 | `KnLiveDbg.exe --self-test idle-load pressure-short-writing-normal` | `$normal1` | `$pin1` |
| 2 | `KnLiveDbg.exe --self-test idle-load pressure-short-writing-above` | `$above2` | `$pin2` |
| 3 | `KnLiveDbg.exe --self-test idle-load pressure-short-writing-above` | `$above3` | `$pin3` |
| 4 | `KnLiveDbg.exe --self-test idle-load pressure-short-writing-normal` | `$normal4` | `$pin4` |

```powershell
$raw = python -I -B tools/analyze-pressure-wakes.py --compare-priority `
    --input $normal1 $pin1 --input $above2 $pin2 --input $above3 $pin3 --input $normal4 $pin4
if ($LASTEXITCODE -ne 0 -or !$raw) { throw 'Priority replay failed' }
$report = $raw | ConvertFrom-Json
if ($report.schema -cne 'kn.pressure_wakes.v4' -or $report.priority_comparison.priority_pairs.Count -ne 2) {
    throw 'Expected one four-run comparison'
}
$report.priority_comparison.priority_limits | Format-List
foreach ($pair in $report.priority_comparison.priority_pairs) {
    $pair | Format-List normal_recording, above_recording, priority_delta
    $pair.request_close_delta_us | Format-List long, short
}
```

Append each additional block as four more `--input` arguments.
The reader requires the two adjacent pairs in opposite orders
(ABBA), nonoverlapping mixed runs and the [priority checks](ARCHITECTURE.md#consumer-priority-during-the-owned-rotation).
It cannot prove that the files came from one build, host or boot,
or that all attempts were supplied. Retain the run log separately.

`normal_recording` and `above_recording` count from one. The
deltas subtract the normal result from the raised result. An
individual maximum wait is null when no wait occurred. Its delta
is then null as well. Total wait is zero for that run. The four
counts for each limit show which arm exceeded it in each pair.
An absent wait contributes no overrun.

For each request, a negative upper bound on the difference means
the raised run finished sooner after admission. A positive lower
bound means it took longer. If the interval includes zero, the
ordering is unresolved. Keep these [private development results](VALIDATION.md#consumer-priority-on-2026-12-20)
out of the registered comparison.

### Compare consumer counter coverage

On current main, use one x64 Release executable on an owned host.
Save stdout privately for each of these invocations. Require exit
0 and retain each recording's lowercase SHA-256 separately. For a
repeated comparison alternate which mode runs first in each pair.

| Command | Recording | Digest |
| --- | --- | --- |
| `KnLiveDbg.exe --self-test idle-load pressure-short-writing-resume` | `$resumeFile` | `$resumePin` |
| `KnLiveDbg.exe --self-test idle-load pressure-short-writing-counters` | `$counterFile` | `$counterPin` |

```powershell
$raw = python -I -B tools/analyze-pressure-wakes.py --counter-coverage --input $resumeFile $resumePin --input $counterFile $counterPin
if ($LASTEXITCODE -ne 0 -or !$raw) { throw 'Counter replay failed' }
$report = $raw | ConvertFrom-Json
$withStates, $counters = $report.wake_recordings
if ($report.schema -cne 'kn.pressure_wakes.v3' -or $withStates.receipt_sha256 -cne $resumePin -or
    $counters.receipt_sha256 -cne $counterPin -or $withStates.mode -cne 'pressure-short-writing-resume' -or
    $counters.mode -cne 'pressure-short-writing-counters') { throw 'Unexpected counter inputs' }
foreach ($run in $report.wake_recordings) {
    $run | Format-List mode, exceeded
    $run.consumer_probe | Format-List cycle_attempts, failed_cycles, failed_switches, counter_start_gap_us
    $windows = $run.gate_observations.resume_window | Where-Object { $_ }
    $windows.consumer_progress.cycles | Format-Table duration_us, observation, paired_span_us, longest_unpaired_us
    $windows.writer_excess_intervals.consumer_progress.sampler_elapsed_us | Format-List
}
```

`--counter-coverage` accepts only those two modes. The option
enables the same [timing and coverage calculations](ARCHITECTURE.md#counter-coverage-during-a-late-wake)
for both. `counter_attempt_us` includes any state query between
the counter reads. `counter_start_gap_us` measures successive
attempt starts. `sampler_overrun_us` excludes the requested 5 ms
and the terminal stop wait. Check the actual counts and failures
before comparing durations. Inspect `dispatch` independently of
`cycles`, including when dispatch profiling was disabled.

Keep the output private. These [development measurements](VALIDATION.md#consumer-counter-coverage-on-2026-12-20)
do not register an evaluation or establish continuous execution.

### Compare wakeups with consumer samples

On current main, save one private recording per invocation using
the [wake recording procedure](#locate-a-delay-after-notification).
Both modes emit `kn.pressure_wakes_test.v2` and run without a driver.

| Argument after `--self-test idle-load` | Mixed trial |
| --- | --- |
| `pressure-short-writing-unlock` | Record the first publisher's reading immediately after releasing the wait lock. |
| `pressure-short-writing-resume` | Add the owned consumer sampler and retain query status and timing. |

Supply the paths and separately saved lowercase SHA-256 values
in the variables below. Keep the report with the private inputs.

```powershell
$raw = python -I -B tools/analyze-pressure-wakes.py --input $unlockFile $unlockPin --input $resumeFile $resumePin
if ($LASTEXITCODE -ne 0 -or !$raw) { throw 'Consumer replay failed' }
$report = $raw | ConvertFrom-Json
$control, $sampled = $report.wake_recordings
if ($report.schema -cne 'kn.pressure_wakes.v2' -or $control.receipt_sha256 -cne $unlockPin -or
    $sampled.receipt_sha256 -cne $resumePin -or $control.mode -cne 'pressure-short-writing-unlock' -or
    $sampled.mode -cne 'pressure-short-writing-resume') { throw 'Unexpected wake inputs' }
$sampled.consumer_probe | Format-List
$windows = $sampled.gate_observations.resume_window | Where-Object { $_ }
$windows | Format-Table basis, duration_us, writer_overlap_us, writer_excess_overlap_us
$windows.writer_excess_intervals.consumer_progress | Select-Object state_counts, state_boundary_queries
```

Check `consumer_probe` for open and enable status, failures, capacity
and actual state query duration. Compare both kinds of
[resume window](ARCHITECTURE.md#consumer-observations-after-the-wait-lock-is-released)
separately. A zero duration is possible when the consumer runs
before the publisher reads the clock. A window without interior
samples has no evidence about the consumer's state. See the
[development comparison](VALIDATION.md#consumer-observations-during-late-wakes-on-2026-12-20)
for the observed coverage and limits.

### Locate a delay after notification

On current main, collect a private development recording with
`KnLiveDbg.exe --self-test idle-load pressure-short-writing-wakes`.
Run only on an owned test host. Save stdout as UTF-8, check exit
0 and retain its SHA-256 separately. Give the file path in
`$recording` and the saved lowercase digest in `$receiptPin`.

```powershell
$raw = python -I -B tools/analyze-pressure-wakes.py --input $recording $receiptPin
if ($LASTEXITCODE -ne 0 -or !$raw) { throw 'Wake replay failed' }
$report = $raw | ConvertFrom-Json
$row = $report.wake_recordings[0]
if ($row.receipt_sha256 -cne $receiptPin) { throw 'Unexpected input' }
$row | Format-List mode, pressure_maxima, exceeded, expired_requests
$row.gate_observations | Format-Table after_turn, wait_request, reason, first_source, observed_at_wake
$row.final_wait_members | Format-List
$row.stop_bounds | Format-List
```

The [wake reader](../tools/analyze-pressure-wakes.py) accepts up to
32 repeated `--input` groups. It rejects reused mixed page clocks
and returns one result per recording in input order. Keep each
original receipt and the report private. The reference limits
describe individual runs. A successful replay can include overruns.

Start with the first source seen at wake. A post found only on return
contributes zero time to `notify_parts`. For an observed post, sum the
parts' `duration_us`, `writer_overlap_us` and
`writer_excess_overlap_us` separately. The latter two intersect the
same intervals with the writer's wait before its first removal and
with the portion past the cumulative limit. Use
[the gate observations](ARCHITECTURE.md#observing-the-notification-and-wait-lock)
to interpret the parts and the two stop brackets.

The two original modes from the [preparation worker comparison](#compare-preparation-worker-activity)
are also readable. Their notification interval remains `unprofiled`
and `stop_bounds` is null. These runs can help diagnose prior results.
They cannot supply a baseline for a new registered comparison after
tuning. See the [development replay](VALIDATION.md#notification-and-stop-readings-on-2026-12-20).

### Compare writer waits and shutdown work

On current main, reuse the frozen groups, checks and digest from
[registration](#register-a-pressure-comparison). The
[shutdown reader](../tools/analyze-pressure-shutdown.py) repeats the
input checks. Keep the JSON and all derived tables private.

```powershell
$raw = python -I -B tools/analyze-pressure-shutdown.py @runs @checks --roster-sha256 $rosterPin
if ($LASTEXITCODE -notin 0, 2 -or !$raw) { throw 'Shutdown analysis failed' }
$shutdown = $raw | ConvertFrom-Json
if ($shutdown.pressure_roster_sha256 -cne $rosterPin) { throw 'Unexpected roster' }
$shutdown | Format-List complete, verdict
foreach ($study in $shutdown.shutdown_studies) {
    $study.shutdown_groups | Format-List neither, wait_only, shutdown_only, both
    $study.shutdown_slots | Format-Table slot, side, outcome, run_wait_us, shutdown_pops, exceeded
}
```

Each group lists slot numbers **within one series**. Read the
`exceeded` list for all six limits. For a cumulative overrun, compare
`writer_blocked_us` with `cumulative_excess_us` by step. In
`terminal_backlog`, compare `retained_at_sample` with the number still
present from the last writer resume and check the sources of later
arrivals. The [queue calculation](ARCHITECTURE.md#which-events-outlast-a-writer-wait)
also works when some clocks are unavailable.

For exploratory analysis of older development runs, supply those
runs alone as two or more compatible `--series` groups in a separate
invocation without the evaluation roster. Never combine their counts
with a registered evaluation. Use fresh evaluation recordings after
tuning. See the [two populations](VALIDATION.md#writer-waits-and-shutdown-work-on-2026-12-20).

### Exclude development recordings

On current main, prepare `$runs` with at least two evaluation
series as [above](#replay-repeated-pressure-comparisons).
Set `$devDir`, `$devPlan` and `$devSnapshot` to the directory
and two saved digests of a paired series used in development.
Repeat the `--development-series` group for every such series.

```powershell
$checks = @(
    '--development-series', $devDir, $devPlan, $devSnapshot
)
$raw = python -I -B tools/analyze-pressure-repeats.py @runs @checks
if ($LASTEXITCODE -notin 0, 2 -or !$raw) { throw 'Development screening failed' }
$comparison = $raw | ConvertFrom-Json
$comparison.development_screen | Format-List plan_sha256, snapshot_sha256, planned, excluded_recordings, unrecorded_attempts
$comparison | Format-List complete, verdict
```

Compare each returned plan and snapshot digest with your
development inventory. The excluded recording count plus the
number of explicit failures must equal the planned count for
that series. The [reader](ARCHITECTURE.md#checking-for-reused-pressure-recordings)
rejects missing development attempts, unreadable or invalid
recordings, empty development samples and repeated page timing
sequences. A rejected input exits 1 without a JSON report.

The verdict, missing slots and pair counts still refer only
to the evaluation series. Omitting the option preserves the
original report and performs no development check. Keep the
report private. See the [replay controls](VALIDATION.md#development-recording-checks-on-2026-12-20).

## Explain a page backlog

Use [the backlog reader](../tools/analyze-page-backlog.py) with a
[frozen paired series](#compare-two-idle-load-builds). Use the same
Python and checkout and keep the output private. The optional page
number is one-based, from 1 through 1,024, and applies to the mixed
trial in each observed slot.

```powershell
$raw = python -I -B tools/analyze-page-backlog.py --directory $dir --plan-sha256 $plan --snapshot-sha256 $snapshot --page 384
if ($LASTEXITCODE -notin 0, 2 -or !$raw) { throw 'Backlog replay failed' }
$backlog = $raw | ConvertFrom-Json
$backlog | Format-List complete, verdict
$backlog.page_backlog_arms.candidate.writer_work_us | Format-List
$backlog.page_backlog_arms.candidate.late_pages | Format-List
$backlog.page_backlog_arms.candidate.crossing_to_sample_us | Format-List
$backlog.page_backlog_slots | Format-List slot, side, outcome, exceeded, selected_page
$backlog.page_backlog_slots | Format-List slot, end_wait_drains
```

Each observed slot includes the first page with the longest read-to-close
time. `late_pages` selects only pages over the plan's read-to-close
limit. `queue_over_limit` counts pages whose queue interval alone
exceeds that same threshold. Each observed slot lists the limits
it exceeded by name in `exceeded`. A missing slot has no measurements.
A build without any observed slots has a null `writer_work_us` value.
Check `complete` and `verdict` before using a partial population.
The exit status follows the paired evaluation. A change to an accepted
file between the two reads interrupts analysis without a report.

To inspect a long writer wait, find the relevant `writer_page` in
the slot's `end_wait_drains`. A row shows the extra turn's actual
event drains followed by an overlapping stop-only wait. Group by
`after_turn` before totaling drain work. Within one turn, different
`wait_request` values identify separate calls. Compare admissions
in `idle_to_writer_wait` with removals over the same interval.
A null value means the clocks do not establish that idle entry came
first. `crossing_to_sample_us` compares delays after removals linked
to resumed writers with delays at other crossings. An empty group
has zero samples and null percentiles.

The reader reports its own digest alongside the plan and snapshot pins.
See [time ahead of a queued page](ARCHITECTURE.md#time-ahead-of-a-queued-page)
for interval definitions and [the drain comparison](VALIDATION.md#diagnostic-wake-timing-on-2026-12-17)
for results on owned inputs.

### Compare a flush with the pages waiting for it

Use `$backlog` from [the page replay](#explain-a-page-backlog). Check the verdict and keep runs with missing receipts in the original report. The example inspects the first observed run and counts measured journals across the candidate runs.

```powershell
$observed = @($backlog.page_backlog_slots | Where-Object { $_.outcome -eq 'observed' })
if (!$observed.Count) { throw 'No observed pressure run' }
$files = $observed[0].writer_files
$files | Format-List p99_writer_page, measured_journals
$files.flush_exposure | Format-List flush_work_us, queued_page_us, longest_flush, largest_flush_exposure, selected_flush
$files.journal_service | Format-List family, ordinal, segment_sequence, service_parts_us, p99_service_overlap_us
$backlog.page_backlog_arms.candidate.writer_files | Format-List measured_journals, unmeasured_journal_slots, journal_parts_us
```

`selected_flush` belongs to the writer page passed to `--page`. The [flush totals](ARCHITECTURE.md#queued-pages-during-a-flush) include every page in the mixed trial. Divide `queued_page_us` by positive `flush_work_us` for the time-weighted mean number of waiting pages during flushes.

`p99_writer_page` selects the page at the run's read-to-close P99 independently of `--page`. Use [the service intervals](ARCHITECTURE.md#journal-work-while-the-p99-page-waited) to compare full work with the part that overlaps this page's queue. Where recorded, `journal_parts_us` and `p99_journal_overlap_us` divide those journal calls into smaller intervals. Older recordings retain the outer service intervals. Missing inner intervals stay unmeasured. Check [the paired results](VALIDATION.md#page-flushes-and-journal-work-on-2026-12-19) before drawing conclusions from either total.

For [member verification](ARCHITECTURE.md#time-spent-verifying-journal-members), check which calls have the additional times before comparing the two builds.

```powershell
$backlog.page_backlog_arms.candidate.writer_files | Format-List measured_verifications, unmeasured_verification_slots, verified_members, verification_parts_us, p99_verification_overlap_us
$timed = @($observed | Where-Object { $_.writer_files.measured_verifications -gt 0 })
if ($timed.Count) {
    $timed[0].writer_files.journal_service | Format-List segment_sequence, family, verified_members, verification_parts_us, p99_verification_overlap_us
}
```

In [the 16-pair comparison](VALIDATION.md#journal-member-verification-on-2026-12-19), only the candidate has these clocks. Count reads of the raw reference separately from checks of a pinned reference. A zero overlap means the measured work fell outside the selected queue interval or had zero duration. A null total means the arm has no such measurements.

### Inspect a late P99 page

Use the same [frozen report](#explain-a-page-backlog) and registered read-to-close limit. The following example inspects the first candidate run whose P99 page closed late.

```powershell
$arm = $backlog.page_backlog_arms.candidate.writer_files
$arm.p99_deadlines | Format-List observed_runs, late_p99_slots, excess_us, before_queue_us, waiting_us, file_us
$late = @($backlog.page_backlog_slots | Where-Object {
    $_.outcome -eq 'observed' -and $_.side -eq 'candidate' -and $null -ne $_.writer_files.p99_overrun
})
if ($late.Count) {
    $files = $late[0].writer_files
    $files | Format-List p99_writer_page, p99_read_to_close_us
    $files.p99_overrun | Format-List excess_us, waiting_us, file_us, ranked_startup_us, ranked_job_gaps
    $files.journal_service | Format-List segment_sequence, family, p99_late_service_us, p99_late_journal_us, p99_late_verification_us
}
```

The [deadline breakdown](ARCHITECTURE.md#work-after-the-ranked-page-deadline) uses the start of the ranked page's read. Check the time before first dispatch and between jobs separately. Compare `waiting_us.pressure` with the whole run's writer waits. A run can have writer waits with no overlap after this page's deadline, as in [the 16-pair journal comparison](VALIDATION.md#work-after-the-p99-deadline-on-2026-12-19).

### Match late analysis waits to writer delays

Start with [the private backlog report](#explain-a-page-backlog).
The [five components](ARCHITECTURE.md#time-past-an-analysis-deadline)
cover the full return lag for each wait reason. To find out how much
of that time a writer spent waiting for space, use the intersections
in `late_writer_intervals`.

```powershell
$lag = $backlog.page_backlog_arms.candidate.analysis_wait_lag
if ($null -ne $lag) {
    $lag.by_reason | Format-List
    $lag.late_writer_overlap | Format-List
}
foreach ($slot in $backlog.page_backlog_slots) {
    if ($slot.outcome -ne 'observed' -or $null -eq $slot.analysis_wait_lag) { continue }
    foreach ($part in $slot.analysis_wait_lag.late_writer_intervals) {
        [pscustomobject]@{
            Slot = $slot.slot
            Page = $part.writer_page
            Window = $part.window
            Request = $part.request
            Part = $part.lag_part
            DurationUs = $part.duration_us
        }
    }
}
```

Window and request numbers start at one. `after_deadline_us` and
`wait_offset_us` locate the same start relative to the consumer's deadline
and the writer's first wait. The durations for each reason add up to its
`_late` entry in `writer_pressure_parts_us`. An expired entry contributes
only to the full lag. Runs without handoff clocks have a null
`analysis_wait_lag`. The arm lists missing observed slots separately or
returns null if none was measured.

For each component, `intervals_with_profile` counts intervals in runs
with state sampling enabled. `intervals_with_state` counts those with at
least one successful query strictly inside that interval. Use each
interval's `state_observations` to check failed and boundary queries.
[The recorded example](VALIDATION.md#observing-the-same-interval) shows
why a run with sampling enabled can still have long unmeasured waits.

### Compare writer waits after extra turns

Use the [paired backlog report](#explain-a-page-backlog) to see
whether the queue had already reached 384 when an extra turn ended.
The table keeps the slot and turn so you can find the corresponding
event in `idle_diagnostic_drains`. A blank state means the run lacks
insertion clocks. A blank page means no writer wait up to its first
pop overlapped that interval.

```powershell
$backlog.page_backlog_arms.candidate.post_turn.occupancy_totals | Format-List
$backlog.post_turn_comparison.by_first.baseline.post_turn_deltas.until_first_deadline_us
$backlog.post_turn_comparison.by_first.candidate.post_turn_deltas.until_first_deadline_us
$windows = foreach ($run in $backlog.page_backlog_slots) {
    if ($run.outcome -ne 'observed') { continue }
    foreach ($window in $run.post_turn.post_turn_windows) {
        $depth = $window.turn_occupancy
        [pscustomobject]@{
            Slot = $run.slot
            Turn = $window.after_turn
            Page = $window.writer_page
            State = if ($depth) { $depth.turn_state }
            Phase = if ($depth -and $depth.last_pop_refill) { $depth.last_pop_refill.throttle_phase }
            BeforeUs = $window.until_first_deadline_us
            LateUs = $window.deadline_to_wake_us
            TailUs = $window.wake_to_exit_us
        }
    }
}
$windows | Where-Object { $_.State -eq 'throttled' } | Format-Table
```

`BeforeUs` starts at the later of the writer wait and extra turn end.
`LateUs` covers the overlap from the first deadline to the first wake.
`TailUs` continues to window exit and includes any repeated request.
These intervals extend beyond the condition calls reported in
`end_wait_drains`. Adding those two reports would double count time.

Use `post_turn_waits` for one row per matched page. Its `after_turns`
lists all the windows that contributed. Compare `exit_to_first_pop_us`
with `first_to_resume_us` to distinguish the remaining wait for the
consumer from the time after the first pop. `post_turn_totals` also
includes `unmatched_first_pop_us`. Only complete pairs enter the time
differences. The [occupancy groups](ARCHITECTURE.md#queue-depth-and-writer-waits-after-an-extra-turn)
cover only `timed_runs` and stay separate from the paired differences.
See the [original recordings](VALIDATION.md#writer-waits-after-extra-turns-on-2026-12-17).

### Compare queue depth with the shutdown limit

In the [backlog report](#explain-a-page-backlog), compare the live
depth after extra work with the registered shutdown limit. For each
actual shutdown breach, find the first event beyond that limit in the
surviving queue. The commands below use the plan's own limit.

```powershell
$backlog.idle_load_limits.shutdown_pops
$backlog.page_backlog_arms.candidate.post_turn.shutdown_crossings | Format-List
$atShutdown = foreach ($run in $backlog.page_backlog_slots) {
    if ($run.outcome -ne 'observed' -or $run.exceeded -notcontains 'shutdown_pops') { continue }
    $origin = $run.shutdown_origin
    $final = $run.post_turn.post_turn_windows | Where-Object { $_.final_idle_window }
    [pscustomobject]@{
        Slot = $run.slot
        Build = $run.side
        Admission = if ($origin.shutdown_excess) { $origin.shutdown_excess.surviving_admission }
        RelativeUs = if ($origin.shutdown_excess) { $origin.shutdown_excess.admitted_minus_deadline_us }
        Phase = if ($final -and $final.turn_occupancy) { $final.turn_occupancy.shutdown_crossing.crossing_phase }
    }
}
$atShutdown | Format-Table
```

`Admission` counts from one in the full insertion sequence.
`RelativeUs` is negative before the final measured deadline, positive
after it and zero for a tie. Without a measured final interval it is
blank. A run without insertion clocks leaves both fields blank.

`Phase` refers to the first attempted end wait after the final extra
turn. It is blank without a measured final end wait and insertion
clocks. A run can exceed the limit later. For all measured turns see
`post_turn_windows[].turn_occupancy.shutdown_crossing` and the
[phase definitions](ARCHITECTURE.md#shutdown-limit-during-an-end-wait).
`shutdown_crossings` sums the counts and durations across timed runs,
including windows without a writer wait. A null summary means no
timed runs. See the [two recorded series](VALIDATION.md#shutdown-limits-and-overlapping-page-waits-on-2026-12-17).

### Inspect diagnostic budget expiry

Start with [the private backlog report](#explain-a-page-backlog).
Check both `ordinary` and `extra` for the number of drains, budget
exits and measured queue depths. The example uses slot 18 from the
[December replay](VALIDATION.md#diagnostic-budget-expiry-on-2026-12-19).
Choose an observed slot in your own series.

```powershell
$arm = $backlog.page_backlog_arms.candidate
$arm.diagnostic_budgets | Format-List unmeasured_budget_slots
$arm.diagnostic_budgets.extra | Format-List drains, budget_exits, expiry_phases, budget_overrun_us
$slot = $backlog.page_backlog_slots | Where-Object { $_.slot -eq 18 -and $_.outcome -eq 'observed' }
$expired = @($slot.diagnostic_budgets | Where-Object { $_.budget_expiry })
$expired | Select-Object turn_number, drain_number, drain_kind, budget_ms, pops
if ($expired.Count) {
    $last = $expired[-1].budget_expiry
    $last | Format-List last_pop_number, expiry_phase, budget_overrun_us, unlocked_overrun_min_us
    $last.overrun_parts_us | Format-List
    $last.queue_at_expiry | Format-List
    $last.overrun_progress | Format-List
}
```

The example selects the last budget exit in the slot. Check its turn
number before comparing it with a final idle window. A later drain can
empty the queue or hit the count limit. `budget_overrun_us` ends at
the denied check. It does not measure CPU time or predict how many
more events could have been processed. `unmeasured_budget_slots` lists
observed runs lacking steady checks. Check `unobserved_slots` separately
for missing or rejected recordings. See the [counting rules](ARCHITECTURE.md#when-the-diagnostic-budget-expires).

### Inspect diagnostic lock timing

Use the [private backlog report](#explain-a-page-backlog) from a
[paired pressure run](#compare-two-idle-load-builds). A new reader
can compare builds that emit different handoff versions. Use the
registered reader set to reproduce an older frozen campaign.

```powershell
$observed = $backlog.page_backlog_slots | Where-Object { $_.outcome -eq 'observed' -and $_.pop_lock_peaks }
$slot = $observed | Sort-Object { $_.pop_lock_peaks.check_to_lock.duration_us } -Descending | Select-Object -First 1
if ($slot) {
    $slot.pop_handoff_metrics.pop_lock_parts_us | Format-List
    $slot.pop_handoff_metrics.empty_lock_parts_us | Format-List
    $peak = $slot.pop_lock_peaks.check_to_lock
    $peak | Format-List
    $exit = $slot.diagnostic_budgets.budget_expiry | Where-Object { $_.last_pop_number -eq $peak.pop_number }
    if ($exit) {
        $exit.last_pop_lock | Format-List
        $exit.overrun_parts_us | Format-List
    }
}
```

This selects the longest interval before the lock request. The
example prints the budget details only if that removal was the last
one before a denied check. In the [December comparison](VALIDATION.md#diagnostic-lock-timing-on-2026-12-19)
it selects slot 23. The three peaks can come from different removals.
Compare the pop number, drain number and shutdown flag before using
them together. See the [interval definitions](ARCHITECTURE.md#before-a-diagnostic-removal).

For a budget exit, negative `end_from_expiry_us` places a reading
before expiry. `last_pop_lock` covers the full attempt through removal.
Use `overrun_parts_us` for the time past expiry. Where admission
clocks are available the counts include only insertions strictly
inside each interval. Older slots without lock readings cannot
answer where the consumer spent the time before removal.

### Measure diagnostic queue time

Start with [the private backlog report](#explain-a-page-backlog).
A writer can make progress while events already in the queue wait
for the consumer. Check both the combined population and the class
of turn that actually removed the longest waiting event.

```powershell
$arm = $backlog.page_backlog_arms.candidate
$arm | Select-Object planned, observed, unobserved_slots, unclocked_slots
$arm.diagnostic_residence.all_events.diagnostic_age_us | Format-List
$peak = $arm.diagnostic_residence.all_events.oldest_diagnostic
$peak | Select-Object slot, admission_number, drain_kind, diagnostic_age_us
$peak.diagnostic_wait_parts_us | Format-List
$peak.diagnostic_waits | Format-List after_turn, wait_request, reason, wake, observed_at_wake, first_post_kind, notify_minus_deadline_us, wake_minus_deadline_us, diagnostic_wait_parts_us
```

Replace `all_events` with `ordinary`, `extra` or `shutdown` to select a
drain class. Ties keep the first slot and then the earliest FIFO
ordinal. The request offsets refer to the full wait. Only the
[duration breakdown](ARCHITECTURE.md#time-in-the-diagnostic-queue)
is clipped to the event's time in the queue. A null report means
no insertion clocks were available for the selected run or arm.
`unclocked_slots` lists observed runs without those clocks.
`unobserved_slots` also includes failed or missing runs.

For shutdown breaches compare the first surviving event beyond the
limit with the last window's [three readings](ARCHITECTURE.md#final-survivors-at-the-wait-boundaries).

```powershell
$arm.shutdown_boundaries.without_extra | Format-List
$arm.shutdown_boundaries.after_extra | Format-List
foreach ($run in $backlog.page_backlog_slots) {
    if ($run.outcome -ne 'observed' -or $run.exceeded -notcontains 'shutdown_pops') { continue }
    $origin = $run.shutdown_origin
    $points = $origin.shutdown_boundaries
    [pscustomobject]@{
        Slot = $run.slot
        Extra = $origin.final_extra_turn
        FromDeadlineUs = if ($points) { $points.deadline.first_excess_offset_us }
        FromWakeUs = if ($points -and $points.wake) { $points.wake.first_excess_offset_us }
        FromReturnUs = if ($points) { $points.returned.first_excess_offset_us }
    }
}
```

Each offset is insertion time minus the named reading. A negative
value places the admission before it. Zero is a tie and a blank
means unknown. For each reading, `before`, `on`, `after` and `unknown`
sum to `breaches` in that group. The [two series](VALIDATION.md#diagnostic-queue-time-on-2026-12-17)
also include shutdown events admitted after their request deadline.

### Trace events left for shutdown

Start with the [paired backlog report](#explain-a-page-backlog).
Compare the [five sources](ARCHITECTURE.md#which-events-remain-at-shutdown)
of the final removals in both launch orders. The table shows the
first three. Check the two join intervals in `shutdown_origin_totals`
before summing. A blank deadline count means there is no observation.

```powershell
$backlog.page_backlog_arms.candidate.shutdown_origin | Format-List
$backlog.shutdown_origin_comparison.by_first.baseline.shutdown_origin_deltas
$backlog.shutdown_origin_comparison.by_first.candidate.shutdown_origin_deltas
$left = foreach ($run in $backlog.page_backlog_slots) {
    if ($run.outcome -ne 'observed') { continue }
    $origin = $run.shutdown_origin
    $clock = $origin.refill_timing
    [pscustomobject]@{
        Slot = $run.slot
        Side = $run.side
        ExtraTurn = $origin.final_extra_turn
        Carried = $origin.shutdown_origin_totals.carried_into_idle
        DuringExtra = $origin.shutdown_origin_totals.through_extra_callback
        Later = $origin.shutdown_origin_totals.through_completion_poll
        BeforeDeadline = if ($clock -and $clock.final_interval) {
            $clock.final_interval.admitted_before_deadline
        }
    }
}
$left | Format-Table
```

`BeforeDeadline` counts new insertions in the final measured interval.
Some can also be in `Later`. Do not add these two columns. Use
`refill_timing.extra_turn_refills` to inspect every extra turn,
including those without a writer wait. For the final window with
an extra turn, `final_interval` repeats its first measured end wait.
Without an extra turn it uses the ordinary turn's end and the last
attempted request only if that request returned at or past its
deadline. A skipped last request has no interval.

Each arm reports `timed_runs`. Only runs with insertion clocks
contribute to `refill_totals`. Only complete pairs contribute to
the differences in shutdown counts. A missing recording has no
breakdown. The six registered limits and the paired verdict remain
unchanged. See the [controlled comparison](VALIDATION.md#diagnostic-arrivals-and-shutdown-on-2026-12-17).

### Compare page setup and overruns

Run the [backlog example](#explain-a-page-backlog) first. With
`--page 384`, the last command here selects runs where that particular
page exceeded the registered read-to-close limit.

```powershell
$backlog.page_backlog_arms.candidate.page_cost | Format-List
$backlog.page_cost_comparison.overall.page_cost_deltas.later_setup_us
$backlog.page_cost_comparison.by_first.baseline.page_cost_deltas.flush_us
$backlog.page_cost_comparison.by_first.candidate.page_cost_deltas.flush_us
$backlog.page_backlog_slots |
    Where-Object { $_.outcome -eq 'observed' -and $_.selected_page.page_overrun } |
    Select-Object slot, side, selected_page
```

`page_cost` summarizes the first page of every observed run separately
from subsequent pages. Compare `first_setup_us` and `later_setup_us`
with `page_flush_us`. Setup spans dispatch to the start of the write.
Flush measurements cover all pages. Check `page_cost_comparison` in
both run orders. Its differences use only intact pairs and the same
candidate-minus-baseline convention as the main report.

`late_pages` retains the full history of late pages. For only the part
past the limit, inspect `page_cost.page_cost_totals`,
`overrun_waiting_us` and `overrun_file_us`. For a selected page,
`page_overrun` is null if it closed on time. A missing slot has no
`page_cost` and a build with no observed runs has a null summary.
See the [interval definitions](ARCHITECTURE.md#file-preparation-and-page-overruns)
and [paired results](VALIDATION.md#page-setup-and-overruns-on-2026-12-17).

### Check content worker expiry and delivery

Use the x64 Release [preparation tests](../tools/validate-image-reference-preparation.ps1)
to check the wait selected under the content pool lock. Both
workers must register before the first submission. Keep one
loader running until the other has finished a later ticket and
parked again. Verify the shorter recheck with a running peer,
transfer both tickets, reset and repeat the empty registration.
The suite also checks expiry without a consumer, release of a
real file handle and progress when all result slots have filled.

To compare builds, use the same [phase workload](#check-consumer-deadlines-and-admissions)
on one host and boot. Keep the executable digests, order and raw
results of all attempts. Use the previous build as A and the
candidate as B. Run ABBA four times serially. For a reverse
series run BAAB four times with the same binaries. Pair adjacent
attempts and retain the arm of each observation. Check the
six limits and the reopened pages, removal ledger, image sweeps
and bundles before comparing delays.

For the mixed trial, keep bootstrap wave zero separate. For each
of waves 1 to 3, subtract adjacent timestamps in
`preparation_waves[].content` in this order.

| Interval | Start | End |
| --- | --- | --- |
| Queue | `queued_us` | `started_us` |
| Worker | `started_us` | `finished_us` |
| Publication | `finished_us` | `ready_us` |
| Ready to pickup | `ready_us` | `taken_us` |

Include wave zero when reconciling all four transfers with
`content_preparation.preparation_delivery.prepared`. Compare the
three scheduled waves together per run. Keep each original
page-to-read interval from the writer return of page 128, 256 or
384 through the corresponding first image read. A change in
worker time alone cannot establish the effect on that interval.
The [development comparison](VALIDATION.md#content-worker-expiry-on-2026-12-20)
does not qualify as an independent evaluation.

### Compare preparation worker activity

On current main, use the [paired procedure](#compare-two-idle-load-builds)
with one executable and the same six limits. Choose a new private
directory for each series. The v18 plan keeps the delivery trace
on in both arms. It pairs `pressure-short-writing-notify` with
`pressure-short-writing-workers`. Both use the 384-page queue
and the 200 ms idle window.

```powershell
$dir = Join-Path $private 'during-write-workers'
$builds = @('--baseline', $candidate, '--candidate', $candidate)
$registration = python -I -B $tool create --directory $dir @builds --during-write-workers --pairs 16 @limits
if ($LASTEXITCODE) { throw 'Registration failed' }
$plan = ($registration | ConvertFrom-Json).plan_sha256
```

After running, freezing and evaluating, check the verdict, missing
slots and completed requests. This example shows the first metadata
request in each observed run. Both arms record delivery. Only the
candidate samples thread counters.

```powershell
$report.worker_activity_enabled
foreach ($run in $report.idle_load_results) {
    if ($run.outcome -ne 'observed') { continue }
    $first = $run.worker_delivery_observations.metadata[0]
    $selected = $peer = $null
    if ($report.worker_activity_enabled.($run.side)) {
        $request = $run.worker_activity_observations.metadata.requests[0]
        $selected = $request.selected.cycles
        $peer = $request.peer.cycles
    }
    [pscustomobject]@{
        Slot = $run.slot
        Side = $run.side
        Registered = $first.registered
        ToReturnUs = $first.parts_us.release_to_return
        SelectedSamples = if ($selected) { $selected.successful_inside }
        SelectedCycles = if ($selected) { $selected.inside_delta }
        BetweenUs = if ($selected) { $selected.between_queries_us }
        PeerCycles = if ($peer) { $peer.inside_delta }
    }
}
```

For each pool, match `requests` to the delivery rows by wave.
`selected` got the request and `peer` is the other worker.
Inspect `cpu_100ns` and `cycles` separately. Check `failed_reads`,
`excluded_samples` and the pool's `capacity_reached` before
using [the deltas](ARCHITECTURE.md#preparation-worker-activity-during-capture).
An empty inner delta means fewer than two usable samples.
A zero gap can also occur when the endpoints touch.

Compare queue times, writer waits and page P99 by pair order.
The [backlog](#explain-a-page-backlog) and [repeat](#replay-repeated-pressure-comparisons)
readers keep the per-slot observations. See the
[two measured series](VALIDATION.md#preparation-worker-activity-on-2026-12-20).
Keep raw readings, plans and reports private.

### Compare preparation worker delivery

Use the [paired procedure](#compare-two-idle-load-builds) on current
main with a single trusted executable and the same six limits.
Choose a fresh private directory for each series. The v17 plan
pairs `pressure-short-writing` with `pressure-short-writing-notify`.
Both arms submit 64 pages at the first ordinary poll that observes
at least 128 completed pages of the 960-page request.

```powershell
$dir = Join-Path $private 'during-write-notify'
$builds = @('--baseline', $candidate, '--candidate', $candidate)
$registration = python -I -B $tool create --directory $dir @builds --during-write-notify --pairs 16 @limits
if ($LASTEXITCODE) { throw 'Registration failed' }
$plan = ($registration | ConvertFrom-Json).plan_sha256
```

Run, freeze and evaluate each series. Check the verdict, missing
slots and completed requests before comparing the two arms. The
initial columns give the queue delay of the first request in each
pool. The later columns sum the next three requests in each pool.
The last three columns describe the initial metadata request in
the candidate. A blank means no observation.

```powershell
$report.worker_delivery_enabled
foreach ($run in $report.idle_load_results) {
    if ($run.outcome -ne 'observed') { continue }
    $t = $run.pressure_totals
    $first = $null
    if ($report.worker_delivery_enabled.($run.side)) {
        $first = $run.worker_delivery_observations.metadata[0]
    }
    [pscustomobject]@{
        Slot = $run.slot
        Side = $run.side
        FirstMetadataUs = $t.initial_metadata_queue_us
        FirstContentUs = $t.initial_content_queue_us
        LaterMetadataUs = $t.later_metadata_queue_us
        LaterContentUs = $t.later_content_queue_us
        PageP99Us = $t.read_to_close_p99_us
        Registered = if ($first) { $first.registered }
        ToRunUs = if ($first) { $first.release_to_run_us }
        ToReturnUs = if ($first) { $first.parts_us.release_to_return }
    }
}
```

Read [the six intervals](ARCHITECTURE.md#preparation-worker-delivery-during-capture)
in `parts_us` for each of the four metadata and four content requests.
Compare the per-pair changes in queue time, writer wait and P99 by
which arm ran first. The [repeat reader](#replay-repeated-pressure-comparisons)
preserves per-slot totals and candidate observations.

For the [backlog reader](#explain-a-page-backlog), inspect
`writer_files.queue_worker_delivery.p99`. It intersects the P99
page's wait before first dispatch with the two initial queues.
The remainder appears in `other_us`. Use `--page 384` to get
`selected` for that page in writer order. The `after_deadline`
field is null for an on-time P99 page and can show zero overlap
for a late page. Keep plans, raw readings and reports private.
The [two series](VALIDATION.md#preparation-worker-delivery-on-2026-12-20)
give a worked example.

### Compare writer CPU time during capture

Start with the [paired procedure](#compare-two-idle-load-builds) on
current main. Use its six limits and one trusted executable. Give
each registration a fresh private directory. Select only
`--during-write-runtime` for this v16 comparison.

```powershell
$dir = Join-Path $private 'during-write-runtime'
$builds = @('--baseline', $candidate, '--candidate', $candidate)
$registration = python -I -B $tool create --directory $dir @builds --during-write-runtime --pairs 16 @limits
if ($LASTEXITCODE) { throw 'Registration failed' }
$plan = ($registration | ConvertFrom-Json).plan_sha256
```

Run, freeze and evaluate each series as usual. Check the verdict,
unobserved slots and request coverage on both sides. The baseline
uses `pressure-short-writing`. The candidate adds
[writer readings](ARCHITECTURE.md#writer-cpu-time-during-capture)
to the same mixed workload. The two arms use the same page
threshold and submission rule. Compare elapsed time in both arms.

```powershell
$report.writer_runtime_enabled
foreach ($run in $report.idle_load_results) {
    if ($run.outcome -ne 'observed') { continue }
    $t = $run.pressure_totals
    $flush = $null
    if ($report.writer_runtime_enabled.($run.side)) {
        $flush = $run.writer_runtime_observations.flush
    }
    [pscustomobject]@{
        Slot = $run.slot
        Side = $run.side
        FlushUs = $t.flush_us
        ImageUs = $t.image_reads_us
        BundleUs = $t.evidence_bundle_us
        ManifestUs = $t.manifest_us
        PageP99Us = $t.read_to_close_p99_us
        WriterWaitUs = $t.run_wait_us
        Shutdown = $t.shutdown_pops
        FlushReadUs = if ($flush) { $flush.reading_us }
        TimedFlushes = if ($flush) { $flush.timed_operations }
        FlushCpuTicks = if ($flush) { $flush.cpu_100ns }
    }
}
```

The three final columns apply only to the instrumented side.
A blank CPU total means no usable pair of CPU readings. Check
`cycle_operations` separately. The `longest` entry uses the
one-based ordinal within its phase, breaking ties in writer order.
The [repeat reader](#replay-repeated-pressure-comparisons) retains
the per-slot measurements and the order of the two arms.

For [page backlog](#explain-a-page-backlog), inspect
`writer_files.queue_writer_runtime.p99` in observed candidate slots.
The `after_deadline` field is null if the page met the limit.
It can cover zero queue time when the page closed late after dispatch.
Pass `--page 384` to inspect `selected` for the 384th writer page as
well. Keep all plans, traces and reports private. The [two series](VALIDATION.md#writer-cpu-time-during-capture-on-2026-12-20)
show how to interpret the coverage.

### Compare idle windows during writing

Follow the [paired procedure](#compare-two-idle-load-builds) on
current main with its six limits. Use the same trusted executable
for both arms. Select only `--during-write-window` and create a
fresh private directory for each registration.

```powershell
$dir = Join-Path $private 'during-write-window'
$builds = @('--baseline', $candidate, '--candidate', $candidate)
$registration = python -I -B $tool create --directory $dir @builds --during-write-window --pairs 16 @limits
if ($LASTEXITCODE) { throw 'Registration failed' }
$plan = ($registration | ConvertFrom-Json).plan_sha256
```

Run, freeze and evaluate each series separately. The v15 plan
uses a 200 ms idle window in the baseline and 100 ms in the
candidate. Both use a 384-page queue and submit the short
request [while the writer is active](ARCHITECTURE.md#idle-window-length-during-writing).
Check the verdict, missing slots and request coverage in each arm
before comparing observed results.

```powershell
$report.idle_window_ms
foreach ($run in $report.idle_load_results) {
    if ($run.outcome -ne 'observed') { continue }
    $t = $run.pressure_totals
    $requests = $run.request_fairness.requests
    [pscustomobject]@{
        Slot = $run.slot
        WindowMs = $report.idle_window_ms.($run.side)
        Ordinary = $t.ordinary_turns
        Extra = $t.extra_turns
        Turns = $t.analysis_turns
        TurnUs = $t.analysis_turn_us
        Overruns = $t.turn_overruns
        BeforeShutdown = $t.pre_shutdown_removals
        Shutdown = $t.shutdown_pops
        WriterWaitUs = $t.run_wait_us
        ProducerWaitUs = $t.producer_wait_us
        PageP99Us = $t.read_to_close_p99_us
        ShortCloseUs = $requests[1].from_admission_us.last_close
        LongCloseUs = $requests[0].from_admission_us.last_close
    }
}
```

Use `pressure_pairs` for changes in turn counts, elapsed time
and waits. Compare both request intervals with the
[request close report](#compare-final-pages-by-request). The
backlog and repeat reports also carry `window_activity` for
each observed slot. Keep the two submission clocks separate.
A smaller page P99 can coincide with a later read start.
The [measured series](VALIDATION.md#idle-windows-during-writing-on-2026-12-20)
include both execution orders.

### Compare capture depth during writing

Use one trusted local build on current main. Start with the
[paired procedure](#compare-two-idle-load-builds) and its six
limits. Select only `--during-write-depth` to create a v14 plan
in a fresh private directory.

```powershell
$dir = Join-Path $private 'during-write-depth'
$builds = @('--baseline', $candidate, '--candidate', $candidate)
$registration = python -I -B $tool create --directory $dir @builds --during-write-depth --pairs 16 @limits
if ($LASTEXITCODE) { throw 'Registration failed' }
$plan = ($registration | ConvertFrom-Json).plan_sha256
```

Run, freeze and evaluate with the pinned controller. Use a
second directory and registration for a repeat. Both arms use
the [same short request trigger](ARCHITECTURE.md#capture-queue-depth-during-writing).
Verify the two queue limits and progress samples in the paired
report. Review missing slots, refusal counts and limit breaches
before comparing observed pairs.

```powershell
$report.capture_queue_limit
$report.short_after_publications
foreach ($run in $report.idle_load_results) {
    if ($run.outcome -ne 'observed') { continue }
    $service = $run.request_fairness
    $before = $service.short_arrival.progress_before
    $short = $service.requests[1].from_admission_us.last_close
    $long = $service.requests[0].from_admission_us.last_close
    [pscustomobject]@{
        Slot = $run.slot
        Limit = $run.pressure_totals.capture_queue_limit
        Saved = $before.completed_pages
        Queued = $before.queued_pages
        ProducerWaitUs = $run.pressure_totals.capture_backpressure_us
        PageP99Us = $run.pressure_totals.read_to_close_p99_us
        ShortMinUs = $short.lower
        ShortMaxUs = $short.upper
        LongMinUs = $long.lower
        LongMaxUs = $long.upper
    }
}
```

Use the [final page comparison](#compare-final-pages-by-request)
for signed changes in time before the read and in the queue.
Inspect [work during that wait](#compare-work-ahead-of-a-final-page)
for the same pairs. The [recorded comparison](VALIDATION.md#capture-depth-during-writing-on-2026-12-20)
keeps each arm's observed sample counts and both run orders.

### Identify work during an overdue wait

Use the same two-request `$backlog` as in
[the request comparison](#separate-overdue-queues-by-request).
This example shows the intervals when both requests had overdue
pages in the queue. The values are in microseconds. The example
includes observed runs with zero overlap.

```powershell
foreach ($run in $backlog.page_backlog_slots) {
    if ($run.outcome -ne 'observed') { continue }
    $t = $run.overdue_requests.overdue_request_totals
    [pscustomobject]@{
        Slot = $run.slot
        Side = $run.side
        BothUs = $t.both_us
        FlushUs = $t.both_flush_us
        OutsideFlushUs = $t.both_us - $t.both_flush_us
        ImageUs = $t.both_image_reads_us
        ManifestUs = $t.both_manifest_us
        GapUs = $t.both_between_jobs_us
    }
}
```

The prefix `both_`, `long_only_` or `short_only_` identifies
the waiting requests. The suffix identifies the writer phase.
For example, `both_flush_us` equals `long_flush_both_us` plus
`short_flush_both_us`. Adding the owner times to the phase
time would count every flush twice.

Image and manifest times are parts of OutsideFlushUs. For
all twelve parts see [the measured breakdown](VALIDATION.md#writer-phases-during-overdue-waits-on-2026-12-20).
The [same checks](ARCHITECTURE.md#writer-phases-during-an-overdue-wait)
apply in both readers. Keep the detailed output private.

### Separate overdue queues by request

On current main, open a [two-request comparison](#compare-final-pages-by-request)
with the backlog reader. Plans v12 through v18 use the same
960-page and 64-page request sizes. Check the verdict and
missing slots before comparing the observed times.

```powershell
foreach ($run in $backlog.page_backlog_slots) {
    if ($run.outcome -ne 'observed') { continue }
    $t = $run.overdue_requests.overdue_request_totals
    [pscustomobject]@{
        Slot = $run.slot
        Side = $run.side
        LongLate = $t.long_late_pages
        ShortLate = $t.short_late_pages
        LongOnlyUs = $t.long_only_us
        ShortOnlyUs = $t.short_only_us
        BothUs = $t.both_us
        LongFlushBothUs = $t.long_flush_both_us
        ShortFlushBothUs = $t.short_flush_both_us
    }
}
```

The last two columns divide the part of BothUs spent flushing
earlier pages by the request that owns each flush. See
[the interval rules](ARCHITECTURE.md#overdue-queue-time-by-request).
The per-slot `overdue_flushes` list under `overdue_requests`
contains only flushes that overlapped an overdue queue. Use
`writer_page` to match them to the [prior flushes](#trace-earlier-flushes)
of that slot. The fields ending in `page_wait_us` add individual
page waits, so simultaneous waits can contribute more than once.

Each arm sums times over its own observed runs. A missing run
has no measurements. An arm with no observations has a null
summary. Use `overdue_request_comparison` for changes within
intact pairs. The [repeat reader](#replay-repeated-pressure-comparisons)
keeps `overdue_request_totals` per observed two-request slot.
The [worked example](VALIDATION.md#overdue-queues-by-request-on-2026-12-20)
uses two frozen series without new captures. Keep the output private.

### Compare work ahead of a final page

Use the same `$backlog` as in [the final page comparison](#compare-final-pages-by-request).
Inspect the work overlapping the short request's last page in
each paired run. The following example shows flush counts and
times in microseconds. It leaves both terms empty if a mean
cannot be measured.

```powershell
$comparison = $backlog.request_close_comparison
foreach ($pair in $comparison.request_close_pairs) {
    $flush = $pair.candidate_minus_baseline.short.final_queue_work.flush
    [pscustomobject]@{
        Pair = $pair.pair
        Close = $pair.short_close_change
        FlushCountChange = $flush.complete_jobs
        CountUs = if ($null -ne $flush.count_term_us) {
            $flush.count_term_us.numerator / $flush.count_term_us.denominator
        }
        MeanUs = if ($null -ne $flush.mean_term_us) {
            $flush.mean_term_us.numerator / $flush.mean_term_us.denominator
        }
        OneSidedUs = $flush.one_sided_us
        PartialUs = $flush.partial_job_us
        TotalUs = $flush.job_overlap_us
    }
}
```

The count and mean columns show each term's contribution to
the [change in elapsed time](ARCHITECTURE.md#work-while-a-final-page-waits).
The exact change in the mean itself is in `mean_job_us`.
For the two raw counts and means, inspect each slot's
`request_close.short.final_queue_work.flush`. Use `long` for the
other request. The other entries in `final_queue_work` cover
pages, image reads, evidence bundles and manifests.

Check `comparable_means` before interpreting `higher_mean` in
each close group. The nested `longer_job_overlap` counts restrict
the same comparisons to pairs where that family occupied more
of the queue interval. See the [two recorded examples](VALIDATION.md#work-ahead-of-final-pages-on-2026-12-20).

### Compare final pages by request

Use the [backlog reader](#explain-a-page-backlog) on each frozen
[short arrival](#compare-short-request-arrival) or
[active writer](#submit-a-short-request-during-writing) series.
Keep the original plan, snapshot and controller pins. Record the
reader digest separately. The optional page selection does not
change the final pages. With the resulting `$backlog`, inspect the
signed changes in microseconds.

```powershell
$comparison = $backlog.request_close_comparison
$comparison.by_short_close
foreach ($pair in $comparison.request_close_pairs) {
    $short = $pair.candidate_minus_baseline.short
    $long = $pair.candidate_minus_baseline.long
    [pscustomobject]@{
        Pair = $pair.pair
        First = $pair.first
        ShortClose = $pair.short_close_change
        ShortQueueUs = $short.last_page_stages_us.queue
        ShortQueueExcludingWaitUs = $short.queue_without_pressure_us
        ShortFileUs = $short.last_page_stages_us.file
        LongQueueUs = $long.last_page_stages_us.queue
    }
}
```

For a single run inspect `request_close.short` and
`request_close.long` on its observed slot. Match the baseline and
candidate by pair number within a series. Positive stage changes
mean longer elapsed time in the candidate. The [close groups](ARCHITECTURE.md#closing-the-last-page-of-a-request)
retain submission uncertainty. Check missing and refused requests
in the paired report before comparing group counts. The two
[recorded series](VALIDATION.md#final-pages-by-request-on-2026-12-20)
use the same six limits as the paired report.

### Submit a short request during writing

Use the [paired procedure](#compare-two-idle-load-builds) on
current main with one trusted local build in `$candidate`, a fresh
directory under `$private` and the same six limits. Select only
`--during-write` when creating the v13 plan.

```powershell
$dir = Join-Path $private 'during-write'
$builds = @('--baseline', $candidate, '--candidate', $candidate)
$registration = python -I -B $tool create --directory $dir @builds --during-write --pairs 16 @limits
if ($LASTEXITCODE) { throw 'Registration failed' }
$plan = ($registration | ConvertFrom-Json).plan_sha256
```

Use the pinned controller to run, freeze and evaluate the series.
The baseline submits the short range at the first full queue.
The candidate waits for the ordinary poll that first sees 128 or
more completed pages. Both keep the same long and short ranges,
page threshold of 384, immediate diagnostic service at 128 events
and unsampled consumer. Both use the [same refusal accounting](#compare-short-request-arrival).
Check each arm's `request_coverage` and the six limits before
comparing observed pairs.

`short_after_publications` gives the minimum completed pages for
each arm. For the candidate, inspect the actual progress around
submission and the [delay bounds](ARCHITECTURE.md#a-short-request-while-pages-are-being-saved)
in microseconds. Use the paired evaluation in `$report`.

```powershell
foreach ($run in $report.idle_load_results) {
    if ($run.outcome -ne 'observed') { continue }
    if ($run.side -ne 'candidate') { continue }
    $service = $run.request_fairness.short_arrival
    $read = $run.request_fairness.requests[1].from_admission_us.first_read
    [pscustomobject]@{
        Slot = $run.slot
        Completed = $service.progress_before.completed_pages
        ReadBefore = $service.progress_before.read_pages
        ReadAfter = $service.progress_after.read_pages
        Queued = $service.progress_before.queued_pages
        ShortPage = $service.short_first_page
        LongPage = $service.long_next_page
        ShortMin = $read.lower
        ShortMax = $read.upper
        LongMin = $service.long_next_read_us.lower
        LongMax = $service.long_next_read_us.upper
        LongGap = $service.long_revisit_us
    }
}
```

Inspect `long_reads_in_call` and `short_reads_in_call` when a
read races submission. The first certain long page can follow
an earlier read whose order against admission is unclear.
Compare the [two series](VALIDATION.md#short-requests-during-writing-on-2026-12-20)
using both endpoints of each signed paired difference. A negative
upper endpoint means a shorter delay in the active writer arm.

### Compare short request arrival

Use the [paired procedure](#compare-two-idle-load-builds) on
current main with the same six limits and one trusted local
executable in `$candidate`. Choose a new directory under `$private`.
The v12 comparison keeps the long and short ranges at 960 and
64 pages in both arms.

```powershell
$dir = Join-Path $private 'short-arrival'
$builds = @('--baseline', $candidate, '--candidate', $candidate)
$registration = python -I -B $tool create --directory $dir @builds --short-arrival --pairs 16 @limits
if ($LASTEXITCODE) { throw 'Registration failed' }
$plan = ($registration | ConvertFrom-Json).plan_sha256
```

Select `--short-arrival` only on `create`, with no other variant.
Use the original controller for `run`, `snapshot` and `evaluate`.
The plan alternates `pressure-short-ready` and `pressure-short-late`
in ABBA order. Both arms use the 384-page threshold and immediate
diagnostic service at 128 events without consumer sampling.

Check `short_after_pages` and each arm's `request_coverage` before
reading the timing results. The collector counts a refusal only
when the self-test exits with code 1 and reports the exact long or
short admission failure. The attempt records that outcome without
a receipt. The peer remains unobserved. Other failed, missing or
invalid attempts leave both requests unobserved. Only intact pairs
contribute to the differences.

With the evaluation in `$report`, inspect the two reads timed from
[the same short submission](ARCHITECTURE.md#a-short-request-during-a-long-capture).
Page numbers start at one. Times are in microseconds.

```powershell
foreach ($run in $report.idle_load_results) {
    if ($run.outcome -ne 'observed') { continue }
    $service = $run.request_fairness.short_arrival
    $read = $run.request_fairness.requests[1].from_admission_us.first_read
    [pscustomobject]@{
        Slot = $run.slot
        Queued = $service.queued_pages
        ShortPage = $service.short_first_page
        LongPage = $service.long_next_page
        ShortMin = $read.lower
        ShortMax = $read.upper
        LongMin = $service.long_next_read_us.lower
        LongMax = $service.long_next_read_us.upper
        LongGap = $service.long_revisit_us
    }
}
```

`LongGap` is absent as a measurement before launch. In the late arm
it spans consecutive long reads on either side of the submission.
For each `candidate_minus_baseline` interval subtract opposite
endpoints as in the [equal ranges comparison](#compare-capture-requests).
A positive lower bound means service took longer after late
submission. Compare [both series](VALIDATION.md#short-request-arrival-on-2026-12-20)
and keep the six original limits separate from these delays.

### Compare capture requests

Use the [paired procedure](#compare-two-idle-load-builds) with its
six limits, one trusted executable in `$candidate` and a fresh
directory under `$private`. On current main the v11 plan compares
one 1,024-page request with four requests of 256 pages each.

```powershell
$dir = Join-Path $private 'capture-requests'
$builds = @('--baseline', $candidate, '--candidate', $candidate)
$registration = python -I -B $tool create --directory $dir @builds --capture-requests --pairs 16 @limits
if ($LASTEXITCODE) { throw 'Registration failed' }
$plan = ($registration | ConvertFrom-Json).plan_sha256
```

Specify `--capture-requests` only on `create` and omit other
variants. Use the same controller for `run`, `snapshot` and
`evaluate`. The two modes are `pressure-early` and
`pressure-requests-4`. Confirm the [queue settings and clocks](ARCHITECTURE.md#service-across-capture-requests)
and check `request_coverage` in each arm before comparing delays.
A failed, missing or invalid slot contributes one or four
unobserved requests. Keep its outcome and exclude its pair from
the differences.

With the evaluation in `$report`, list the admission bounds and
longest interval from one read end to the next read start on that
same request. All times below are in microseconds.

```powershell
foreach ($run in $report.idle_load_results) {
    if ($run.outcome -ne 'observed') { continue }
    foreach ($request in $run.request_fairness.requests) {
        $time = $request.from_admission_us
        [pscustomobject]@{
            Slot = $run.slot
            Request = $request.request
            FirstReadMin = $time.first_read.lower
            FirstReadMax = $time.first_read.upper
            LastCloseMin = $time.last_close.lower
            LastCloseMax = $time.last_close.upper
            Gap = $request.longest_gap_us
            MaxOtherPages = $request.max_intervening_pages
        }
    }
}
```

`request_fairness.page_order` lists local request numbers in
page order. Count pages from one when looking up `gap_after_page`
and `gap_before_page`. The longest elapsed gap and the most
intervening pages can occur at different times. The backlog and
repeat reports preserve these details for each observed slot.

For each milestone take the maximum lower bound and the maximum
upper bound across requests. In `candidate_minus_baseline` the
lower endpoint subtracts the single request's upper bound from the
four requests' lower bound. The upper endpoint uses the opposite
endpoints. An interval containing zero leaves the direction
unresolved. Read [both series and their limits](VALIDATION.md#capture-request-service-on-2026-12-20)
before drawing a scheduling conclusion.

### Compare capture queue limits

On current main, [the page depth trial](ARCHITECTURE.md#capture-queue-limit-in-the-pressure-fixture)
measures how an earlier producer wait affects both the time a page
spends in the queue and the time to finish all 1,024 reads. Set
`$candidate` to one trusted local executable and `$private` to a
private directory. Use the controller and [six limits](#compare-two-idle-load-builds)
from the paired procedure.

```powershell
$dir = Join-Path $private 'page-depth'
$builds = @('--baseline', $candidate, '--candidate', $candidate)
$registration = python -I -B $tool create --directory $dir @builds --page-depth --pairs 16 @limits
if ($LASTEXITCODE) { throw 'Registration failed' }
$plan = ($registration | ConvertFrom-Json).plan_sha256
```

Use `--page-depth` only on `create`, as the sole variant. Keep the
original readers and follow the same `run`, `snapshot` and `evaluate`
steps. The v10 plan alternates `pressure-early` (384 pages) and
`pressure-pages-192` (192 pages) in ABBA order. Both use immediate
diagnostic service at 128 events with consumer sampling off.

With the evaluation in `$report`, a positive difference means the
192-page run took longer. Keep both orders and all failed attempts
when interpreting [the results](VALIDATION.md#capture-queue-limits-on-2026-12-20).

```powershell
foreach ($pair in $report.pressure_pairs) {
    $d = $pair.candidate_minus_baseline
    [pscustomobject]@{
        Pair = $pair.pair
        First = $pair.first
        QueueP99Us = $d.capture_queue_p99_us
        PageP99Us = $d.read_to_close_p99_us
        ProducerWaitUs = $d.capture_backpressure_us
        ReadSpanUs = $d.first_read_to_last_read_us
        CloseSpanUs = $d.first_read_to_last_close_us
    }
}
```

For individual runs inspect `pressure_totals` in the paired report,
`capture_timing.page_depth_costs` in the backlog report or
`page_depth_costs` in the repeat report. Check `capture_queue_limit`,
the producer's wait counts and the [space readings](#check-space-on-the-page-volume)
alongside each time. The queue P99 and the read-to-close P99 rank
pages separately. Their difference cannot isolate a processing phase.

### Check space on the page volume

Use the [paired evaluation](#compare-two-idle-load-builds) in
`$report`. The [pressure fixture](ARCHITECTURE.md#space-on-the-page-volume)
on current main measures the volume containing the temporary page
files. To repeat a workload, register a new campaign with the same
binary, modes, pair count and limits. Keep each snapshot and the
controller used to register it. Retain all slots, including failed
attempts and runs with missing space readings.

```powershell
$report.pressure_arms.baseline.page_volume_ranges | Format-List
$report.pressure_arms.candidate.page_volume_ranges | Format-List
foreach ($run in $report.idle_load_results) {
    $space = $run.page_volume_space
    [pscustomobject]@{
        Slot = $run.slot
        Arm = $run.side
        Outcome = $run.outcome
        BeforeBytes = $space.before.caller_available_bytes
        AfterBytes = $space.after.caller_available_bytes
        PageP99Us = $run.pressure_totals.read_to_close_p99_us
    }
}
```

`page_volume_space` has a `before` and an `after` sample. Each valid
sample gives `caller_available_bytes` and `volume_free_bytes` as
integers. Check explicitly for null to preserve a measured zero.
An earlier recording can lack the field entirely. The summary
counts recordings with the field, runs with both samples and
samples at each endpoint. It gives the minimum and maximum for each
counter separately. A summary is absent when no observed recording
has the field. The same per-run readings accompany the P99 page in
repeat replay and the queue measurements in backlog replay.

Compare the endpoint ranges with the [observed limits](VALIDATION.md#page-volume-observations-on-2026-12-20).
Other activity can change free space during the run. The difference
between endpoints cannot measure the bytes written by this workload
or establish the minimum free space between samples.

### Trace earlier flushes

Use the [frozen backlog report](#explain-a-page-backlog) on current
main. Choose an observed slot and use `--page` to follow a particular
waiting page in writer order. For example, in the [repeat](VALIDATION.md#earlier-flushes-across-late-pages-on-2026-12-20)
use slot 2 with `--page 784` or slot 4 with `--page 374`.

```powershell
$run = $backlog.page_backlog_slots | Where-Object { $_.slot -eq 2 }
if ($run.outcome -ne 'observed') { throw 'No timings for slot 2' }
$work = $run.late_page_work
$work.full_late_wait.phase_page_counts | Format-List
$work.overdue_wait.phase_page_wait_us | Format-List
$work.overdue_wait | Format-List prior_flush_count, flush_union_us
$work.overdue_wait.largest_prior_waits | Format-Table
$work.full_late_wait.selected_prior_flushes | Sort-Object flush_overlap_us -Descending | Select-Object -First 2
```

Both views cover pages that closed strictly past the limit.
`full_late_wait` includes time before the deadline. `overdue_wait`
keeps only time queued after it. A page can overlap more than one
phase and multiple flushes. `phase_page_counts` counts each page
once per phase. `phase_page_wait_us` sums the individual overlaps.

Each `prior_flushes` row identifies one earlier flush by slot and
writer page. Compare its duration with `flush_union_us` covered by
at least one waiting page and `queued_page_us` summed over all
`waiting_pages`. The latter can exceed the duration. Both the slot
and the arm show the two longest contributing flushes in
`longest_prior_flushes` and the two with the most accumulated wait
in `largest_prior_waits`. Ties go to the earlier slot, then the
earlier page. An observed arm with no late pages has zero totals.
An unobserved arm has null `late_page_work`.

With `--page`, `selected_prior_flushes` gives the overlap with each
earlier flush for that waiting page alone. It is null for an on-time
page and empty for a late page with no overlap in the chosen window.
The [file report](#compare-page-setup-and-overruns) still shows the
selected page's own flush.

### Compare concurrent waits of overdue pages

Use the [backlog report](#explain-a-page-backlog) to separate time
when the writer had overdue pages waiting from the sum of individual
page delays. Keep the same page limit in both arms.

```powershell
$backlog.page_backlog_arms.candidate.late_queue.late_queue_totals | Format-List
$backlog.late_queue_comparison.by_first.baseline.late_queue_deltas.union_us
$backlog.late_queue_comparison.by_first.candidate.late_queue_deltas.union_us
$late = foreach ($run in $backlog.page_backlog_slots) {
    if ($run.outcome -ne 'observed') { continue }
    $totals = $run.late_queue.late_queue_totals
    if ($totals.waiting_pages -gt 0) {
        [pscustomobject]@{
            Slot = $run.slot
            Build = $run.side
            Pages = $totals.waiting_pages
            Peak = $run.late_queue.peak_waiting_pages
            ElapsedUs = $totals.union_us
            SharedUs = $totals.shared_us
            PageUs = $totals.page_wait_us
        }
    }
}
$late | Format-Table
```

`ElapsedUs` counts each occupied interval once. `SharedUs` covers
the part with at least two waiting pages. Compare `flush_us`,
`image_reads_us` and `manifest_us` in `late_queue_totals` to locate
earlier work during the [union of waits](ARCHITECTURE.md#concurrent-waits-of-overdue-pages).
A page can miss its deadline during its own file operations and
contribute no queue time. The peak is a maximum across runs.
`late_queue_comparison` uses complete pairs and reports candidate
minus baseline for the additive measures. Missing slots contribute
no values. The arm summary is null without observations.

### Compare capture progress

In the [page backlog report](#explain-a-page-backlog), use the
`capture_timing` block to check whether a change moved the delay
ahead of the read. The single producer fills D slots before starting
the writer. D is 384 except in the [192-page trial](#compare-capture-queue-limits).
The time from queuing page D to writer startup is
`initial_queue_to_writer_us`. The remaining reads use the start of
the writer call as their origin.

```powershell
$run = $backlog.page_backlog_slots | Where-Object { $_.side -eq 'candidate' -and $_.outcome -eq 'observed' } | Select-Object -First 1
if ($run) {
    $run.capture_timing.capture_totals | Format-List
    $run.capture_timing.capture_wait_outcomes | Format-List
    $run.capture_timing.longest_after_dispatch | Format-List
}
$backlog.capture_comparison.overall.capture_deltas.writer_to_last_queued_us | Format-List
$backlog.capture_comparison.by_first.baseline.capture_deltas.writer_to_last_close_us | Format-List
```

For page N after the initial fill, the producer needs the writer to
remove page N−D before the read. The gap starts at the preceding
queue timestamp, or at writer startup for page D+1. It ends at the
start of read N. The reader splits the gap at the dispatch timestamp
of page N−D, clipped to those boundaries. The dispatch timestamp
follows removal. If the read starts before that timestamp,
`read_minus_dispatch_us` is negative and `after_dispatch_us` is zero.

The sum of the gaps plus `capture_read_to_queue_us` equals
`writer_to_last_queued_us`. Compare this with `writer_to_last_close_us`
to see how much work remained when the last page entered the queue.
These costs include scheduling and other work. They cannot isolate
notification latency. Do not add the [producer's wait duration](ARCHITECTURE.md#capture-producer-waits)
to the gaps.

`after_dispatch_distribution` includes gaps of zero duration. It covers 640
reads at depth 384 and 832 at depth 192. `longest_after_dispatch`
keeps the first maximum. Select a page from D+1 through 1,024 with
`--page` for the corresponding `selected_capture`.
Other selections leave that field null. A recording with neither
wait outcome has null `capture_wait_outcomes`. A partial or contradictory
pair of counters fails replay. An unobserved slot contributes no times.
`capture_comparison` retains complete pairs and both launch orders.
The [registered limits](#compare-two-idle-load-builds) still determine
the verdict.

### Compare notice waits with writer delays

Use the [private per-page replay](COMMAND_REFERENCE.md#check-page-writer-wakeups)
on the original pressure receipts. Keep the trial order, all six
[registered limits](#compare-two-idle-load-builds) and the complete
set of attempts. For a writer that waited before the first removal,
match its page to the relevant `condition_intersections`.

- Count the requests with a `notice_handoff` separately from writer
  overlaps. A request can end without delaying a writer, and a
  clipped overlap can cover just part of one request.
- Inspect `first_source` alongside `wake`. For example, filling the
  queue can post first and a writer can arrive before the consumer
  regains the state lock. A file may remain pending through an
  early writer claim.
- Compare time through notification, through return from the wait
  and through [state lock reacquisition](ARCHITECTURE.md#notice-publication-and-return).
  A timed-out wait can observe its first notification during relock.
  Leave earlier recordings without these readings unsplit.

Compare both orders before attributing a change to the wait path.
The [paired measurements](VALIDATION.md#notice-publication-and-return-on-2026-12-17)
do not identify operating system dispatch times.

### Inspect the last event in an extra turn

Use `$backlog` from [the frozen comparison](#explain-a-page-backlog).
This example shows the ten longest final recording calls across
the observed runs. The slot identifies the build and run in the plan.

```powershell
$records = foreach ($run in $backlog.page_backlog_slots) {
    if ($run.outcome -ne 'observed') { continue }
    foreach ($call in $run.idle_diagnostic_drains) {
        $record = $call.terminal_record
        if ($null -eq $record) { continue }
        [pscustomobject]@{
            Slot = $run.slot
            Pop = $record.pop_number
            RecordUs = $record.record_us
            Cpu100ns = $record.thread_100ns
            Status = $record.dispatch_status
            Switches = $record.switch_delta
            ImageUs = $call.exit_to_decision_parts_us.image
            AfterImageSelection = $call.admitted_after_image_selection
        }
    }
}
$records | Sort-Object RecordUs -Descending | Select-Object -First 10 | Format-Table
```

`terminal_record` is null for a drain with no removals. Otherwise
add `before_record_us`, `record_us` and `after_record_us` to recover
`last_pop_to_exit_us`. The entries in `record_parts_us` partition
the middle interval. Wall time in a stage includes any wait or
interruption during it. The [dispatch readings](ARCHITECTURE.md#dispatch-observations-around-the-last-record)
cover the whole call with a wider measurement interval.

After the drain ends, `exit_to_decision_parts_us` accounts for time
until the last readiness sample. The `events` part includes drain
accounting and any status report. Gaps between measured calls appear
under `unassigned`. If an image sweep follows the drain,
`admitted_after_image_selection` counts arrivals from the image
selection sample through the final sample, including time outside
the image callback. Without that selection the field is null.

### Check queue depth after extra work

Use `$backlog` from [the frozen comparison](#explain-a-page-backlog).
To repeat the [time allowance comparison](VALIDATION.md#diagnostic-time-during-idle-windows-on-2026-12-17),
filter both builds by the same selection depth and time remaining.

```powershell
$calls = foreach ($run in $backlog.page_backlog_slots) {
    if ($run.outcome -eq 'observed') {
        $run.idle_diagnostic_drains | Where-Object { $_.selection_depth -ge 384 -and $_.remaining_ms -ge 75 } |
            Select-Object @{Name='Slot'; Expression={$run.slot}}, after_turn, budget_ms, service_ms,
                pops, space_crossings, admitted_after_last_pop, last_pop_to_exit_us, exit_to_last_decision_us, last_decision_depth
    }
}
$calls | Format-Table
```

Each observed slot includes all event calls in extra turns, even
when no writer waited. Match `after_turn` to the corresponding idle
window. Compare the granted `budget_ms` with the elapsed scheduler
time in `service_ms`. The scheduler can return late.

`space_crossings` counts removals from 384 to 383. Count arrivals
from selection through the last decision with `admitted_to_last_decision`.
Its subset `admitted_after_last_pop` is null when there was no removal.
Check `last_pop_to_exit_us` and `exit_to_last_decision_us` to
separate time inside the drain from subsequent work. The second
duration is available even if the first is null. The two durations
cannot place each arrival on either side of the return. These
[depth samples](ARCHITECTURE.md#diagnostic-queue-depth-after-extra-work)
do not identify individual producers.

A registered comparison pins the reader files. Use the matching
revision to reopen it even if a newer reader accepts the individual
recordings.

### Inspect overruns before the first removal

Open [the private backlog report](#explain-a-page-backlog) on current main.
The following example selects time between the first observed notification
and wake that exceeded a page's limit before the first removal.

```powershell
foreach ($slot in $backlog.page_backlog_slots) {
    if ($slot.outcome -ne 'observed') { continue }
    foreach ($wait in $slot.writer_first_pop.page) {
        foreach ($part in $wait.first_pop_slices) {
            if ($part.wait_step -ne 'notify_to_wake') { continue }
            $post = $part.request_timing
            [pscustomobject]@{
                Slot = $slot.slot
                Page = $wait.writer_page
                FirstSource = $post.first_source
                NotifyOffsetUs = $post.notify_from_wait_us
                WakeOffsetUs = $post.wake_from_wait_us
                ExcessUs = $part.duration_us
            }
        }
    }
}
```

Use `writer_first_pop.run` for cumulative excess. A negative offset means
the notification preceded this page's wait. For `to_idle_window`, inspect
`idle_entry_timing` for the queue sample and idle start offsets.
`first_pop_progress` is null without the insertion profile. When available,
`state_observations` separates complete state queries from boundary queries.
Inspect both the [measurement rules](ARCHITECTURE.md#writer-limits-before-the-first-removal)
and the [recorded coverage](VALIDATION.md#writer-limits-and-the-first-removal-on-2026-12-20)
before interpreting a gap.

### Identify arrivals before a writer wait

Open [the private backlog report](#explain-a-page-backlog) on current main.
This example selects waits whose first removal and last downward crossing
belong to different batches.

```powershell
foreach ($slot in $backlog.page_backlog_slots) {
    if ($slot.outcome -ne 'observed') { continue }
    foreach ($wait in $slot.writer_queue_arrivals) {
        if ($wait.first_drain_number -eq $wait.relief_drain_number) { continue }
        [pscustomobject]@{
            Slot = $slot.slot
            Page = $wait.writer_page
            ThresholdSource = $wait.threshold_admission.source
            LastSource = $wait.last_admission.source
            DepthAtFirstPop = $wait.first_pop_depth
            GapUs = $wait.first_to_last_relief_us
        }
    }
}
```

`Page` identifies the blocked page. `threshold_admission.writer_page` identifies
the earlier page that supplied the crossing event, if any. Read `wait_admissions`
for insertions while the writer waited. `pop_arrivals` covers a different span,
from the preceding removal through acquisition for the first pop. It can include
insertions before the wait began. A missing insertion profile gives a null
`writer_queue_arrivals` on an observed slot. A measured run without a wait gives
an empty list. See [the two waits in slot 24](VALIDATION.md#diagnostic-arrivals-before-writer-waits-on-2026-12-20).

### Locate a writer wait limit

Open [the private backlog report](#explain-a-page-backlog). To locate
the first interval past the cumulative wait limit for each affected
run, match the page and use its one-based slice number.

```powershell
$breaches = $backlog.page_backlog_slots | Where-Object { $_.outcome -eq 'observed' -and $_.writer_progress.run_wait_crossing }
foreach ($slot in $breaches) {
    $hit = $slot.writer_progress.run_wait_crossing
    $wait = $slot.writer_progress.writer_wait_timeline | Where-Object { $_.writer_page -eq $hit.writer_page }
    $part = $wait.wait_slices[$hit.slice_number - 1]
    [pscustomobject]@{
        Slot = $slot.slot
        Page = $hit.writer_page
        PriorWaitUs = $wait.run_wait_before_us
        OffsetUs = $hit.wait_offset_us
        Step = $part.wait_step
        ExcessInStepUs = $part.run_excess_us
    }
}
```

`PriorWaitUs` plus `OffsetUs` equals the registered run limit. The
offset is relative to registration on this page. `ExcessInStepUs`
counts only the excess in that one interval. Sum `run_excess_us`
over all slices on all waiting pages for the full overrun. The
[December replay](VALIDATION.md#writer-wait-limits-on-2026-12-19)
illustrates why the crossing and the largest contribution can occur
on different pages.

For the individual limit, find rows in `writer_wait_timeline` with
a non-null `page_crossing_slice`. Use that one-based index in
`wait_slices` and sum `page_excess_us` on that page. The per-page
clock resets at registration. See the [boundary rules](ARCHITECTURE.md#when-a-writer-wait-exceeds-its-limit).
An observed run without waits has an empty list. An unavailable slot
has no writer report.

### Trace shutdown events after a writer limit

Use [the private backlog report](#explain-a-page-backlog) from the
same registration. For each arm, check `unobserved_slots` first.
`writer_limit_groups` lists the observed slots that exceeded
neither limit, the cumulative wait limit only, the shutdown limit
only or both. The other four registered limits can still affect
the verdict. A missing slot belongs to none of these groups.

```powershell
foreach ($slot in $backlog.page_backlog_slots) {
    if ($slot.outcome -ne 'observed') { continue }
    $hit = $slot.writer_limit_shutdown
    if ($null -eq $hit) { continue }
    [pscustomobject]@{
        Slot = $slot.slot
        Page = $hit.writer_page
        AlreadyQueued = $hit.survivors_at_limit
        Uncertain = $hit.survivors_unordered
        Later = $hit.survivors_after_limit
        AfterResume = $hit.survivors_after_resume
        FirstFromResumeUs = $hit.first_survivor_minus_resume_us
    }
}
```

For an observed run, a null `writer_limit_shutdown` means the
cumulative wait stayed within its limit. Otherwise the first three
counts partition the final drain using [FIFO order](ARCHITECTURE.md#which-events-survive-a-writer-wait-limit).
`AfterResume` is part of `Later`. Compare `normal_pops_after_resume`
with the depth at resume to see whether those earlier events cleared.

`first_survivor_minus_resume_us` measures the first insertion in the
final drain relative to resume. `first_excess_minus_limit_us` measures
the insertion of the first event above the shutdown limit relative
to the cumulative wait boundary. Negative values mean an earlier
insertion. A zero is a clock tie. Either offset is null if the event
or its insertion clock is absent.

Each arm's `writer_limit_shutdown.survivor_totals` covers only runs
over the cumulative wait limit. With no such run it is null. Check
`unclocked_crossing_slots` for runs with only the locked bounds.
See the [two recorded series](VALIDATION.md#shutdown-events-after-writer-limits-on-2026-12-20).

### Compare writer waits by removal count

Use the same frozen report and the page number from
[the backlog reader](#explain-a-page-backlog). The writer can be waiting
to post an event after it has already closed its page file. Compare
these waits separately from the gaps before new reads.

```powershell
$slot = $backlog.page_backlog_slots | Where-Object { $_.outcome -eq 'observed' -and $_.writer_progress.longest_writer_wait } | Select-Object -First 1
if ($slot) {
    $slot.writer_progress.longest_writer_wait | Format-List
    $slot.writer_progress.before_first_pop_us | Format-List
    $slot.capture_timing.longest_with_room | Format-List
}
$backlog.writer_progress_comparison.overall.writer_progress_deltas.after_checkpoint_us | Format-List
$backlog.capture_comparison.overall.capture_deltas.room_at_start_us | Format-List
```

In `writer_progress`, `writer_overruns` compares the same two registered
limits at the first removal and at resume. `through_first_pop` uses
only the first part of each wait. `through_resume` uses the full wait.
Each lists pages over the individual limit and whether the sum exceeded
the per-run limit. Equality is within the limit. With zero waiting pages
there is no individual sample. Check the original verdict for coverage.

`selected_writer_wait` is null if the selected
page never waited or no page was selected. `longest_writer_wait` keeps
the first maximum and is null for a run without waits. Its four
durations sum to `wait_to_resume_us`.

| Duration | Interval |
| --- | --- |
| `first_pop_us` | From the first wait sample to the next diagnostic removal. `before_first_pop_us` attributes overlaps to consumer work and leaves uncovered time in `unassigned`. |
| `first_to_last_relief_us` | From that removal to the last crossing from 384 to 383 seen at resume, including intervening refills. |
| `relief_to_checkpoint_or_resume_us` | From the last crossing to removal 32 in that drain, or to resume if fewer were observed. The crossing counts as removal one. |
| `after_checkpoint_us` | From that removal to resume, zero if it was never reached. |

`checkpoint_pop` is the absolute removal number or null. Compare
ordinals under the queue lock even if timestamps tie. `same_drain_pops`
stops at resume or the end of this drain. The 32nd removal is a
common reference point across builds, including older recordings.
The [actual signal](ARCHITECTURE.md#page-writer-pressure) may occur
earlier. Registration can follow a crossing, a notification can remain
pending across a refill, or the writer can resume without it.
These records cannot identify which signal woke a thread.

`room_at_start_gaps` counts reads where the necessary page dispatch
strictly preceded the start of the gap. At most 383 pages could still
be queued after the previous admission in this single-producer run.
`room_at_start_us` sums those gaps and `longest_with_room` selects
the first maximum, or null if none qualified. Equal timestamps and
later dispatches do not prove the producer was blocked. Neither
comparison changes the original verdict or supplies a missing pair.

### Compare scheduled image reads

Use the `$backlog` report above. The page selector has no effect
on which images are compared. The three milestones always use pages
128, 256 and 384.

```powershell
$backlog.page_backlog_arms.candidate.image_timing_totals | ConvertTo-Json -Depth 4
$backlog.image_comparison.overall.image_deltas.page_to_read_us | Format-List
$backlog.image_comparison.by_first.baseline.image_deltas.union_us | Format-List
$slot = $backlog.page_backlog_slots | Where-Object { $_.outcome -eq 'observed' } | Select-Object -First 1
if ($slot) {
    $slot.image_timing.scheduled_reads | Format-List wave, writer_page, page_to_read_us, before_prior_call_us, in_prior_call_us
    $slot.image_timing.image_occupancy_us | Format-List
}
```

Start with the [two endpoint offsets](ARCHITECTURE.md#time-to-scheduled-image-reads)
in each read's `writer_offsets_us`. Inspect `prior_consumer_us` if
much of the delay precedes the previous bundle call. Check
`image_occupancy_us` for overlapping waits.

Each arm's `page_to_read_us` distribution includes individual reads
from every observed slot, even if the other build failed.
`image_timing_totals` sums the same population and is null without
observations. An unobserved slot has no `image_timing`.

`image_comparison` uses only intact registered pairs. It subtracts
the baseline's **run totals** from the candidate's. This differs
from comparing the maximum read delay per run in the paired report.
`image_pairs` retains the pair number and which build ran first.
`overall` and `by_first` summarize signed differences and the counts
below, at and above zero. No pairs means an empty `image_deltas`.
Use the [original limits](#compare-two-idle-load-builds) for the
verdict. See the [three comparisons](VALIDATION.md#scheduled-image-reads-on-2026-12-17)
for cases where total and union moved in opposite directions.

### Compare preparation worker delays

Use the [scheduled reads](#compare-scheduled-image-reads) report to
separate the wait for a worker from file work and consumer pickup.

```powershell
$arm = $backlog.page_backlog_arms.candidate
$arm.image_timing_totals.preparation_stages_us | Format-List
$backlog.image_comparison.overall.image_deltas.content_queue_us | Format-List
$observed = $backlog.page_backlog_slots | Where-Object { $_.outcome -eq 'observed' -and $_.image_timing.preparation_dispatch } | Select-Object -First 1
if ($observed) {
    $observed.image_timing.scheduled_reads[0].preparation_stages_us | Format-List
    $observed.image_timing.preparation_dispatch.content | ConvertTo-Json -Depth 4
}
```

Each scheduled read has `preparation_stages_us` for metadata and
content. The four intervals for each phase measure queue to start,
worker time, publication and time ready before transfer. For metadata
their sum equals `metadata_to_pickup_us`. For content the first three
sum to `request_to_ready_us`. The fourth lies within the subsequent
wait for a first read. Adding the stage times to the existing
page-to-read intervals would count time twice.

The [dispatch ledgers](ARCHITECTURE.md#preparation-worker-dispatch)
cover all four starts per phase, including the initial request
(`longest_wave` zero if it waited longest). The reader checks totals
against all four deliveries and resolves ties in wave order in this
sequential fixture. It rejects a missing peer ledger or conflicting
observations. With neither ledger, `preparation_dispatch` is null.
The three scheduled reads still contribute their delivery times to
arm totals and to differences for complete pairs. See the
[owned load comparison](VALIDATION.md#preparation-worker-dispatch-on-2026-12-17).

## Register and evaluate repeated acquisitions

Register a new directory before the first Windows run. The plan fixes 1–32
numbered slots, a distinct ticket for each slot, the worker deadline and the
SHA-256 of the core, interpreter, controller, campaign and package-format
scripts. Keep the returned plan pin separately. Each slot can be admitted once.

```powershell
$core = '.build/kmon-core/Release/kmon-core-Release.exe'
$series = '.build/module-series'
$plan = (python tools/owned_module_campaign.py create --directory $series --core-exe $core --attempts 2 --timeout-ms 180000 | ConvertFrom-Json).plan_sha256
python tools/test-user-module-workload.py --campaign $series --slot 1 --plan-sha256 $plan --core-exe $core
$snapshot = Join-Path $series 'first.knruns'
$pin = (python tools/owned_module_campaign.py snapshot --directory $series --plan-sha256 $plan --out $snapshot | ConvertFrom-Json).snapshot_sha256
python tools/evaluate-corpus.py --owned-module-campaign $snapshot --sha256 $pin --plan-sha256 $plan
```

This example leaves slot 2 unadmitted. It can be run later with a new snapshot
filename. Each snapshot reads the complete roster and all transitions in one
SQLite transaction. The snapshot and its acknowledged packages can be copied
to another directory for offline replay with both pins. An earlier snapshot
continues to describe the state at its own cutoff.

| Recorded boundary | Evidence |
| --- | --- |
| Unadmitted | The original plan contains the ticket and the frozen registry has no admission |
| Admitted | The supervisor commits the slot, its own process generation and its clock before checking the executable inputs |
| Worker bound | Windows assigned the waiting worker to the supervisor's kill-on-close job. Its original PID and creation time are recorded before the supervisor grants it the ticket |
| Supervisor terminal receipt | The receipt binds to the preceding transition and records the worker's OS exit, cleanup, resource accounting and any acknowledged package pin. Structured worker failures retain the phase, error domain and available native code. Version 2 adds the failing controller line |
| Observed owner loss | An independent observer pinned both original processes while live, saw both handles signal and recorded their exit codes while the slot still lacked a terminal receipt |
| Unresolved | An admission lacks both a terminal receipt and an owner-loss witness. Its process-level truth and final job costs are unknown |

For an independent owner-loss witness, run the following in a second console
while the slot's worker is active. Use the same directory and original plan
pin. The observer prints `armed` after opening and checking both live handles.
If the supervisor records its result normally, the observer preserves it.
An observation timeout keeps the last registered state.

```powershell
python tools/test-user-module-workload.py --campaign $series --slot 1 --plan-sha256 $plan --watch-owner --watch-seconds 180
```

The supervisor returns 0 for a published, passing workload with confirmed
cleanup, 1 for a recorded unsuccessful terminal result and 2 for a rejected
invocation or registry error. A crash can leave a durable admission without
a terminal result. Snapshots account for every planned slot, including those
still unadmitted. Starting another attempt requires a fresh slot.

The report shows success per planned slot and per admission. Evidence survival
uses verified packages over acknowledged publications. If an acknowledged
package disappears, becomes unreadable, changes bytes or has invalid source
records, the report keeps its slot and withholds process metrics. Contradictory
plan, transition, ticket or replayed gate evidence fails the evaluation.
Repeated acquisitions share one declared development group. The fixed and
changing process denominators are available for each verified package.

Job receipts include user/kernel CPU time in 100 ns units, transfer bytes,
operation counts, peak job memory in bytes, total processes and the final
active count. The scope includes the assigned worker and its descendants in
the nested jobs. Peak-memory query failures retain their error and a null
value. Admission-to-terminal elapsed time uses the supervisor's
`GetTickCount64` clock. The fixed workload can also measure individual
collector requests against an idle control. [Windows job accounting](https://learn.microsoft.com/en-us/windows/win32/api/winnt/ns-winnt-jobobject_basic_and_io_accounting_information)
and [peak job memory](https://learn.microsoft.com/en-us/windows/win32/api/winnt/ns-winnt-jobobject_extended_limit_information).

Keep the registry, its SQLite recovery files, snapshots, packages and
reports private. The pins bind the operator's pre-registered plan and chosen
snapshot. Third-party provenance and runs performed outside that registry
remain outside this measurement.

## Measure gaps between module observations

Use `--observation-intervals` with the [single package](#replay-an-owned-windows-acquisition)
or a [frozen campaign](#register-and-evaluate-repeated-acquisitions).
These offline reports use `owned_module_intervals.py` alongside the existing
reader. The option selects v2 evaluation for the original packages and
plans. Omitting it keeps v1 for plans v1 and v2. A v3 plan always selects
v2 evaluation. [Startup studies](#compare-child-startup-and-census-spacing)
include the intervals in v3 evaluation automatically. [Sustained campaigns](#measure-sustained-module-coverage)
use v4 evaluation and include both whole lifetimes and separate phases.
[Recovery studies](#compare-the-same-children-before-and-after-churn)
use v5 evaluation and follow each original generation across three phases.
[Arrival studies](#compare-serial-and-prepared-arrivals) use v6 evaluation
to separate child startup from admission in two successive bursts.
[Concurrent image sweeps](#measure-module-coverage-during-image-sweeps)
use v7 evaluation with native timing for each sweep slice and observation.

```powershell
python tools/evaluate-corpus.py --owned-module-run $package --sha256 $pin --observation-intervals
```

To choose a limit before acquisition, create a new campaign with
`--max-gap-ms` and a positive integer. The example uses 1,000 ms as an
experiment setting. Each slot runs both workloads. The package and plan
pins still identify their original bytes. Keep the plan and snapshot pins
separately from the private evidence. Run from the repository root.

```powershell
$core = '.build/kmon-core/Release/kmon-core-Release.exe'
$series = Join-Path '.build' ('module-gaps-' + [guid]::NewGuid().ToString('N'))
$plan = (python tools/owned_module_campaign.py create --directory $series --core-exe $core --attempts 3 --max-gap-ms 1000 | ConvertFrom-Json).plan_sha256
if ($LASTEXITCODE -ne 0 -or !$plan) { throw 'No registered plan' }
foreach ($slot in 1..3) {
    $receipt = python tools/test-user-module-workload.py --campaign $series --plan-sha256 $plan --slot $slot --core-exe $core
    if ($LASTEXITCODE -ne 0) { Write-Warning "Inspect slot $slot in the snapshot" }
}
$snapshot = Join-Path $series 'results.knruns'
$pin = (python tools/owned_module_campaign.py snapshot --directory $series --plan-sha256 $plan --out $snapshot | ConvertFrom-Json).snapshot_sha256
if ($LASTEXITCODE -ne 0 -or !$pin) { throw 'No frozen snapshot' }
$lines = python tools/evaluate-corpus.py --owned-module-campaign $snapshot --sha256 $pin --plan-sha256 $plan
if ($LASTEXITCODE -ne 0) { throw 'Replay failed' }
$result = $lines | ConvertFrom-Json
$result.counts
$result.observation_intervals.by_workload.changing.all.gap_budget
$result.observation_intervals.initial_max_gap_deltas
```

For each workload compare `all` with `initial`. The latter includes all
12 original children, including any that exited early. The report keeps
the wait before admission separate from the wait after admission. The
longest gap includes the wait for the first acquisition, each successful
revisit and the final interval. A child with no observation contributes
its entire measured lifetime. The per-case `observation_window` points
to the original success replies and the event that ends measurement.

| Budget field | Interpretation |
| --- | --- |
| `exceeded` | Number of generations with a longest gap strictly above the limit |
| `exceeded_by_phase` | One entry per exceeding generation, grouped by the first longest interval |
| `admitted_after_limit` | Children already past the limit when first admitted. These can overlap the phase counts |
| `status` | An observed breach yields `exceeded`. Otherwise a missing or unsuccessful slot yields `incomplete`. Only complete results within the limit yield `within_recorded_windows` |

Check `never_observed`, `never_admitted` and `right_censored` even when the
recorded intervals fit the budget. `counts.passed` describes acquisition
and cleanup. The evaluator's zero exit means it could replay the input.
Neither is a latency verdict. See the [replay rules](ARCHITECTURE.md#reconstructing-module-observation-gaps)
and the [Windows measurements](VALIDATION.md#module-observation-gaps-on-2026-12-16).

## Compare child startup and census spacing

Use `--startup-study` to measure how long the first children wait while
the controller starts the rest of the group. The study uses a private
Windows job with the same 12 initial children and 16 censuses per workload.
It measures fixed and changing populations separately. Choose a multiple
of four attempts from 4 to 32. Each block uses these four settings. Every
second block runs them in reverse order.

| Position in the first block | Initial children | Minimum spacing |
| --- | --- | ---: |
| 1 | Confirm each before starting the next | 25 ms |
| 2 | Start all before confirming any | 100 ms |
| 3 | Start all before confirming any | 25 ms |
| 4 | Confirm each before starting the next | 100 ms |

Run slots in order, one at a time on the same host and boot. Keep both
pins separately. This example registers a diagnostic limit of 1,000 ms.
Omit `--max-gap-ms` to collect intervals without a budget. The optional
`--paired-costs` adds an idle control to the fixed workload throughout
the study.

```powershell
$core = '.build/kmon-core/Release/kmon-core-Release.exe'
$series = Join-Path '.build' ('module-startup-' + [guid]::NewGuid().ToString('N'))
$plan = (python tools/owned_module_campaign.py create --directory $series --core-exe $core --attempts 8 --startup-study --max-gap-ms 1000 | ConvertFrom-Json).plan_sha256
if ($LASTEXITCODE -ne 0 -or !$plan) { throw 'No registered plan' }
foreach ($slot in 1..8) {
    $receipt = python tools/test-user-module-workload.py --campaign $series --plan-sha256 $plan --slot $slot --core-exe $core
    if ($LASTEXITCODE -ne 0) { Write-Warning "Inspect slot $slot in the snapshot" }
}
$snapshot = Join-Path $series 'results.knruns'
$pin = (python tools/owned_module_campaign.py snapshot --directory $series --plan-sha256 $plan --out $snapshot | ConvertFrom-Json).snapshot_sha256
if ($LASTEXITCODE -ne 0 -or !$pin) { throw 'No frozen snapshot' }
$lines = python tools/evaluate-corpus.py --owned-module-campaign $snapshot --sha256 $pin --plan-sha256 $plan
if ($LASTEXITCODE -ne 0) { throw 'Replay failed' }
$result = $lines | ConvertFrom-Json
$result.counts
$result.startup_study.conditions | Select-Object startup,cadence_ms,counts
$result.startup_study.blocks[0].contrasts | Select-Object comparison,minuend_slot,subtrahend_slot,withheld
```

Each entry in `startup_study.conditions` retains the planned slots and
reports intervals for that setting. Under each workload, `startup`
separates the wait from child readiness until the last confirmation,
the delay before the observation request and the time to admission.
The case windows retain admission to first success and unsuccessful
observations. Later censuses separate work since the prior admission,
time in the pacing loop and time from release to the next admission.
The release delay relative to the due time overlaps those components.

Read `blocks[].contrasts` as the value in `minuend_slot` minus the value
in `subtrahend_slot`, in milliseconds. For the original 12 children,
each pair compares the maximum initial wait, maximum admission to first
success, P99 of successful revisits and maximum gap. Check the sample
counts and `withheld` before interpreting a difference. Comparisons
require two verified successful runs, matching recorded build and known
architecture. Both runs must be strictly ordered against every other
admitted slot. A tie, overlap or missing end of an earlier run prevents
the affected comparisons.
These checks cannot establish host identity or continuous uptime. See
[replay checks](ARCHITECTURE.md#timing-the-initial-module-census) and
[measured results](VALIDATION.md#module-startup-and-census-spacing-on-2026-12-16).

## Measure sustained module coverage

Use `--steady-rounds` to follow the same 12 original children in each
workload through warmup and sustained measurement. Choose a multiple of
16 between 32 and 640. The controller starts all 12 before confirming
readiness. Each workload has 16 warmup censuses followed by the registered
count. In the changing workload one separate child exits before the first
census. All 12 original children stay alive until the cutoff. Six children
join after warmup. After every 16 sustained censuses, if another census
remains, the two oldest additions retire and two replacements join.
Observation success has no effect on retirement order.

The example uses 500 ms minimum spacing and a 2,000 ms diagnostic limit.
Allow at least 655 seconds for both workloads. The worker deadline defaults
to that minimum plus 180 seconds. `--timeout-ms` overrides the total.
`--cadence-ms` accepts 25 to 1,000 ms and defaults to 100 ms. Omit
`--max-gap-ms` to measure without a limit. Use separate plans for
`--startup-study` and `--paired-costs`. Keep the plan and snapshot hashes
separately from the private evidence.

```powershell
$core = '.build/kmon-core/Release/kmon-core-Release.exe'
$series = Join-Path '.build' ('module-steady-' + [guid]::NewGuid().ToString('N'))
$plan = (python tools/owned_module_campaign.py create --directory $series --core-exe $core --attempts 1 --steady-rounds 640 --cadence-ms 500 --max-gap-ms 2000 | ConvertFrom-Json).plan_sha256
if ($LASTEXITCODE -ne 0 -or !$plan) { throw 'No registered plan' }
$slot = 1
$receipt = python tools/test-user-module-workload.py --campaign $series --plan-sha256 $plan --slot $slot --core-exe $core
if ($LASTEXITCODE -ne 0) { Write-Warning "Inspect slot $slot in the snapshot" }
$snapshot = Join-Path $series 'results.knruns'
$pin = (python tools/owned_module_campaign.py snapshot --directory $series --plan-sha256 $plan --out $snapshot | ConvertFrom-Json).snapshot_sha256
if ($LASTEXITCODE -ne 0 -or !$pin) { throw 'No frozen snapshot' }
$lines = python tools/evaluate-corpus.py --owned-module-campaign $snapshot --sha256 $pin --plan-sha256 $plan
if ($LASTEXITCODE -ne 0) { throw 'Replay failed' }
$result = $lines | ConvertFrom-Json
$result.counts
$result.steady_campaign.comparisons
$result.observation_intervals.by_workload.changing.initial.gap_budget
```

Inspect `attempts[].workloads[].phase_measurements`. The warmup and steady
sections each show how many of the original children had no success.
The steady section also groups the new children by growth and replacement.
Each cohort reports attempts, failures, censored windows, revisit P99 and
peak intervals. The elapsed parts show how much of an interval coincided
with roster changes or pacing. They cannot establish why a dispatch was late.

`steady_campaign.comparisons` subtracts fixed from changing for the original
12 during sustained measurement. A missing package or uncertain slot order
withholds the comparison. Inspect the acquisition status alongside any
difference, including when a verified workload failed. The gap limit still
applies to each entire recorded lifetime, including the pre-census exit and
gaps crossing the phase boundary. A successful run can exceed the limit.

For long campaigns the report gives counts in place of the individual
success and pacing lists. Use [single-package replay](#replay-an-owned-windows-acquisition)
to retrieve these pointers for a slot. See the [phase checks](ARCHITECTURE.md#sustained-module-coverage)
and [Windows measurements](VALIDATION.md#sustained-module-coverage-on-2026-12-16).

## Compare the same children before and after churn

Use `--recovery-rounds` when the original children must keep their
process identities and scheduling tiers throughout a comparison. Each
workload starts with 16 warmup censuses. The remaining three phases
have the same number of censuses, a multiple of 16 from 32 through 208.
Choose a multiple of four attempts from 4 to 32. Each slot runs a fixed
control and a changing workload in separate private jobs.

| First block | Extra children | Replace two every | Workload run first |
| ---: | ---: | ---: | --- |
| 1 | 6 | 16 censuses | Fixed |
| 2 | 12 | 8 censuses | Fixed |
| 3 | 6 | 8 censuses | Changing |
| 4 | 12 | 16 censuses | Changing |

Every other block reverses the four settings and swaps which workload
runs first for each setting. Run the slots sequentially on one host.
The example registers a 100 ms minimum spacing and a diagnostic gap
limit of 1,000 ms. Save the two pins separately from the private inputs.

```powershell
$core = '.build/kmon-core/Release/kmon-core-Release.exe'
$series = Join-Path '.build' ('module-recovery-' + [guid]::NewGuid().ToString('N'))
$plan = (python tools/owned_module_campaign.py create --directory $series --core-exe $core --attempts 8 --recovery-rounds 64 --cadence-ms 100 --max-gap-ms 1000 | ConvertFrom-Json).plan_sha256
if ($LASTEXITCODE -ne 0 -or !$plan) { throw 'No registered plan' }
foreach ($slot in 1..8) {
    $receipt = python tools/test-user-module-workload.py --campaign $series --plan-sha256 $plan --slot $slot --core-exe $core
    if ($LASTEXITCODE -ne 0) { Write-Warning "Inspect slot $slot in the snapshot" }
}
$snapshot = Join-Path $series 'results.knruns'
$pin = (python tools/owned_module_campaign.py snapshot --directory $series --plan-sha256 $plan --out $snapshot | ConvertFrom-Json).snapshot_sha256
if ($LASTEXITCODE -ne 0 -or !$pin) { throw 'No frozen snapshot' }
$lines = python tools/evaluate-corpus.py --owned-module-campaign $snapshot --sha256 $pin --plan-sha256 $plan
if ($LASTEXITCODE -ne 0) { throw 'Replay failed' }
$result = $lines | ConvertFrom-Json
$result.counts
$result.recovery_campaign.conditions | Select-Object burst,replace_every,planned,verified
$result.recovery_campaign.comparisons | Select-Object slot,withheld
```

1. In `baseline`, the job contains just the original 12. In `pressure`,
   the changing job adds the registered burst, then replaces the two
   oldest additions at each scheduled change. In `recovery`, only the
   original children remain. The fixed control uses identical markers
   with no changes to membership.
2. Read `phase_measurements.original_trajectories` in each workload.
   Follow one truth event across all phases. `not_selected` counts
   censuses in which an admitted child received no slot.
   `longest_skip_censuses` counts the longest such sequence within the
   phase. A failed dispatch counts as a selection and a failed attempt.
3. Inspect `removal` and `removal_gap`. The first measures the time to
   stop the extra children and verify the job roster. The second spans
   the last success before removal through the first success after it.
   A null reply identifies a missing endpoint. `recovered_to_first_ms`
   starts after the exact roster check and includes only successes.
4. Compare each phase with its own baseline in `recovery_campaign.comparisons`.
   `generations_worse` counts children whose longest gap increased. The
   difference between phase maxima may involve two different children.
   Check both workloads and each slot's status. A missing package or
   ambiguous order withholds the comparison. The whole-lifetime budget is
   reported per setting and retains every planned attempt.

See the [replay checks](ARCHITECTURE.md#module-coverage-after-load-removal)
and [observed results](VALIDATION.md#module-coverage-after-load-removal-on-2026-12-16).

## Compare serial and prepared arrivals

Use `--entry-rounds` to check the effect of child creation during a
burst. The same 12 original generations and the same collector see
both arrivals in one job. The changing job admits one group started
serially at its pressure marker and another group prepared before the
original 12 start. Both groups join the job in launch order, after
all their members are ready and before the next census. Neither group
is replaced during its pressure phase. A fixed job runs the same
markers without admitting new members.

After 16 warmup censuses the job runs five equal phases. The first
baseline precedes the first arrival. Removing that group and verifying
the 12 originals starts the second baseline. The second arrival and
removal lead to a final recovery phase. Choose 16 to 112 censuses per
phase in multiples of 16. The minimum spacing can range from 25 to
1,000 ms and defaults to 100 ms.

Register 4 to 32 slots in multiples of four. Each block covers 6 and 12
arrivals with each mode first. The next block reverses those settings
and swaps the job order per setting. Keep the job pairs sequential on
one host and save the registration and snapshot hashes separately.

```powershell
$core = '.build/kmon-core/Release/kmon-core-Release.exe'
$series = Join-Path '.build' ('module-entry-' + [guid]::NewGuid().ToString('N'))
$plan = (python tools/owned_module_campaign.py create --directory $series --core-exe $core --attempts 8 --entry-rounds 32 --cadence-ms 100 --max-gap-ms 1000 | ConvertFrom-Json).plan_sha256
if ($LASTEXITCODE -ne 0 -or !$plan) { throw 'No registered plan' }
foreach ($slot in 1..8) {
    $receipt = python tools/test-user-module-workload.py --campaign $series --plan-sha256 $plan --slot $slot --core-exe $core
    if ($LASTEXITCODE -ne 0) { Write-Warning "Inspect slot $slot in the snapshot" }
}
$snapshot = Join-Path $series 'results.knruns'
$pin = (python tools/owned_module_campaign.py snapshot --directory $series --plan-sha256 $plan --out $snapshot | ConvertFrom-Json).snapshot_sha256
if ($LASTEXITCODE -ne 0 -or !$pin) { throw 'No frozen snapshot' }
$lines = python tools/evaluate-corpus.py --owned-module-campaign $snapshot --sha256 $pin --plan-sha256 $plan
if ($LASTEXITCODE -ne 0) { throw 'Replay failed' }
$result = $lines | ConvertFrom-Json
$result.counts | Format-List
$result.entry_campaign.conditions | Format-Table burst,first_entry,planned,verified
$result.entry_campaign.comparisons | Format-Table slot,withheld
if ($result.attempts[0].workloads) {
    $changing = $result.attempts[0].workloads[1]
    $changing.phase_measurements.entries.prepared.entry_timings
    $changing.phase_measurements.entries.serial.entry_timings
}
```

- Check `counts`, slot outcomes and `withheld` before comparing settings.
  An absent package or overlapping slot leaves its comparison empty.
  Read `phase_measurements.initial_tiers` and each entry's `added_tiers`,
  `previous_selection` and `first_selection`. The selection arrays refer
  to child readiness events, in dispatch order.
- For each original, `initial_crossings` reports the last success in
  the preceding baseline and first success in the pressure phase.
  A missing endpoint leaves `crossing_ms` null. The pressure maximum
  clips the gap at the marker. It can also come from a later revisit.
- For each newcomer, `entry_waits` splits readiness to assignment
  start, the assignment call and checks, assignment end to census
  admission, and admission to first success. `entry_timings` aggregates
  each interval and counts missing successes. The whole-lifetime limit
  includes the deliberate delay before assignment.
- `comparisons[].by_workload` subtracts prepared from serial for each
  original. `pressure_increase_ms` first subtracts that mode's own
  baseline peak from its pressure peak. A positive difference means the
  increase was larger with serial starts. The two newcomer groups have
  different identities and can differ in tier composition.

See the [membership and timing checks](ARCHITECTURE.md#staged-admission-of-owned-children)
and [Windows measurements](VALIDATION.md#serial-and-prepared-arrivals-on-2026-12-16).

## Measure module coverage during image sweeps

Run [the Release core checks](../tools/validate-kmon-core.ps1) on Windows
before creating a study with `--image-rounds`. The validation collector
uses the production page comparison on a synthetic PE32+ file with
4 or 32 MiB of section data. It never loads the file as code. The
controller generates the bytes locally, leases the file and passes the
collector a read handle. The same reference and memory copy are present
in the control. Only the changing job starts the comparison thread.

Choose 4 to 32 slots in multiples of four. In each block the two image
sizes each run once with pressure first and once with quiet first.
The next block reverses those four settings and switches the order of
the two jobs per setting. Each job keeps 12 original processes through
16 warmup censuses and three equal phases. The first two compare quiet
and pressure. The third measures recovery without image work. A phase
can contain 16, 32, 48 or 64 censuses. Spacing ranges from 25 to 125 ms
and defaults to 100 ms. Run slots sequentially on one host. Save the
two SHA-256 values separately from the private directory.

```powershell
$core = '.build/kmon-core/Release/kmon-core-Release.exe'
$series = Join-Path '.build' ('module-image-' + [guid]::NewGuid().ToString('N'))
$plan = (python tools/owned_module_campaign.py create --directory $series --core-exe $core --attempts 8 --image-rounds 32 --cadence-ms 50 --max-gap-ms 1000 | ConvertFrom-Json).plan_sha256
if ($LASTEXITCODE -ne 0 -or !$plan) { throw 'No registered plan' }
foreach ($slot in 1..8) {
    $receipt = python tools/test-user-module-workload.py --campaign $series --plan-sha256 $plan --slot $slot --core-exe $core
    if ($LASTEXITCODE -ne 0) { Write-Warning "Inspect slot $slot in the snapshot" }
}
$snapshot = Join-Path $series 'results.knruns'
$pin = (python tools/owned_module_campaign.py snapshot --directory $series --plan-sha256 $plan --out $snapshot | ConvertFrom-Json).snapshot_sha256
if ($LASTEXITCODE -ne 0 -or !$pin) { throw 'No frozen snapshot' }
$lines = python tools/evaluate-corpus.py --owned-module-campaign $snapshot --sha256 $pin --plan-sha256 $plan
if ($LASTEXITCODE -ne 0) { throw 'Replay failed' }
$result = $lines | ConvertFrom-Json
$result.counts | Format-List
$result.image_campaign.conditions | Format-Table image_mib,position,planned,verified
$result.image_campaign.comparisons | Format-Table slot,withheld
if ($result.attempts[0].workloads) {
    $loaded = $result.attempts[0].workloads[1].phase_measurements
    $loaded.image_work
    $loaded.pressure.initial.longest_unobserved_ms
    $loaded.quiet.initial.longest_unobserved_ms
}
```

- Inspect `counts` and `image_campaign.comparisons[].withheld` first.
  A missing package, uncertain run order, failed workload or absence of
  verified overlap withholds the comparison. All planned slots remain
  in the denominator. The fixed job has the same markers with no sweeps.
- In each job, `phase_measurements.original_trajectories` compares each
  child with its own quiet phase. The pressure and recovery differences
  count how many children had a longer peak gap. Check failed attempts,
  missing successes and the registered whole-lifetime limit separately.
- `image_work.bytes_per_second` uses the first slice start through the
  last slice end, including work during shutdown. `comparison_ticks`
  sums only the individual comparison intervals. Divide ticks by
  `qpc_hz` for seconds. `native_overlap` separates census requests and
  module dispatches. A slice can span several calls or finish between
  calls. Neither count measures CPU residency.
- `stop_request_ms` includes the join, reference check and response.
  `stop_crossing_ms` uses successful observations on both sides of that
  request. A missing endpoint leaves the individual gap null. The
  registered limit still includes every gap and censored tail.

See the [clock and coverage checks](ARCHITECTURE.md#concurrent-image-sweeps-on-an-owned-cohort)
and [measurements](VALIDATION.md#module-coverage-during-image-sweeps-on-2026-12-16).

## Measure arrivals during image sweeps

Use `--burst-rounds` to test whether an existing cohort loses coverage
while new processes arrive during [image work](#measure-module-coverage-during-image-sweeps).
The input is a local synthetic file. Every observed process belongs to the
test. Use the x64 Release core from [the Windows checks](../tools/validate-kmon-core.ps1).
Run slots sequentially. Keep the private directory and both SHA-256 pins.

Choose 8, 16, 24 or 32 slots. Each eight-slot block crosses 12 and 24
arrivals with 4 and 32 MiB images. Each combination runs twice. Both the
order of the two jobs and which wave uses image work change on the
second visit. The next block switches the job order for each slot.
Use 16, 32, 48 or 64 censuses per phase and 25 to 125 ms minimum spacing
(default 100 ms). The example registers a 1,000 ms observation limit.

```powershell
$core = '.build/kmon-core/Release/kmon-core-Release.exe'
$series = Join-Path '.build' ('module-burst-' + [guid]::NewGuid().ToString('N'))
$plan = (python tools/owned_module_campaign.py create --directory $series --core-exe $core --attempts 8 --burst-rounds 32 --cadence-ms 50 --max-gap-ms 1000 | ConvertFrom-Json).plan_sha256
if ($LASTEXITCODE -ne 0 -or !$plan) { throw 'No registered plan' }
foreach ($slot in 1..8) {
    $receipt = python tools/test-user-module-workload.py --campaign $series --plan-sha256 $plan --slot $slot --core-exe $core
    if ($LASTEXITCODE -ne 0) { Write-Warning "Inspect slot $slot in the snapshot" }
}
$snapshot = Join-Path $series 'results.knruns'
$pin = (python tools/owned_module_campaign.py snapshot --directory $series --plan-sha256 $plan --out $snapshot | ConvertFrom-Json).snapshot_sha256
if ($LASTEXITCODE -ne 0 -or !$pin) { throw 'No frozen snapshot' }
$lines = python tools/evaluate-corpus.py --owned-module-campaign $snapshot --sha256 $pin --plan-sha256 $plan
if ($LASTEXITCODE -ne 0) { throw 'Replay failed' }
$result = $lines | ConvertFrom-Json
$result.counts | Format-List
$result.burst_campaign.conditions | Format-Table image_mib,burst,planned,verified
$result.burst_campaign.comparisons | Format-Table slot,withheld
if ($result.attempts[0].workloads) {
    $phases = $result.attempts[0].workloads[1].phase_measurements
    $phases.image_work.burst_overlap
    $phases.entries.with_image.entry_timings
    $phases.entries.without_image.entry_timings
    $phases.entries.with_image.resident.initial.longest_unobserved_ms
}
```

Each job keeps its own 12 originals. Both jobs run one wave with image
comparisons and one without, separated by recovery. Only the changing
job starts and admits new children at each wave. Check these fields in
the registered campaign report.

- Start with `counts`, each terminal receipt and
  `burst_campaign.comparisons[].withheld`. Missing evidence, ambiguous
  slot order, workload failure and insufficient overlap prevent a
  comparison. A passed acquisition can still exceed the gap limit.
- `image_work.burst_overlap` gives counts and elapsed counter ticks
  separately for launches, assignments, original and incoming module
  calls and first successful visits to newcomers. First successes are
  a subset of incoming visits. See the [overlap criteria](ARCHITECTURE.md#arrivals-during-image-comparisons).
- Within each job compare `entries.with_image` to
  `entries.without_image`. Pressure starts before the first launch.
  The resident interval starts at the census admitting the whole group.
  Read `entry_timings` to separate the two waits on either side of
  admission. Inspect `added_tiers` before interpreting differences.
- `initial_crossings` keeps the original generation through baseline,
  pressure, residence and recovery. Check `drain_crossing_ms` for gaps
  spanning removal. The campaign subtracts the wave without image work
  from the wave with it for each original. The two jobs have different
  children. The newcomer groups also have different generations.

See the [Windows measurements](VALIDATION.md#module-arrivals-during-image-sweeps-on-2026-12-16)
for the observed limits, including time spent launching the group.

## Keep observing during child startup

Use `--pipeline-rounds` to compare two ways of preparing the same number
of arrivals while a collector compares an [owned image](#measure-module-coverage-during-image-sweeps).
In the blocking wave, the controller waits for all the children. In the
concurrent wave, it keeps observing the original children until a
launcher hands over the group. Both waves admit the entire group at once.
The fixed job runs both boundaries without adding any children.

Use the x64 Release [validation core](../tools/validate-kmon-core.ps1).
Choose 8, 16, 24 or 32 slots. Each block of eight covers both launch
orders for each combination of 12 or 24 arrivals and a 4 or 32 MiB image.
The next block reverses which job runs first. Register 16, 32 or 48
censuses per phase and 25 to 125 ms minimum spacing (default 100 ms).
Run one slot at a time and retain the directory and both pins privately.

```powershell
$core = '.build/kmon-core/Release/kmon-core-Release.exe'
$series = Join-Path '.build' ('module-pipeline-' + [guid]::NewGuid().ToString('N'))
$plan = (python tools/owned_module_campaign.py create --directory $series --core-exe $core --attempts 8 --pipeline-rounds 32 --cadence-ms 50 --max-gap-ms 1000 | ConvertFrom-Json).plan_sha256
if ($LASTEXITCODE -ne 0 -or !$plan) { throw 'No registered plan' }
foreach ($slot in 1..8) {
    $receipt = python tools/test-user-module-workload.py --campaign $series --plan-sha256 $plan --slot $slot --core-exe $core
    if ($LASTEXITCODE -ne 0) { Write-Warning "Inspect slot $slot in the snapshot" }
}
$snapshot = Join-Path $series 'results.knruns'
$pin = (python tools/owned_module_campaign.py snapshot --directory $series --plan-sha256 $plan --out $snapshot | ConvertFrom-Json).snapshot_sha256
if ($LASTEXITCODE -ne 0 -or !$pin) { throw 'No frozen snapshot' }
$lines = python tools/evaluate-corpus.py --owned-module-campaign $snapshot --sha256 $pin --plan-sha256 $plan
if ($LASTEXITCODE -ne 0) { throw 'Replay failed' }
$result = $lines | ConvertFrom-Json
$result.counts | Format-List
$result.pipeline_campaign.conditions | Format-Table image_mib,burst,planned,verified
$result.pipeline_campaign.comparisons | Format-Table slot,withheld
if ($result.attempts[0].workloads) {
    $phases = $result.attempts[0].workloads[1].phase_measurements
    $phases.image_work.pipeline_overlap
    $phases.entries.concurrent.entry_timings
    $phases.entries.blocking.entry_timings
    $phases.entries.concurrent.admission_crossing_ms
    $phases.entries.blocking.admission_crossing_ms
}
```

Read the [measurements](VALIDATION.md#module-coverage-during-child-startup-on-2026-12-16)
with these boundaries in mind.

- `counts` includes every planned slot, including interrupted attempts.
  Check `pipeline_campaign.comparisons[].withheld` before using a difference.
  Missing evidence, uncertain order, failed workloads and insufficient
  [overlap](ARCHITECTURE.md#module-censuses-during-child-startup) prevent comparisons.
- Check `preparation_censuses` for the extra rounds. Each wave still gets
  the registered number after admission. Compare `resident_selection_by_tier`
  over these equal counts. The complete pressure windows have different
  numbers of opportunities. Time while the launcher runs overlaps service.
- For each original child, compare gaps across the start of preparation
  (`crossing_ms`), admission (`admission_crossing_ms`) and removal
  (`drain_crossing_ms`). Campaign differences subtract blocking from
  concurrent within a job. Check the full lifetime against `--max-gap-ms`
  separately. Both waves contribute to that lifetime.
- For newcomers compare `ready_to_admission_ms` and `admission_to_first_ms`
  in `entry_timings`. Inspect `added_tiers` because each wave uses fresh
  generations. An improvement for originals can cost newcomers more time.

## Compare whole and incremental admission

Use `--admission-rounds` to measure how long early arrivals wait for
their first successful module observation. Both waves keep observing
during startup and use the same continuous image workload. In one wave
the controller waits for the whole group before adding it. In the other,
it admits four ready children at a time. Each batch gets a distinct
census. The fixed job covers both boundaries with no new children.

Use the [x64 Release validation core](../tools/validate-kmon-core.ps1)
with 8, 16, 24 or 32 sequential slots. Every block of eight runs both
orders for each combination of 12 or 24 arrivals and 4 or 32 MiB images.
The next block reverses the job order for each slot. Use 16, 32 or 48
censuses per phase at 25 to 125 ms minimum spacing (default 100 ms).
Keep the run directory and both pins private.

```powershell
$core = '.build/kmon-core/Release/kmon-core-Release.exe'
$series = Join-Path '.build' ('module-admission-' + [guid]::NewGuid().ToString('N'))
$plan = (python tools/owned_module_campaign.py create --directory $series --core-exe $core --attempts 8 --admission-rounds 32 --cadence-ms 50 --max-gap-ms 1000 | ConvertFrom-Json).plan_sha256
if ($LASTEXITCODE -ne 0 -or !$plan) { throw 'No registered plan' }
foreach ($slot in 1..8) {
    $receipt = python tools/test-user-module-workload.py --campaign $series --plan-sha256 $plan --slot $slot --core-exe $core
    if ($LASTEXITCODE -ne 0) { Write-Warning "Inspect slot $slot in the snapshot" }
}
$snapshot = Join-Path $series 'results.knruns'
$pin = (python tools/owned_module_campaign.py snapshot --directory $series --plan-sha256 $plan --out $snapshot | ConvertFrom-Json).snapshot_sha256
if ($LASTEXITCODE -ne 0 -or !$pin) { throw 'No frozen snapshot' }
$lines = python tools/evaluate-corpus.py --owned-module-campaign $snapshot --sha256 $pin --plan-sha256 $plan
if ($LASTEXITCODE -ne 0) { throw 'Replay failed' }
$result = $lines | ConvertFrom-Json
$result.counts | Format-List
$result.admission_campaign.conditions | Format-Table image_mib,burst,planned,verified
$result.admission_campaign.comparisons | Format-Table slot,withheld
if ($result.attempts[0].workloads) {
    $phases = $result.attempts[0].workloads[1].phase_measurements
    $phases.image_work.pipeline_overlap
    $phases.entries.incremental.entry_timings
    $phases.entries.whole.entry_timings
    $phases.entries.incremental.admission_batches | Format-Table ordinal,generations,preparation_censuses,first_before_full
    $phases.entries.incremental.resident_selection_by_tier
    $phases.entries.whole.resident_selection_by_tier
}
```

Check each slot's terminal receipt and `admission_campaign.comparisons`
before interpreting the numbers. A missing package, uncertain order,
workload failure or insufficient [overlap](ARCHITECTURE.md#incremental-admission-of-owned-children)
withholds the comparison. The planned denominator includes failures.

- `admission_batches` lists each batch's handoff event and first census
  reply. Its `preparation_censuses` is cumulative from the start of the
  wave. `first_before_full` counts newcomers first observed successfully
  before the entire group joined. The fixed job has zero batches.
- `marker_to_first_batch_ms` measures the start of intake.
  `marker_to_admission_ms` measures time to full membership. Check
  `ready_to_first_ms` and its two components in `entry_timings`. In
  `newcomer_rank_deltas` each percentile compares two fresh groups.
- The original children keep the same identities within a job. Compare
  the complete pressure window, the gap spanning full admission and
  `drain_crossing_ms` across removal. Compare resident skips over equal
  census counts after full admission. Differences subtract whole from
  incremental. Assess the full lifetime limit separately.

See the [measurements and limits](VALIDATION.md#incremental-module-admission-on-2026-12-16).

## Compare serial and batched exit requests

Use `--removal-rounds` to measure the gap between successful observations
of an original process when other processes leave the job. Both waves
[admit four at a time](#compare-whole-and-incremental-admission) while
image comparisons continue. Each original stays in the job for both
waves. The fixed job goes through the same phases without arrivals.

Use the [x64 Release validation core](../tools/validate-kmon-core.ps1).
Register 8, 16, 24 or 32 sequential slots. Each block of eight crosses
12 or 24 incoming children with 4 or 32 MiB images and both removal
orders. The second block reverses job order. Choose 16, 32 or 48
censuses per phase at minimum spacing of 25 to 125 ms (default 100).
Run each slot once. Keep the directory, pins and receipts private.

```powershell
$core = '.build/kmon-core/Release/kmon-core-Release.exe'
$series = Join-Path '.build' ('module-removal-' + [guid]::NewGuid().ToString('N'))
$plan = (python tools/owned_module_campaign.py create --directory $series --core-exe $core --attempts 16 --removal-rounds 16 --cadence-ms 25 --max-gap-ms 1000 | ConvertFrom-Json).plan_sha256
if ($LASTEXITCODE -ne 0 -or !$plan) { throw 'No registered plan' }
foreach ($slot in 1..16) {
    $receipt = python tools/test-user-module-workload.py --campaign $series --plan-sha256 $plan --slot $slot --core-exe $core
    if ($LASTEXITCODE -ne 0) { Write-Warning "Inspect slot $slot in the snapshot" }
}
$snapshot = Join-Path $series 'results.knruns'
$pin = (python tools/owned_module_campaign.py snapshot --directory $series --plan-sha256 $plan --out $snapshot | ConvertFrom-Json).snapshot_sha256
if ($LASTEXITCODE -ne 0 -or !$pin) { throw 'No frozen snapshot' }
$lines = python tools/evaluate-corpus.py --owned-module-campaign $snapshot --sha256 $pin --plan-sha256 $plan
if ($LASTEXITCODE -ne 0) { throw 'Replay failed' }
$result = $lines | ConvertFrom-Json
$result.counts | Format-List
$result.removal_campaign.conditions | Format-Table image_mib,burst,planned,verified
$result.removal_campaign.comparisons | Format-Table slot,withheld
foreach ($pair in $result.removal_campaign.comparisons) {
    if ($pair.withheld) { continue }
    $pair.by_workload.changing | Select-Object removal_ms,drain_crossing_ms,added_tiers_equal
}
```

For each eligible slot inspect `phase_measurements.entries` in both jobs.
In `serial_exit` the controller waits for each exit before sending the
next request. In `batch_exit` it sends every request before waiting.
The reported differences subtract serial from batched. A negative
`removal_ms` means the original roster returned sooner. A negative
`drain_crossing_ms` for a particular original means its gap shrank.

Check `removal.exit_witnesses` and `removal.membership_rechecks` for
the [exit and recovery evidence](ARCHITECTURE.md#removing-owned-process-groups).
Review missing comparisons and the registered lifetime limit separately.
When a worker reports `workload_controller_line`, look up that line in
the controller matching the plan's `controller.py` hash. The location
alone cannot establish the cause. See the [measured trade-offs](VALIDATION.md#module-coverage-across-exit-requests-on-2026-12-16).

## Measure paired collector costs

Add `--paired-costs` when creating a campaign to require the measurement for
each registered slot. The supervisor passes the registered setting to its
worker. The fixed workload keeps the same 12 target processes alive and uses
the same collector and pipes for both arms. Each census and each module visit
has one matching idle request. The ticket sets the first arm. The order then
alternates separately for censuses and visits. The changing workload continues
to measure process lifetimes.

```powershell
$core = '.build/kmon-core/Release/kmon-core-Release.exe'
$series = '.build/module-cost-series'
$plan = (python tools/owned_module_campaign.py create --directory $series --core-exe $core --attempts 2 --paired-costs | ConvertFrom-Json).plan_sha256
python tools/test-user-module-workload.py --campaign $series --slot 1 --plan-sha256 $plan --core-exe $core
$snapshot = Join-Path $series 'first.knruns'
$pin = (python tools/owned_module_campaign.py snapshot --directory $series --plan-sha256 $plan --out $snapshot | ConvertFrom-Json).snapshot_sha256
python tools/evaluate-corpus.py --owned-module-campaign $snapshot --sha256 $pin --plan-sha256 $plan
```

For a standalone run, add `--paired-costs` to the `--benchmark-out` command.
Both acquisition paths produce a v2 package. Its fixed-scope report contains
`paired_costs.operations.inventory` and `paired_costs.operations.dispatch`.
The source and idle line numbers in `receipts` point into the original
`fixed.jsonl`. The corresponding `truth_event` contains the supervisor's
before and after samples. Replay reads v1 packages with their original
unpaired semantics.

| Metric | Interval and unit |
| --- | --- |
| `native_service_ns` | Time inside the collector from command dispatch through payload construction, converted from performance-counter ticks |
| `roundtrip_ns` | Supervisor interval around one request and its decoded response, including pipe traffic and scheduling |
| `user_100ns`, `kernel_100ns` | Change in cumulative CPU time for the collector process, in 100 ns units |
| I/O operation and byte counts | Change in the collector's read, write and other counters, including its pipe I/O |
| `working_set_change_bytes` | Signed difference between the two sampled working-set sizes, in bytes |

The supervisor samples the same open process handle throughout. Replay checks
the collector PID and creation time, the two reported counter frequencies and
the native interval against its supervisor bracket. Each interval is rounded
down to whole nanoseconds before addition. A metric reports the number of
complete pairs, both totals and their signed difference. A failed counter
query retains its Windows error. If either arm lacks that metric, the pair is
excluded from both totals. Zero usable pairs produce null totals.
[Windows performance-counter ordering](https://learn.microsoft.com/en-us/windows/win32/sysinfo/acquiring-high-resolution-time-stamps),
[process CPU time](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-getprocesstimes),
[process I/O](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-getprocessiocounters),
[working-set counters](https://learn.microsoft.com/en-us/windows/win32/api/psapi/ns-psapi-process_memory_counters).

The campaign field `paired_costs_per_planned_run` counts verified measured
packages over all registered slots. Each package reports one controlled
development workload. The measurements cover work during the requests.
Host-wide overhead, game-frame latency, peak memory during a request and
independently sampled performance estimates remain open.

Keep the paired plan, manifest and truth journal private, including extracted
copies. The publication check recognizes their v2 schemas in complete JSON
and in interrupted output that retains the opening schema field. It also
recognizes the compact v2 plan in SQLite recovery pages.
[Publication check results](VALIDATION.md#paired-module-collection-costs-2026-11-21)

## Compare two readers on a saved ETL

On Windows with Python 3.11 or later, point `$trace` at an existing local ETL
and choose a new package path in a private directory. Record the expected
hashes of the trace and the KnLiveDbg executable before running the comparison.
The optional `--tracerpt-sha256` pins the installed Windows reader to an
independently retained hash as well.

```powershell
$trace = '.build/control.etl'
$exe = 'x64/Release/KnLiveDbg.exe'
$package = '.build/etl-reader-pair.knbench'
$tracePin = (Get-FileHash -LiteralPath $trace -Algorithm SHA256).Hash.ToLowerInvariant()
$exePin = (Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash.ToLowerInvariant()
$receipt = python tools/capture-etl-comparison.py --etl $trace --sha256 $tracePin --exe $exe --exe-sha256 $exePin --output $package | ConvertFrom-Json
if ($LASTEXITCODE -ne 0 -or !$receipt.package_sha256) { throw 'ETL comparison package unavailable' }
python tools/evaluate-corpus.py --saved-etl-comparison $package --sha256 $receipt.package_sha256
```

To include disk I/O, add `--include-disk-io` at acquisition and choose a new
output path. The v2 manifest registers three families before either reader
starts. Replay reads the scope from the pinned package. The default command
continues to register the original two-family v1 comparison.

```powershell
$diskPackage = '.build/etl-reader-disk-pair.knbench'
$diskReceipt = python tools/capture-etl-comparison.py --etl $trace --sha256 $tracePin --exe $exe --exe-sha256 $exePin --include-disk-io --output $diskPackage | ConvertFrom-Json
if ($LASTEXITCODE -ne 0 -or !$diskReceipt.package_sha256) { throw 'ETL comparison package unavailable' }
$result = python tools/evaluate-corpus.py --saved-etl-comparison $diskPackage --sha256 $diskReceipt.package_sha256 | ConvertFrom-Json
$result.families.disk_io
```

Acquisition copies the admitted bytes into a fresh working directory. Both
programs read the same file under the name `source.etl`. KnLiveDbg runs its
saved ETL capability probe, then the system copy of `tracerpt.exe` writes a
summary. Read handles protect the input and executable images during both
attempts. The runner compares each started process's Windows image path to
the native path of its pinned executable handle. A missing or different image
path leaves the reader unqualified. The archive retains the source, both binary hashes before and after
execution, the arguments and configuration hash, the reader OS build, and
each program's elapsed time, exit or launch error, stdout and stderr. The
external summary is a separate original output. `--timeout-ms` sets the wait
per reader to 1–600,000 ms and defaults to 240,000. A native launch failure or
timeout still leaves an attempt for the Windows reader.

The private archive accepts a trace up to 512 MiB. It retains up to 1 MiB
each of native stdout and the Windows summary, and 64 KiB per diagnostic
stream, along with the full byte count and full and retained SHA-256 values.
Replay recomputes the package hash, source hash and all retained output hashes.
When a stream exceeds its limit, the complete-stream hash remains an
acquisition record and the affected reader receives no comparison credit.
Keep the package and its pin separately. Replay needs the Python tools and
the package and runs on any supported Python host after the original source
and readers have been removed.

The original two families cover classic PerfInfo SampleProf opcode 46
version 2 and Thread CSwitch opcode 36 versions 2–4. The v2 comparison adds
one DiskIo family covering reads, writes, flushes and their initiations,
opcodes 10 through 15 in versions 2 and 3. It matches the DiskIo provider
GUID and recognizes both Windows names and numeric opcodes. The native count
covers qualified payloads. The external count covers matching descriptors.
These registered comparisons keep their original v2–v4 switch scope during
replay. The live mutex comparison also checks the 28-byte CSwitch v5 form.
Timing and individual requests require per-record evidence. [Disk I/O reader](TRACE_IMPORT.md#read-saved-disk-io-response-times)

Replay reads
English summary columns, retains multiword opcodes, and checks the sum of the
opcode rows against the traversal total. When an event ID table is present,
its provider/version totals must agree with the opcode table. The report
records which tables were present.

| Family verdict | Effect on the comparison |
|---|---|
| `agreed_observed`, `agreed_empty` | Equal positive counts or equal zeros on matching, complete traversals. Both contribute to agreement. |
| `count_disagreement` | Both counts are comparable. The family stays in the comparable denominator. |
| `coverage_limited` | A loss counter, incomplete buffer traversal, unsupported layout or unrecognized opcode name limits the family. The original counts remain visible. |
| `traversal_disagreement` | The programs report different overall record or buffer totals. |
| `native_family_unavailable` | A usable native report supplied the original two families and omitted disk I/O in a v2 comparison. The Windows count stays visible and disk I/O stays in the planned denominator. |
| `reader_unavailable` | At least one attempt lacks a usable original result. Process status and any surviving reader's counts remain available. |

`agreement_per_planned_family` has denominator two for v1 and three for v2.
`agreement_per_comparable_family` has a null value when no family is
comparable. Exit 0 from acquisition records a published pair. Exit 0 from
replay records an intact, evaluated pair, including pairs with failed readers.
An input pin mismatch or malformed package yields exit 2. A supervisor that
stops before publication has no completed pair. To include those attempts in
the denominator, [register a cohort](#register-a-cohort-of-saved-etls) before acquisition.

The two readers share the Windows ETW infrastructure. Their agreement measures
descriptor counts in this saved file. Producer identity, event semantics and
detection ground truth require separate evidence. The archive, extracted
streams, receipt and evaluation report contain private evidence.
[Two-family validation](VALIDATION.md#saved-etl-reader-comparison-on-2026-11-22) · [Three-family disk I/O validation](VALIDATION.md#disk-io-in-paired-etl-evaluations-on-2026-11-22)

## Compare two KnLiveDbg builds on the same ETL

Use two different Windows executables and retain their SHA-256 values in
baseline and candidate order. Both builds run the saved ETL capability probe
on the same read-locked copy. The first pair launches the baseline first.
Subsequent pairs alternate the order. Windows `tracerpt` then reads the same
copy once. The default is two pairs and the supported range is 1–8.

```powershell
$base = '.build/baseline/KnLiveDbg.exe'
$candidate = 'x64/Release/KnLiveDbg.exe'
$trace = '.build/control.etl'
$out = '.build/etl-builds.knbench'
$basePin = (Get-FileHash -LiteralPath $base).Hash.ToLowerInvariant()
$candidatePin = (Get-FileHash -LiteralPath $candidate).Hash.ToLowerInvariant()
$tracePin = (Get-FileHash -LiteralPath $trace).Hash.ToLowerInvariant()
$inputs = @('--etl', $trace, '--sha256', $tracePin, '--exe', $candidate, '--exe-sha256', $candidatePin)
$r = python -B tools/capture-etl-comparison.py @inputs --baseline-exe $base $basePin --build-pairs 2 --output $out | ConvertFrom-Json
if ($LASTEXITCODE -ne 0) { throw 'Build comparison package was not published' }
$report = python -B tools/evaluate-corpus.py --saved-etl-comparison $out --sha256 $r.package_sha256 --build-sha256 $basePin $candidatePin | ConvertFrom-Json
if ($LASTEXITCODE -ne 0) { throw 'Build comparison replay failed' }
$report | Select-Object planned_pairs, compared_pairs, changes
```

Add `--include-disk-io` during acquisition to require the third family.
Both native probes must agree with Windows on the traversal and every
registered family before a pair supplies a timing difference. The private
report retains individual verdicts, elapsed times and launch or timeout
errors for every attempt. Replay verifies the package, the shared ETL,
the reader configuration, the recorded order and the two supplied role pins.

`changes` reports candidate minus baseline in nanoseconds, with a signed
median, direction counts and the number of usable pairs for each metric.
Elapsed time covers process launch, image verification and waiting for
completion. CPU time comes from the Windows user and kernel time counters
on the launched process handle after exit. A failed CPU query retains its
error and leaves both CPU differences empty for that pair. Repeated reads
share the host and its file cache. The measured workload includes startup,
hashing, probing the file and writing the full capability report.
[Windows process times](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-getprocesstimes)

The standalone recorder publishes after the last attempt. If the supervisor
exits earlier, the run has no completed package. The reported denominator
covers the planned pairs in each published package.
[Two-build measurements on Windows](VALIDATION.md#two-product-builds-reading-the-same-etl-on-2026-12-03)

## Register a two-build ETL comparison

Register the ETL hashes, both product hashes, the Windows reader hash and
the number of pairs per file before starting the first reader. The plan
records the alternating launch order, event families and deadline. Each of
the 1–32 slots contributes 1–8 pairs, including slots that never acquire a
file. Use a separate slot for each intended repeat.

This example registers two attempts on the same ETL and runs the first.
Keep the hashes returned by registration and snapshot creation.

```powershell
$base = '.build/baseline/KnLiveDbg.exe'
$candidate = 'x64/Release/KnLiveDbg.exe'
$trace = '.build/control.etl'
$basePin = (Get-FileHash -LiteralPath $base).Hash.ToLowerInvariant()
$candidatePin = (Get-FileHash -LiteralPath $candidate).Hash.ToLowerInvariant()
$tracePin = (Get-FileHash -LiteralPath $trace).Hash.ToLowerInvariant()
$windowsPin = (Get-FileHash -LiteralPath (Join-Path $env:SystemRoot 'System32/tracerpt.exe')).Hash.ToLowerInvariant()
$series = Join-Path '.build' ('build-series-' + [guid]::NewGuid().ToString('N'))
$identities = @('--baseline-sha256', $basePin, '--exe-sha256', $candidatePin, '--tracerpt-sha256', $windowsPin)
$plan = python -B tools/saved_etl_campaign.py create --directory $series --source-sha256 $tracePin --source-sha256 $tracePin @identities --build-pairs 2 | ConvertFrom-Json
if ($LASTEXITCODE -ne 0) { throw 'Build plan registration failed' }
python -B tools/saved_etl_campaign.py run --directory $series --plan-sha256 $plan.plan_sha256 --slot 1 --etl $trace --exe $candidate --baseline-exe $base | Out-Null
if ($LASTEXITCODE -gt 1) { throw 'Slot command failed' }
$snap = Join-Path $series 'series.knruns'
$frozen = python -B tools/saved_etl_campaign.py snapshot --directory $series --plan-sha256 $plan.plan_sha256 --out $snap | ConvertFrom-Json
if ($LASTEXITCODE -ne 0) { throw 'Snapshot failed' }
$report = python -B tools/evaluate-corpus.py --etl-reader-campaign $snap --sha256 $frozen.snapshot_sha256 --plan-sha256 $plan.plan_sha256 --build-sha256 $basePin $candidatePin | ConvertFrom-Json
if ($LASTEXITCODE -ne 0) { throw 'Registered build replay failed' }
$report | Select-Object planned_slots, planned_pairs, compared_pairs_per_planned, pair_status_counts
```

A slot is reserved before the recorder opens the files. An admission with
no terminal receipt stays `unresolved`, including when the recorder left a
complete package on disk. A slot with neither receipt stays `unadmitted`.
Both contribute their full pair count. The snapshot preserves acknowledged
input failures. The recorder rejects an attempt to issue the same slot twice.

For portable replay, copy the snapshot and the acknowledged ticket-named
`.knbench` files into one directory. Replay verifies the archive against
its receipt, the exact plan and admission, source, role hashes, scope,
schedule and time interval. An acknowledged file that goes missing receives
no timing credit. Restoring the exact bytes restores its original result.
A standalone replay of a registered archive checks the file's internal
evidence. The campaign replay also checks the separately pinned plan.

`compared_pairs_per_planned` counts pairs where both builds agree with the
Windows reader on every registered result. `measured_per_planned` gives the
available elapsed and CPU observations against the same denominator. The
signed differences and medians stay with the individual file and slot in
`attempts[].comparison`. To examine development and heldout files, use
`--study-corpus` with the build pins. Each partition reports its own counts.
A selected independence group is fully compared when every pair in every
planned repeat qualifies.
[Partition registration](#evaluate-development-and-heldout-etls-separately) · [Windows interruption tests](VALIDATION.md#interrupted-registered-build-comparisons-on-2026-12-03)

## Register a cohort of saved ETLs

Register the source hashes in the order the files will be attempted. A plan
accepts 1–32 slots, pins both readers and fixes the per-reader timeout and
event families before the first attempt. The default families are CPU profile
and context switch. Add `--include-disk-io` to register all three. A repeated
hash counts as another planned attempt and contributes once to
`distinct_source_hashes`.

The example uses two local ETLs and the x64 Release reader. Substitute the
files to be compared. Keep the plan hash from registration for later replay.

```powershell
$traces = @('.build/p11-etl/control.etl', '.build/p11-etl/x64.etl')
$exe = 'x64/Release/KnLiveDbg.exe'
$systemReader = Join-Path $env:SystemRoot 'System32/tracerpt.exe'
$sourcePins = @($traces | ForEach-Object { (Get-FileHash -LiteralPath $_).Hash.ToLowerInvariant() })
$exePin = (Get-FileHash -LiteralPath $exe).Hash.ToLowerInvariant()
$systemPin = (Get-FileHash -LiteralPath $systemReader).Hash.ToLowerInvariant()
$series = Join-Path '.build' ('etl-cohort-' + [guid]::NewGuid().ToString('N'))
$plan = python tools/saved_etl_campaign.py create --directory $series --source-sha256 $sourcePins[0] --source-sha256 $sourcePins[1] --exe-sha256 $exePin --tracerpt-sha256 $systemPin --include-disk-io | ConvertFrom-Json
if ($LASTEXITCODE -ne 0 -or !$plan.plan_sha256) { throw 'Registration failed' }
for ($i = 0; $i -lt $traces.Count; $i++) {
    python tools/saved_etl_campaign.py run --directory $series --plan-sha256 $plan.plan_sha256 --slot ($i + 1) --etl $traces[$i] --exe $exe | Out-Null
    if ($LASTEXITCODE -gt 1) { throw 'Slot command failed' }
}
$snap = Join-Path $series 'observed.knruns'
$frozen = python tools/saved_etl_campaign.py snapshot --directory $series --plan-sha256 $plan.plan_sha256 --out $snap | ConvertFrom-Json
if ($LASTEXITCODE -ne 0 -or !$frozen.snapshot_sha256) { throw 'Snapshot failed' }
$report = python tools/evaluate-corpus.py --etl-reader-campaign $snap --sha256 $frozen.snapshot_sha256 --plan-sha256 $plan.plan_sha256 | ConvertFrom-Json
if ($LASTEXITCODE -ne 0) { throw 'Replay failed' }
$report | Select-Object planned_slots, acquisition_counts, agreement_per_planned_family, agreement_per_comparable_family
```

Each slot has one admission. A run reserves it before opening the ETL or
either reader. Exit 0 records a published comparison, including one with a
failed reader. Exit 1 records an acquisition failure such as a missing file
or a mismatched hash. Exit 2 signals a command or publication error. A later
snapshot counts whichever receipts survived. An issued slot cannot be
retried in place.

| Receipts in the snapshot | How replay accounts for the slot |
| --- | --- |
| No admission or outcome | `unadmitted`. No admission was retained. |
| Admission only | `unresolved`. A package without an acknowledged hash receives no credit. |
| Acquisition failure | The outcome retains the input role and both hashes on a mismatch, the original OS code on a file error or a bounded validation diagnostic. |
| Inconsistent, unreadable or damaged receipt | `unusable_receipts`. The snapshot keeps the read error or up to 2 KiB of each receipt, its size and the prefix hash. A separately valid admission survives. |
| Acknowledged package | Replay verifies its hash, source, plan and slot identities, both reader pins, scope and attempt intervals. A missing or invalid package stays in the planned denominator. |

Snapshotting checks two consecutive scans of the create-once receipts for
agreement. A later snapshot uses a new filename. To replay elsewhere, copy
the frozen snapshot and the ticket-named `.knbench` files together and
retain both expected hashes. Replay opens these files without launching a
reader. Keep plans, receipts, snapshots, packages and detailed reports private.

Agreement per planned family includes every registered file and family.
Agreement per comparable family covers only verified pairs with matching
scope and sufficient coverage. Both ratios include their counts and use
`null` for a zero denominator. The report also counts verified packages per
acknowledged publication and observed readers per planned reader. These
records describe the local controller's observations. Independent provenance
and detection accuracy require other evidence.
[Registered cohort validation](VALIDATION.md#registered-etl-reader-cohort-on-2026-11-22)

## Evaluate development and heldout ETLs separately

Register a private [benchmark corpus](#imported-input-schemas) before either
reader evaluates the heldout files. The campaign checks the complete corpus
for a sample family, independence group or identical artifact assigned to
both partitions. This includes cases outside the requested slots. Two
whole-file cases that share the same bytes must also declare the same sample
family and independence group. Use the same pinned corpus for campaigns
whose split should be comparable.

For each ETL case use layer `independent_comparison`, task
`saved_etl_descriptor_counts` and unit `case`. Set `artifact_sha256` to the
complete file hash and `holes_sha256` to the SHA-256 of the two ASCII bytes
`[]`, with no newline. The reader compares the whole file. The registered
event families determine how many comparisons each file contributes.
The corpus may also contain cases for other tasks. Supply `--case-id` once
per planned slot, in order, to select eligible cases. Repeating an ID
registers another attempt in its original group. Omitting the option selects
the entire corpus in declaration order. A campaign accepts up to 32 slots.

The following example expects a private corpus containing case IDs `control`
and `external` with the corresponding local files below. It registers a
second heldout attempt and leaves it unissued.

```powershell
$inputsDir = '.build/etl-study-example'
$roster = Join-Path $inputsDir 'corpus.json'
$files = @((Join-Path $inputsDir 'development.etl'), (Join-Path $inputsDir 'heldout.etl'))
$exe = 'x64/Release/KnLiveDbg.exe'
$exePin = (Get-FileHash -LiteralPath $exe).Hash.ToLowerInvariant()
$systemPin = (Get-FileHash -LiteralPath (Join-Path $env:SystemRoot 'System32/tracerpt.exe')).Hash.ToLowerInvariant()
$studyPin = (Get-FileHash -LiteralPath $roster).Hash.ToLowerInvariant()
$series = Join-Path '.build' ('study-' + [guid]::NewGuid().ToString('N'))
$plan = python tools/saved_etl_campaign.py create --directory $series --study-corpus $roster --study-sha256 $studyPin --case-id control --case-id external --case-id external --exe-sha256 $exePin --tracerpt-sha256 $systemPin --include-disk-io | ConvertFrom-Json
if ($LASTEXITCODE -ne 0 -or !$plan.plan_sha256) { throw 'Study registration failed' }
for ($i = 0; $i -lt $files.Count; $i++) {
    python tools/saved_etl_campaign.py run --directory $series --plan-sha256 $plan.plan_sha256 --slot ($i + 1) --etl $files[$i] --exe $exe | Out-Null
    if ($LASTEXITCODE -gt 1) { throw 'Study slot command failed' }
}
$snap = Join-Path $series 'frozen.knruns'
$frozen = python tools/saved_etl_campaign.py snapshot --directory $series --plan-sha256 $plan.plan_sha256 --out $snap | ConvertFrom-Json
if ($LASTEXITCODE -ne 0 -or !$frozen.snapshot_sha256) { throw 'Study snapshot failed' }
$r = python tools/evaluate-corpus.py --etl-reader-campaign $snap --plan-sha256 $plan.plan_sha256 --sha256 $frozen.snapshot_sha256 --study-sha256 $studyPin | ConvertFrom-Json
if ($LASTEXITCODE -ne 0) { throw 'Study replay failed' }
$r.partitions.heldout | Select-Object planned_slots, selected_cases_per_eligible, agreement_per_planned_family, agreement_per_planned_group
```

The plan retains the exact corpus bytes and selected IDs. Offline replay
verifies the corpus hash, checks every case again and matches the slot
sources to the selected cases. An independently retained `--study-sha256`
can also be supplied at replay. Store the snapshot alongside its ticket-named
packages as in the [cohort procedure](#register-a-cohort-of-saved-etls).

Read each partition separately. Each reports distinct selected cases over
eligible corpus cases, the IDs of omitted eligible cases, the original slot
numbers and results by sample family and independence group. A group agrees
only when every planned file and event family in it agrees. A group is fully
comparable when all those comparisons are comparable. Each declared group
counts once even when a case runs repeatedly. Failed or unissued
slots stay in the planned group denominator. A pin mismatch against known
bytes from the other partition is recorded in `cross_partition_input_mismatches`.

Partition checks use the declared identities and actual file hashes. The
history outside the pinned corpus, relationships between differently named
workloads and detection ground truth require separate evidence.
[Partitioned evaluation on public traces](VALIDATION.md#partitioned-etl-reader-study-on-2026-11-22)

## Run the synthetic example

Python 3.11 and the standard library are sufficient. From the repository root:

```powershell
# Choose a new directory; existing example directories are not overwritten.
python tools/test-corpus-evaluator.py --example-directory .build/corpus-example
python tools/evaluate-corpus.py --corpus .build/corpus-example/corpus.json --results .build/corpus-example/results.json
```

The example has 14 synthetic cases, seven positive ground truths and two true
positives. End-to-end recall is **2/7**; observable-scope recall is **2/4**.
Unavailable, errored and missing positive cases remain in the first denominator.
Two cases share a declared independence group, so they are not presented as
independent samples. The fixture's hashes identify synthetic declarations, not
real collected binaries or detection evidence. All three schemas below are
private investigation data and the public-content scanner rejects their JSON
artifacts from source commits.

## Imported input schemas

Each input is strict UTF-8 JSON without a BOM, at most 8 MiB and 128 levels deep. Duplicate members,
non-finite constants, unknown/missing fields and unsupported schema versions
fail with exit code 2 and no report on stdout. Each identifier below is 1..128
ASCII letters/digits or `_.:-`, beginning with a letter/digit. Hashes are exactly
64 lowercase hexadecimal characters. Null is allowed only where specified.
Both inputs are read once; the report records their exact SHA-256 hashes.

The corpus root requires `schema`, `corpus_id`, `cohort_id`, `environment`
and `cases` (1..4096 entries). Use `kn.benchmark_corpus.v1` for the original
case fields. Version 2 also accepts a separately registered publisher file
and capture layout for [file range comparisons](#compare-observed-file-ranges).
Version 3 registers a Windows event selector on every case and checks the
contents of both partitions during [retained replay](#check-windows-events-across-partitions).
Version 4 also checks the [registered event type against the EVTX and reader output](#adjudicate-a-recorded-windows-event-type).

| Environment field | Meaning |
| --- | --- |
| `target_id`, `snapshot_id` | Declared target and acquisition identity; use explicit synthetic IDs for fixtures |
| `os_build` | Identifier or null for unknown |
| `architecture` | `amd64`, `arm64`, `x86` or `unknown` |
| `hvci`, `vbs`, `verifier` | Boolean or null; never inferred from a passing parser test |

| Case field | Meaning |
| --- | --- |
| `id` | Unique case identifier |
| `family` | Declared family; not interchangeable with independent sample count |
| `independence_group` | Shared ID for correlated variants/repeats |
| `partition` | `development` or `heldout` |
| `layer` | One of the four evidence layers above |
| `task` | Exact comparison task, such as `image-range-mismatch` |
| `unit` | `case`, `entity`, `page`, `event` or `claim`; assertion counts are not a unit |
| `artifact_sha256`, `holes_sha256` | Declared source artifact and hole-map identities; empty-hole maps also need an identity |
| `truth` | `positive`, `negative` or `unknown` for this task, not a generic maliciousness label |
| `truth_ref_sha256` | Ground-truth reference hash. Version 4 always requires the registered rule hash. Earlier versions accept null for unknown truth. |

A family, independence group or identical source artifact may not cross the
development/heldout boundary. This rejects obvious leakage, including renamed
families sharing bytes; it cannot discover undeclared semantic relationships.
Different holes in the same artifact do not make separate heldout material.

The results root requires `schema="kn.benchmark_results.v1"`, `corpus_sha256`
(hash of the exact corpus file bytes), `run_id`, `tool`, and `assessments`.
`tool` requires `name`, `version`, `binary_sha256` and `config_sha256`. These are
declared identities; the evaluator does not inspect those files.

| Assessment field | Meaning |
| --- | --- |
| `case_id` | A known corpus case, at most once per run |
| `artifact_sha256`, `holes_sha256` | Must exactly match that case's declared scope |
| `outcome` | `positive`, `negative`, `abstain`, `unavailable` or `error` |
| `evidence_sha256` | Assessment evidence hash; may be null only for unavailable/error outcomes |
| `elapsed_us` | Reported unsigned 64-bit integer microseconds or null; booleans, fractions and numeric strings are rejected |

There may be zero assessments. Omitted cases become `missing`; extra case IDs
and duplicate assessments fail. Keep repeated runs in separate result files;
the evaluator does not choose the best repeat or merge them into independent
samples. Findings from another scope or another tool policy require a separately
adjudicated assessment, not automatic conversion into false positives.

## Retain and recover imported originals

Keep the SHA-256 of the corpus plan before scoring. Give the evaluator the
two original JSON files, that pin, a new package filename and one `--original`
argument per available file. It hashes each supplied file and accepts bytes
referenced by a case, an assessment or the tool configuration. A shared file
occupies one entry. Omit an unavailable file to keep its absence in the report.
For a long list, pass `--file-list <file>` with a UTF-8 JSON object containing
`schema` set to `kn.benchmark_original_files.v1` and an `original_files`
array of local paths. Relative entries resolve from the list's directory.
The operator selects this input explicitly. Keep it private with the originals.
The publication receipt gives the SHA-256 of the completed package. Store the
two pins separately from the package.

This example starts with the 14-case synthetic corpus from the test suite and
retains the first case's source bytes. Run it in PowerShell from the checkout.

```powershell
$dir = Join-Path (Join-Path $PWD.Path '.build') ('retained-corpus-' + [guid]::NewGuid().ToString('N'))
python -B tools/test-corpus-evaluator.py --example-directory $dir
if ($LASTEXITCODE -ne 0) { throw 'Example corpus creation failed' }
$corpus = Join-Path $dir 'corpus.json'
$results = Join-Path $dir 'results.json'
$archive = Join-Path $dir 'example.knbench'
$source = Join-Path $dir 'case-source.bin'
[IO.File]::WriteAllBytes($source, [Text.Encoding]::ASCII.GetBytes('case-0'))
$plan = (Get-FileHash -Algorithm SHA256 -LiteralPath $corpus).Hash.ToLowerInvariant()
$saved = python -B tools/evaluate-corpus.py --corpus $corpus --results $results --plan-sha256 $plan --write-archive $archive --original $source | ConvertFrom-Json
if ($LASTEXITCODE -ne 0) { throw 'Corpus publication failed' }
$pin = $saved.package_sha256
$report = python -B tools/evaluate-corpus.py --archive-corpus $archive --sha256 $pin --plan-sha256 $plan | ConvertFrom-Json
if ($LASTEXITCODE -ne 0) { throw 'Corpus replay failed' }
$report.coverage.case_originals.artifact_sha256
$key = (Get-Content -LiteralPath $corpus -Raw | ConvertFrom-Json).cases[0].artifact_sha256
$copy = Join-Path $dir 'recovered.bin'
python -B tools/evaluate-corpus.py --archive-corpus $archive --sha256 $pin --plan-sha256 $plan --get-original $key --destination $copy
if ($LASTEXITCODE -ne 0 -or (Get-FileHash -Algorithm SHA256 -LiteralPath $copy).Hash -ne $key) { throw 'Original recovery failed' }
```

In this example one of 14 artifact references has verified bytes. The tool
binary, configuration and assessment evidence are absent, so zero assessments
qualify and all seven registered positives remain in the recall denominator.
For a fully retained case, supply its artifact and hole map, its declared truth
reference, the assessment's evidence, and the tool binary and configuration.
An unknown truth can have a null reference. An assessment without an evidence
reference remains visible with its declared outcome and cannot earn a score.

Replay streams every stored original, checks its SHA-256 and verifies both
package and plan pins. The results must bind the exact corpus bytes. The
`kn.benchmark_retained_report.v1` report shows the original outcome and the
status of each role for each case. `coverage.missing_sha256` identifies the
missing distinct files. The scoped and per-family metrics use assessments with
all required originals. Every registered case contributes to the planned count.
Observable-scope rates use the observed subset. The report retains the
submitted labels and timings. Attribution of authorship, independent truth
adjudication and another execution of the tool require separate evidence.

Recovery verifies the entire package before writing the requested bytes to a
new file. A missing digest, inconsistent member, trailing bytes or wrong pin
returns exit 2. Existing destinations keep their contents. Keep packages,
reports, recovery receipts and recovered files in private storage.
If the writer process terminates before publication, a private
`.knbench-*.tmp` file can remain beside the requested destination.

The binary format starts with the eight bytes `KNCORP1\0` and three unsigned
little-endian 32-bit integers giving corpus length, results length and original
count. The two unchanged UTF-8 documents follow. Each original contains a
32-byte SHA-256, an unsigned little-endian 64-bit byte count and the bytes
themselves. Empty originals are valid. A v1 plan and its results can name up to
16,386 distinct originals. With a separate publisher file for each case, v2
can name up to 20,482. The package limit is 8 GiB. Each JSON input retains its 8 MiB limit. The
writer's 8 GiB read budget includes duplicate input files. Archive entries
contain no filesystem paths. [Windows acquisition checks](VALIDATION.md#retained-corpus-originals-on-2026-11-24)

## Check Windows events across partitions

Use `kn.benchmark_corpus.v3` when each case targets one Windows event in an
EVTX. Set `unit` to `event`, `artifact_sha256` to the whole source file's
SHA-256, and `windows_event_record_id` to the original System/EventRecordID
as a positive decimal UInt64 string without leading zeros. An export can
renumber its storage records. The selector follows the number in the event.
Register the plan hash before evaluation. The existing family, group and
whole-file partition restrictions also apply.

Install the pinned reader in the Python environment used for replay. For the
commands below, `$corpus` and `$results` are the private plan and results,
`$plan` is the registered plan hash, `$archive` is a new package path and
`$fileList` lists the available originals, including the EVTX files.

```powershell
python -m pip install --only-binary=:all: -r tools/requirements-event-corpus.txt
if ($LASTEXITCODE) { throw 'Reader installation failed' }
$saved = python -B tools/evaluate-corpus.py --corpus $corpus --results $results --plan-sha256 $plan --file-list $fileList --write-archive $archive | ConvertFrom-Json
if ($LASTEXITCODE) { throw 'Could not retain the event corpus' }
$report = python -B tools/evaluate-corpus.py --archive-corpus $archive --sha256 $saved.package_sha256 --plan-sha256 $plan | ConvertFrom-Json
$replayExit = $LASTEXITCODE
if ($replayExit -gt 1) { throw 'Invalid or unreadable package' }
$report.event_partition_check | Select-Object verified, issues, registered_cases, resolved_cases, source_population
```

Replay rehashes each selected EVTX and checks its header, chunk checksums
and allocated record boundaries against libevtx's count. It reads the
original computer, channel, record number and UTC time at 100 ns precision.
The origin hash covers those four fields with case-folded computer and
channel names. A second hash covers the reader's full UTF-8 XML for each
unique selection. The report retains the hashes and source selectors. The
package retains the original bytes. [EVTX format](https://github.com/libyal/libevtx/blob/main/documentation/Windows%20XML%20Event%20Log%20%28EVTX%29.asciidoc) · [libevtx file-object reader](https://github.com/libyal/libevtx/wiki/Python-development)

The comparison covers **all allocated events** in the registered archives,
including events outside the case selections. `source_population` counts
distinct recorded origins in each partition and every shared origin. It
lists up to 32 examples with a source file and selector from each side.
Repeated selections within one partition may share an independence group.
Assigning one selected origin to multiple groups or obtaining different
decoded XML for that origin also withholds scores.

Exit 0 means both partitions were present, every selection resolved and the
recorded origins passed these checks. Exit 1 returns the coverage report
and an empty `scopes` array. It includes overlaps, missing or ambiguous
selections, dirty or unreadable archives, unidentified origins and an
unavailable reader. Counts then cover the completed reads. Exit 2 reports
invalid inputs or a pin or storage failure. A verified split still uses the
submitted labels and assessments. Host aliases, edited origin fields and
related workloads on distinct machines require separate provenance.

## Adjudicate a recorded Windows event type

Use `kn.benchmark_corpus.v4` to measure whether a reader reported a particular
Windows event type. Register the EVTX hash and record selector as for v3. For
each task, set every case's `truth_ref_sha256` to the hash of the same UTF-8 rule
file, including cases whose submitted truth is `unknown`. Register the plan
hash before collecting the reader's answers. For a complete source, retain
the two ASCII bytes `[]` as its hole map.

The rule contains exactly `schema` (`kn.windows_event_type.v1`),
`provider_guid` (lowercase, hyphenated, without braces), and `event_id`
(an unsigned 32-bit JSON integer). The comparison reads the provider GUID
and the numeric System/EventID. A provider name alone leaves the type unknown.
Qualifiers and event payload fields do not enter this predicate.
[Windows provider fields](https://learn.microsoft.com/en-us/windows/win32/wes/eventschema-provider-systempropertiestype-element) · [Windows EventID field](https://learn.microsoft.com/en-us/windows/win32/wes/eventschema-eventid-systempropertiestype-element)

For example, create a rule for Sysmon event 6 at a new private path
`$ruleFile`. Keep the resulting hash in the plan.

```powershell
function Write-NewBytes([string]$Path, [byte[]]$Bytes) {
    $stream = [IO.File]::Open($Path, [IO.FileMode]::CreateNew)
    try { $stream.Write($Bytes, 0, $Bytes.Length) } finally { $stream.Dispose() }
}
$utf8 = [Text.UTF8Encoding]::new($false)
$rule = [ordered]@{ schema='kn.windows_event_type.v1'; provider_guid='5770385f-c22a-43e0-bf4c-06f5698ffbd9'; event_id=6 }
Write-NewBytes $ruleFile $utf8.GetBytes(($rule | ConvertTo-Json -Compress))
(Get-FileHash -LiteralPath $ruleFile).Hash.ToLowerInvariant()
```

For an assessment from the Windows reader, capture its XML at a new private
path `$observation`. Supply the registered EVTX path in `$source` and its
decimal selector in `$recordId`. Keep the XML hash in that assessment's
`evidence_sha256`. [Windows EventLogRecord.ToXml](https://learn.microsoft.com/en-us/dotnet/api/system.diagnostics.eventing.reader.eventlogrecord.toxml)

```powershell
$number = [uint64]$recordId
$filter = if ($number -eq [uint64]::MaxValue) { '*[System[EventRecordID>18446744073709551614]]' } else { "*[System[EventRecordID=$number]]" }
$records = @(Get-WinEvent -Path $source -FilterXPath $filter -MaxEvents 2 -ErrorAction Stop)
try {
    if ($records.Count -ne 1) { throw 'Expected one original event' }
    Write-NewBytes $observation $utf8.GetBytes($records[0].ToXml())
} finally { foreach ($record in $records) { $record.Dispose() } }
(Get-FileHash -LiteralPath $observation).Hash.ToLowerInvariant()
```

Include the rules, reader XMLs, EVTX files, hole maps, reader binary and
configuration in the original file list. Use the [same seal and replay
commands](#check-windows-events-across-partitions). Replay verifies each
member's bytes and binds the reader XML to the selected event's recorded
computer, channel, number and time. A rule may occupy up to 4 KiB and an
observation up to 1 MiB. Rules and parsed observations can be shared by cases.

`event_type_adjudication.cases` gives the submitted label, the truth read from
EVTX, the submitted outcome, and the outcome supported by the reader XML.
For a binary submission, `scopes` compares the EVTX-derived truth with the
type derived from the bound reader XML. A reader can report the wrong type for the
right event and receive a false positive or a missed positive. A different
pair of type fields can also yield the same negative verdict. The report
counts those field differences in `different_event_types`. A different
origin, missing evidence or an unreadable observation makes a binary result
unavailable. Missing submissions, errors and abstentions remain in the
planned population. An abstention counts as observable only with a bound
reading. Reported latency and producer identity remain declarations.

Exit 0 requires a verified partition, a source verdict and a replayed binary
assessment for every case, and agreement with any definite submitted labels
and with the submitted outcomes. Exit 1 returns disagreements and incomplete
cases. It still provides scoped metrics when the partitions passed.
A failed partition withholds all scores. Exit 2 means input or storage
validation failed. These measures cover the event type recorded in the
supplied bytes. The host, the origin of the reader output and detection
performance on malicious activity require separate evidence.

## Capture and verify a Windows event reader run

Use a sealed v4 corpus to measure the installed Windows Event Utility on the
registered events. One Windows process reads each distinct EVTX and record
number pair. Cases that share a selection refer to the same process. The
controller restores the EVTX under the name `source.evtx`, verifies its hash
and holds the file and reader image against writes and deletion. It runs the
system copy of `wevtutil.exe` in that directory. The ordinary argument template
is the following ASCII JSON array, with no trailing newline. Its SHA-256 is
the reader configuration digest used for comparisons. [Windows Event Utility](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/wevtutil)

```text
["qe","{source}","/lf:true","/q:*[System[EventRecordID={number}]]","/f:xml","/c:2","/uni:true"]
```

If any selector is the largest UInt64, `18446744073709551615`, the run uses
a configuration with two templates. To register it, encode a compact ASCII
JSON object with `default` set to the array above and `uint64_max` set to a
copy of that array whose fourth argument is
`/q:*[System[EventRecordID>18446744073709551614]]`. Use that key order and no
trailing newline. Only the maximum selector uses the second template. It
selects the only UInt64 above that bound. Registering this configuration
also selects it for runs with smaller numbers. Replay checks the exact
configuration and expanded arguments recorded in either kind of run.

Before collection, the verifier records the source package hash `$packageSha`,
the registered plan hash `$plan`, a fresh 32-byte challenge `$nonce` in lowercase
hex, the expected system reader SHA-256 `$readerSha`, and the SHA-256 of the
controller's 32 raw Ed25519 public-key bytes `$controllerKeySha`. Set `$archive`
to the source package, `$controllerKey` to the controller's private PEM file,
and `$run` to a new filename in an existing private local directory. Use a
Python environment with `tools/requirements-native-event-reader.txt` installed.
On the collecting Windows host run the following with that interpreter in `$python`.

```powershell
$base = @('--archive-corpus', $archive, '--sha256', $packageSha, '--plan-sha256', $plan)
$capture = & $python -B tools/evaluate-corpus.py @base --native-event-capture $run --native-reader-sha256 $readerSha --native-signing-key $controllerKey --capture-nonce $nonce | ConvertFrom-Json
if ($LASTEXITCODE -gt 1) { throw 'Event reader capture failed' }
if ($capture.controller_key_sha256 -cne $controllerKeySha) { throw 'Unexpected controller key' }
$capture | Select-Object registered_queries, successful_process_exits, package_sha256
```

Keep the returned run hash in `$runSha` separately from the file. Each signed
attempt records the expanded argument digest, process image check, PID,
creation and exit times, monotonic elapsed time, exit status, and both output
stream hashes and lengths. Standard output retains up to 1 MiB per query and
standard error up to 64 KiB. The run includes the reader image, configuration
and retained stream bytes. A missing original has no process entry. A timeout
ends the child and records its final exit code. The default deadline is 30,000
ms per query and `--native-timeout-ms` accepts 1 through 600,000. Capture exit
0 means all requested processes returned zero with a confirmed image and
process times. Exit 1 retains the partial run. A hard stop before publication
can leave `.kn-event-*` working files beside the destination. [Process image query](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-queryfullprocessimagenamew) · [Process times](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-getprocesstimes)

On the verification host, supply the source and run archives and the pins
recorded by the verifier. The signing key is needed only during collection.

```powershell
$base = @('--archive-corpus', $archive, '--sha256', $packageSha, '--plan-sha256', $plan)
$proof = @('--native-event-run', $run, $runSha, '--native-key-sha256', $controllerKeySha, '--native-reader-sha256', $readerSha, '--capture-nonce', $nonce)
$report = & $python -B tools/evaluate-corpus.py @base @proof | ConvertFrom-Json
if ($LASTEXITCODE -gt 1) { throw 'Invalid reader run or corpus' }
$report.event_reader_execution | Select-Object declared_reader_matches, declared_config_matches, reproduced_binary_assessments, confirmed_submitted_decisions
```

`event_reader_execution.scopes` compares the fresh reader's event types with
the registered rule applied to the source EVTX by libevtx. These metrics
include cases without a submission. Top-level `scopes` credits a binary
submission only when the declared image and configuration match, the child's
complete stdout matches the submitted XML byte for byte, and the XML binds to
the selected event. When the XML contradicts the submitted verdict, replay
scores the observed verdict and records the disagreement. `reader_query` in each case identifies the one-based entry
in `event_reader_execution.queries`. An empty selection, two XML records,
truncated stdout or an unconfirmed lifetime cannot supply a binary prediction.
A failed partition check withholds both sets of scores. Reported latency in
this mode uses the new attempt. Shared selections reuse that measurement.

Replay exits 0 when the v4 checks pass and every registered binary decision
is reproduced. Exit 1 returns the disagreements and missing evidence. Invalid
trust pins, signatures, archive members or arguments produce exit 2. The
signature authenticates the controller's account of this run. Attribution of
the historical submission and independent host provenance require separate
evidence. To recover a retained stream, set `$streamSha` to its
`retained_sha256` and `$copy` to a new private path.

```powershell
& $python -B tools/evaluate-corpus.py @base @proof --get-original $streamSha --destination $copy
if ($LASTEXITCODE -ne 0) { throw 'Reader output recovery failed' }
```

## Trace a channel export to its collector and reader

A signed channel export binds the original EVTX bytes to the Windows computer
and exporter key enrolled for a particular acquisition. A later signed reader
run identifies which enrolled computer actually returned the selected events.
The event XML retains its own computer and channel labels, including labels
from forwarded events. The report counts how many labels match the exporter.
Evidence of custody before this export, the event emitter's identity and the
historical submission each require separate verification.

The verifier prepares a private UTF-8 JSON host plan before collection and
retains its SHA-256 separately. Use the following fields.

| Field | Value |
| --- | --- |
| `schema` | `kn.windows_event_host_plan.v2` |
| `capture_nonce` | Fresh 32-byte acquisition challenge in lowercase hex. |
| `reader` | JSON null during collection. For analysis, set it to an object with `key_sha256` and `host_sha256` from the reader's enrollment. |
| `exports` | Object keyed by export slot. Each value has `key_sha256`, `host_sha256`, `channel`, `first_record_id`, and `last_record_id`. Record numbers are positive unsigned 64-bit decimal strings. Each inclusive range covers up to 8,192 IDs. |

Obtain the expected SMBIOS system UUIDs and public keys from the operators'
enrollment records. Each key pin is the SHA-256 of the 32 raw Ed25519 public-key bytes.
Use separate keys for collection and reading, including on a single computer.
To derive `host_sha256`, hash the ASCII bytes of `kn.windows_event_system_uuid.v1`,
one zero byte, the 32 decoded bytes of the acquisition challenge, and the 16 UUID
bytes in printed order. Decode those last bytes from the hyphen-free hex digits of
`Win32_ComputerSystemProduct.UUID`. The capture tool independently reads the type 1
system UUID through the Windows firmware API. Enrollment requires SMBIOS 2.6 or later
and one usable UUID. A cloned UUID cannot distinguish two machines. This identifies a
registered system instance as reported by Windows. Hardware attestation requires
separate evidence. [Windows system UUID](https://learn.microsoft.com/en-us/windows/win32/cimwin32prov/win32-computersystemproduct)
and [Windows firmware table API](https://learn.microsoft.com/en-us/windows/win32/api/sysinfoapi/nf-sysinfoapi-getsystemfirmwaretable)

The exporter separately signs a digest of its physical DNS name for comparison
with names recorded inside the events. This digest uses `kn.windows_event_host.v1`,
the zero byte, the same challenge and the lowercase UTF-8 name with any trailing
dot removed. Two system instances can share a DNS name. Older v1 host plans
still verify export bytes and DNS labels and leave the host relation unresolved.
[Windows computer names](https://learn.microsoft.com/en-us/windows/win32/api/sysinfoapi/nf-sysinfoapi-getcomputernameexw)

Use the Python environment from the signed reader procedure. On the enrolled
collector, set `$sourcePlan` and `$sourcePlanSha` to the registered plan and
pin, `$slot` to its selected slot, `$exportKey` to the exporter's private
PEM file and `$export` to a new path in a private local directory. Windows exports
the range from the named local channel. The signed receipt includes the selection, OS
build, UTC samples, monotonic elapsed time, original digest and Windows error.
The package retains up to 64 MiB of EVTX. An empty channel selection produces
a header-only EVTX. A failed API call retains its error without an EVTX.
[Windows channel export semantics](https://learn.microsoft.com/en-us/windows/win32/api/winevt/nf-winevt-evtexportlog)

```powershell
$collection = @('--event-host-plan', $sourcePlan, $sourcePlanSha)
$captured = & $python -B tools/evaluate-corpus.py --export-event-source $export @collection --event-source-slot $slot --native-signing-key $exportKey | ConvertFrom-Json
if ($LASTEXITCODE -gt 1) { throw 'Channel export could not be published' }
$captured | Select-Object status, allocated_records, win32_error, artifact_sha256, package_sha256
```

Keep the package hash outside the package. Set `$evtx` to a new private file
and verify the package against the plan. Recovery writes that file when the
package contains an original. An error-only receipt still reports the Windows error.
Register this EVTX digest and its selected record number in the v4 corpus.
Recovery verifies the signature and counts the allocated original records.
Exit 1 preserves a failed, empty or incomplete selection. An invalid signature,
pin or record sequence gives exit 2. Retry an interrupted acquisition at a new
destination. An interrupted process may leave private scratch files.

```powershell
$restore = @()
if ($captured.artifact_sha256) {
    $restore = @('--get-original', $captured.artifact_sha256, '--destination', $evtx)
}
$opened = & $python -B tools/evaluate-corpus.py --open-event-export $export --sha256 $captured.package_sha256 @collection @restore | ConvertFrom-Json
if ($LASTEXITCODE -gt 1) { throw 'Export verification or recovery failed' }
$opened.export | Select-Object status, allocated_records, win32_error, records_naming_export_host, records_naming_export_channel
```

The verifier can enroll the reader after the export. Keep the acquisition
challenge and all export slots, set `reader` to its enrolled key and host,
and pin this analysis plan as `$analysisPlanSha`. The signed acquisition
binds the canonical plan with `reader` set to null. The signed reader binds
the full analysis plan and a separate fresh reader challenge. Set `$base`
to the archive and corpus pins as in the previous section. Supply one
`--event-export PACKAGE SHA256` pair per acquisition, extending `$originals`
for a multi-slot plan.

```powershell
$enrolled = @('--event-host-plan', $analysisPlan, $analysisPlanSha)
$originals = @('--event-export', $export, $captured.package_sha256)
$runInfo = & $python -B tools/evaluate-corpus.py @base @enrolled --native-event-capture $run --native-signing-key $controllerKey --native-reader-sha256 $readerSha --capture-nonce $readerNonce | ConvertFrom-Json
if ($LASTEXITCODE -gt 1) { throw 'Enrolled reader capture failed' }
$proof = @('--native-event-run', $run, $runInfo.package_sha256, '--native-key-sha256', $controllerKeySha, '--native-reader-sha256', $readerSha, '--capture-nonce', $readerNonce)
$report = & $python -B tools/evaluate-corpus.py @base @enrolled @proof @originals | ConvertFrom-Json
if ($LASTEXITCODE -gt 1) { throw 'Invalid acquisition or reader evidence' }
$report.event_source_provenance | Select-Object complete, reader_host_sha256, exports, sources
```

For each retained EVTX, the verifier checks its digest against a unique export
and compares every registered reader query's output with the independently
decoded original record identity. Missing slots, repeated acquisitions of the
same bytes, and reads without matching originals remain visible. An older v1
reader run can reproduce the event content while leaving the reader host
unresolved. In this opt-in report incomplete provenance withholds both sets
of scores. Existing corpus and signed-reader replay commands keep their
original formats. [Validation on saved and live channel exports](VALIDATION.md#signed-windows-event-collection-and-reader-hosts)

## Issue and verify the original event submission

`--event-submission` records the controller that produced the submitted
decisions. Register a v4 corpus before that run. Its v1 results template has
an empty `assessments` array, the intended `run_id`, and the SHA-256 digests
of the installed Windows Event Utility and its exact query configuration.
Retain the case plan, original EVTX files, extent maps and event-type rules
with the ordinary `--write-archive` procedure. Give the verifier the plan
and package pins, the submitter's public-key pin and a fresh challenge through
the enrollment process. The submitter needs the corresponding private key.

On the submitting Windows host, set `$registration`, `$registrationSha` and
`$plan` from that registration. Set `$run` to a new private package path,
`$signingKey` to the submitter's key, `$readerSha` to the registered image
digest and `$challenge` to the verifier's 32-byte hex challenge.

```powershell
$base = @('--archive-corpus', $registration, '--sha256', $registrationSha, '--plan-sha256', $plan)
$issued = & $python -B tools/evaluate-corpus.py @base --event-submission --native-event-capture $run --native-signing-key $signingKey --native-reader-sha256 $readerSha --capture-nonce $challenge | ConvertFrom-Json
if ($LASTEXITCODE -gt 1) { throw 'Original submission could not be issued' }
$issued | Select-Object package_sha256, results_sha256, submitted_cases, registered_queries, binary_decisions
```

The controller runs one process per distinct file and record number. Each
case takes its verdict from that process's stdout and its registered rule.
Cases can share a process and apply different rules. The result stores
attempt duration in microseconds, names the executed reader `wevtutil` and
uses the executable digest as its version identifier. Errors and unavailable
readings get their own submitted rows. The one signed package contains the
process evidence and exact v1 results document. Capture exit 1 preserves a
partial submission. An interrupt before publication can leave working files.

To file the exact results document, set `$controllerKeySha` to the enrolled
key pin and `$filed` to a new file. Preserve its bytes and SHA-256 in the
filing system. Reformatting the JSON changes the document digest.

```powershell
$proof = @('--event-submission', '--native-event-run', $run, $issued.package_sha256, '--native-key-sha256', $controllerKeySha, '--capture-nonce', $challenge)
& $python -B tools/evaluate-corpus.py @base @proof --get-original $issued.results_sha256 --destination $filed
if ($LASTEXITCODE -ne 0) { throw 'Signed results recovery failed' }
```

On the verifying host, use the independently retained run pin in `$proof`
and the filing system's digest as `$filedSha`. Offline replay checks the
signature, image, processes, stdout, rules and elapsed times, reconstructs
every submitted row, and compares the original bytes with the filed copy.

```powershell
$report = & $python -B tools/evaluate-corpus.py @base @proof --submitted-results $filed $filedSha | ConvertFrom-Json
if ($LASTEXITCODE -gt 1) { throw 'Invalid signed submission, registration or filing pin' }
$report | Select-Object results_sha256, historical_submission_execution_authenticated
$report.event_submission | Select-Object registered_queries, confirmed_processes, binary_decisions, bound_binary_decisions, external_submission
```

`historical_submission_execution_authenticated` requires confirmed process
lifetimes and matching images for every registered query. Every binary
decision must bind to its selected original event. When a filed copy is
supplied it must match exactly. A different valid result document for the same
corpus with a matching filing pin returns exit 1 and withholds the scores.
Invalid pins, signatures or signed
decisions inconsistent with the recorded attempts return exit 2. An error
can have a confirmed process lifetime. A missing original can leave a
registered query with no process. Both retain their places in the report.
An authenticated reader can return the wrong type for the right event. Its
prediction still counts toward the observed false positives or missed positives.
Case metrics count registered rows. Each row's one-based `submission_query`
links it to its original process attempt, including when several rows share one
event.

Supply the host enrollment during capture and the corresponding enrollment
and channel export receipts during replay to verify the collector and original
submitter hosts. To measure a later independent repetition, use the recovered
results document and its retained stdout files in an ordinary v4 archive.
Run the signed reader procedure with a different key and fresh challenge,
and compare the two reports' `results_sha256`. The issuance signature covers
this controller's submission. Delivery time and the identity of a person
operating the controller require other evidence. [Validation of original submissions](VALIDATION.md#original-windows-event-submissions)

## Count distinct Windows events

Add `--unique-events` to a v4 archive replay to count how many original
events raised an alert within each layer, partition and registered task.
The ordinary `scopes` table counts registered case rows. In the additional
`unique_event_metrics` table, selections from different EVTX exports or
family labels can refer to the same event. The verifier joins them by the
recorded computer, channel, original record number and creation FILETIME.
One original evaluated under two tasks contributes once to each task.

This example uses the signed submission and independent filing from the
preceding section. For an ordinary v4 archive use `@base --unique-events`.
For a signed repetition include the repeat's existing proof options.

```powershell
$report = & $python -B tools/evaluate-corpus.py @base @proof --submitted-results $filed $filedSha --unique-events | ConvertFrom-Json
if ($LASTEXITCODE -gt 1) { throw 'Invalid event replay inputs' }
$units = $report.unique_event_metrics
$units.scopes | Select-Object layer, partition, task, registered_case_rows, distinct_recorded_events, repeated_case_rows, unresolved_case_rows
if ($units.scores_available) {
    $units.scopes | Select-Object layer, partition, task,
        @{Name='FalseAlerts'; Expression={$_.submitted.alerted_events_by_truth.negative}},
        @{Name='ObservableNegatives'; Expression={$_.submitted.observable_events_by_truth.negative}},
        @{Name='ConflictingEvents'; Expression={$_.submitted.consensus.outcomes.conflicting}}
}
```

The numerator of `false_alerts_per_observable_negative_event` counts
known-negative originals with at least one scored positive read. Its
denominator counts known-negative originals with a scored positive,
negative or evidence-backed abstention. Eight false-positive rows for one
original therefore contribute one false alert. A later negative read of the
same original leaves that alert in the numerator. The report also gives
the counts of observable and alerted originals with positive or unknown
source truth.

The `consensus` table credits a binary decision when every registered row
for the original has that scored outcome. Both binary outcomes on one
original give `conflicting`. Other combinations, including a positive read
followed by a missing attempt, give `incomplete`. End-to-end recall keeps
all known-positive originals in its denominator. Observable-scope recall
uses the observable positive originals. Precision uses positive consensus
decisions with known truth. A zero denominator gives a null ratio value.
If source truth differs between rows, including when one extent is
unverified, the original enters the unknown-truth count.

`submitted` uses the enclosing report's assessment basis. A signed
repetition also supplies `fresh_reader` for the newly executed queries.
Exit 1 retains incomplete evidence or disagreement. When partition
verification, required host receipts or the supplied filing comparison
fails, `scores_available` is false and the decision tables are null.
Unresolved selectors remain visible as registered rows of unknown identity.
An investigation-incident rate per host-hour or process-hour also requires
incident linkage and measured observation time. [Validation of distinct events](VALIDATION.md#distinct-windows-event-counts)

## Measure alert incidents per observed host-hour

`tools/measure-event-alert-burden.py` measures one registered alert rule
on one local Windows channel. An event from the registered manifest
provider with a selected event ID raises an alert. Within this observation,
alerts with the same nonzero provider activity GUID open one investigation.
This gives the investigation burden for that rule during the measured
workload. Assessing whether an investigation was a false alarm requires
workload truth.

Use the pinned dependencies in `tools/requirements-native-event-reader.txt`.
Save a private JSON registration before capture and retain its SHA-256
independently as `$planSha`. The registration has these fields.

| Field | Value |
|---|---|
| `schema`, `incident_key` | `kn.event_alert_burden_plan.v1`, `provider_activity_id` |
| `capture_nonce`, `collector_key_sha256`, `host_sha256` | Fresh 32-byte challenge in lowercase hex, SHA-256 of the collector's raw Ed25519 public key, and challenge-bound SMBIOS system UUID digest from [host enrollment](#trace-a-channel-export-to-its-collector-and-reader) |
| `channel`, `provider_guid` | Local channel name and lowercase hyphenated provider GUID. The PowerShell workload used `Microsoft-Windows-PowerShell/Operational` and `a0c1853b-5c40-4b15-8766-3cf1c58f985a`. |
| `event_ids`, `duration_ms` | One to 64 distinct event IDs in increasing order, and a positive integer duration up to 86,400,000 ms. The PowerShell trial used `[40961,40962,53504]` and 60,000 ms. |

On the enrolled Windows host, set `$planFile` to that registration,
`$signingKey` to its collector's private key and `$package` to a new file.
Start the normal workload after the collector writes `subscription-ready`
to standard error. The collector signs the subscription evidence and
reopens the sealed package to check it before returning its receipt.

```powershell
$issued = & $python -B tools/measure-event-alert-burden.py capture --plan $planFile --plan-sha256 $planSha --signing-key $signingKey --output $package --notify-ready | ConvertFrom-Json
if ($LASTEXITCODE -gt 1) { throw 'Could not produce a signed observation' }
$issued | Select-Object package_sha256, observation_issue, win32_error
```

On the verifying host, set `$packageSha` to the independently retained
package digest. Exit 0 supplies a measured rate. Exit 1 retains partial
evidence and a reason. Exit 2 indicates invalid inputs or an operation
that could not be completed.

```powershell
$base = @('replay', '--package', $package, '--sha256', $packageSha, '--plan-sha256', $planSha)
$report = & $python -B tools/measure-event-alert-burden.py @base | ConvertFrom-Json
if ($LASTEXITCODE -gt 1) { throw 'Invalid signed observation or input pins' }
$report | Select-Object observation_issue, subscription_records, alert_events, linked_activity_incidents, unlinked_alert_events
$report.observed_awake_host_hours
$report.incidents_per_observed_host_hour
```

The collector opens a strict, unfiltered Event Log subscription and checks
the channel status on that handle at both ends. Each watermark reads the
newest channel record between two Windows unbiased interrupt-clock
samples. Subtracting the inner and outer clock brackets bounds the
observed awake host time. The clock excludes sleep and hibernation.
The registered duration controls the observation's minimum length.
[Windows event subscriptions](https://learn.microsoft.com/en-us/windows/win32/wes/subscribing-to-events) · [Windows unbiased interrupt time](https://learn.microsoft.com/en-us/windows/win32/api/realtimeapiset/nf-realtimeapiset-queryunbiasedinterrupttimeprecise)

The first watermark anchors the range. The endpoint is inclusive. The
verifier reads every allocated EVTX record across both watermarks and
compares each subsequent original with the subscription XML in arrival
order. It checks consecutive original record numbers, recorded computer,
channel, creation FILETIME, provider, event ID and activity ID. A missing
delivery, channel reset, different export or failed status check withholds
the time and rate. When the available provider and event ID leave a
possible match undecided, or an alert lacks an activity ID, the report
keeps the observed time and withholds the incident rate. A known
nonmatching ID can exclude a classic event even when it lacks a provider
GUID. A qualified interval with zero alerts gives a zero rate. A collector
terminated before publication can leave private scratch files. Only a
completed, signed package can contribute observed time.

The collector needs a readable initial record. It retains up to 8,192
subsequent records, up to 1 MiB per XML record and up to 64 MiB each for
the XML stream and EVTX. To recover the durable log, set `$evtx` to a
new private file and use the digest in the signed receipt.

```powershell
if ($report.subscription.export_sha256) {
    & $python -B tools/measure-event-alert-burden.py @base --get-original $report.subscription.export_sha256 --destination $evtx
    if ($LASTEXITCODE -ne 0) { throw 'EVTX recovery failed' }
}
```

Store the original records and activity IDs privately. The enrolled
collector attests the clock samples, subscription
lifetime and local file hashes. The offline check covers events delivered
to this channel. Broader host coverage, process-hours and a deployment-wide
rate need their own evidence. [Measured Windows workloads](VALIDATION.md#live-channel-alert-burden)

## Measure hunt investigations per observed process-hour

KnLiveDbg can measure the investigations its hunt findings would open for a
registered set of process generations. Within one trial, findings with the
same Windows boot, PID, creation FILETIME and finding class open one
investigation. The original finding rows remain available. Separate
generations running the same binary count separately. A new class in the
same process also opens an investigation.

For a running debugger, use the following interactive command. Repeat
`/burden <pid> <creation-filetime>` for each target. This selects the same
triage targets as `/pid` and retains the system-wide sources that the hunt
mode normally collects. The report includes the original `findings` and a
`process_burden` block indexing rows for the registered targets. A scan
or enrollment failure can produce a standalone partial receipt. Choose a
new JSON destination for each measured scan.

```text
!hunt /quick /burden <pid> <creation-filetime> /json <new-private-report.json>
```

For repeated image-path checks, the standalone command runs the product's
built-in process profile and image-path finding rules on the Win32 image
name returned by each enrolled handle. It accepts 1–32 distinct PIDs,
1–64 rounds and a pause of 0–60,000 ms. `--notify-round` writes to standard
error after each completed round. This example monitors the shell running
it. To observe a cohort, include the other live processes in `$targets`.

```powershell
$exe = (Resolve-Path 'x64/Release/KnLiveDbg.exe').Path
$targets = @(Get-Process -Id $PID)
$pairs = @(foreach ($target in $targets) { [string]$target.Id; [string]$target.StartTime.ToUniversalTime().ToFileTimeUtc() })
$file = Join-Path ([IO.Path]::GetTempPath()) (([guid]::NewGuid().ToString('N')) + '.json')
$receipt = & $exe --hunt-process-burden 3 250 @pairs --output $file | ConvertFrom-Json
if ($LASTEXITCODE -gt 1) { throw 'Could not publish the trial' }
$stream = [IO.File]::OpenRead($file)
$hash = [Security.Cryptography.SHA256]::Create()
try { $pin = [BitConverter]::ToString($hash.ComputeHash($stream)).Replace('-', '').ToLowerInvariant() }
finally { $hash.Dispose(); $stream.Dispose() }
if ($pin -ne $receipt.source_sha256) { throw 'Published bytes differ from the receipt' }
python -B tools/replay-hunt-process-burden.py $file --sha256 $pin
```

The collector checks the PID and creation time on each held process handle
before the common start tick. It samples the end tick before checking the
handles again. A generation still live at that final check contributes the
whole interval to the denominator. Two concurrent generations therefore
contribute twice the observed awake time. The same clock excludes system
sleep. These process-hours measure the time enrolled processes were alive
during collection. The round count describes how often the rule ran.
[Process times](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-getprocesstimes) · [Win32 image name](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-queryfullprocessimagenamew) · [Windows awake clock](https://learn.microsoft.com/en-us/windows/win32/api/realtimeapiset/nf-realtimeapiset-queryunbiasedinterrupttimeprecise)

Replay checks the original row membership, generation evidence, clock
intervals and aggregate arithmetic against the pinned private report. An
early exit retains earlier findings and the verified minimum lifetime.
A missed round, incomplete source, mismatched generation or unlinked
finding withholds the cohort rate. A fully observed trial with no findings
produces zero. The standalone capture and replay exit 0 for a measured
rate, 1 for partial evidence and 2 for invalid input or failed publication.
Use an independently retained SHA-256 when replaying later. The input pin
identifies the bytes checked. The local collector supplies the observations.
[Normal workload and path controls](VALIDATION.md#hunt-investigations-per-observed-process-hour)

## Measure time to the first hunt finding and its capture

Add `/latency` to an interactive `!hunt /burden` scan or `--latency` to
`--hunt-process-burden`. Each scan records the interval in which it
produced its finding rows. The reader finds the first round with a
generation-matched row and retains its original index. Earlier
incomplete rounds and sampled rounds with no finding stay in the result.
An older burden report can supply a wider interval from its retained
round boundaries. Its process creation clock is unknown.

Elapsed time since enrollment uses the precise Windows awake clock.
For process age, the collector reads the creation tick on the enrolled
handle, checks its PID and creation FILETIME, and samples the corresponding
tick clock around the scan. Both clocks exclude system sleep. A process-age
interval with equal endpoints means the sample fit within one system clock
tick. A missing or mismatched creation origin withholds that duration.
[Windows process telemetry](https://learn.microsoft.com/en-us/windows/win32/devnotes/process_telemetry_id_information_type) · [Windows interrupt clock resolution](https://learn.microsoft.com/en-us/windows/win32/api/realtimeapiset/nf-realtimeapiset-queryunbiasedinterrupttime)

With a new output file, the collector also records when it published
the exact report bytes. The standalone command includes this window in
its stdout receipt. Interactive `/latency /json` prints the detached JSON
receipt on its own line. To examine one saved capture, supply the hashes
of the source and receipt. Omitting the receipt leaves publication
timing unknown.

```text
python -B tools/replay-hunt-process-burden.py <report> --sha256 <report-sha256> --latency --publication <receipt> --publication-sha256 <receipt-sha256>
```

For a study with retries, register the reader binary, process generations,
round schedule and each attempt's deadline before capture. This PowerShell
example observes the shell running it. The first reader has 150 ms for
two rounds spaced 800 ms apart. The second has ten seconds. Keep the plan
and package pins for later replay.

```powershell
function Get-StudyHash([string]$Path) {
    $stream = [IO.File]::OpenRead($Path)
    $hash = [Security.Cryptography.SHA256]::Create()
    try { [BitConverter]::ToString($hash.ComputeHash($stream)).Replace('-', '').ToLowerInvariant() }
    finally { $hash.Dispose(); $stream.Dispose() }
}
$exe = (Resolve-Path 'x64/Release/KnLiveDbg.exe').Path
$tool = 'tools/measure-hunt-observation-latency.py'
$dir = Join-Path ([IO.Path]::GetTempPath()) ([guid]::NewGuid().ToString('N'))
[void][IO.Directory]::CreateDirectory($dir)
$plan = Join-Path $dir 'plan.json'
$package = Join-Path $dir 'study.json'
$created = (Get-Process -Id $PID).StartTime.ToUniversalTime().ToFileTimeUtc()
$registration = python -B $tool register --reader-sha256 (Get-StudyHash $exe) --target $PID $created --rounds 2 --pause-ms 800 --attempt-timeout-ms 150 --attempt-timeout-ms 10000 --output $plan | ConvertFrom-Json
if ($LASTEXITCODE -ne 0 -or (Get-StudyHash $plan) -ne $registration.plan_sha256) { throw 'Plan registration failed' }
$capture = python -B $tool capture --plan $plan --plan-sha256 $registration.plan_sha256 --exe $exe --output $package | ConvertFrom-Json
if ($LASTEXITCODE -gt 1 -or (Get-StudyHash $package) -ne $capture.package_sha256) { throw 'Capture publication failed' }
python -B $tool replay --package $package --sha256 $capture.package_sha256 --plan-sha256 $registration.plan_sha256
```

Each attempt starts a new pinned reader. It checks the registered
processes with the built-in image-path rules. The supervisor keeps round
notifications, the process outcome, the original published report and
the time it reopened the file. A notification alone supplies no finding
rows. A reopened source can establish a finding when a receipt was lost.
The first reopened capture and the first publication with a timed receipt
can therefore come from different attempts.

A late publication retains its rows and its deadline status. If the
deadline falls inside the publication window, timely publication is
undecided. Exit 0 means all registered attempts supplied complete timing
and finished publication within their deadlines. Exit 1 preserves a
partial study, including a timeout followed by a successful retry.
Exit 2 indicates invalid input or a failed operation. To recover an
original, append `--get-source <attempt> --destination <new-file>` to
the replay command. Registration and capture use new destinations.
By default the supervisor keeps native originals in its private temporary directory
until it publishes the package. A forced stop can leave earlier reports
there. A fresh invocation starts a new study.
The package holds up to eight attempts, with up to 8 MiB of original
report bytes per attempt. A truncated report withholds its finding times.
[Windows timing and timeout verification](VALIDATION.md#first-hunt-finding-and-capture-latency)

## Recheck game, CLR and Defender studies

On Windows, use the Python environment from the
[Defender procedure](#measure-image-path-hunt-cost-during-a-defender-custom-scan)
as `$python`. Set the three directory variables below to private, final
studies. For each pin use the lowercase SHA-256 of `study.json` saved at
capture. Set `$clrExe` to the trusted original KnLiveDbg executable for
the CLR trace. The command runs the offline readers. It starts no game,
managed workload or scan.

```powershell
$studies = @(
    '--game', $gameDir, $gamePin
    '--clr', $clrDir, $clrPin, $clrExe
    '--defender', $defenderDir, $defenderPin
)
$coverage = & $python -I -B tools/replay-hunt-workloads.py @studies | ConvertFrom-Json
$code = $LASTEXITCODE
if ($code -notin 0, 1 -or $null -eq $coverage) { throw 'Workload replay failed' }
$coverage.workload_counts
```

Repeat options in the intended order, up to 32 studies. Use
`--rotation DIR SHA256` for a software map rotation without graphics.
For a paced demo or a rotation with graphics, use
`--frames DIR SHA256 SOURCE_READER PRESENTMON` or
`--rotation-frames DIR SHA256 SOURCE_READER PRESENTMON`. Supply the trusted
original frame reader and PresentMon executables. Use the individual
[rotation command](#compare-an-image-path-hunt-across-successive-freedoom-maps)
for checkpoints.

Use `--missing KIND SHA256` to retain an absent slot. The kinds are
`game`, `rotation`, `frames`, `clr`, `clr-pairs`, `clr-checkpoint`
and `defender`. Both rotation options
use the same kind. A missing original file yields `unavailable`. Other
reader failures, including a mismatched pin, yield `rejected`. These
rows carry no measurements. Use the individual replay command to diagnose
the failure. A valid but `incomplete` study retains its measurements.

Exit 0 requires at least one game study, one CLR study and one Defender
study, with all requested studies complete. Exit 1 returns the report
with gaps. Exit 2 indicates an invalid invocation, repeated study digest,
reuse of a run, plan, native hunt or CLR trace across accepted records,
or a command failure. Discard any output on exit 2. Use a separate
destination for stdout and stderr outside the study folders. Keep the
entire report private. Compare its
`workload_roster_sha256` with the intended list before using
[per-study measurements](ARCHITECTURE.md#coverage-of-retained-hunt-workloads).

### Recheck paired CLR studies in a workload list

Use `--clr-pairs DIR SHA256 EXE` with a final paired study and its
original reader. Use `--clr` for an individual CLR capture. Both count
toward the CLR family. A list with a final paired CLR entry and no
checkpoints uses
`kn.hunt_workload_coverage.v2` or, with `--reader-costs`,
`kn.hunt_workload_costs.v2`. The report version is independent of
whether the study recorded worker timestamps. Lists without paired CLR
studies or checkpoints retain the v1 reports. See the
[checkpoint procedure](#replay-a-clr-checkpoint-after-interruption) for v3.

Set `$python`, `$gameDir`, `$gamePin`, `$defenderDir` and `$defenderPin`
as in the [general procedure](#recheck-game-clr-and-defender-studies).
Use `$dir`, `$pin` and `$exe` from the
[paired capture](#compare-clr-requests-with-and-without-the-reader).
Keep both the report and its excerpts private.

```powershell
$studies = @(
    '--game', $gameDir, $gamePin
    '--clr-pairs', $dir, $pin, $exe
    '--defender', $defenderDir, $defenderPin
)
$report = & $python -I -B tools/replay-hunt-workloads.py --reader-costs @studies | ConvertFrom-Json
if ($LASTEXITCODE -notin 0, 1 -or $report.schema -ne 'kn.hunt_workload_costs.v2') { throw 'Batch replay failed' }
$report.workload_counts.clr | Format-List
$row = $report.workload_studies[1]
$row.workload_status
if ($row.workload_metrics) {
    $row.workload_metrics | Format-List registered_pairs, matched_pairs, registered_clr_comparisons, matched_clr_comparisons
    $row.reader_costs | Format-List registered_reader_slots, eligible_reader_slots
}
```

Use `--missing clr-pairs SHA256` for a missing paired study with a
known digest. This preserves its place in the list. A missing entry
cannot supply a verified number of pairs or requests.

Within a replayed study, `registered_requests` counts every command
in both arms, including two controls per arm. `scheduled_clr_requests`
excludes controls. `registered_clr_comparisons` counts each scheduled
serial once per pair. A missed deadline can exclude an entire pair.
Check `clr_run_coverage` for control states, slot outcomes and serials
outside the observed scan gaps. The worker state counts are null for
pairs captured without worker timing.

Each observed run contributes once to `published_observation`.
A qualifying run contributes to `eligible_observation` even if its
baseline failed. `matched_clr_observation` covers runs with a usable
baseline as well. A missing denominator yields a null rate. For
per-pair differences check `clr_pair_summaries`. For individual
requests or the location of a missed cutoff, use
[`replay-pairs --dispatch-timing`](#inspect-overlapping-clr-waits).
[Results and exclusions](VALIDATION.md#paired-clr-workload-coverage-on-2026-12-21)

## Measure reader costs and scan spacing

Use the same `$python`, `$studies` and `$coverage` from the
[workload replay](#recheck-game-clr-and-defender-studies). Keep the
cost reports and their excerpts private.

```powershell
$costs = & $python -I -B tools/replay-hunt-workloads.py --reader-costs @studies | ConvertFrom-Json
$code = $LASTEXITCODE
if ($code -notin 0, 1 -or $null -eq $costs) { throw 'Reader cost replay failed' }
if ($costs.workload_roster_sha256 -ne $coverage.workload_roster_sha256) { throw 'Study list changed' }
$costs.workload_studies | ForEach-Object {
    $row = $_.reader_costs
    [pscustomobject]@{
        Study = $_.ordinal
        Status = $_.workload_status
        Recorded = $row.recorded_scans
        Matched = $row.target_matches
        TerminalRecords = $row.all_reader_costs.terminal_processes
        CPU100ns = $row.all_reader_costs.reader_metrics.cpu_100ns.total
        LongestGap100ns = $row.longest_matched_gap.gap_100ns
    }
} | Format-Table -AutoSize
```

The exit codes and `complete` field still describe the registered studies.
Check each metric's `samples` before using it. Each paired study has one
reader slot per observed arm. `all_reader_costs` counts every verified
terminal process, including an unsuccessful reader. `eligible_reader_costs`
uses only observed arms that met the workload's timing and coverage
conditions. For paced frames this requires a verified submission interval.
A comparison also needs a usable baseline.

CPU is the sum of user and kernel process time in 100 ns units.
Elapsed nanoseconds cover the controller's launch and wait interval.
The memory statistic is the maximum of individual working set peaks.
I/O operations and bytes have separate totals. No samples yields a null
value. CLR v1 retains only the controller's outer awake-time bracket.
All requests in a CLR study share one reader slot. CLR v2 supplies
terminal counters for that slot. CLR has no paired baseline, so its
eligible reader count and eligible cost summary stay null.

Inspect `reader_slots` for each exit and native publication. The clock
counts in `scan_window_sum_100ns` cover the timed scans, including attempts
that could not confirm the target. Each gap runs from the end of a scan
to the start of the next in the same publication. `longest_matched_gap`
requires both target matches and identifies the first round of that
interval. `beyond_pause_100ns` subtracts the planned pause. It cannot
identify why an interval ran long. Missing studies have no cost block.
[Checks and examples](VALIDATION.md#reader-costs-and-scan-gaps-on-2026-12-21)

## Compare a private CLR workload with image-path hunt rounds

On x64 Windows with the .NET Framework compiler installed, the workload
compiles and invokes named arithmetic expressions in its own private ETW
file session. The controller verifies the running executable's volume and
file ID and reads its creation time through its process handle. It checks
each arithmetic result and records the request and response clocks. It
sends one request before the hunt, the
registered number between successive image-path rounds and one after the
reader exits. The output directory must be new.

```powershell
$exe = 'x64/Release/KnLiveDbg.exe'
$dir = Join-Path $env:TEMP ('KnClr-' + [guid]::NewGuid().ToString('N'))
$capture = python -I -B tools/measure-hunt-clr-workload.py capture --exe $exe --directory $dir --rounds 3 --pause-ms 1500 --per-gap 4 | ConvertFrom-Json
if ($LASTEXITCODE -ne 0) { throw 'CLR workload capture failed' }
$pin = $capture.study_sha256
python -I -B tools/measure-hunt-clr-workload.py replay --exe $exe --directory $dir --sha256 $pin
```

Keep the printed study digest separately from the directory. Replay checks
the original ETL, native hunt, publication receipt, workload source, compiled
workload and the operator-supplied reader binary against the recorded hashes.
The worker has already exited. A repeat replay needs the same reader and
the original directory contents.

Capture writes `kn.hunt_clr_workload.v2`. The individual v2 replay
includes `clr_reader_cost` even when the provider is disabled. It counts
the native reader process alone. CPU covers its user and kernel time.
Elapsed nanoseconds include launch, pauses, receipt collection and the
controller's wait. Missing I/O or peak working set measurements remain
null. Replay accepts the original v1 format without adding these fields.
Keep the [v2 measurements](VALIDATION.md#clr-reader-accounting-on-2026-12-21)
separate from the v1 controller interval.

The ETL header identifies the private run, boot, PID and creation FILETIME.
Windows `tracerpt` supplies each named JIT start and method load with its raw
QPC timestamp, method and module IDs, CLR instance, declared start and size.
The native ETL reader independently counts method loads and checks trace
coverage. The image-path reader's `--latency --qpc-windows` option brackets
the common start and each scan boundary with QPC. Replay compares the two
events with those brackets on the same boot and frequency. The request's
awake-clock interval supplies a second check on that placement.

`paired_inside` counts pairs inside the hunt's measurement interval.
`possible_scan_rounds` lists the scans whose time brackets intersect the
pair. An empty list places the pair between or outside the individual scans.
Each row retains its state, including missing declarations and uncertain
boundaries. The comparison covers recorded CLR declarations and the image-path
rules. It does not measure instruction execution, executable-page coverage
or process-wide JIT trust.

For the negative control, capture into another new directory with
`--no-clr-events` and replay using its own digest. The worker still runs the
arithmetic requests. Replay returns 1 and retains the registered denominator.
A fully matched study returns 0. An invalid input or an acquisition failure
returns 2. The study directory contains private process, path and address data.

## Compare CLR requests with and without the reader

On x64 Windows, use the same prerequisites as the
[private CLR study](#compare-a-private-clr-workload-with-image-path-hunt-rounds).
Both runs in a pair enable the CLR provider and use the same compiled
arithmetic program in fresh processes. The baseline starts no live
reader. The observed run starts one reader for that worker. Offline
replay uses the supplied executable to decode both traces.

```powershell
$exe = 'x64/Release/KnLiveDbg.exe'
$dir = Join-Path $env:TEMP ('KnClrPairs-' + [guid]::NewGuid().ToString('N'))
$ticket = python -I -B tools/measure-hunt-clr-workload.py capture-pairs --directory $dir --exe $exe --pairs 2 --rounds 3 --pause-ms 1500 --per-gap 4 | ConvertFrom-Json
if ($LASTEXITCODE -ne 0) { throw 'CLR pair capture failed' }
$pin = $ticket.study_sha256
$report = python -I -B tools/measure-hunt-clr-workload.py replay-pairs --directory $dir --exe $exe --sha256 $pin | ConvertFrom-Json
if ($LASTEXITCODE -gt 1 -or $report.schema -ne 'kn.hunt_clr_pairs_replay.v1') { throw 'CLR pair replay failed' }
$report | Select-Object complete, matched_pairs, registered_pairs, matched_clr_comparisons, registered_clr_comparisons
```

Use a new private directory and keep the ticket separately. The capture
accepts an even number of pairs from 2 to 8. The baseline runs first in
odd pairs and second in even pairs. A plan lists all run identifiers
before launch. Only a finished capture publishes the study digest.
Retain the plan, worker, source, arm records, ETLs, native reports and
receipts. An interrupted directory cannot be resumed. Use
[checkpoint receipts](#replay-a-clr-checkpoint-after-interruption)
to preserve evidence before the final publication.

Every run starts and ends with a control request. The other requests
target the midpoints of equal slots in the registered pauses. Each run
uses one QPC origin after its initial control, following the first scan
notice in observed runs. Later deadlines stay fixed. Responses at or
past the slot end appear in `missed_clr_slots`. The per-request
`clr_slot_outcome` distinguishes an overdue start (`late_dispatch`)
from a response that crossed the deadline (`late_response`).
In observed runs,
`outside_clr_gaps` lists requests that do not fit strictly between
the corresponding native scans with a one-tick margin.

A pair contributes deltas only when every request and both traces
qualify and the observed run has complete hunt evidence. The report
keeps all registered comparisons and lists the two controls separately.
Return codes are 0 for complete, 1 for a valid incomplete comparison
and 2 for invalid input or failed acquisition. A replay error has no
comparison report.

Each `clr_request_deltas` row subtracts baseline from observed at the
same request serial. `request_ns` measures the controller round trip,
including pipe communication. `declaration_ns` spans the JIT-start and
method-load events. `dispatch_lag_ns` measures how late the controller
began the request. Each interval is rounded down to whole nanoseconds
before subtraction. `clr_pair_metrics` reports nearest-rank P50 and P95
and the maximum for each side and for the signed differences.
[Recorded limits](VALIDATION.md#paired-clr-requests-on-2026-12-21)

### Inspect overlapping CLR waits

Use the same `$exe`, `$dir` and `$pin` as in the paired replay above.
The option only replays existing measurements. It preserves all pair
decisions and the exit status, including incomplete comparisons.

```powershell
$details = python -I -B tools/measure-hunt-clr-workload.py replay-pairs --dispatch-timing --directory $dir --exe $exe --sha256 $pin | ConvertFrom-Json
if ($LASTEXITCODE -notin 0, 1 -or $details.schema -ne 'kn.hunt_clr_dispatch.v1') { throw 'CLR timing replay failed' }
$details.arms | ForEach-Object {
    $d = $_.clr_dispatch_timing
    [pscustomobject]@{
        Pair = $_.pair
        Arm = $_.arm
        Missed = $_.missed_clr_slots.Count
        PeakPending = $d.peak_pending_dispatches
        PendingSeconds = $d.dispatch_wait_union_ticks / [double]$d.qpc_frequency
    }
}
```

Each row in `clr_dispatch_waits` measures the interval from the
scheduled midpoint to the controller's request start. Divide ticks
by the arm's QPC frequency to obtain seconds. The two controls are
excluded. In a wait that starts before the preceding reply, the
`earlier_roundtrips` list identifies every overlapping request and its
duration inside the wait. The remaining ticks before that reply appear
in `prior_response_gap_ticks`. The rest of the wait appears in
`after_prior_response_ticks`. The first scheduled request has no
predecessor in this analysis.

Check `prior_at_target` for earlier activity at the scheduled start.
`missed_at_cutoff` is null for an on-time reply. For a miss it locates
the cutoff in a controller request, at a boundary or outside all
requests. `declaration_phase` is available inside a request. A recorded
load can precede a cutoff without establishing when the worker finished
the calculation or when the caller read the result.

`dispatch_wait_sum_ticks` counts each waiting request separately.
`dispatch_wait_union_ticks` counts elapsed time once while at least one
request awaits dispatch. `pending_inside_request_ticks` and
`pending_outside_request_ticks` partition that elapsed time. The
longest continuous wait lists its first and last serials. The peak
counts simultaneous scheduled requests still awaiting dispatch.
[Replayed comparisons](VALIDATION.md#overlapping-clr-waits-on-2026-12-21)

### Measure CLR worker intervals

Set `$exe` to the local x64 KnLiveDbg executable. Choose
`--worker-timing` when capturing new pairs. Keep the ticket and its
study digest separately from the private directory. Use the same
executable and digest for later replays.

```powershell
$dir = Join-Path $env:TEMP ('KnClrWorker-' + [guid]::NewGuid().ToString('N'))
$ticket = python -I -B tools/measure-hunt-clr-workload.py capture-pairs --worker-timing --directory $dir --exe $exe --pairs 2 --rounds 2 --pause-ms 2400 --per-gap 2 | ConvertFrom-Json
if ($LASTEXITCODE -ne 0 -or $ticket.schema -ne 'kn.hunt_clr_pairs_capture.v2') { throw 'Worker capture failed' }
$pin = $ticket.study_sha256
$details = python -I -B tools/measure-hunt-clr-workload.py replay-pairs --dispatch-timing --directory $dir --exe $exe --sha256 $pin | ConvertFrom-Json
if ($LASTEXITCODE -notin 0, 1 -or $details.schema -ne 'kn.hunt_clr_dispatch.v2') { throw 'Worker replay failed' }
$details | Select-Object complete, matched_pairs, registered_pairs
$details.arms | ForEach-Object {
    $arm = $_
    foreach ($wait in $arm.clr_dispatch_timing.clr_dispatch_waits) {
        $trial = $arm.clr_timed_requests[$wait.serial - 2]
        [pscustomobject]@{
            Pair = $arm.pair
            Arm = $arm.arm
            Serial = $trial.serial
            WorkerNs = $trial.worker_interval_ns
            ReadyToControllerNs = $trial.to_controller_ns
            Outcome = $trial.clr_slot_outcome
            OpenSerials = $wait.missed_at_cutoff.serials -join ','
            WorkerAtCutoff = $wait.missed_at_cutoff.worker_phase
        }
    }
} | Format-List
```

Replay detects the paired study version from the saved records.
Without `--dispatch-timing`, the new report uses
`kn.hunt_clr_pairs_replay.v2` and still includes worker measurements.
Captures without `--worker-timing` retain the v1 paired format.
Older studies cannot supply these timestamps.

Each arm's `clr_worker_timing.samples` includes both controls.
Divide ticks by its `qpc_frequency` for seconds. The scheduled requests
and eligible pairs also report the following intervals in nanoseconds.

| Field | From | To |
| --- | --- | --- |
| `to_worker_ns` | Controller starts request | Worker reads command |
| `worker_interval_ns` | Worker reads command | Worker updates sum |
| `to_controller_ns` | Worker updates sum | Controller receives reply |
| `receive_to_jit_ns` | Worker reads command | JIT start |
| `load_to_ready_ns` | Method load | Worker updates sum |

The first three intervals partition a round trip. The last two and
`declaration_ns` partition the worker interval. Sum the original ticks
for exact totals. Each nanosecond conversion rounds down independently.

A sample with `worker_state` other than `confirmed` excludes the whole
pair. At a controller boundary within one tick of a worker reading,
`request_boundary` leaves all three intervals empty. An ambiguous
declaration edge (`event_boundary`) or missing confirmation
(`unconfirmed`) leaves the two declaration-dependent fields empty.
The worker clock cannot restore lost CLR events.

With dispatch timing, `worker_phase` locates an open request at a
scheduled start or missed cutoff. It can be before receipt, inside the
worker interval, after the result was ready or within a tick of a worker
boundary. Check the open serials first. A later request may have missed
its slot while an earlier one was still open. With no unique open
request, the phase is null.
[Measurements and delay controls](VALIDATION.md#clr-worker-intervals-on-2026-12-21)

### Replay a CLR checkpoint after interruption

Choose a new log outside the new study directory. Set `$exe` to your
trusted local x64 KnLiveDbg executable. The examples use the private
[paired CLR capture](#compare-clr-requests-with-and-without-the-reader).
You can omit `--worker-timing` if you only need the controller clock.

```powershell
$dir = Join-Path $env:TEMP ('KnClr-' + [guid]::NewGuid().ToString('N'))
$log = "$dir.jsonl"
$ticket = python -I -B tools/measure-hunt-clr-workload.py capture-pairs --checkpoint-log $log --worker-timing --directory $dir --exe $exe --pairs 2 --rounds 2 --pause-ms 2500 --per-gap 1 | ConvertFrom-Json
if ($LASTEXITCODE -ne 0) { throw 'No final CLR ticket. Check for checkpoint receipts.' }
```

Retain the external JSONL receipts independently, along with the
directory, plan, worker source and binary, reader and original files.
Each complete line supplies a checkpoint index and digest. After the
capture exits, read the last newline-terminated receipt. A torn trailing
line cannot select a checkpoint. If the capture was interrupted, use
the original `$dir`, `$log` and `$exe` without rerunning the capture.

```powershell
$lines = [IO.File]::ReadAllText($log) -split "`n"
if ($lines.Count -lt 2) { throw 'No complete CLR receipt' }
$receipt = $lines[$lines.Count - 2] | ConvertFrom-Json
if ($receipt.schema -ne 'kn.hunt_clr_checkpoint_receipt.v1') { throw 'Unexpected CLR receipt' }
$index = $receipt.clr_checkpoint_index
$pin = $receipt.clr_checkpoint_sha256
$view = python -I -B tools/measure-hunt-clr-workload.py replay-pairs --directory $dir --exe $exe --checkpoint $index --sha256 $pin --dispatch-timing | ConvertFrom-Json
if ($LASTEXITCODE -ne 1 -or $view.schema -ne 'kn.hunt_clr_checkpoint_dispatch.v1' -or $view.plan_sha256 -ne $receipt.plan_sha256) { throw 'Checkpoint replay failed' }
$view.arms | Format-Table pair, arm, clr_arm_state, eligible
$view | Format-List sealed_clr_requests, unsealed_clr_requests, matched_clr_comparisons, registered_clr_comparisons
```

Index 0 records the plan before the first worker. For each zero-based
arm number `i`, index `2*i+1` records worker readiness and `2*i+2`
records the sealed result. At the selected checkpoint, `sealed` arms
have verified originals. A `worker_ready` arm has a witnessed launch
but no sealed result. Later arms are `not_started` at that instant.
Files written later cannot change the selected view. A receipt alone
cannot establish what happened between its publication and a crash.

For a [batch replay](#recheck-paired-clr-studies-in-a-workload-list)
include a checkpoint with its own digest, executable and index.

```powershell
$batch = python -I -B tools/replay-hunt-workloads.py --reader-costs --clr-checkpoint $dir $pin $exe $index | ConvertFrom-Json
if ($LASTEXITCODE -ne 1 -or $batch.schema -ne 'kn.hunt_workload_costs.v3' -or $batch.workload_studies[0].workload_status -ne 'incomplete') { throw 'Checkpoint unavailable or invalid' }
$batch.workload_studies[0].reader_costs | Format-List registered_reader_slots, published_reader_slots, eligible_reader_slots
```

Use `--missing clr-checkpoint SHA256` to retain an absent checkpoint.
A batch with any checkpoint uses `kn.hunt_workload_coverage.v3` or
`kn.hunt_workload_costs.v3`. Its row uses the checkpoint digest as the
registered input. Choose one checkpoint or the final study per plan.
Unsealed slots keep their registered counts. They contribute no
observations, terminal counters or request outcomes.

A valid checkpoint always returns exit 1, even after all arms have
sealed. For the final decision, replay `study.json` with the final
ticket's digest and omit `--checkpoint`. Invalid individual replays
return 2. No replay resumes a worker or publishes a final study.
Keep all receipts, snapshots and reports private.
[Interruption and replay checks](VALIDATION.md#clr-checkpoint-replay-on-2026-12-21)

### Recover a native CLR publication

For paired CLR capture on current `main`, add `--native-witness-dir`
when a controller interruption could lose the reader's receipt. The
directory must be empty, on a fixed local volume and separate from the
study and checkpoint log. Use private storage. Keep standard output
and error on pipes or the console for these options. The extra writes
can affect scheduling and reader costs. Separate these runs from
ordinary timing comparisons.

```powershell
$dir = Join-Path $env:TEMP ('KnClr-' + [guid]::NewGuid().ToString('N'))
$log = "$dir.jsonl"
$witness = (New-Item -ItemType Directory -Path "$dir-witness").FullName
$ticket = python -I -B tools/measure-hunt-clr-workload.py capture-pairs --directory $dir --exe $exe --checkpoint-log $log --native-witness-dir $witness --worker-timing --pairs 2 --rounds 2 --pause-ms 2500 --per-gap 1 | ConvertFrom-Json
if ($LASTEXITCODE -ne 0) { throw 'No final ticket. Preserve the log and external records.' }
```

Keep the checkpoint log, external notices and reader starts under
independent custody. Keep the study originals, including `hunt.json`
and `hunt.json.publication.json` for the open observation. A native
notice commits to the latter file. Hash the start record on receipt
from trusted storage. These digests cannot authenticate a writer or
protect a replaced set of originals and receipts.

The first observation has worker-ready index 3 in this plan. To
inspect its publication after capture or interruption, read the
fourth complete log line and the matching external records. Use the
original paths, even when the controller produced no final ticket.

```powershell
$lines = [IO.File]::ReadAllText($log) -split "`n"
if ($lines.Count -lt 5) { throw 'Missing receipt 3' }
$receipt = $lines[3] | ConvertFrom-Json
$pin = $receipt.clr_checkpoint_sha256
if ($receipt.schema -ne 'kn.hunt_clr_checkpoint_receipt.v1' -or $receipt.clr_checkpoint_index -ne 3 -or $pin -cnotmatch '\A[0-9a-f]{64}\z') { throw 'Invalid receipt 3' }
$notice = [IO.File]::ReadAllText((Join-Path $witness "$pin.hunt-witness"))
if ($notice -cnotmatch "\Ahunt-native-publication $pin ([0-9a-f]{64})\n\z") { throw 'Missing or conflicting notice' }
$nativePin = $Matches[1]
$start = Join-Path $witness "$pin.clr-start.json"
$startPin = (Get-FileHash -LiteralPath $start -Algorithm SHA256).Hash.ToLowerInvariant()
$result = python -I -B tools/measure-hunt-clr-workload.py replay-pairs --directory $dir --exe $exe --checkpoint 3 --sha256 $pin --native-publication $nativePin --reader-start $start $startPin | ConvertFrom-Json
if ($LASTEXITCODE -ne 1 -or $result.schema -ne 'kn.hunt_clr_publication_replay.v1' -or $result.complete -ne $false) { throw 'Native recovery failed' }
$result.clr_native_publication.clr_native_observation | Format-List recorded_rounds, report_publication_witnessed
$result.clr_checkpoint_replay | Format-List sealed_clr_arms, sealed_clr_requests, unsealed_clr_requests
```

A missing start record leaves the publisher generation unconfirmed.
In that case omit the two start assignments and `--reader-start` with
both arguments. A conflicting start is a failed check. Without an
independent notice, use plain checkpoint replay. A missing notice
cannot establish whether publication occurred.

Only an open observation accepts a native digest. Success returns 1
because the paired study is incomplete at this checkpoint. Exit 2
rejects invalid evidence. Check `publisher_generation_confirmed` and
the inner observation's own timing coverage separately. Neither a
closed worker trace nor an exit sample is required for the open
observation. Its requests, terminal counters and comparisons stay
outside the sealed totals, including in batch replay.
[Windows interruption exercise](VALIDATION.md#native-clr-publication-recovery-on-2026-12-21)

### Recover CLR replies and reader exit costs

On current `main`, add `--progress-log` to paired checkpoint capture
to retain verified arithmetic replies and observed reader exits. Use
a new path outside the study, separate from the checkpoint log and
the optional native witness directory. Keep both logs under independent
custody. The extra writes and waits can change scheduling. Group these
runs by `clr_progress_recording` in the plan, replay or batch settings
when comparing timings. Ordinary paired runs keep their earlier formats.

Use a trusted x64 reader in `$exe`. This example also requests
[the native publication](#recover-a-native-clr-publication).
Omit the witness directory and its option for progress alone.

```powershell
$dir = Join-Path $env:TEMP ('KnClrProgress-' + [guid]::NewGuid().ToString('N'))
$log = "$dir.jsonl"
$progressLog = "$dir.progress.jsonl"
$witness = (New-Item -ItemType Directory -Path "$dir-witness").FullName
$ticket = python -I -B tools/measure-hunt-clr-workload.py capture-pairs --directory $dir --exe $exe --checkpoint-log $log --progress-log $progressLog --native-witness-dir $witness --worker-timing --pairs 2 --rounds 2 --pause-ms 2500 --per-gap 1 | ConvertFrom-Json
if ($LASTEXITCODE -ne 0) { throw 'No final ticket. Preserve the log and external records.' }
```

To inspect the first observation with or without a final ticket,
retain the original study and logs. Select the last complete progress
receipt for checkpoint 3 in this plan. Use a different worker-ready
index to inspect another arm. A torn final line has no authority to
extend the selected prefix. With no complete progress receipt, use
[checkpoint replay](#replay-a-clr-checkpoint-after-interruption).

```powershell
$lines = [IO.File]::ReadAllText($log) -split "`n"
if ($lines.Count -lt 5) { throw 'Missing receipt 3' }
$receipt = $lines[3] | ConvertFrom-Json
$pin = $receipt.clr_checkpoint_sha256
if ($receipt.schema -ne 'kn.hunt_clr_checkpoint_receipt.v1' -or $receipt.clr_checkpoint_index -ne 3 -or $pin -cnotmatch '\A[0-9a-f]{64}\z') { throw 'Invalid receipt 3' }
$lines = [IO.File]::ReadAllText($progressLog) -split "`n"
$note = $null
for ($i = 0; $i -lt $lines.Count - 1; ++$i) {
    $entry = $lines[$i] | ConvertFrom-Json
    if ($entry.schema -ne 'kn.hunt_clr_progress_receipt.v1') { throw 'Invalid progress receipt' }
    if ($entry.clr_checkpoint_sha256 -ceq $pin) { $note = $entry }
}
if (!$note) { throw 'No confirmed progress for checkpoint 3' }
$view = python -I -B tools/measure-hunt-clr-workload.py replay-pairs --directory $dir --exe $exe --checkpoint 3 --sha256 $pin --progress $note.clr_progress_count $note.clr_progress_sha256 | ConvertFrom-Json
if ($LASTEXITCODE -ne 1 -or $view.schema -ne 'kn.hunt_clr_progress_replay.v1' -or $view.complete -ne $false) { throw 'Progress replay failed' }
$view.clr_arm_progress | Format-List clr_acknowledged_requests, clr_unconfirmed_requests
$view.clr_arm_progress.clr_reader_exit.clr_reader_cost
```

The progress count is a line count within one arm. For this observation
the first two lines record the initial control and scheduled reply.
Line 3 records the reader exit before the controller reads stdout.
Line 4 records the final control. Baselines have only replies. The two
request counts describe the open arm alone. Unconfirmed requests may
have run without a durable reply. A missing exit leaves costs unknown.

Use the following additional check when you also have the independently
retained notice and start described above.

```powershell
$notice = [IO.File]::ReadAllText((Join-Path $witness "$pin.hunt-witness"))
if ($notice -cnotmatch "\Ahunt-native-publication $pin ([0-9a-f]{64})\n\z") { throw 'Missing or conflicting notice' }
$nativePin = $Matches[1]
$start = Join-Path $witness "$pin.clr-start.json"
$startPin = (Get-FileHash -LiteralPath $start -Algorithm SHA256).Hash.ToLowerInvariant()
$result = python -I -B tools/measure-hunt-clr-workload.py replay-pairs --directory $dir --exe $exe --checkpoint 3 --sha256 $pin --progress $note.clr_progress_count $note.clr_progress_sha256 --native-publication $nativePin --reader-start $start $startPin | ConvertFrom-Json
if ($LASTEXITCODE -ne 1 -or $result.schema -ne 'kn.hunt_clr_progress_replay.v1' -or $result.complete -ne $false) { throw 'Combined recovery failed' }
$result.clr_native_publication.clr_native_observation | Format-List recorded_rounds, report_publication_witnessed
$result.clr_checkpoint_replay | Format-List sealed_clr_arms, sealed_clr_requests, unsealed_clr_requests
```

Only a worker-ready checkpoint from a registered progress plan accepts
`--progress COUNT SHA256`. Both forms return 1 on a verified partial
result and 2 on error. The selected prefix in `progress.jsonl` is
sufficient for the open arm. A combined check also requires the
native originals. The controller's observed interval ends at the
post-wait clock reading. CPU and I/O counters come from the process
handle. The open arm cannot supply a verified JIT event, an eligible
comparison or costs for the sealed batch totals. Keep the progress
files and reports private.
[Interruption results](VALIDATION.md#clr-replies-and-reader-exits-on-2026-12-21)

### Measure CLR progress recording costs

Use `capture-pairs --compare-progress` on current `main` with 4 or 8
pairs and new, separate checkpoint and progress logs. The study uses
one compiled worker, one pinned reader, one schedule and one boot.
In each block of four pairs, progress recording is off, on, on, off.
The reader runs in the second arm of odd pairs and the first arm of
even pairs. Checkpointing remains on throughout the study.

Set `$exe` to the trusted local x64 reader. Retain the ticket and both
logs independently. Keep every original study file private.

```powershell
$dir = Join-Path $env:TEMP ('KnClrCompare-' + [guid]::NewGuid().ToString('N'))
$checks = "$dir.checkpoints.jsonl"
$receipts = "$dir.progress.jsonl"
$ticket = python -I -B tools/measure-hunt-clr-workload.py capture-pairs --exe $exe --directory $dir --pairs 4 --rounds 3 --pause-ms 1600 --per-gap 4 --worker-timing --checkpoint-log $checks --progress-log $receipts --compare-progress | ConvertFrom-Json
if ($LASTEXITCODE -ne 0) { throw 'No final ticket. Preserve the study and both logs.' }
$view = python -I -B tools/measure-hunt-clr-workload.py replay-pairs --exe $exe --directory $dir --sha256 $ticket.study_sha256 | ConvertFrom-Json
if ($LASTEXITCODE -notin 0,1 -or !$view.clr_progress_comparison) { throw 'Comparison replay failed' }
$view | Format-List complete, matched_pairs, registered_pairs
$group = $view.clr_progress_comparison.observe
$group | Format-List registered_serials, sealed_serials, eligible_serials, plain, logged
$group.clr_recording_metrics.scheduled_branch_ns | Format-List samples, plain, logged, delta
$group.clr_recording_metrics.cpu_100ns | Format-List samples, plain, logged, delta
```

For each role, pair 3 is compared with pair 1, then pair 2 with
pair 4. A second block repeats the order with four added to each
number. Each comparison uses the same request serial and the same
position relative to the reader. Every `delta` is logged minus plain.
The tool subtracts before calculating nearest-rank percentiles.

- `registered_serials` counts planned comparisons per role.
  `sealed_serials` requires both arms. `eligible_serials` also
  requires both arms to qualify under the paired study rules.
  Missed slots and requests outside their intended scan gap remain
  visible even when their counterpart has yet to seal.
- `scheduled_branch_ns` covers the controller's work immediately
  after validating a scheduled reply. Logging includes preparing the
  event and flushing its local record and external receipt. The same
  QPC readings bracket the disabled branch. The initial and final
  controls use `control_branch_ns`. `exit_branch_ns` covers recording
  the reader exit. File setup and the later integrity check are outside
  these intervals.
- `request_ns` ends at the reply. `dispatch_lag_ns` starts at the
  scheduled dispatch time. Both retain matched sealed observations
  even after a missed deadline. Metrics beginning with `eligible_`
  use only qualifying comparisons. A missing series has no samples.
- Reader CPU, elapsed time, I/O and peak working set use one sample
  per matched pair of reader runs with both values available.
  The progress files are written by the controller. Its I/O is outside
  the reader counters. The wait ends before reading stdout in both
  settings.

The comparison is also available in the batch row's `workload_metrics`.
For [checkpoint replay](#replay-a-clr-checkpoint-after-interruption),
only sealed arms enter comparison statistics. Open-arm `--progress`
requires a pair assigned to logging. An incomplete final study
returns 1 with its measurements retained. Invalid evidence returns 2
on direct replay. [Windows observations and limits](VALIDATION.md#clr-progress-recording-costs-on-2026-12-21)

## Measure image-path hunt cost during a Freedoom timedemo

The Windows x64 benchmark plays the built-in two-player DEMO2 from
Freedoom Phase 2 in Crispy Doom. Both arms use the same IWAD, software
renderer, dummy SDL video driver, disabled sound and fresh configuration.
The plan registers every pair before the first launch and alternates which
arm runs first. Only the observed arm starts KnLiveDbg.

Download the two original ZIP files to one local directory. The benchmark
checks both release digests before extracting the game. The engine digest is
`c04feca63c00fd4c381c53cce8444a2bb520020be38368ce80da60484c94f2ab`.
The game digest is
`3f9b264f3e3ce503b4fb7f6bdcb1f419d93c7b546f4df3e874dd878db9688f59`.
[Crispy Doom 7.2 Windows build](https://github.com/fabiangreffrath/crispy-doom/releases/tag/crispy-doom-7.2)
and [Freedoom 0.13.0 release and checksums](https://github.com/freedoom/freedoom/releases/tag/v0.13.0)

```powershell
$exe = 'x64/Release/KnLiveDbg.exe'
$assets = Join-Path $env:TEMP ('KnGameAssets-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $assets | Out-Null
gh release download crispy-doom-7.2 --repo fabiangreffrath/crispy-doom --pattern crispy-doom-7.2.0-win64.zip --dir $assets
if ($LASTEXITCODE) { throw 'Crispy Doom download failed' }
gh release download v0.13.0 --repo freedoom/freedoom --pattern freedoom-0.13.0.zip --dir $assets
if ($LASTEXITCODE) { throw 'Freedoom download failed' }
$study = Join-Path $env:TEMP ('KnGame-' + [guid]::NewGuid().ToString('N'))
$capture = python -I -B tools/measure-hunt-game-cost.py capture --exe $exe --assets $assets --directory $study --pairs 2 --rounds 3 --pause-ms 50 | ConvertFrom-Json
if ($LASTEXITCODE) { throw 'Game study capture failed' }
python -I -B tools/measure-hunt-game-cost.py replay --directory $study --sha256 $capture.study_sha256
```

Save the printed study digest separately. Keep the directory private.
Replay reads the original demo, game logs, terminal process counters, hunt
and native publication receipt after the processes have exited. It needs
only the study directory and its digest. Each launch has a 30-second
deadline by default. An interrupted capture retains its plan and any sealed
arms. A final study digest is available after all registered arms return.

Leave earlier v1 timedemo logs under their original names. Replay
recognizes `game.out`, `game.err` and `reader.err` as the earlier names
for `game.stdout.log`, `game.stderr.log` and `reader.stderr.log`. Keep
`hunt.json` and `receipt.json` with the original logs. The same command
handles both conventions. A study mixing conventions, containing
unregistered copies of recognized files or supplying null digests fails
verification. A failed arm may lack logs. Keep all of these files private
and send output to separate files outside the study.

The original demo contains 5,444 game ticks on MAP10. Replay verifies that
count against the engine's timedemo completion line and checks the reported
throughput using the engine's 35 Hz clock. Crispy Doom exits with status
`0xffffffff` for a completed timedemo and for engine errors. The terminal
line, map and renderer diagnostics distinguish a completed run.
[Engine timedemo completion](https://github.com/fabiangreffrath/crispy-doom/blob/crispy-doom-7.2/src/doom/g_game.c#L3624-L3641)

Both arms must witness the renderer expanding its wall-segment array.
The observed arm starts the reader after that line appears. Replay checks
the boot and process generation in the native hunt, the scan QPC brackets,
and a second game-log prefix and liveness sample after the reader exits.
This places the reader during the rendered demo. The engine reports elapsed
timedemo ticks and average throughput. Displayed frames, input latency and
per-frame timing require a separate measurement.

Each matched pair reports the observed value minus its baseline. Game
metrics include elapsed QPC time from launch through exit, terminal user
and kernel CPU time, Windows process I/O operations and bytes, peak working
set and working set at the renderer marker. The marker sample precedes the
hunt. The reader's own terminal accounting appears on each observed arm.
I/O counts include file and device activity. Each median has its own count
of pairs with available counters.

`published_investigations` counts linked investigations in the retained,
reconciled hunts. `hunt_totals` uses observed arms with a completed demo
and a complete hunt inside its window. Its exposure is the native reader's
verified process time. A missing denominator leaves the rate null.
Capture exits 0 when the study is sealed. Replay exits 0 for a fully
matched schedule, 1 for an incomplete comparison and 2 for invalid evidence.
[Measured costs and limits](VALIDATION.md#paired-freedoom-timedemo-cost)

## Compare paced Freedoom frames with and without an image-path hunt

The Windows x64 collector plays Crispy Doom's built-in Freedoom Phase 2
DEMO2 at normal speed. A pair uses the same demo, renderer and window
length. Each game gets fresh configuration and runs to exit. Only the
observed arm runs the image-path reader. The plan fixes the order before
the first game starts and reverses it on each successive pair. The
default two pairs take about eleven minutes of playback.

Use the two ZIP files from the preceding timedemo procedure and the x64
console executable from PresentMon 2.6.1. Run the following in a PowerShell
with the x64 Visual C++ build environment loaded. The collector verifies
the original ZIP files and PresentMon digest. Save both receipt digests
separately from the private study directory.
[Game ZIPs and digests](#measure-image-path-hunt-cost-during-a-freedoom-timedemo) · [PresentMon 2.6.1 release](https://github.com/GameTechDev/PresentMon/releases/tag/v2.6.1)

```powershell
$exe = 'x64/Release/KnLiveDbg.exe'
$assets = 'C:\bench\game-inputs'
$pm = Join-Path $assets 'PresentMon-2.6.1-x64.exe'
if (!(Test-Path -LiteralPath $pm)) {
    gh release download v2.6.1 --repo GameTechDev/PresentMon --pattern PresentMon-2.6.1-x64.exe --dir $assets
    if ($LASTEXITCODE) { throw 'PresentMon download failed' }
}
$source = Join-Path $assets 'game-frame-source.exe'
$obj = Join-Path $assets 'game-frame-source.obj'
cl /nologo /std:c++17 /W4 /WX /EHsc /O2 "/Fe:$source" "/Fo:$obj" tools/game-frame-source.cpp /link advapi32.lib tdh.lib
if ($LASTEXITCODE) { throw 'Graphics source reader build failed' }
$study = Join-Path $env:TEMP ('KnFrames-' + [guid]::NewGuid().ToString('N'))
$frames = @('--source-reader', $source, '--presentmon', $pm, '--directory', $study)
$capture = python -I -B tools/measure-hunt-game-frames.py capture @frames --exe $exe --assets $assets --pairs 2 --rounds 3 --pause-ms 1000 --window-ms 15000 --timeout-ms 210000 | ConvertFrom-Json
if ($LASTEXITCODE) { throw 'Frame study capture failed' }
python -I -B tools/measure-hunt-game-frames.py replay @frames --sha256 $capture.study_sha256
```

Each arm requests its own Windows graphics ETW session before launching
the game. A denied session leaves that arm in the registered count.
The collector waits for MAP10 and the game's wall-segment diagnostic,
enables the presentation providers and allows one second of warm-up.
The first QPC sample after the opening ETW marker starts the fixed window.
The collector witnesses the game still running across both markers,
allows half a second for trailing events and then stops its session.
For an observed arm the reader, all registered rounds and its live-game
exit witness must fit inside the same window. Frame statistics cover the
whole window. The hunt's verified exposure is the time its native rounds
actually observed the game generation. Replay checks the renderer
that SDL recorded, the game and reader generations, ETL clock, marker
bytes, loss counters and final session query. A software control can be
registered with `--renderer dummy`.

* **Submission interval** measures elapsed time between consecutive
  verified Present starts on the game's single DXGI swap chain. The Windows
  reader checks the caller, flags, successful return and API duration
  against PresentMon's submission-only pass. Both starts must be inside
  the window. Missing or inconsistent calls leave the arm unqualified.
* **Display-sync delay** measures the time from a verified Present start
  to a VSync or HSync event in the same window. PresentMon's display pass
  must identify the frame and its delay must land on one original kernel
  sync event. The result includes a count of witnessed frames. Dropped
  frames, flips, queue completions, missing times and endpoints after the
  window have separate counts. Optical panel response and input-to-photon
  latency require their own measurements.

Every pair reports the observed median and nearest-rank p95 minus the
corresponding baseline statistic. The summary takes the median of those
paired differences. Submission and display delay each have a denominator.
Capture exits 0 after sealing the study, including a schedule with denied
arms. Replay exits 0 when every pair yields both metrics, 1 when either
comparison is incomplete, and 2 when an original or its digest fails
validation. The JSON from exit 1 includes every verified comparison.

If the collector terminates, its process job ends the game and reader.
Its graphics worker stops the session when the command pipe closes. If
the worker also terminates, recover using the SHA-256 of the original
`plan.json`. Recovery checks the collector's process generation and
verifies the session name, GUID and ETL path before stopping it. To retain
the digest before capture returns, read it in a second terminal after
`plan.json` appears and save it outside the study directory. The same
recovery command can be run again to verify session absence.

```powershell
$planPin = (Get-FileHash -Algorithm SHA256 -LiteralPath (Join-Path $study 'plan.json')).Hash.ToLowerInvariant()
# Retain $planPin when the plan is published. Use that value after an interruption.
python -I -B tools/measure-hunt-game-frames.py recover --directory $study --plan-sha256 $planPin
```

The ETLs can contain graphics events from other processes. Replay selects
the registered game. Keep the originals, process records, hunt receipts
and registered executables private. Replay runs both decoders offline.
To exercise the display path on a host without a display-sync source,
place the six `test_case_*.etl` files and their `_v1.csv` references
from the pinned Intel revision in a directory and run the source checks.
[Original trace and CSV directory](https://github.com/GameTechDev/PresentMon/tree/95d0312ab564d89f4b98278a3501ba347259f6cb/Tests/Gold)

```powershell
$gold = 'C:\bench\graphics-gold'
python -I -B tools/test-game-frame-sources.py --gold $gold --source-reader $source --presentmon $pm
```

The manual `game-frames` workload builds the native
reader and runs the paired study on Windows Server 2025.
[Measured frame intervals and display coverage](VALIDATION.md#paired-image-path-hunts-during-paced-freedoom)

## Compare an image-path hunt across successive Freedoom maps

One game process plays the built-in demo sequence at normal speed. The
default comparison follows MAP03 → MAP10 → MAP22 → MAP23 → MAP03 in
each of four games. The second pair reverses the order of the baseline
and observed runs. The game continues through its title and credit
screens between demos. The collector stops its own game on the final
registered map entry. Map-to-map elapsed time includes those screens.
[Crispy Doom demo sequence](https://github.com/fabiangreffrath/crispy-doom/blob/crispy-doom-7.2/src/doom/d_main.c)

The following commands use the x64 reader built from the current source
tree and the game ZIPs and graphics decoders from the preceding
procedure. In PowerShell, capture the checkpoint digests
in a new file alongside the private study directory. Allow about
35 minutes of playback for the default four games, plus time for replay.
[Inputs and decoder build](#compare-paced-freedoom-frames-with-and-without-an-image-path-hunt)

```powershell
$study = Join-Path $env:TEMP ('KnRotation-' + [guid]::NewGuid().ToString('N'))
$journal = "$study-receipts.txt"
$rotation = @('--directory', $study, '--source-reader', $source, '--presentmon', $pm)
$ticket = python -I -B tools/measure-hunt-game-rotation.py capture @rotation --exe $exe --assets $assets --checkpoint-log $journal --pairs 2 --map-intervals 4 --rounds 45 --pause-ms 10000 --window-ms 12000 --timeout-ms 650000 | ConvertFrom-Json
if ($LASTEXITCODE) { throw 'Game rotation capture failed' }
python -I -B tools/measure-hunt-game-rotation.py replay @rotation --sha256 $ticket.study_sha256
```

The plan fixes the binaries, four original demos, pair order, map count,
reader cadence and per-map graphics window before the first launch.
`--map-intervals` accepts 2 through 32 successive entries after the
first. For a headless process-cost study, use `--renderer dummy` and omit
both graphics decoder arguments and `--window-ms` from capture. Replay
of that study needs only its directory and original digest.

The one-hour confirmation used `--renderer dummy --pairs 1 --map-intervals 30
--rounds 64 --pause-ms 59000 --timeout-ms 4400000` with a new study
directory and checkpoint log. It required the lower elapsed bound between
the first and last entries to reach 3,600 seconds in each game, plus at
least 3,600 verified process-seconds in the observed game. Check those
durations from the original clocks. Map transitions vary, so also check
which whole reads fall inside each registered interval.
[One-hour confirmation](VALIDATION.md#one-hour-confirmation-with-59-second-sampling)

Replay brackets each complete map-entry line in the game's original
diagnostic between two performance-counter reads. It checks that each
snapshot came from the same live game generation and reconciles it with
the counters on the terminated process handle. Each interval reports
user and kernel CPU time, I/O counters, the change in working set and
the increase in the process's lifetime peak between samples. A missing counter stays
null. The observed-minus-baseline time range uses the earliest possible
observed duration minus the latest baseline duration for its lower end
and the latest observed duration minus the earliest baseline duration
for its upper end. The range reflects timing uncertainty in the log reads.

The observed game must contain every registered native round. At least
one whole round must fit between the upper bound of one map entry and
the lower bound of the next, and the reader must finish by the
earliest possible last entry. Replay shows the number of rounds assigned
to each interval and how many could not be assigned. The investigation
rate uses only verified exposure in qualified observed games. A native
enrollment failure with an unavailable boot identity stays in the report
with zero attributed rounds. A conflicting boot identity invalidates
the evidence.

With graphics enabled, each map gets its own ETW session. A submission
comparison needs one verified DXGI stream in both runs and a whole
native round inside the observed window. A display-delay comparison
also needs a matching OS sync event. The report counts complete
rotation pairs, paired submission windows and paired display windows
independently. In an interrupted interval, `pending_interval` retains the
last witnessed map and any graphics admission result. Keep the ETLs,
process records, native receipts and checkpoint digests private.

Capture exits 0 after publishing the final study. Replay exits 0 when
all requested comparisons are available, 1 with partial measurements,
and 2 on an invalid original or digest. After an interruption, use a
checkpoint digest the collector emitted while running. The collector
flushes each digest to the new external file supplied with
`--checkpoint-log`, or prints it to standard error when the argument is
omitted. For example,
checkpoint 2 covers the first two finished games. Slots beyond that
checkpoint have status `outside_checkpoint`. Recovery verifies that the
registered collector exited and checks each named ETW session against
its original GUID and file path. It can be repeated to verify absence.

```powershell
$entry = (Select-String -LiteralPath $journal -Pattern 'game-rotation-checkpoint 2 ([0-9a-f]{64}) ([0-9a-f]{64})' | Select-Object -First 1).Matches[0]
$planPin = $entry.Groups[1].Value
$checkpointPin = $entry.Groups[2].Value
python -I -B tools/measure-hunt-game-rotation.py replay @rotation --checkpoint 2 --sha256 $checkpointPin
python -I -B tools/measure-hunt-game-rotation.py recover --directory $study --plan-sha256 $planPin
```

The manual `game-rotation` workflow exercises the four-map comparison
and interruption controls on Windows Server 2025.
[Measured rotation coverage](VALIDATION.md#image-path-hunts-across-successive-freedoom-maps)

## Measure image-path hunt cost during a Defender custom scan

This Windows comparison runs Microsoft Defender Antivirus against a private
folder of ordinary CSV files in ZIP archives. Each arm gets a new folder
with the same archive bytes. The plan fixes the number of pairs, the files,
the reader binary and the scan cadence before the first launch. Baseline
and observed arms alternate which runs first. By default the observed arm queries the
image path of its own `MpCmdRun.exe` client after Defender reports that
the custom scan has started.

Use the x64 Release reader and the repository's EVTX dependencies. The
following commands create a Python environment and a new private study.

```powershell
$venv = Join-Path $env:TEMP ('KnDefenderEnv-' + [guid]::NewGuid().ToString('N'))
python -m venv $venv
if ($LASTEXITCODE) { throw 'Python environment creation failed' }
$python = Join-Path $venv 'Scripts/python.exe'
& $python -m pip install --only-binary=:all: -r tools/requirements-native-event-reader.txt
if ($LASTEXITCODE) { throw 'EVTX reader installation failed' }
$study = Join-Path $env:TEMP ('KnDefenderScan-' + [guid]::NewGuid().ToString('N'))
$capture = & $python -I -B tools/measure-hunt-defender-cost.py capture --exe x64/Release/KnLiveDbg.exe --directory $study --pairs 2 --archives 32 --rounds 3 --pause-ms 50 | ConvertFrom-Json
if ($LASTEXITCODE) { throw 'Defender study capture failed' }
& $python -I -B tools/measure-hunt-defender-cost.py replay --directory $study --sha256 $capture.study_sha256
```

Retain the study digest separately. Replay reads the saved files after the
clients exit. It checks all 96 CSV documents per registered archive and
matches each arm's copy by SHA-256. The scan client comes from the running
service's platform directory. The CLI requests a custom scan only for its
owned folder. A short measurement deadline permits the client to finish
the scan. If its terminal record cannot be confirmed, subsequent slots are
reported as unissued. An inactive antivirus is recorded at admission.
[Microsoft Defender command-line reference](https://learn.microsoft.com/en-us/defender-endpoint/command-line-arguments-microsoft-defender-antivirus)

Add `--loose-csv` to materialize each archive member as a separate CSV in
the same folder. The v2 plan registers both representations before launch.
Capture holds the files during the scan. Replay verifies the names and
contents of every loose document against the registered archive workload.
Archive-only v1 studies retain their original replay format.

With `--service-read-start`, the v3 plan also permits a live service read
to start the observer while its client is running. Both arms collect two
Windows counter samples after the scanner opens. The PID and process
start must match and cumulative read bytes must increase. The first
available signal wins. An unavailable read counter leaves the event
trigger in effect. Other service activity can advance this counter, so
the paired cost and investigation rate still require the full reader
interval inside the independently retained Defender scan. Replay checks
the counter types, process generation and QPC sample order.

Before each scan the client checks the exclusion status of its own input
folder. A confirmed exclusion leaves the scan events and any reader output
in the report and excludes that arm from paired costs and the investigation
rate. An unprivileged check can return an unknown status. A folder result
describes the folder at the time of the check. [Microsoft's exclusion check](https://learn.microsoft.com/en-us/defender-endpoint/configure-exclusions-microsoft-defender-antivirus)

Replay checks the Defender Operational channel's start and terminal records
against a separate decoder of the original EVTX. It matches the registered
folder, scan GUID, service PID, provider, host, record order and product
version. A completed custom scan identifies the folder. The event supplies
no per-file decision or count of archive entries inspected. A competing
start for the same folder prevents attribution. A changed service PID,
a different recorded process start time or a change in product, engine
or signature version excludes the affected pair.
[Defender scan events](https://learn.microsoft.com/en-us/defender-endpoint/troubleshoot-microsoft-defender-antivirus)

The native publication receipt identifies the original image-path hunt.
Its PID and creation FILETIME must match the client, and its scan windows
must fit inside the reader's QPC interval. The controller brackets its
precise UTC readings with QPC. The interval must agree within 2 ms, and
the final reading must precede the provider's completion time by at least
2 ms. The investigation rate uses verified client process-seconds in
qualified observed arms. Missing exposure leaves the rate null.

Each pair reports observed minus baseline. Defender's event timestamps
measure scan elapsed time. Terminal client and reader handles supply their
own CPU, memory and I/O accounting. Raw Windows performance counters for
`MsMpEng` supply service CPU, I/O bytes and working-set change across the
controller's two collection calls. PID and raw process start must agree
at both ends. These counters include other work in the service during
the same interval. A missing counter leaves its cost empty. Each median
reports how many pairs supplied that metric.
[Windows raw counter API](https://learn.microsoft.com/en-us/windows/win32/api/pdh/nf-pdh-pdhgetrawcountervalue)

Capture exits 0 when all registered outcomes have been sealed. Replay
exits 0 for a fully matched schedule, 1 for an incomplete comparison
and 2 for invalid input. Keep the directory private. Its events and
original logs include local paths and Windows identities.
[Measured costs and limits](VALIDATION.md#paired-microsoft-defender-custom-scans)

## Recover a hunt study after interruption

Add `--journal <new-directory>` to a registered image-path capture. Save its
standard error separately from the journal. Each `hunt-journal` line gives
the sequence, event, attempt and SHA-256 of a checkpoint already published
to disk. During capture Windows holds acknowledged files against writes and
deletion. Keep the original plan digest and a checkpoint digest obtained
during capture. They let a fresh process recover the study up to that event,
including after the targets exit.

This PowerShell example uses the plan, executable and private directory from
the preceding example. It gives each capture a new directory and redirects
the native streams directly to files. The notice log can be read after a
forced stop even if the final package was never published.

```powershell
$trial = Join-Path $dir ([guid]::NewGuid().ToString('N'))
[void][IO.Directory]::CreateDirectory($trial)
$journal = Join-Path $trial 'journal'
$notices = Join-Path $trial 'witness.log'
$package = Join-Path $trial 'package.json'
$captureReceipt = Join-Path $trial 'capture.json'
$arguments = '-I -B "{0}" capture --plan "{1}" --plan-sha256 {2} --exe "{3}" --output "{4}" --journal "{5}"' -f (Resolve-Path $tool).Path,$plan,$registration.plan_sha256,$exe,$package,$journal
Start-Process -FilePath (Get-Command python).Source -ArgumentList $arguments -RedirectStandardError $notices -RedirectStandardOutput $captureReceipt -WindowStyle Hidden -Wait
$last = Get-Content -LiteralPath $notices | Where-Object { $_ -match '^hunt-journal \d+ (registered|admitted|started|completed) \d+ [0-9a-f]{64}$' } | Select-Object -Last 1
if (-not $last) { throw 'No complete checkpoint notice was retained' }
$head = ($last -split ' ')[-1]
$at = @('recover', '--journal', $journal, '--plan-sha256', $registration.plan_sha256, '--head-sha256', $head)
python -B $tool @at
```

| State at the supplied checkpoint | Evidence available |
|---|---|
| `completed` | The supervisor retained the reader outcome. A timed-out or failed reader can have a completed checkpoint. |
| `reader_started_outcome_unknown` | Windows created the reader. The start record includes its PID, the available creation time and the image check. |
| `admitted_outcome_unknown` | The supervisor admitted this attempt. Its reader start has yet to be witnessed. |
| `no_admission_at_checkpoint` | The attempt occurs later in the plan and has no admission in this prefix. |

The report keeps all registered attempts and both finding and unresolved
target outcomes. `checkpointed_pair_recovery` counts replayable sources with
a verified native receipt over completed attempts that retained a source.
A zero denominator gives `null`. The planned and completed counts also cover
attempts without a source. A selected digest describes only its prefix.
Later activity requires a later witnessed digest. A missing or altered
record before the selected digest makes recovery fail.

For a completed attempt with `publication_receipt_sha256`, use the two
extraction commands below. Set `$n` to that attempt number. The independent
reader checks the original file against the exact receipt bytes.

```powershell
$source = Join-Path $trial 'recovered-source.json'
$receipt = Join-Path $trial 'recovered-publication.json'
$s = python -B $tool @at --get-source $n --destination $source | ConvertFrom-Json
if ($LASTEXITCODE -ne 0) { throw 'Could not recover the original source' }
$p = python -B $tool @at --get-publication $n --destination $receipt | ConvertFrom-Json
if ($LASTEXITCODE -ne 0) { throw 'Could not recover its publication receipt' }
python -B tools/replay-hunt-process-burden.py $source --sha256 $s.original_sha256 --latency --publication $receipt --publication-sha256 $p.original_sha256
```

Recovery returns 0 for a complete, timely study, 1 for valid partial
evidence and 2 on error. A successful extraction to a new file outside the
journal returns 0. When all attempts have outcomes, the report includes the
digest of the reconstructed v1 package. Use `--get-package --destination
<new-file>` to recover those bytes for the existing `replay` command.
Keep the capture receipt to verify
publication of the final package itself. The checkpoint files, witness log,
receipts and original sources contain private investigation evidence.
[Interrupted capture verification](VALIDATION.md#hunt-evidence-after-collector-and-target-exit)

## Recover a native hunt publication before collector completion

Use `capture --journal <new-directory> --native-witness-dir <existing-directory>`
to retain a publication even if the collector stops before recording the
reader's outcome. The witness directory must be outside the journal. The
reader publishes the native source and a descriptor in the journal, then
writes the descriptor digest to a new file in the witness directory. The
file name contains the admission digest. The descriptor binds that admission,
the reader's PID and creation FILETIME to the exact native receipt bytes.
The receipt identifies the source file and its publication interval.
The opt-in capture registers this protocol in a v2 journal header. The
final study package keeps its v1 format. Ordinary journal captures continue
to produce v1 checkpoints.

This example reuses the registered two-attempt plan above. The second
reader has ten seconds. It selects that reader's start checkpoint, even
when a later completed checkpoint exists. Keep the witness file and the
checkpoint notices in independent custody for recovery after a stop.

```powershell
$trial = Join-Path $dir ([guid]::NewGuid().ToString('N'))
$witnesses = Join-Path $trial 'witnesses'
[void][IO.Directory]::CreateDirectory($witnesses)
$journal = Join-Path $trial 'journal'
$notices = Join-Path $trial 'checkpoints.log'
$package = Join-Path $trial 'package.json'
$arguments = '-I -B "{0}" capture --plan "{1}" --plan-sha256 {2} --exe "{3}" --output "{4}" --journal "{5}" --native-witness-dir "{6}"' -f (Resolve-Path $tool).Path,$plan,$registration.plan_sha256,$exe,$package,$journal,$witnesses
Start-Process -FilePath (Get-Command python).Source -ArgumentList $arguments -RedirectStandardError $notices -RedirectStandardOutput (Join-Path $trial 'capture.json') -WindowStyle Hidden -Wait
$n = 2
$lines = Get-Content -LiteralPath $notices
$admit = $lines | Where-Object { $_ -match "^hunt-journal \d+ admitted $n [0-9a-f]{64}$" } | Select-Object -Last 1
$start = $lines | Where-Object { $_ -match "^hunt-journal \d+ started $n [0-9a-f]{64}$" } | Select-Object -Last 1
if (-not $admit -or -not $start) { throw 'Missing admission or start checkpoint' }
$admission = ($admit -split ' ')[-1]
$head = ($start -split ' ')[-1]
$notice = [IO.File]::ReadAllText((Join-Path $witnesses "$admission.hunt-witness")).Trim()
if ($notice -notmatch "^hunt-native-publication $admission ([0-9a-f]{64})$") { throw 'Different native witness' }
$native = $Matches[1]
$at = @('recover', '--journal', $journal, '--plan-sha256', $registration.plan_sha256, '--head-sha256', $head, '--native-publication', $n, $native)
python -B $tool @at
```

`native_publication.observations` contains the source replay with its
original publication receipt. With a matching reader generation and image
in the checkpoint, `publisher_generation_confirmed` is true. An admission-only
checkpoint can corroborate the admission and the native record's contents.
The publisher generation then remains unconfirmed. Recovery rejects an
unadmitted attempt, a different observed publisher, or a conflict with a
checkpointed source or receipt.

Use the preceding `--get-source` and `--get-publication` extraction commands
with this `$at` and `$n` to reproduce the native timing with the standalone
reader. Study completion, exit status, unresolved attempts and the
checkpointed-pair denominator still come from the collector's selected
checkpoint. A timeout can leave the witness directory empty. A stop
between the separate file publications can leave a source or descriptor
without an independent digest.
[Native publication and supervisor-stop verification](VALIDATION.md#native-hunt-publication-before-collector-completion)

## Verify a file against a publisher's release

For a case with task `publisher-target-bytes-match` and unit `case`, the
evaluator can decide whether the complete retained bytes match a named file in
a publisher's signed TUF targets list. Register the candidate, its acquisition
scope and the publisher reference in the existing corpus before assessment.
Keep the plan pin, the package receipt and a trusted root digest obtained
independently of the corpus. Install the optional verifier into the Python
environment used for this command with
`python -m pip install -r tools/requirements-publisher-truth.txt`.

The truth reference is a UTF-8 document. In `kn.benchmark_tuf_reference.v1`,
each of the four role fields holds the Base64 encoding of an original metadata
file. A `kn.benchmark_tuf_reference.v2` envelope also contains `root_updates`,
an array of 1 to 32 Base64-encoded successor roots in version order. The
`root` field always holds the original independently pinned root. The last
successor supplies the keys for `timestamp`, `snapshot` and `targets`.
Use `kn.benchmark_tuf_reference.v3` when a target is published by a delegated
role. Its `root_updates` array may be empty. Its `delegated_roles` object maps
each retained role name to the Base64 encoding of that original metadata file.
The signed parent determines which roles can authorize a given path.
Several cases can share a reference. The per-case hole map uses
`kn.benchmark_target_scope.v1`. Record the exact, case-sensitive target name,
the acquisition's declared file size in bytes and its sorted, nonoverlapping
missing intervals as pairs of zero-based offsets with an exclusive end.

This PowerShell example writes both inputs for a complete capture to a new
private working directory. Set `$metadata` to the directory containing the
four original JSON files. Use the initial root as `root.json` and the three
other roles from the revision being evaluated. Set `$rootUpdates` to an
ordered array of paths to successive root files, or `@()` for v1. For
example, for a v5 anchor and v16 terminal root in the same metadata directory,
use `$rootUpdates = @(6..16 | ForEach-Object { Join-Path $metadata "$_.root.json" })`.
For delegated verification, set `$delegatedRoles` to a hashtable of role
names and local files. For example, Sigstore's npm role can be supplied with
`$delegatedRoles = @{ 'registry.npmjs.org' = (Join-Path $metadata 'registry.npmjs.org.json') }`.
An empty hashtable or an unset variable keeps the v1/v2 format.
Set `$work` to the empty working directory,
`$targetName` to the signed name and `$capturedSize` to the whole-file size
recorded during acquisition. Use the recorded missing intervals for a capture
with gaps.

```powershell
$roleArgs = @()
if ((Test-Path variable:delegatedRoles) -and $null -ne $delegatedRoles) {
    foreach ($entry in $delegatedRoles.GetEnumerator()) {
        $roleArgs += @('--delegated-role', $entry.Key, $entry.Value)
    }
}
@'
import argparse, base64, json, sys
from pathlib import Path
metadata, work = map(Path, sys.argv[1:3])
def role_bytes(path):
    with path.open("rb") as stream:
        data = stream.read((1 << 20) + 1)
    if not 0 < len(data) <= 1 << 20:
        raise ValueError("role exceeds its size limit or is empty")
    return base64.b64encode(data).decode("ascii")

reference = dict(schema="kn.benchmark_tuf_reference.v1")
for role in ("root", "timestamp", "snapshot", "targets"):
    reference[role] = role_bytes(metadata / (role + ".json"))
parser = argparse.ArgumentParser(allow_abbrev=False)
parser.add_argument("updates", nargs="*")
parser.add_argument("--delegated-role", nargs=2, action="append", default=[])
args = parser.parse_args(sys.argv[5:])
if len(args.updates) > 32 or len(args.delegated_role) > 32:
    raise ValueError("too many root updates or delegated roles")
if args.updates or args.delegated_role:
    reference["schema"] = "kn.benchmark_tuf_reference.v2"
    reference["root_updates"] = [role_bytes(Path(p)) for p in args.updates]
if args.delegated_role:
    reference["schema"] = "kn.benchmark_tuf_reference.v3"
    reference["delegated_roles"] = {name: role_bytes(Path(p)) for name, p in args.delegated_role}
scope = dict(schema="kn.benchmark_target_scope.v1", target_path=sys.argv[3], file_bytes=int(sys.argv[4]), missing=[])
for name, document in (("publisher.json", reference), ("scope.json", scope)):
    encoded = json.dumps(document, separators=(",", ":")).encode("utf-8")
    if len(encoded) > 8 << 20:
        raise ValueError("document exceeds its size limit")
    with (work / name).open("xb") as out:
        out.write(encoded)
'@ | python -B - $metadata $work $targetName $capturedSize @rootUpdates @roleArgs
if ($LASTEXITCODE -ne 0) { throw 'Could not prepare publisher inputs' }
```

Register the SHA-256 of `publisher.json` as `truth_ref_sha256`, that of
`scope.json` as `holes_sha256` and the candidate's SHA-256 as
`artifact_sha256`. Supply these files to the corpus writer alongside any
assessment evidence, tool and configuration. To replay, set `$archive`,
`$pin` and `$plan` as in the retention example above. Set `$trustedRoot` to
the root metadata supplied by your independent trust source. Choose the UTC
instant for expiry checks explicitly. If a trusted source has already recorded
a minimum root version for this publisher, set `$minimumRootVersion` to that
positive decimal integer. Set it to `$null` to use only the pinned anchor and
the presented revisions. The date below is the instant used for the Sigstore study.

```powershell
$anchor = (Get-FileHash -Algorithm SHA256 -LiteralPath $trustedRoot).Hash.ToLowerInvariant()
$rootOptions = @()
if ($null -ne $minimumRootVersion) { $rootOptions += @('--minimum-root-version', $minimumRootVersion) }
$json = python -B tools/evaluate-corpus.py --archive-corpus $archive --sha256 $pin --plan-sha256 $plan --trusted-root-sha256 $anchor --verification-time 20261124T000000Z @rootOptions
$status = $LASTEXITCODE
if ($status -eq 2) { throw 'Publisher evaluation failed' }
$report = $json | ConvertFrom-Json
$report.adjudicated_per_planned_case
$report.coverage.cases | Select-Object case_id, declared_truth, publisher_truth, truth_reason
```

The verifier checks the exact initial root bytes against the independent pin
and verifies its own signature threshold. Every successor must increment the
version by one and meet both its predecessor's root signature threshold and
its own. Expired intermediate roots can still establish signature continuity.
The terminal root and all three release roles must be unexpired at the
selected instant. The timestamp binds the snapshot version and the snapshot
binds the targets version. Any supplied length and SHA-256 or SHA-512 digests
must also match. The report records the actual link fields and the number of
valid key IDs for each role. A version-only link remains visible. For a root
history, `root_rotation` records the starting version, the presented and
verified update counts, and the version and raw SHA-256 of the last root whose
signatures passed. The reference's top-level `status` records whether the
root and release metadata passed. The optional `--minimum-root-version`
applies to all three envelope versions and accepts decimal integers from 1
through 2⁶³−1. To check for rollback across runs, supply the observation
checkpoint described below. Discovering newer revisions and proving
historical publication require independent evidence.
[TUF root update rules](https://theupdateframework.github.io/specification/latest/#update-root)

For v3, read the individual case's `delegation_search` as well. The reader
checks the exact target path in signed order, starting at the top-level role.
It follows matching path patterns, path hash prefixes and succinct hash bins.
A terminating delegation cuts off later alternatives. A missing, invalid or
expired role on the search path suspends that lookup. Other target paths in
the same release can still resolve. The indices in `role_check_indices`
refer to the reference's zero-based `delegated_role_checks` list. Each entry
identifies the parent, child and result. Available evidence includes the raw
metadata digest, snapshot link, role version, signature threshold and expiry.
The lookup accepts 32 retained delegated roles and visits up to 32 per target.
Each role may declare up to 32 explicit children and 256 path selectors in
total. Role names may occupy up to 128 UTF-8 bytes.
[TUF target lookup](https://theupdateframework.github.io/specification/latest/#update-targets)

A positive file matches the signed length and every signed digest. A complete
file that differs is negative. The digest-only comparison returns unknown for
missing originals, unsupported digests, incomplete acquisition scopes and unlisted targets.
The acquisition size and hole map come from the registered case. The
publisher authenticates the target descriptor. Each decoded role and each
hole map may occupy up to 1 MiB. The reference envelope may occupy up to
8 MiB.

`kn.benchmark_publisher_report.v1` keeps every planned case, its registered
truth and imported outcome. A report that processes a v3 reference uses
`kn.benchmark_publisher_report.v2` and includes its target lookups. The
scoped and per-family metrics use the publisher-derived truths and
assessments backed by retained originals.
A missing assessment for a known positive stays in end-to-end recall. The
compact JSON report has a 32 MiB limit and escapes non-ASCII target names.
Exit 0 returns the report, including partial file observations. Exit 1
returns a report with a rejected reference or an incomplete delegation
search caused by missing or invalid metadata or the search bound. Exit 2
indicates invalid arguments, a missing verifier dependency, an archive
integrity failure or an I/O failure. The ordinary replay command continues
to score the submitted labels. [Sigstore file study](VALIDATION.md#publisher-file-comparisons-on-2026-11-24)

## Check a publisher update against a previous observation

Start with a separately trusted root digest and a v1, v2 or v3 reference.
Set `$python` to the interpreter with the publisher dependencies, `$firstReference`
to that file, `$firstTime` to its UTC observation time and `$firstHistory` to
a new private filename ending in `.knpubhistory`. This first observation
establishes the starting point for subsequent comparisons.

```powershell
$issued = & $python -B tools/advance-publisher-reference.py --reference $firstReference --trusted-root-sha256 $anchor --verification-time $firstTime --out $firstHistory
if ($LASTEXITCODE -ne 0) { throw 'First publisher observation failed' }
$firstCheckpoint = ($issued | ConvertFrom-Json).checkpoint_sha256
```

Record `$firstCheckpoint` independently of the distribution. For the next
observation, retrieve that digest as `$previousCheckpointSha256` and the
corresponding history file as `$previousHistory`. Set `$newReference` and
`$verificationTime` to the new release and observation time, and choose a
new output filename for `$publisherReference`.

```powershell
$issued = & $python -B tools/advance-publisher-reference.py --reference $newReference --trusted-root-sha256 $anchor --verification-time $verificationTime --previous $previousHistory --previous-checkpoint-sha256 $previousCheckpointSha256 --out $publisherReference
if ($LASTEXITCODE -ne 0) { throw 'Publisher update failed' }
$observation = $issued | ConvertFrom-Json
$observation.publisher_proof.publisher_history.transition
$nextCheckpoint = $observation.checkpoint_sha256
```

Use `$publisherReference` as the registered truth reference or the input to
image approval. Pass the **previous** checkpoint and the same UTC instant to
`evaluate-corpus.py` or `provision-image-approval.py`. Keep `$nextCheckpoint`
for the following update. Use the separate `publisher_reference_sha256` when
pinning the entire history file. Exit 1 from the issuing command returns a
rejected proof. Exit 2 reports an input, destination or delivery error. To
reproduce a receipt after losing the original inputs or stdout, use the
retained file and the same independently recorded trust inputs.

```powershell
$replayed = & $python -B tools/advance-publisher-reference.py --verify-history $publisherReference --trusted-root-sha256 $anchor --verification-time $verificationTime --previous-checkpoint-sha256 $previousCheckpointSha256
if ($LASTEXITCODE -ne 0) { throw 'Publisher history verification failed' }
($replayed | ConvertFrom-Json).checkpoint_sha256
```

The history file contains the exact previous and current references, each
bounded at 8 MiB. Its 48-byte header starts with the eight ASCII bytes
`KNPUBHS1`, followed by the previous and current time/length pairs.
Each pair holds a 16-byte ASCII UTC instant and a little-endian 32-bit byte
count. The first observation uses zero bytes throughout the previous pair.
The two unmodified references follow in the same order. The checkpoint
is SHA-256 over the ASCII string `kn.publisher.observation.v1`, one zero
byte, the 32-byte initial root digest, the 16-byte observation time and the
32-byte SHA-256 of that observation's exact reference.
The verifier rechecks the previous release at its recorded time, checks the
current release at the caller's time and requires time to move forward or
remain equal. Every update uses the same original root anchor and extends
the previously authenticated root history.

The signed timestamp, snapshot and targets versions may increase or stay
equal. Equal versions must retain the same signed content. Every name in
the previous signed snapshot must remain present at the same or a higher
version, including delegated roles outside the selected target's path.
For supplied delegated files the verifier also checks the snapshot link
and a chain of parent signatures. A role retained in both observations at
the same version must have the same signed content. A version-only link
leaves unobserved delegated bytes unspecified. Target lookup still checks
path, priority and expiry. An unchanged root history and signed timestamp
produce the transition `unchanged`.
[TUF timestamp checks](https://theupdateframework.github.io/specification/latest/#update-timestamp)
[TUF snapshot checks](https://theupdateframework.github.io/specification/latest/#update-snapshot)

A verified successor root can recover from an inflated online version. The
offline verifier resets the timestamp and snapshot floors when that root
withdraws a previous timestamp or snapshot signer's public key and the
previous signatures no longer meet the new quorum. Its proof records the
affected roles under `online_key_recovery`. Changing only key identifiers or
thresholds preserves the floors. Recovery compares decoded Ed25519 or
PEM public keys. An unrecognized representation preserves the floors.
All current signatures, links and expiry
checks still apply. [TUF root recovery](https://theupdateframework.github.io/specification/latest/#update-root)

The v3 publisher report records the observation and its transition. A required
predecessor pin rejects a bare JSON reference, a first observation or a
different predecessor. Keep the latest accepted pin in a trusted record.
Concurrent updates from the same predecessor can produce separate valid
observations. The operator selects which one to carry forward.

## Compare observed file ranges

A difference at one observed offset disproves whole-file equality even when
other bytes are missing. To make that comparison, retain the full publisher
file alongside the capture. The evaluator checks its length and every signed
SHA-256 or SHA-512 digest under the selected TUF target name. The same root,
delegation and predecessor checks used for complete files apply here.
[TUF target verification](https://theupdateframework.github.io/specification/latest/#fetch-target)

Use `kn.benchmark_corpus.v2` for the plan. Set `$capture` to the candidate
file, `$holeMap` to its v1 target scope, `$publisherMetadata` to the signed
metadata reference and `$publisherFile` to a separately obtained complete
copy of that target. The target scope's `file_bytes` is the logical length
of the file. Its missing intervals use original file offsets.

```powershell
$case = [ordered]@{
    id = 'file-range'
    family = 'saved-file'
    independence_group = 'one-acquisition'
    partition = 'development'
    layer = 'independent_comparison'
    task = 'publisher-target-bytes-match'
    unit = 'case'
    truth = 'unknown'
    artifact_sha256 = (Get-FileHash -LiteralPath $capture -Algorithm SHA256).Hash.ToLowerInvariant()
    holes_sha256 = (Get-FileHash -LiteralPath $holeMap -Algorithm SHA256).Hash.ToLowerInvariant()
    truth_ref_sha256 = (Get-FileHash -LiteralPath $publisherMetadata -Algorithm SHA256).Hash.ToLowerInvariant()
    publisher_file_sha256 = (Get-FileHash -LiteralPath $publisherFile -Algorithm SHA256).Hash.ToLowerInvariant()
    artifact_layout = 'packed'
}
```

With `packed`, the capture contains the observed bytes in ascending file
offset order, with every missing interval omitted. With `file_offsets`, the
capture has the full logical length. Bytes at missing offsets contribute
to its archive digest and are excluded from the comparison. Both layouts
require the exact declared size for that representation. Register `$case`
before producing results and include all four originals in the retention
file list. A reference file or capture reused across cases stays in one
development or heldout partition.

Replay the retained package with its independently saved package and plan
digests. Use the UTC observation time for the signed metadata. Set
`$previousCheckpointSha256` to the independently saved predecessor for a
publisher update, or to `$null` for a single release or first observation.

```powershell
$trust = @('--trusted-root-sha256', $anchor, '--verification-time', $verificationTime)
if ($previousCheckpointSha256) { $trust += @('--previous-checkpoint-sha256', $previousCheckpointSha256) }
$json = & $python -B tools/evaluate-corpus.py --archive-corpus $archive --sha256 $pin --plan-sha256 $plan @trust
if ($LASTEXITCODE -eq 2) { throw 'Range evaluation failed' }
$report = $json | ConvertFrom-Json
$report.coverage.cases | Select-Object case_id, publisher_truth, truth_reason, file_range_comparison
$report.range_replay
```

The v4 publisher report separates the registered scope's observed and missing
byte counts from the stored capture size and the bytes actually compared.
Missing capture bytes or rejected metadata leave the registered scope visible.
A missing scope leaves its counts null. A verified comparison gives the
number of differing bytes and the first differing logical offset. An observed difference
yields negative truth. A complete match yields positive truth, including a
verified empty file. If every observed byte agrees and any bytes are missing,
whole-file equality remains unknown. A missing reference, a layout or scope
length mismatch, and an exhausted comparison budget also leave truth unknown.
A reference that contradicts the signed descriptor returns exit 1 and
withholds all difference counts. Changed archive bytes return exit 2.

The publisher authenticates its reference file. For a partial capture,
placing a differing byte in the candidate file relies on the registered
offsets. Those cases count toward the adjudicated total and
`cases_decided_from_partial_captures`. If any verdict depends on such a map,
`ground_truth_authenticated` stays false even when every case has a verdict.

The budget covers 16 GiB of range-comparison reads per replay. Each distinct
comparison charges the size of both stored members before reading them.
Repeated cases can reuse a verified result for the same capture, hole map,
layout, publisher file and signed hashes. The report counts reuse and cases
deferred by the budget. Acquisition provenance and the contents of missing
intervals require other evidence. [Public-file validation](VALIDATION.md#partial-publisher-file-comparisons)

## Record the file offsets Windows actually read

On Windows, `tools/capture-file-ranges.py` reads an ordinary file on a fixed
local volume and signs the results of the individual calls. Use the Python
environment from the publisher verification procedure. Before collection,
the verifier records the case ID, a fresh 32-byte challenge, and the SHA-256
of the trusted controller's 32 raw Ed25519 public-key bytes. Only the
controller needs the private key. It reads an access-controlled Ed25519 PEM
key from `$controllerKey`. Keep the verifier's key pin and challenge independently
of the capture. [Ed25519 key and signature formats](https://cryptography.io/en/latest/hazmat/primitives/asymmetric/ed25519/)

Set `$candidate` to the local source, `$targetName` to the case-sensitive
publisher target, `$caseId` to the case being registered and `$captureDir`
to a new directory under a private, existing parent. The example asks for
32 bytes at offset zero and 64 at offset 64. Specify 1 through 2,048 ordered,
disjoint ranges. Each request can read up to 1 MiB within the 8 GiB addressable
file extent. Requests may extend past the file's own end.

```powershell
$random = [Security.Cryptography.RandomNumberGenerator]::Create()
$challenge = New-Object byte[] 32
try { $random.GetBytes($challenge) } finally { $random.Dispose() }
$captureNonce = [BitConverter]::ToString($challenge).Replace('-', '').ToLowerInvariant()
$captureJson = & $python -B tools/capture-file-ranges.py --source $candidate --signing-key $controllerKey `
    --case-id $caseId --target-path $targetName --capture-nonce $captureNonce --output $captureDir `
    --range '0+32' --range '64+64'
if ($LASTEXITCODE -ne 0) { throw 'File acquisition failed' }
$captureResult = $captureJson | ConvertFrom-Json
if ($captureResult.collector_key_sha256 -cne $collectorKeySha256) { throw 'Unexpected acquisition key' }
$capture = Join-Path $captureDir 'capture.knblob'
$holeMap = Join-Path $captureDir 'scope.knreads'
```

The collector keeps the source handle open, denies ordinary write and delete
sharing, and checks its size, volume serial, 128-bit file ID and opened name
before and after the reads. It hashes the UTF-16LE volume-GUID path returned by
the handle. The receipt contains the hash, the chosen target name and the local
acquisition start time. Each request records its original offset, requested
and transferred lengths, relative monotonic times and Win32 status. A failed
seek records the seek error. A short read contributes only the returned bytes.
The packed file and receipt appear together when the new directory is renamed
into place. An existing destination causes the command to fail.
[Windows file identity](https://learn.microsoft.com/en-us/windows/win32/api/winbase/ns-winbase-file_id_info)
[Opened name](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-getfinalpathnamebyhandlew)
[ReadFile](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-readfile)

Use these two files in the v2 packed case above, with `id` set to `$caseId`.
Include them in the archive's original file list alongside the complete publisher
file and metadata. To require acquisition evidence on replay, add the verifier's
key pin and challenge to the publisher options. Use the signed metadata's
verification time for `$trust`.

```powershell
$readPolicy = @('--collector-key-sha256', $collectorKeySha256, '--capture-nonce', $captureNonce)
$json = & $python -B tools/evaluate-corpus.py --archive-corpus $archive --sha256 $pin --plan-sha256 $plan @trust @readPolicy
if ($LASTEXITCODE -eq 2) { throw 'Could not replay the retained acquisition' }
$report = $json | ConvertFrom-Json
$report.coverage.cases | Select-Object case_id, publisher_truth, truth_reason, read_acquisition
$report.authenticated_scopes_per_planned_case
```

The v5 report derives missing intervals from successful transfers and checks
the signed packed digest against the retained bytes. An unsigned map, wrong
key or challenge, altered signature, or receipt for another case withholds the
file verdict and returns exit 1 under this policy. Missing captured bytes
remain unknown. A signed receipt also requires an explicit trust policy on
replay. The legacy unsigned procedure continues to produce its v4 report.

The acquisition count includes a verified receipt for a read that returned
zero bytes. Whole-file truth still requires a complete match or a difference
in observed bytes. The signature attests to the trusted controller's reads of
one file handle. An association with a running image, an independent OS trace
and a simultaneous snapshot of all file bytes require separate evidence.
[Windows validation](VALIDATION.md#signed-windows-file-read-receipts)

## Corroborate a capture from a second Windows process

Add `--observer-signing-key` when collecting the ranges. Use a second
Ed25519 key and keep both public-key hashes with the verifier before starting.
The observer receives a read-only duplicate of the source file handle, a
query-only process handle with synchronization rights, and two events. At
each requested offset, it samples the shared file position and the collector's
cumulative read operations and bytes immediately before and after the call.
It then reads the planned range on a separate handle with `NtReadFile`.
The 2,048-range limit permits up to 2 GiB of additional requested file reads.
This works with ordinary user permissions on a fixed local volume.
[Shared file position](https://learn.microsoft.com/en-us/windows/win32/api/handleapi/nf-handleapi-duplicatehandle)
[Process I/O counters](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-getprocessiocounters)
[Native file read](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ntreadfile)

Set the variables from the preceding procedure, including the verifier's
fresh challenge. Use a new `$captureDir` and point `$observerKey` to the
second private PEM. Register the two output files in the same packed case.

```powershell
$captureJson = & $python -B tools/capture-file-ranges.py --source $candidate --output $captureDir `
    --signing-key $controllerKey --observer-signing-key $observerKey --case-id $caseId `
    --target-path $targetName --capture-nonce $captureNonce --range '0+32' --range '64+64'
if ($LASTEXITCODE -ne 0) { throw 'Observed acquisition failed' }
$captureResult = $captureJson | ConvertFrom-Json
if ($captureResult.collector_key_sha256 -cne $collectorKeySha256 -or
    $captureResult.observer_key_sha256 -cne $observerKeySha256) { throw 'Unexpected acquisition keys' }
```

The combined `scope.knreads` starts with the eight ASCII bytes `KNREADW1`
and two little-endian 32-bit lengths, followed by the original collector and
observer JSON receipts. The observer signs the exact collector receipt digest,
source identity, both process identities, paired counter and cursor readings,
native repeat statuses and lengths, and a SHA-256 of the repeated bytes.
The observer watches the collector's process handle between samples. A failed
handshake ends collection. A forced collector exit can leave private staging
files before the output directory is published.

```powershell
$readPolicy = @('--collector-key-sha256', $collectorKeySha256, '--capture-nonce', $captureNonce,
                '--observer-key-sha256', $observerKeySha256)
$json = & $python -B tools/evaluate-corpus.py --archive-corpus $archive --sha256 $pin --plan-sha256 $plan @trust @readPolicy
if ($LASTEXITCODE -eq 2) { throw 'Observed acquisition replay failed' }
$report = $json | ConvertFrom-Json
$report.coverage.cases | Select-Object case_id, publisher_truth, collector_file_truth, os_read_observation
```

With both pins, the v6 report requires one process read in the interval,
the expected cursor movement and byte count, a comparable result from the
second read, and equal packed bytes. Each case reports the repeat's requested
and returned bytes, the sampled process I/O deltas and the bytes used for the
publisher comparison separately. Exit 1 records a missing, rejected or
inconclusive required observation. The primary collector verdict stays in
`collector_file_truth`. With only the collector policy, the report identifies
the missing observer policy and can still use the primary evidence.

The original requested length and Win32 result come from the collector.
The observer independently repeats the planned length and retains its own
NTSTATUS. Replay recognizes success, synchronous EOF and byte-range lock
conflicts. Competing reads in the same process make the counter delta
inconclusive. The measured interval includes the observer handshakes and
repeat read. Kernel event attribution, simultaneous file contents and
independent host identity require other evidence.
[Validation on public files](VALIDATION.md#two-process-windows-file-read-comparison)

## Imported report semantics

`kn.benchmark_report.v1` is UTF-8 JSON on stdout, capped at 16 MiB. A comparison
scope is `(layer, partition, task, unit)` within the declared cohort/environment.
At most 512 scopes are allowed. Each scope has aggregate and per-family counts;
there is no aggregation across different scopes or environments.

- `end_to_end_recall`: true positives / all declared positive ground truths,
  including abstentions, collection failures, errors and missing results.
- `observable_scope_recall`: true positives / positive ground truths whose
  outcome is positive, negative or abstain. Unavailable/error/missing outcomes
  are outside this denominator and remain visible in the outcome counts.
- `precision_known_truth`: true positives / positive predictions with known
  ground truth. Positive predictions with unknown truth are reported separately
  and are not silently declared correct or false.
- `false_positive_rate_observable`: false positives / observed negative ground
  truths, including abstentions. It does not claim a full-environment FPR.

Each ratio includes its numerator and denominator; a zero denominator produces
null, not zero or 100%. Unknown truth remains unscored and explicitly counted.
Latency summaries include any reported failed attempts and show known/unknown
counts, nearest-rank P50/P95/P99 and maximum, encoded as decimal microsecond
strings to preserve 64-bit values. These are imported timings, not measurements
made by this program; cases without timings do not become zero-latency samples.

Declared independence-group counts and correlated variants are shown. No
uncertainty interval is synthesized from unverified or correlated observations.
Actual independent sampling, uncertainty estimation, authorized corpora, live
collection overhead/safety and broader external-tool comparisons remain separate work.
`ground_truth_authenticated`, `target_probed`, `artifacts_opened` and
`independent_detection_validation` are always false for imported declarations.
