# AI-assisted workflows

KnLiveDbg's `ai` command proposes investigation commands from operator text and
explains explicitly reviewed, minimized image or IRP facts. Captured stdout/stderr stays
local. The implementation is in `user/AiProvider.cpp`, `AiModelCatalog.cpp`,
`AiCapabilityCatalog.cpp`, and the main dispatcher. It does not change the
kernel, MCP or remote-console permission contracts.

## Configure a provider

```text
ai status
ai use <preset|model> [model]
ai models [query]
ai models refresh
ai test
ai save
```

| Preset | Default connection | Default model |
| --- | --- | --- |
| `cloud` | OpenRouter over HTTPS | `anthropic/claude-opus-5` |
| `cheap` | OpenRouter over HTTPS | `openai/gpt-oss-120b` |
| `deepseek` | DeepSeek over HTTPS | `deepseek-chat` |
| `private` | External Codex CLI with approved path and SHA-256 | CLI configuration/default |
| `chatgpt` | Codex subscription over HTTPS with OAuth | `gpt-5.5` |
| `off` | Disabled | None |

These are defaults in this source version, not a current model-availability or
pricing recommendation. `ai models` shows built-in aliases and cached catalog
entries; `ai models refresh` queries OpenRouter for current IDs. Ambiguous names
must be narrowed. Provider/model mismatches and extra arguments are rejected.
`gpt` aliases select OpenRouter; `chatgpt` selects the OAuth transport.

The advanced interface is `ai config`: provider, policy, model, base URL, effort,
auth and tests. Use its help for arguments. Configuration is loaded only from
`.env` beside the EXE, with process environment variables taking precedence.
See [.env.example](../.env.example). `ai use`, `ai save`, and supported config
changes merge the provider/model/policy into that file while preserving other
keys. Base URL, effort and timeout can also be configured there. A save failure
does not roll back the changed in-memory session.

When you redirect `ai status`, `ai config status` or a settings save
message to a file or pipe, read the text as UTF-8. The development
console preserves localized settings paths and the line break before
the next report. These messages can identify your settings directory.
Keep the output private. [Output checks](VALIDATION.md#redirected-ai-status-with-localized-paths)

`ai config policy offline` blocks AI provider HTTP requests, OAuth refresh,
model catalog refresh and the external Codex CLI. You can still inspect the
local catalog with `ai models` and review the active policy with
`ai config policy status`. The standalone offline command can generate text
with a model you provision and approve locally. [Run a local model](#run-a-local-model)

`local-only` blocks KnLiveDbg's provider HTTP requests and catalog refresh.
It permits the external CLI used by `private`. That child can contact a
remote service. KnLiveDbg sends the UTF-8 request through the child's
standard input with `codex exec -`. The child's command line contains the
model option when configured. KnLiveDbg creates no prompt file. The
external CLI controls its own logging and retention.

**Approve the external CLI on current `main`.** If you used `codex` or
a command wrapper, select the installed native executable first. Set all three
entries in the [settings file](../.env.example) beside KnLiveDbg or in the
process environment before starting the debugger.

- Set `KNLIVEDBG_CODEX_CLI_PATH` to the absolute drive path of a resident
  `.exe` on a fixed local volume. Use a direct path without reparse points.
  KnLiveDbg does not search the working directory or `PATH`.
- Set `KNLIVEDBG_CODEX_CLI_SHA256` to the 64 hexadecimal digits approved
  for that executable. Compare the file's SHA-256 with an independently
  trusted digest before setting it. A CLI update that changes the bytes
  needs a new approval. Protect the settings and installation directory.
- Set `KNLIVEDBG_CODEX_CLI_WORKDIR` to the absolute path of an existing
  directory on a fixed local drive. Use a dedicated folder without case
  files, credentials or project instructions. Avoid drive roots, links and
  junctions. KnLiveDbg neither creates this directory nor falls back to
  the debugger's working directory. Check the path with `ai config status`.
- An environment setting takes precedence over its matching file entry.
  An explicitly empty value blocks launch. Restart after changing settings.
  Run `ai status`. For this provider, `configured` means the launch settings
  passed initial checks. File identity and contents are checked for each
  request, including `ai test`. [Executable checks](VALIDATION.md#external-cli-executable-on-2026-12-23)

The first launch check records the directory's volume and file ID.
If the folder is replaced at the same path during the session, requests
fail even after reloading the same setting. Check the folder before
restarting. This check does not validate the files inside it or prevent
the CLI from opening other paths. [Working directory tests](VALIDATION.md#external-cli-working-directory-on-2026-12-23)

Choose a CLI that can answer in one process. Under both `local-only` and
`allow-remote`, KnLiveDbg requests a Windows restriction on child creation
and allows one active process in its job. It verifies both settings before
sending the request. A CLI that needs a shell, a separate login helper or
another executable may fail. KnLiveDbg does not retry without the limits.
[Child process tests](VALIDATION.md#external-cli-child-processes-on-2026-12-23)

The CLI itself can still access files and the network. Its libraries,
profile and working directory still require your trust. Use the CLI's own
profile for authentication. Keys set only in the debugger's environment
are unavailable to the child. KnLiveDbg passes the following variables
when present, preserving their values.

| Purpose | Variables |
| --- | --- |
| Windows and executable lookup | `SystemRoot`, `windir`, `SystemDrive`, `ComSpec`, `PATH`, `PATHEXT` |
| Program locations | `ProgramData`, `ProgramFiles`, `ProgramFiles(x86)`, `ProgramW6432` |
| User and CLI profiles | `USERPROFILE`, `HOME`, `HOMEDRIVE`, `HOMEPATH`, `APPDATA`, `LOCALAPPDATA`, `CODEX_HOME` |
| Temporary files | `TEMP`, `TMP` |

A nonempty `HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`, `NO_PROXY`,
`OPENAI_BASE_URL` or `OPENAI_API_BASE` in the debugger process blocks
CLI launch under both `local-only` and `allow-remote`. Run `ai status`
to see the reason. Dropping these settings could change the destination
or route. Keep required routing controls in place. Use `offline` if you
cannot authorize the CLI's network access. The child still has the
user's file access and its own settings.
[Environment tests](VALIDATION.md#external-cli-environment-on-2026-12-23)

With `allow-remote`, provider requests and OpenRouter catalog refreshes
require HTTPS. For a local HTTP endpoint, specify `127.0.0.1` or `[::1]`
explicitly. KnLiveDbg connects directly to that address and port. Use
HTTPS for `localhost` or any other host name. The runtime rejects URLs
with an embedded user name or password. Status and preview identify an
invalid URL and omit query and fragment values from displayed URLs.
Codex subscription authentication
can also contact its HTTPS token endpoint when the configured completion
URL passes this check. Evidence-transfer previews show both routes.
[Provider routing checks on Windows](VALIDATION.md#https-for-ai-provider-requests)

Older versions saved an `offline` selection as
`local-only`. To adopt the stronger policy on an existing installation, set
`offline` explicitly and check for a process environment override.
An absent policy defaults to `allow-remote`. An empty or unrecognized
configured value selects `offline` and is flagged in `ai config status`.
The policy key in `.env` accepts either letter case. UTF-8 and BOM-marked
UTF-16 files are supported. If the settings file exists but cannot be read,
the runtime uses `offline` unless the process environment supplies a policy.
A failed read also prevents saving over the existing settings.
Each save writes a new file restricted to the current Windows user and
SYSTEM. An encrypted settings file also requires encrypted staging.
Replacing an existing file preserves its DACL, encryption and named streams.
If another save is in progress, retry after it finishes. A recovery error
identifies the retained files in the local console.
If the settings name is missing while its previous copy is present,
the runtime treats the settings as unreadable until the file is recovered.
The [remote console](REMOTE_SETUP.md#ai-queries-from-b) can read the provider
name and policy, list supported providers and display remote AI help. Type
questions, settings changes, evidence commands and approvals at the local
console. The `allow-remote` policy controls outbound transport from this host.
It grants no additional commands to a connected client.

## Reading provider output

On current `main`, inspect the active model and settings with `ai config status`.
The console shows control characters in individual values as escapes such
as `\u202e`. This also applies to the model in `ai status`, `ai models` and
`ai preview`. A provider URL with such a character is invalid.

For `ai share preview`, a control character in the endpoint, model or
reasoning effort prevents the review from opening. Check the corresponding
environment variable or settings file, correct the value and start a new
review. KnLiveDbg does not strip characters to select a different destination.
Ordinary Unicode model names are preserved.
[Destination checks](VALIDATION.md#ai-disclosure-destination-fields-on-2026-12-23)

On current `main` the console prefixes every line of an AI explanation and
`ai show evidence` with `| `. A line such as `| approval consumed` is part of the
answer. Only the controller reports approval and execution outcomes. Plan titles,
summaries, purposes, pending queries and diagnostics display control characters
as escapes on one line. Check the actual command before confirming a plan.
If a new plan fails to parse, the previous command plan and its original reply
stay together. Use `ai show plan` to review the selection.

`ai test` and `ai config test` report transport and marker results separately.
The parsed reply must equal `kn-live-dbg-ai-ok` and the provider must not flag
it as truncated. The marker tests response formatting only.

`ai models refresh` decodes JSON before building completion tokens. It skips
IDs with spaces, control characters, double quotes, backslashes or semicolons.
If a label contains a control character, the list uses the last part of the
model ID. See the [loopback checks](VALIDATION.md#ai-console-display-on-2026-12-22).

## Run a local model

Current `main` supports CPU inference with a separately built `KnOfflineModel.exe`
and a local decoder-only GGUF with a supported chat template. The worker embeds
llama.cpp. Build it from a clean checkout of the pinned revision in an x64
Visual Studio developer shell with CMake and Ninja on `PATH`. [Pinned llama.cpp source](https://github.com/ggml-org/llama.cpp/tree/1579b02545274244eb159d204218d8dfab37baf0)

```powershell
cmake -S user/offline-model -B .build/offline-model -G Ninja -DCMAKE_BUILD_TYPE=Release -DKN_LLAMA_SOURCE=C:/src/llama.cpp
cmake --build .build/offline-model --target KnOfflineModel
```

Place the resulting `.build/offline-model/KnOfflineModel.exe` beside `KnLiveDbg.exe`.
Choose the model and obtain both expected SHA-256 values from your approved
build or artifact records. The tested `SmolLM2-135M-Instruct-Q4_K_M.gguf` has
SHA-256 `2e8040ceae7815abe0dcb3540b9995eaa1fa0d2ca9e797d0a635ae4433c68c2d`.
Provision these files before running the command. [Tested GGUF revision](https://huggingface.co/bartowski/SmolLM2-135M-Instruct-GGUF/tree/09816acd5d99df7be770d85ea30822623dab342c)

```powershell
$modelPath = Read-Host 'Local GGUF path'
$modelSha256 = Read-Host 'Approved model SHA-256'
$workerSha256 = Read-Host 'Approved worker SHA-256'
& .\KnLiveDbg.exe --offline ai infer $modelPath $modelSha256 $workerSha256
```

Type one question and press Enter. A caller can also send 1–8,192 UTF-8 bytes
through a local pipe closed at end of input or redirect a local UTF-8 file.
The model and worker must reside on fixed local volumes. The broker verifies
both hashes, gives the worker a read-only model handle, and sends the question
over a private pipe. It checks the Windows AppContainer token and network
isolation before starting inference. The job allows one process and up to
512 MiB. The worker has a 60-second deadline, a 1,536-token context, and a
96-token generation limit. A model that cannot run within these limits fails
the request. [Windows confinement checks](VALIDATION.md#isolated-local-model-inference)

On success, stdout contains a single `kn.offline_inference.v1` JSON record with
the text, token counts, stop reason and both artifact hashes. The console treats
the reply as text. It creates no prompt file, transcript, evidence or command
plan. The local runtime cache holds executable code. Terminal capture, shell
redirection and operating-system paging or dumps have their own retention.

For any offline AI command, direct output to a local console or pipe, or
choose a fresh private file on a fixed local volume. The file must be
resident, empty, positioned at byte zero and have a single hard link.
Alternate streams are refused. Keep evidence output outside the package.
The broker checks the file again after inference. If another writer has
added data, the command exits 1 and leaves those bytes in place. Use a
separate output per invocation. The check cannot undo a shell's earlier
truncation or exclude a write after the final check.
[Redirected output tests](VALIDATION.md#restricted-launch-and-inference-output)

### Explain a reviewed image or IRP package locally

Prepare a private package with `--offline !kmon redact-image` or `redact-irp`.
The package contains historical counts and a private manifest linking those
counts to the original replay. Choose the same approved model and worker as
for operator text. From the directory containing `KnLiveDbg.exe`, inspect the
exact input that the worker would receive.

```powershell
$package = Read-Host 'Private disclosure package directory'
$localInputs = @($modelPath, $modelSha256, $workerSha256, $package)
$json = & .\KnLiveDbg.exe --offline ai preview @localInputs
if ($LASTEXITCODE -ne 0) { throw 'Local evidence preview failed' }
$review = $json | ConvertFrom-Json
$review.request.prompt
$review.review_sha256
```

Preview verifies the package and both file hashes without starting a worker.
The review digest covers the worker, model, private manifest, facts and exact
prompt. After reviewing the displayed text, enter the digest to run inference.

```powershell
$approvedReview = Read-Host 'Approved review SHA-256'
& .\KnLiveDbg.exe --offline ai explain @localInputs $approvedReview
```

The broker reopens the private package, checks its access policy, verifies the
same digest and holds the files through inference. Only the family-specific
instructions and validated counts enter the worker's input pipe. The original
capture can be offline. The output records the reviewed facts, their hashes
and a separate model response with `model_claims_verified` set to `false`.
The local review is repeatable for identical inputs. It grants no HTTP
transfer. To keep a copy, select a new local output file outside the package.
The broker checks a redirected file before starting inference and again before
writing the result. It refuses nonempty files and hard links. Shells that
truncate on redirection can change a file before the program starts. Keep
saved previews, requests and generated responses private.
[Local evidence checks](VALIDATION.md#local-explanations-of-reviewed-evidence)

### Check claims against an image or IRP package

Use `--offline ai investigate <private-package>` to see what the historical
counts establish. The command works without a model. Its report includes
the same facts and manifest hashes as the local explanation, so you can
check that both results refer to the same package.

For example, if a sweep compared half the requested extent and found no
differences, the report refutes a difference in the compared bytes and leaves
a match across the whole extent inconclusive. A single difference against a
qualified reference refutes the whole-extent match even with a gap.

When a claim remains inconclusive, inspect `plan.next_observation`. A
missing original IRP report can leave both the omission and contradiction
claims open. The planner groups them into one request for the capture-time
report. If you check only a decisive claim about retained requests, the
same package needs no follow-up for that proposal. An incorrect verdict
or missing citation alone does not justify collecting more data.

An analyst or model can propose a verdict for a listed claim and cite the
evidence IDs. `--offline ai check-claims` recomputes every verdict and checks
the citations. The check covers the submitted structured claims. Free-form
model output retains its unverified status. Keep proposals and results private.
[Build and check a proposal](COMMAND_REFERENCE.md#check-claims-against-private-package-counts)

At the local console, `ai investigate <private-package>` displays the same
report. Use `ai check-claims <private-package> <proposal.json>` to verify a
saved proposal. The console reserves these actions, `propose`, `follow-irp` and `follow-image`
even when arguments are missing. For a general question beginning with “investigate”, use `ai ask`
and supply only the text intended for the configured provider.

The console reads the proposal from a resident local file. It leaves the
next console line available for your next command. These actions do not
contact a provider or authorize sharing. The console excludes them from
command history and the AI transcript. Terminal scrollback and output
recordings can still contain private data.

### Ask the local model about one claim

On current `main`, choose one claim name from `ai investigate`. Use
`ai propose preview` with the approved local model, worker and package.
Read the question and check the cited values. The local model receives
only the displayed prompt. The two proposed answers and their complete
evidence IDs stay in the console.

If the request is appropriate, supply its review digest to
`ai propose run`. The worker scores three possible answers. A selects
the support proposal, B selects the refutation and C abstains. The
console checks the selected proposal against the same package.

Read `outcome` before using the answer. Only `verified` means the
proposed verdict and all its evidence passed the checker. For
`not_verified`, inspect `investigation.checks` and the corresponding
policy verdict in `investigation.hypotheses`. For `abstained`, no proposal
was made. Use `ai investigate` to see the policy's findings. The model
can choose a wrong answer even for a simple count.

The operator decides whether to pursue a suggested observation. The
command has no path to a configured provider, command execution or
automatic follow-up. Keep the review and result private.
[Command syntax and independent verification](COMMAND_REFERENCE.md#check-a-local-model-proposal)

### Recover the report for one IRP capture

When the suggested observation is `capture_time_claim_report`, look for
a retained publication of the same raw IRP capture. If you lack that
publication or its required reference, leave the affected claims open.
An adjacent capture from the same machine cannot answer this question.

1. Choose the original publication and reference yourself. Inspect the
   affected claims and input hashes in `ai follow-irp preview`. Compare
   them with your own records and keep the approved digest separately.
2. Use `ai follow-irp run` with that digest. Save the receipt outside the
   package. It reports whether the original policy omitted claims and
   whether any emitted claim was contradicted, limited to your selection.
3. Use `ai follow-irp verify` with your saved approval and receipt to
   repeat the check. A reproduced report with zero contradictions says
   nothing about omitted claims. An earlier proposal retains its original
   citations and verification result.

All three actions run locally without a provider or model. Keep the
review, receipt and verification private. The original package stays
unchanged. [PowerShell walkthrough](COMMAND_REFERENCE.md#replay-a-missing-irp-report)

### Check a gap in an image sweep

When the plan suggests `unobserved_range_coverage`, check whether you kept
a full manifest of the same completed sweep. You also need the exact
manifest used to prepare the package and the retained bytes for every
slice. Leave the question open if the collector never visited a range
or if only a later sweep is available.

Review the files and the affected claim with `ai follow-image preview`.
Keep the approved digest separately. Use `run` to replay both manifests
and `verify` to check the private receipt. These actions run locally
without a model. They leave the original package and proposal unchanged.

Read `result.updates` alongside `result.observation`. For example,
recovering the second half of an 8,192-byte sweep can reveal a single
changed byte and refute a match. If 8 bytes were excluded and all 8,184
compared bytes agree, a match over the entire extent remains inconclusive.
The observation spans time and cannot establish execution.
[Inputs, limits and commands](COMMAND_REFERENCE.md#check-restored-image-sweep-entries)

### Revisit a prediction after replay

For either historical follow-up, use `resolve` with the same inputs,
independent approval and receipt as `verify`. If you began with a model
choice, pass the saved `proposal` object through `/proposal` at every
step, starting with preview. An abstention has no proposal.

For example, an analyst predicted that the complete image matched. The
partial sweep left that prediction unverified. If the restored sweep
shows a changed byte, `verdict` is `refuted` and
`original_check.agrees_with_update` is false. If the entire comparison
matches, agreement is true. The prediction still lacked sufficient
evidence at the time it was made.

To submit a conclusion based on the recovered evidence, cite the new
IDs in a separate [follow-up proposal](COMMAND_REFERENCE.md#resolve-claims-after-a-follow-up).
Inspect `checks` for the result of each revision. If the observation
still leaves a gap, record the missing evidence and stop. Neither
follow-up contacts a model or initiates another observation.

## Investigate

```text
ai explain !callbacks
ai explain !vbs
ai plan inspect suspicious callback ownership
ai run
ai run 1
ai playbook list
ai transcript C:\evidence\ai-session.jsonl
ai report C:\evidence\report.md
```

`ai <goal>` can route recognized read-only commands and local capability queries
to local evidence collection. Automatic raw-output explanations, including
`ai explain` and `ai analyze`, stop at the provider boundary until a supported
minimized package is prepared and approved. `ai ask` requests advisory text;
`ai chat` requests a catalog plan from the operator's text. Session-expanded
PID/image/address/dump hints and symbol paths are not appended to remote prompts.
Use explicit planning when you need to inspect proposed commands first.

### Approve local tools

On current main, every catalog tool selected by the model waits for local
approval, including a single inexpensive query. The same review applies to
expensive built-in playbooks. A matching inexpensive local playbook or an
exact evidence command can still run directly.

Before issuing a review ID or running a playbook, the console checks every
step. For example, a valid `timeline.status` followed by `timeline.query`
with `"limit":"0"` is rejected at step 2. Neither step runs. Correct the
request and review a new plan.

- Omit unused options. Supply nonempty strings, `"true"` or `"false"` for
  switches, and an array of strings for `fields`. Use one spelling per option.
- Use digits for PIDs and limits. Timeline and graph limits and TI recent
  counts range from 1 through 5,000. The token limit is 4,096. Check the
  displayed debugger radix for options interpreted by the debugger, including
  integrity and snapshot diff limits. Changing the radix expires the review.
- A process `source` such as `"$0"` refers to the first step, which must
  already have produced a process result when that reference is used.
  Supply the reference on its own without a second target. A timeline source
  is a filter and a snapshot source can name a file.
- The model can request only a PID filter on `handles.list` and a limit on
  `kpage.list`. The console rejects options those handlers would ignore.

```text
ai chat check recent timeline activity
ai show pending
ai go <review-id> confirm
ai show evidence
```

On current `main`, [`ai show` is a local command](VALIDATION.md#local-ai-session-views-on-2026-12-23).
Use it alone for the session summary or with one view. `pending` and
`tools` display the pending review. `plan` displays the command plan and
`evidence` displays the last observation. Opening `plan` or `evidence`
discards a pending tool review. An unknown view or extra argument returns
usage locally and leaves the review available. To ask the provider a
question beginning with “show”, use `ai ask show …`. Close all double
quotes in console AI commands. An unfinished quote or embedded null
stops the command before the console contacts a provider.

**Check the selected session.** The `Device session at review` line
shows the local connection epoch and two decimal PIDs. Epoch 0 means
the device was closed. `selected_pid` identifies the console selection
and `kernel_pid` the cached kernel context. A missing selection appears
as `none`. These fields describe the console. A tool's explicit selector
still appears in its arguments.

Reconnecting, closing the device or changing the selected address
context invalidates the pending plan. This applies to both file
confirmations. Ask for a new plan if the session expires. A matching
selection cannot tell you whether Windows has reused a PID, and a tool
may resolve new targets during execution.

**Check the symbol cache before approving.** The
`Symbol metadata at review` line shows the module, index and type layout
counts and a SHA-256 digest. The reviewed symbol engine can use only
metadata already in memory. It cannot discover modules, open images or
PDB files, or ask a symbol provider to fill a gap. This applies to
`symbol.search` and to indirect lookups such as dump analysis.

If a search has no usable index, the plan stops. Check partial coverage
messages and any fallback warnings before relying on a result. To use
new symbols, cancel the plan, perform the intended lookup directly and
ask the question again. Loading another index during review does not add
it to the plan. Resetting the symbol path, reloading the module list or
reinitializing the engine invalidates the approval, even when the path
or digest is unchanged. A file read and its later execution share one
symbol review.

For a retained timeline read, check the row count, first and last event
IDs, dropped count and `max_visits` on the review. For example, two scans
of 300 rows have a combined ceiling of 600 row visits. An event arriving
after review cannot enter either scan, even in newest-first order.
Clearing the timeline or evicting its oldest row invalidates the review.
Ask again for a fresh view. Reopening `ai show pending` displays the
original bounds.

These bounds cover `timeline.status`, `timeline.query`, `timeline.export`,
`graph.query` and the stored events used by `timeline.reconcile`. The
controller checks live device status at execution.

For `snapshot.show`, `snapshot.diff` and `timeline.reconcile`, check the
snapshot source. Replacing the session baseline expires a review that
uses it. A step that depends on `snapshot.capture` in the same plan uses
that new capture. If capture fails, the remaining steps stop.

**Snapshot and dump files require two approvals.**

1. Check each proposed path and its resolved local path. Use
   `ai go <review-id> confirm` to read the listed files only. The controller
   accepts resident files on fixed local drives. Snapshot documents share
   a 64 MiB limit. For `dump.analyze`, the controller reads the entire dump
   to compute SHA-256. It closes the file before asking for permission
   to run. A digest says nothing about whether the dump format is valid.
2. Run `ai show pending` to check each byte count and SHA-256 against the
   files you intended to use. Confirm with the **new** ID to execute once
   using those contents. Snapshot tools use the documents already parsed.
   For dumps, execution checks the file identity, length and SHA-256 again
   before the first step. Replacing a dump or changing even its last byte
   cancels the entire plan.

Each of the two dump checks has a 30-second budget shared by the listed
dumps. The controller checks elapsed time between reads and at the end.
A pending Windows read can take longer. If a read times out, no tool runs.
If the analyzer rejects the format during execution, the remaining steps
stop. Neither approval sends the dump or the results to a provider.

Use `ai no` at either prompt to discard the review. Ask again to compare
updated files. In a two-file diff, use a path such as `.\baseline` for a
file literally named `baseline`. That word alone selects the live mode.

A proposed `ti.query` has its own **Retained TI at review** line. Check
the number of events, the first and last arrival sequence numbers and
`max_visits`. A recent read, PID or task filter, text search and histogram
each reserve one pass over those events. If the ring was empty, approving
the plan still returns no events. Later arrivals require a new question.
Clearing the ring or evicting an event expires the review. If this happens
during execution, the current read can finish under the ring lock. A
subsequent TI read stops the plan. Direct `!ti` commands still use the
current ring.

Read each numbered tool and its arguments. Use the `tools-` ID printed by
the controller for this plan. Copying a summary or typing `ai go` alone
cannot approve a run. Type `ai go <review-id> confirm` or `ai no` on one
line without quotes. A new question or an unrelated command discards
the pending review. A mistaken ID leaves it available for
inspection. Tool-specific parsing, file access, symbol lookup or target
checks can still fail during execution. A failed run consumes the ID and
earlier steps may have taken effect. Check the output before starting over.

Approval covers the displayed steps once in this session. It grants no
permission to send evidence. The controller marks captured tool text with
`| ` on initial display and replay. The target can change between the preview
and the first read. These file checks cover the named dumps and snapshot
documents. The symbol review retains parsed metadata. Neither check
establishes that a live process or loaded image still has the same identity.

### Run a command plan

Plans use `kn-live-dbg.ai-plan.v2` and include purpose, risk, backend expectation
and expected output. `ai run [index|all]` rejects write-like, shutdown/unload and
nested AI commands. An index can be omitted for a single read-only item.
Raw command wrapping or chaining cannot turn a mutation into an approved read.

Model explanations remain interpretations. Keep the underlying bytes, identity,
coverage, warnings and command output. A name, signature or model confidence
cannot turn an unread region into verified evidence.

## Review a pool allocation age comparison

For a [fixed-age report](COMMAND_REFERENCE.md#compare-pool-allocations-at-a-fixed-age),
state the workload, selected tag and type, requested age and number
of steady rounds. Cite both survivor bounds and check which rounds
are missing observations. Report recorded frees separately from
missing frees. Keep warmup separate. When the bounds differ, ask for
a longer followup. Establish the owning object's references before
calling retained memory a leak. Keep raw ETLs and reports local.

## Compare a hardware error with the saved System log

For [a WHEA archive result](COMMAND_REFERENCE.md#compare-a-whea-record-in-a-saved-system-log),
report the selected record number, whether Windows returned consistent
typed fields and XML, and whether the complete payload matched the dump.
A difference can be as small as one byte of padding. Leave the comparison
open if either record is unavailable. Check host and boot evidence before
linking the event to a restart. Keep the archive, dump and private report
off external services.

For a [joint comparison](COMMAND_REFERENCE.md#place-a-whea-event-between-saved-boot-markers),
say which boot interval each of the record ID and publication time
indicates. If the two disagree, keep both observations in the report.
Quote the bounds only when available. A publication during the next
startup may describe an earlier error. Leave the fault time and the
cause open even when the dump bytes match.

## Compare two stacks from one dump

When using [the exception-context report](COMMAND_REFERENCE.md#compare-a-saved-stack-with-the-exception-context),
identify which stack came from the initial debugger selection and which
came from the stop-linked register context. Check both IP and
stack pointer before treating two frames as the same observation.
Report missing record bytes, any contradictory fields, the length of
the consistent prefix and the frame limit. Agreement between two views
of one dump does not authenticate the source. Ask for the corresponding
unwind metadata and earlier allocation history before assigning a cause.
Do not send dump contents or raw stack coordinates to a model.

## Compare a reported fault with the saved stack

For [saved fault-site evidence](COMMAND_REFERENCE.md#locate-the-reported-instruction-in-a-saved-kernel-dump),
name the stop code and the two parameter positions. Distinguish a
reported instruction, a referenced address and the location of the
saved frame. Check each range result, whether a frame was available
and whether the IPs agree. A component at any of these locations can
be the victim of earlier corruption. Leave the first writer unresolved
until separate evidence establishes when the data changed. Keep raw
addresses, stack data and debugger output local.

## Check claims about a recorded wait

The offline WCT investigation accepts claims from an analyst or a model. Give
the checker the original capture and its SHA-256. `--investigate` lists seven
claims under the default v2 policy, the requested target identity and the
evidence groups for each decisive verdict. An archived v1 proposal selects the
original six claims and cycle rules when `--check-claims` reads it from
standard input. The checker replays the capture and returns a result for each
submitted claim.

The v2 policy distinguishes a reported cycle, an owned lock wait, a thread
termination wait and a synchronous message wait. The last claim identifies
the receiving thread. Its reply and the sender's return require independent
observations. Refuting persistence of the first cycle requires evidence
of the cycle and of a corresponding exit. Unknown command fields, foreign
evidence IDs and unsupported conclusions fail verification. The checker runs
locally without calling the configured model or the interactive command
dispatcher. The operator selects the capture's filesystem location.
[Run the checker and build a proposal](COMMAND_REFERENCE.md#check-a-proposed-wait-claim)

For a [recorded mutex selection](COMMAND_REFERENCE.md#check-a-selected-mutex-in-a-saved-wait-capture),
use `--investigate --mutex-slot N`. Review the primary thread, selection
pointer and missing observations. An analyst or model can submit verdicts
for that selection using `kn.mutex_claim_proposal.v1`. The checker replays
one local file and verifies the cited observations. It starts no collector
or model. Agreement at every sample leaves ownership between samples
unknown.

To ask the [local model about a recorded wait chain](COMMAND_REFERENCE.md#review-a-local-model-proposal-for-a-wait-chain),
choose a claim from the saved investigation. A reported cycle is enough
to ask whether the traversal saw it. For persistence, look for a later
exit and check that both observations are cited. For an owner comparison,
the prompt labels distinct owner generations with numbers that apply only
to that question. A tied timestamp or a missing first owner leaves the
comparison open even if later observations agree.

Review the prompt and proposed evidence before approving a single model
call. Read `investigation.proposal_checks` for the outcome and
`investigation.coverage` for unissued queries. A model can select an
unsupported answer. The tool never queries the recorded thread again.

For a [recorded event or semaphore](COMMAND_REFERENCE.md#verify-event-and-semaphore-claims),
select the original journal and a zero-based slot. Use `--investigate`
to compare snapshot readiness, the wait result and the expected state
after the call. Use `--check-claims` to check a proposal from an analyst
or model. The checker takes no further samples and does not call the
model. A ready slot can lose to an earlier slot in a wait-any array.
A timeout leaves the selected slot unknown. For a
[lab wait](COMMAND_REFERENCE.md#approve-one-lab-wait), check
`lab_wait_approved` separately from the native return. A recorded approval
cannot establish selection or consumption. Preserve the original prefix
if journal delivery ended after intent. Never run another wait to fill
a gap in historical evidence. For a [local lab operation](COMMAND_REFERENCE.md#recover-a-local-lab-wait-operation),
read `status` and pin its latest checkpoint for `investigate`. The
slot report evaluates the native journal. Check `effect_verified` in
the operation status for agreement with the parent's separate probes.

For a [parent signal](COMMAND_REFERENCE.md#signal-one-object-during-a-lab-wait),
read `parent_signal.slot` even if the selected investigation slot is
different. Attribute the call only to the recorded parent thread. Check
`qualified` for timing and `effect_verified` for agreement with the
child and cleanup. `journal_investigation` still answers questions from
the child alone. A set manual event can remain set after either a wait
or no wait, so its final state alone cannot confirm success.

When more than one object could satisfy the request, first
[replay the wait graph](COMMAND_REFERENCE.md#replay-a-saved-object-wait-graph).
Keep all edges with the same `condition_id` together. One alternative
may satisfy `any` even if other slots were also ready. Follow each
evidence ID to its original record before citing selection or a parent
call. A `signals` edge records a cooperating caller. It cannot supply
an ownership link to close a cycle.

Use [the wait proposal tool](COMMAND_REFERENCE.md#review-a-local-model-proposal-for-a-wait)
to ask a local model about one event or semaphore claim. Review the
exact question, values, candidate citations and file identities first.
The model sees only the question, rules and typed values. Its answer
can select one proposal or abstain. Check the outer assessment and its
`investigation.proposal_checks` before using a result. An individual
check can succeed on an incomplete source. Check the operation status
separately for the parent probes. Keep all records private.

## Check a directory notification result

Use the [saved request checker](COMMAND_REFERENCE.md#check-claims-about-a-saved-directory-request)
to review one generation with `--investigate`. Check the issuer, receipt,
coverage and missing observations before accepting a proposed explanation.
The same directory can appear several times in one run.

For questions about a wait, [replay its complete condition](COMMAND_REFERENCE.md#replay-directory-wait-conditions-as-a-graph).
Cite the wait line, member generations and qualified returns. A request
can be present for several waits before it is selected. After a queue
timeout, check whether a later drain call returned a packet. Use the
request's own result to describe how it ended.

For example, after a wait-all timeout one request may have completed
while another was still pending. Check each post-wait probe separately.
Compare `cancellation_accepted`, `final_io_succeeded` and `final_io_aborted`
before describing the outcome. A successful cancellation call alone leaves
both final claims open. The offline `--check-claims` path checks a typed
proposal against the original records without starting a model, opening a
watched directory or sending commands to the console.

The [local directory proposal tool](COMMAND_REFERENCE.md#review-a-local-model-proposal-for-a-directory-request)
can ask about one of those claims. Select the original request number
even when two requests watched the same path. Review the prompt and
citations before approving one model call. For a port capture, check
packet agreement before attributing a final result to the request.
If the assessment reports `not_verified`, inspect the policy verdict.
For `incomplete`, check which records are missing. Keep the original
`proposal` object if you plan to compare it with a restored journal.

## Compare recorded answers

For a repeatable check across wait objects, directory requests and
wait chains, [register the questions and labels](BENCHMARK_CORPUS.md#register-questions-before-inference)
before asking the model. Use the same originals and observation budgets
for both configurations. Preview and approve each request separately.
Retain every attempt, including a failure to obtain a review.

[Replaying the package](BENCHMARK_CORPUS.md#seal-and-replay) reports
agreement with the labels alongside verification against the original
evidence. Check disagreements and missing results before comparing
scores. A verified answer only covers the recorded question.

For a reviewer who also needs to check the broker process, start with
a [signed registration](BENCHMARK_CORPUS.md#record-signed-local-broker-executions).
Approve the [outer offer for one slot](BENCHMARK_CORPUS.md#approve-a-single-registered-trial).
After a lost reply, use `status` to inspect the slot. An admission
without a signed return is an unknown outcome and stays in the
denominator.

To check whether a model gives the same answer in both positions,
[repeat each question in reverse order](BENCHMARK_CORPUS.md#compare-two-models-in-both-orders).
The models share a broker, worker and frozen prompt. Review each of
the four offers separately. Check repeated correctness against frozen
references and read the cost coverage alongside the answer counts.

For a local resource comparison, [register the starting arm](BENCHMARK_CORPUS.md#measure-dispatch-costs).
Review the position and any skipped or lost work before each approval.
Use the accounting coverage next to the answer scores. A timeout can
consume resources and a missing receipt supplies no cost. Compare
matching CPU trials separately from controlled probe runs.

For questions that require evidence from the worker, [register the
worker role](BENCHMARK_CORPUS.md#record-a-worker-decision) for every
arm. Inspect the proposed role before approving each call. A verified
CPU choice shows which of the three allowed tokens won for that
prompt. Check the claim separately against its original observations.

For a wait on fresh lab objects, [compare the answer with parent probes](BENCHMARK_CORPUS.md#check-wait-answers-against-parent-probes).
Inspect `submitted_conflict` and `native_conflict` separately.
The parent can confirm a change when a signal or permit was consumed.
An unchanged state alone cannot show that the child timed out.
Use `adjudicated_claims` to see how many questions the probes can answer.

For a directory request, [check the final result against two observations](BENCHMARK_CORPUS.md#check-directory-completions).
Compare `terminal_reference` with the registered label and the original
Win32 verdict. A matching status block and packet can establish an
outcome even if the original label was unknown. A model answer earns
verified credit only if the original evidence check also passed. A
cancellation request alone cannot settle how the I/O ended.

For two recorded mutex participants, [replay their ownership and waits](COMMAND_REFERENCE.md#replay-mutex-ownership-and-wait-cycles).
Ask which calls overlap and cite the interval, attempt numbers and four
edge IDs. Check each edge against its source records. A return before
the other call began can establish order. Missing samples can leave the
order unresolved. A potential cycle alone cannot establish deadlock.

For [shared or recursive lock waits](COMMAND_REFERENCE.md#measure-shared-and-recursive-lock-waits),
cite each wait's mode, incompatible owners and overlap in QPC ticks.
One reader can leave while another still blocks the writer. A recursive
owner can release once and retain the mutex. Check the attempt's return
and the final control probes before describing a persistent cycle.

When comparing [two caller delays](COMMAND_REFERENCE.md#compare-two-caller-delays-at-a-worker-join),
give the signed worker change at each pause and the count of complete
blocks. Check the two execution orders and whether the caller actually
arrived later. A shorter observed join can hide time already spent in
the caller. Check whole-activity time and keep equal worker settings
as a control. Keep the raw plans, archives and report fragments local.

For a [caller joining a worker with a pending timer](COMMAND_REFERENCE.md#measure-caller-time-off-cpu-during-a-worker-timer),
quote the interval for `off_cpu_while_pending`, its pair count and the
arm order. Check the WCT sightings, timer observations and dispatch
record in the same recording. Adding the caller's off-CPU time to the
timer duration counts some of the same time twice. An interval that
straddles zero leaves the direction unresolved.

For [critical path changes](COMMAND_REFERENCE.md#compare-changes-along-the-critical-path-of-a-worker-join),
name the pair or four-run block and give its signed elapsed change.
Trace `path_sources` to the original slots. Report a leading phase only
when it beats every alternative for every allowed timing. Include
opposing changes, ambiguous leads and missing slots. A timer that
accounts for most of the recorded increase can coincide with a
descheduled caller. These observations cannot establish the time a
different implementation would save.

For [paired resumptions](COMMAND_REFERENCE.md#compare-ready-and-resume-order),
identify both thread episodes. Report ambiguous order and reversals
alongside the count of distinct final episodes. Use the union for
elapsed time when one episode has several partners. The first thread
can wait again before the other runs. Establish whether the operation
needs both threads before drawing a critical path.

For [TCP and UDP activity](COMMAND_REFERENCE.md#measure-saved-network-activity),
name the ETL, selected QPC interval and observed process record pair.
Give the number of unplaced events and their bytes before comparing
groups. A transfer recorded while two threads of a process were off
CPU belongs to the process. The transfer records do not identify
which thread waited or establish why. An empty stream leaves capture
coverage open.

For [shared off-CPU time](COMMAND_REFERENCE.md#account-for-shared-off-cpu-time),
use the joint rows as the elapsed-time denominator. Identify the
selected thread lifetimes, state pair and original records behind
one supporting and one contrary observation when available. Both
actors can have a read outstanding at the same tick. A missing
sample, an unknown owner and a recorded idle thread have different
meanings. Keep the wait object and processor eligibility open
unless separate evidence resolves them.

When explaining [CPU time between ReadyThread and dispatch](COMMAND_REFERENCE.md#follow-the-issuer-from-readythread-to-dispatch),
give the processor at ReadyThread and the processor at switch-in.
Use the original interrupt record and the SDK activity row for a
shared DPC. If the processors differ, show the remaining DPC time
alongside the dispatch schedule. Treat an idle thread as a recorded
scheduling context. Eligibility to run on that processor, the cause
of the delay and the object that satisfied the wait remain unknown.

For [disk completion and ReadyThread](COMMAND_REFERENCE.md#compare-disk-completion-with-readythread-and-dispatch),
cite the issuer generation and the original switch, completion,
ReadyThread and file end records. Report the full time off CPU and
the guarded overlap separately. List competing completions and
unresolved orderings before discussing delay. A DPC can interrupt a
busy thread. Its stack context does not identify a waking thread.
Keep the request that satisfied the wait unknown without a link to
the waited object.

For [file lifetimes during shared waits](COMMAND_REFERENCE.md#compare-file-lifetimes-in-shared-waits),
follow the context back to the file start, operation end, create
completion and close. State whether each name was observed before,
during or after the I/O. Keep file key comparisons separate from
file object comparisons. A later rundown can supply a spelling while
the open interval remains unknown.

For [file reads during shared waits](COMMAND_REFERENCE.md#check-file-operations-and-hard-faults-in-shared-windows),
identify the actor, process and thread brackets, disk and file table
rows, and original operation and fault records. Compare fault fields
with the disk completion and the enclosing file read separately.
Retain contrary evidence even when the byte ranges agree. A matching
read does not identify the waited object or establish why a thread
was woken.

When comparing [disk requests and scheduler waits](COMMAND_REFERENCE.md#compare-disk-requests-with-shared-wait-windows),
report both the elapsed union and the issuer's state. Cite the
original initiation and completion ordinals, thread binding, disk
table row and phase window. Identify ticks already covered by the
same issuer's recorded hard faults before comparing explanations.
A request in flight during Waiting need not be the object the
thread awaited. Seek the completion and wakeup relationship before
attributing a delay.

For [concurrent disk requests](COMMAND_REFERENCE.md#compare-concurrent-requests-on-the-same-disk),
check the completion's disk number, the packet history and the original
record pair for each outside row. Report how much of the selected disk
union had an outside request and how much had none observed. A missing
comparison leaves this question open. Seek device queue and service
observations before attributing a delay to competing I/O.

For [disk service comparisons](COMMAND_REFERENCE.md#compare-disk-service-estimates-and-queue-counts),
cite both original records, the SDK row and the previous completion
on the same disk. Separate the queue at initiation from the requests
still active during the shared wait. Check the partial flags before
interpreting durations. A matching arithmetic estimate or a partial
Storport zero cannot establish the time spent on the device.

For [recorded process generations](COMMAND_REFERENCE.md#check-process-generations-in-scheduler-windows),
follow the selected window to each actor binding. For a Ready
interval, also follow its dispatch part to the scheduled thread.
Cite the ETL hash, logger, original thread and process ordinals,
and the kind of each process boundary. Say whether a boundary came
from rundown. Keep idle and unresolved ticks separate. The observed
bracket cannot establish launch identity, eligibility to run on
that CPU or the cause of a delay.

For [CPU activity during Ready time](COMMAND_REFERENCE.md#measure-cpu-activity-during-ready-time),
identify the actor, the next dispatch CPU, the selected window and
both switch endpoints. Report idle residency, other scheduled
threads and unresolved time. Explain which intervals contradict
continuous residency by a nonidle thread. If interrupt data is
available, give the overlap within each category. A matching PID
is a comparison of recorded numbers. Leave process identity, CPU
eligibility, queue position and cause open without separate evidence.

For [interrupts during scheduler waits](COMMAND_REFERENCE.md#measure-interrupts-during-scheduler-waits),
report the later dispatch CPU for each thread separately from the
processor that recorded ReadyThread. A DPC flag at ReadyThread does
not measure the subsequent delay. Cite the interrupt activity row,
exclusive fragment, original record and phase window. Show how much
Ready time fell outside the recorded fragments. Give wall time once
even when both processors were active, and state whether there is
evidence of eligibility to run on those CPUs.

For [hard faults during scheduler waits](COMMAND_REFERENCE.md#measure-hard-faults-during-scheduler-waits),
give the ETL digest, both PID/TID pairs, the QPC rate and the union of
the intersections. Distinguish one thread's fault from simultaneous
faults. For each actor, cite the fragments supporting Waiting and
the ones showing that it was already Ready. Include transition ticks,
unmatched observations and the next measurement that could distinguish
the explanations. A recorded hard fault alone cannot identify the
cause of the wait or demonstrate memory pressure.

For [memory around hard faults](COMMAND_REFERENCE.md#compare-system-memory-before-and-after-hard-faults),
report the time limit on each side, byte threshold, fault count,
distinct sample pairs and unbracketed faults. Five faults can share a
single pair of system observations. Cite the largest gap and any
samples inside the fault before interpreting a change. Distinguish
evidence of low observed values from evidence of paging I/O or
sustained pressure.

For [memory during a wait](COMMAND_REFERENCE.md#check-system-memory-during-scheduler-waits),
cite the window, both provider rows when present, the SDK snapshot
rows and the selected threshold in bytes. Give the number of samples
below that threshold, the denominator and the unsampled window count.
A null count means the query could not establish coverage. Ask for
closer sampling and matching page fault or I/O evidence before attributing
a delay to memory pressure. Keep the report and its fragments private.

For [two recorded threads](COMMAND_REFERENCE.md#separate-simultaneous-waiting-and-ready-phases),
report the left and right PID/TID, ETL digest, QPC rate and the two episode
indices at the requested tick. Distinguish time spent Waiting from time
already Ready for the CPU. Preserve the transition bucket and any missing
SDK matches. Check `scheduler_phases.scope_gaps` even when the native
Waiting spans exist. If the tick has no window, leave its state unknown.
A common interval alone cannot identify a lock owner or a dependency.

For [fixed worker queues](COMMAND_REFERENCE.md#measure-worker-queue-waits),
identify every eligible worker. A busy second worker may finish its
own job and take the waiting request. Cite the submission, worker
occupancy, repeated waits and common QPC interval before describing a
potential cycle. Check the decision and notification in `resolution`.
A controller can wake a waiter after cancelling the pending job.

For a process wait captured with cooperating mutex owners, [check the
participant journals](BENCHMARK_CORPUS.md#check-wait-paths-against-participant-journals).
A direct path needs the expected mutex and peer inside the recorded
call and ownership intervals. A silent participant can contradict a
reciprocal path only when every round also recorded just that root.
Check `matches_actor` separately from the policy's verification result.

For a signed run with more than one kind of evidence, [freeze the
references together](BENCHMARK_CORPUS.md#freeze-references-for-a-mixed-cohort)
before registration. Keep the verifier's challenge and both archive
digests. Read `overall` for the full roster and `by_family` for the
contribution of each kind of evidence. Check the distinct source count
when one recording supplies several questions.

## Recheck a claim after finding a complete copy

For a saved wait-object or directory journal, look at
`plan.next_observation`. If it suggests `restore_same_journal`, use the
[journal review commands](COMMAND_REFERENCE.md#check-a-restored-journal)
with a separately retained complete copy of the same recording.
Keep the initial proposal if you want to compare a model's earlier
prediction with the recovered observations. Review the sequence numbers,
claim scope and file hashes before approving the replay.

After verification, compare `original_check` and `agrees_with_update`.
The second value records whether the earlier prediction fits the
later evidence. To establish a revised answer, submit the new verdict
with citations from the restored journal. Review any changes to
previously decisive claims separately.

## Review minimized image evidence

```text
KnLiveDbg.exe --offline !kmon redact-image C:\evidence\case C:\evidence\review-1 /json
KnLiveDbg.exe --offline !kmon disclosure C:\evidence\review-1 /json
ai share preview C:\evidence\review-1
ai share send <review-id-from-preview> confirm
ai share cancel
```

The source can be a recipe directory, `recipe.knverify`, `.knslice` or `.knsweep`.
Original-policy replay must succeed. The new private package requires EFS by
default; `/acl-only` explicitly selects ACL protection without encryption. The
derivative contains comparison counts, scope and fixed limitations. Original
paths, addresses, bytes, source text and hashes stay in the private local evidence
and linkage sidecar. An unread or unobserved range is never promoted to a match.

On current `main`, use the local console for `ai share`. Quote the package
path if it contains spaces. Enter the entire send command on one line
without quotes, including the review ID and `confirm`. The console rejects
a split or quoted confirmation before attempting to send.

The [private review dialogue](VALIDATION.md#private-ai-share-commands-on-2026-12-23)
stays out of KnLiveDbg command history, progress messages, the AI
transcript and the console output log, including when a command fails.
With `log enable`, the console omits input editing for all commands.
Keep terminal scrollback and redirected output private. The transfer intent and result remain in the
private package.

Preview displays the exact payload and system instructions, provider endpoint,
model and applicable OAuth refresh endpoint. It sends nothing and retains file
leases. Send requires the matching review ID, `confirm`, unchanged provider
settings and credentials, and a committed private intent.

On current `main`, changing the provider, policy, model, base URL or reasoning
effort cancels the pending review. For example, switching to `offline` and
then back to `allow-remote` requires a new preview. A full settings reload
or a change to the loaded API key also ends the review. Checking status or
assigning the same settings with an unchanged key keeps it available.
A different provider session cannot use the review ID.
[Approval lifetime tests](VALIDATION.md#ai-disclosure-approval-lifetime-on-2026-12-23)

Approval is used once, even when dispatch or the response fails.
The private outcome record distinguishes a
received completion from unknown delivery; a missing result leaves the intent
unresolved. Review again before making a new transfer decision. The OAuth path
may refresh and retry the same logical completion; exactly-once delivery and
recipient retention are not established.

Only HTTP providers with `allow-remote` support this evidence route. Remote console
approval, nested AI plans and external CLI evidence transfer are blocked.
Operator-authored prompts, including pasted text, reach the selected provider
when the active policy permits its transport. The returned
explanation is advisory and never parsed as an executable plan. Packages and
transfer records remain private even after approval. See the
[architecture and trust limits](ARCHITECTURE.md#minimized-image-disclosure).

### Review minimized IRP evidence

Prepare a package with
`KnLiveDbg.exe --offline !kmon redact-irp <capture.knirp> <new-private-root> /json`.
The local preview shows counts of threads and requests and the qualifications
of the historical replay. A null original-claim field means the source
contained no embedded claim report. An available report distinguishes
supported, contradicted, unfulfilled, inapplicable and omitted claims.
Inspect the exact payload and destination with `ai share preview <new-private-root>`.
Use the displayed review ID for a single confirmed send or cancel the pending
review. [IRP package contents](ARCHITECTURE.md#minimized-irp-disclosure)

## Confirm a planned write

```text
ai write
ai write confirm
ai write 1 confirm
```

Preview without `confirm` shows the supported target/size/context, backup or
read-current, restore-current when possible, translation and verification plan.
Only `confirm` dispatches the planned mutation. The local driver write gate must
also permit it. Recognized writes perform preflight reads and compare before/after
verification output; unsupported or incomplete backups cannot promise restoration.
`[1]` in a plan is an item index, not another interactive menu.

## Records and limits

`ai transcript` records AI events and dispatched command output after it is
enabled. The console excludes `ai share`, `ai investigate`, `ai check-claims`,
`ai propose`, `ai follow-image` and `ai follow-irp`. `ai transcript max`
and `ai transcript redact` control rotation and
output redaction. `ai audit <path>` records write-like commands passing through
the normal dispatcher. MCP has its own automatic audit independent of this toggle.
Use each command's help for supported switches and persistence behavior.

Provider credentials and external service policy remain external dependencies.
Do not copy credentials into reports. Collected memory strings, paths and code
are analysis data, not authorization to expand a plan. A generated report is
not a replacement for the [validation evidence](VALIDATION.md) or its limitations.
