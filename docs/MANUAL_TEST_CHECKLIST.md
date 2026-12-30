# Manual test checklist

Use a fresh result directory and record the source revision, binary hashes,
configuration, Windows build, and test interval. [Validation status](VALIDATION.md)
contains dated observations; it does not check off a new build or host.
Preserve failed runs, partial coverage and cleanup errors.

## Callback connection controls

1. Run `tools/validate-kmon-core.ps1` for the deterministic schedules
   and synthetic connection reports. Run the controller [binding
   checks](COMMAND_REFERENCE.md#callback-connection-controls) with the
   driver absent. Record those results separately.
2. In an authorized x64 lab, build the [standalone program](../tools/callback-epoch-selftest.cpp)
   with the repository root on the include path and the same Release
   settings, libraries and manifest as the controller. Link with the
   controller objects excluding `main.obj`. Pin the driver, runtime,
   controller and lab program. Confirm no other controller owns the
   device. Use the existing test driver and a fresh service owned by
   the test. The executable does not manage the service.
3. Run the program once with `--owned-callback-epochs` and retain
   standard output as bytes. Require exit 0 before saving the digest
   and checking the report offline. Require single ownership at each
   open, closed state after each trial and no completed callback walk.
   Confirm service stop, deletion, and absence of test processes and
   trace sessions even on failure.
4. Check the [resume rules](ARCHITECTURE.md#callback-discovery-across-turns).
   Keep the prefix, elapsed time and cache entries labeled as controlled.
   Track changes during an active walk separately.

## Hidden-process fairness

Check [discovery counts](COMMAND_REFERENCE.md#process-discovery-counts)
with `tools/validate-hidden-process.ps1`. Its independent
[discovery check](../tools/test-process-discovery.py) covers all nonempty
membership combinations, reserved PIDs, a partial or missing CID inventory,
duplicate and unresolved inputs, an interrupted suffix, measured empty
and not-started scans. A single-record event must retain the parent
schedule and give the source counts of its own row.

Use the same run's `--owners-json` results to check empty, duplicate,
unrepresentable and interrupted [owner sets](ARCHITECTURE.md#process-handle-owners).
Try a short response, an uncounted entry and a trailing byte. Check the
native result separately from the number of distinct PIDs published.
On the [live path](VALIDATION.md#process-handle-owners-on-2026-12-29)
match each budget to its inventory by operation ID. Reconcile query
capacities, projected counts, supplementary reads and CID stops.
An owner snapshot must consume zero supplementary device reads.

Check the paired `--cid-json` views with the [CID checks](../tools/test-process-cid.py)
in the same validation script. Test an unavailable check, a changed
snapshot, a later success, a measured empty prefix and a stop after
collection. These fixtures exercise reporting and publication. They
do not simulate a complete kernel walk. On a live run, reconcile the
reader totals with CID receipt rows and later refusals. Count native
transports separately from rejected reads. Check the last attempt's
process count against observed hints after excluding System. Keep
incomplete inventories and expired runs in the results.

At the [CID retry boundary](VALIDATION.md#cid-retry-stops-on-2026-12-30),
signal a stop once after one or two attempts. Offer a successful
next attempt and confirm it does not start. Retain the preceding
outcome and observed hints with zero publication. Check both
report views, total requests, the shared admission ledger and
a normal recovery without a stop. On-device, keep a retry stop
separate from a failure on the third and final permitted attempt.


For the [controlled native-reader comparison](VALIDATION.md#cid-terminal-stop-with-native-reads-on-2026-12-30),
first require a complete normal collection and reconcile all reader
calls with setup and attempt counts. Inject a terminal refusal after
setup and an admitted first-attempt prefix. Preserve the actual first
failure classification. Compare the callback with an always-false
callback control. For this prefix, require an empty returned PID vector, one
attempt with the callback, and a later attempt in the control. Verify result
hashes and source, loader and binary pins independently. Record a
failure before retry admission as an inconclusive probe. Check KMON's
final publication receipt in a separate run through that entry point.

For [second-attempt admission and publication](VALIDATION.md#second-cid-attempt-stop-and-publication-on-2026-12-30),
allow recovery after an initial controlled read failure, then latch
the terminal flag during the second attempt. Call the shared
`CollectSupplement` path. Require two attempts with the terminal
callback and three with the always-false control. Reconcile both
callback checks and preserve the original second outcome. Extend the
second prefix until the collector returns positive hints. Require
a `cancelled` receipt that retains the observed count and publishes
zero. Keep the wrapper's stop separate from natural KMON timing.



For an authorized live run, first verify the local symbol worker in the
same execution context as the controller. Use owned extra PIDs including
one repeated live PID and a child whose handle remains open after exit.
Compare unique PID counts with accepted lookup receipts. If the shared
supplement budget stops before CID, expect an incomplete inventory even
when every extra lookup succeeds. Keep a deliberate expired scheduling
input separate from natural elapsed times. Record the device, layout,
service cleanup and [actual limits](VALIDATION.md#process-discovery-membership-on-2026-12-29).

Run `tools/validate-hidden-process.ps1` and repeat with `-Sanitize` for
the production batch
orchestrator's fixed 257/1,025 candidates, priority churn, failed prefix,
cost/deadline, cancellation, connection change and fresh-lifetime controls.
Its Python oracle independently checks JSON scope, three-batch progress
and eight [partial comparisons](VALIDATION.md#hidden-process-boundary-service-on-2026-12-24).
Check the PID set completing both calls, the two wait maxima and every
unverified disposition. A steady per-scan total can hide repeated service
of a single subset.

For [successful revisits](COMMAND_REFERENCE.md#hidden-process-success-revisits),
check all four [controlled runs](VALIDATION.md#hidden-process-success-revisits-on-2026-12-24).
Recompute intervals from the acquisition order. Keep failed reads and
deferred work open only with a prior success and no contradiction.
Check that a new lifetime starts fresh and a clock conflict suppresses
timing. Match each KMON example to one CLI row and its full batch totals.
For [retry scheduling](COMMAND_REFERENCE.md#hidden-process-retry-scheduling),
check the [current comparison](VALIDATION.md#hidden-process-retry-scheduling-on-2026-12-24).
Reconstruct the oldest three of every four ordinary turns across batches in
each phase. Separate the reserved first-read suffix. Count calls separately from turns. Confirm
that a failed prefix leaves the next batch intact and that ordinary
service continues during backoff. Count the candidates still waiting for
a first success separately from those with a previous one. Verify
`timed_successes + waiting_for_first + open_histories == candidates`
when timing is measured. Check both the five-batch failure period and
the every-other-batch control. Record departures before a successful read.
Check the [short windows](VALIDATION.md#short-process-qualification-windows-on-2026-12-24)
using the standalone harness and its `--service-json` fixture. Rebuild
the [two offsets](COMMAND_REFERENCE.md#short-process-qualification-windows)
from actual service. A late suffix keeps its turn. A first call that
stalls yields one turn without completing a pair. Check the two recovery
periods, zero budget, cancellation and a complete change of candidates.
After building, `--self-test all` includes the linked scheduler controls.

Run `--lookup-json` on the standalone hidden-process test executable.
Expect 24 [lookup admissions](COMMAND_REFERENCE.md#process-lookup-replies),
960 charged bytes, 21 submissions and two accepted objects. Check that
a denial with 12 returned bytes has no interpreted size. The 39-byte
success must retain its reported size of 40, fail validation and have
no native error. Run `tools/validate-native-read.ps1` to check closed,
unqualified and replaced connections using the Windows null device.

Run `tools/validate-native-read.ps1` with Python assertions enabled.
The same test executable must pass its default 14 read reports,
the 11 separate `--permission-json` reports and 14 simulated
[process rechecks](VALIDATION.md#process-root-rechecks-on-2026-12-29)
from `--permission-root-json`. Also verify seven
[detailed translation reports](VALIDATION.md#native-translation-read-status-on-2026-12-29)
from `--translation-observation-json`. Compare individual copy statuses
and counts with the walk outcome. Reject unbound replies, skipped levels,
nonzero unused slots and any mapping bytes on failure. Check that failed
transport has no walk receipt and a rejected mapping cannot produce a
decision even when its read statuses survive. Check that the
[independent reader](../tools/test-native-read.py) rejects altered
summaries and page decisions, duplicate IDs and JSON members, extra
address fields and incomplete streams. Confirm a valid reply withheld
after cancellation has no candidate decision and preserves its cursor.
The [permission controls](VALIDATION.md#image-permission-reports-on-2026-12-29)
simulate device calls. Record driver lifecycle and live mappings separately.
For a changed root on the second page, keep the first candidate, retain
the second valid reply without a decision and retry at 4,096. When the
connection changes after a successful recheck, the page still cannot be
used. Verify detached rechecks are classified as private.

The default suite also checks 27 `--permission-entry-json` reports
through the [paired scanner](ARCHITECTURE.md#comparing-two-native-image-translations).
Keep the four-call ceiling even when a first call fails. Check a
changed raw entry with identical derived rights, missing mapping
outputs, mismatched summaries and a changed process root after a
matching pair. All must withhold the affected decision. The five-level
and large-page cases here use simulated replies.

Check [cursor bounds](VALIDATION.md#image-cursor-bounds-on-2026-12-29)
at the fourth translation, the 4,096th visit and a one-byte tail.
Confirm a final conflict still counts as unavailable after reset.
Cancellation before a query keeps the visited position for retry.
Cancellation after the last declared page leaves a pending reset.

Require the default `--permission-series-json` control to check 260
simulated slices with null durations. The fixed artificial durations used
to test the summary arithmetic must stay outside performance results.
For the [separate recorded trial](COMMAND_REFERENCE.md#process-image-timing-series),
verify the four read-only image pages, creation time, matched schemas,
driver and measurement window independently. Check all four offsets
once per successful cycle. Count the extra binding on reset only
for single replies and earlier v4 paired reports. Confirm
that interruption at RVAs 0 and 8,192 leaves both pages for retry.

<a id="native-connection-lab"></a>

**Optional native connection lab**

Use an isolated Windows AMD64 test host with 4 KiB pages. Verify the
test image, boot policy, signer and service ownership. Leave any existing
owner and registration alone. With the reviewed ABI 17 test driver already
running and no other controller, run `tools/validate-native-read.ps1 -LiveConnection`
as an administrator. The command builds the probe. It never installs a
service, enables writes or changes boot policy. Check the explicit
`Live connection oracle passed` line, the level count and overlapping
caller intervals. Record both possible race outcomes even when one is
absent. No overlap, a failed page lock or a missing device fails this test.

Run the same owned allocation with both ABI 17 service versions. Inspect
`--capabilities --probe` before the test client opens the device. Verify
`native_translation_observation_contract` is null with no qualified
device, false on the older build and true when the extension is present.
For the reserved page require Win32 error 998 on the original contract.
With the extension require a delivered failure receipt with NTSTATUS
`0xC0000005` and a full prefix of successful reads on this fixture.
Check that an older client still takes the original path on the new driver.

Check the `Live paired translations passed` line as well. The separate
`--live-entry-json` mode observes two locked private data pages and a
reserved page. The protection trial changes only the second page to
read-only and checks restoration with `VirtualQuery`. Cancellation,
replacement and resume use the untouched first page. Require both
replies on the changed page to be valid, a writable to read-only
transition, `entry_changed` and no decision. Keep the six private
JSON lines together for `--entry-report` replay.

For offline replay, capture the probe's `--live-connection-json` output
privately as UTF-8 and check its exit code before running
`python -I -B tools/test-native-read.py --connection-report <path>`.
The offline check cannot verify the originating host, service or clock
window. Stop and remove only the service created for this test. Verify
the registration is absent and the probe now fails with empty stdout.
See the [observed limits](VALIDATION.md#native-connection-tests-on-2026-12-29).

Run `--budget-json` on the standalone hidden-process test executable.
Match [the shared counters](COMMAND_REFERENCE.md#process-scan-limits)
to 14 admissions, 3,409,632 requested bytes and one close. Verify the
50 ms queue wait and 25 ms preparation leave 9,925 ms for execution.
The extra scalar read at expiry has no invocation. Check that denial
has one attempt and a retry without a length cannot reuse a prior
length. The late and cancelled successes must publish no owners.
Verify the seven failed attempts stop at 64 MiB. Run the report tests
to check the shared call and byte limits and the candidate ID.

Run `--supplement-json` on the standalone hidden-process test executable.
Check the [two collectors](COMMAND_REFERENCE.md#process-inventory-memory-reads)
against the same call and byte limits. Verify the first rejected request
and the subsequent refusal count. A stale final result must withhold
its list. A scalar lifetime read must still work after the supplementary
allowance runs out. On an authorized test host, record the driver
contract, source epoch, peak storage and deferred work separately.

Run the standalone `--inventory-json` control. Compare the
[inventory summary](COMMAND_REFERENCE.md#process-inventory-queries)
with the detailed report. Check that size failures retain their raw
codes before success and access denial stops immediately. Check that
a failed next entry retains its error after close. A late close or
changed source must publish zero rows. Confirm that a partial CID
collection can keep positive hints without establishing completeness.
On a separate authorized host, check the discovery and comparison
intervals and handle counts across normal completion and cancellation.

Run the standalone hidden-process fixture with `--reads-json` and check
[process read receipts](COMMAND_REFERENCE.md#process-field-read-receipts).
Verify that the local report alone lists requests, that a partial field
retains both spans and that a changed source cannot supply the next value.
Check a denied read, a failed PID lookup, a null status and the 24-group
summary limit. On an authorized test host, compare a saved scan with its own
totals and a KMON candidate with the coverage event for the same operation.
Do not join separate scans by PID or publish the file. Record negotiated
driver support, latency and any refusals separately for each host.

Check the [paired-read budget](COMMAND_REFERENCE.md#budget-for-paired-process-reads)
on the batch and its single-record events. In the 4,839 ms comparison
test, expect 128 admissions and 32 timely pairs twice, then 80 admissions
and 80 timely pairs. Compare `--service-json` with
`--interrupted-service-json`. An intervening scan failure must discard
the comparison estimate. Verify that all 16 continuing candidates
finish a pair under periodic outages. Compare initial success, later
arrivals and the longest revisit with the [dated results](VALIDATION.md#paired-process-reads-on-2026-12-28).

Use the standalone `--turnover-json` control for
[candidate departures](COMMAND_REFERENCE.md#process-candidate-turnover).
The first empty batch must retain four departures. The next empty
batch must report zero. Check missing inventories, a zero-length wait,
replacement during comparison and a clock rollback after pruning.
Compare [the expected counts](VALIDATION.md#process-candidate-turnover-on-2026-12-24)
with the call lists. Verify that an empty scan still allows a KMON
aggregate with no process identity. Never add parent totals from
individual process events.

Check [shutdown accounting](COMMAND_REFERENCE.md#process-candidates-at-kmon-shutdown)
with `--session-json` on the standalone fixture. Rebuild terminal ages from
the two call lists in each workload. Compare all six bins, including exact
edges, empty groups, zero duration and the maximum unsigned tick. Test an
interrupted call, replacement and a regressing clock. Check a fresh and a
reused scheduler with identical inputs after stop. The
[linked controls](VALIDATION.md#process-candidates-at-kmon-shutdown-on-2026-12-24)
in `--self-test all` and `--self-test record-events` exercise a final
worker batch, repeated stop, the event ring and reopening the written log.

Run `tools\validate-hidden-process.ps1` from the repository root.
The [gap checks](../tools/test-candidate-gaps.py) use `--gaps-json`
on the standalone executable. For 257 and 1,025 candidates compare
fixed and changing rosters under both budgets. Reconstruct durations
from the call lists including first waits, departed candidates and
the last interval. Check for a first success for every continuing
candidate except the intentionally failing PID in the tight schedules.

Cross-check [arrival counts](COMMAND_REFERENCE.md#process-candidate-arrivals)
against each pair of PID lists. In the changing gap workloads require
all 64 later arrivals to succeed once apiece. With a readable slow
comparison use 54 and 198 batches and require at least two successes
per continuing PID. Keep the shorter horizon visible as well. Verify
the first roster, excess arrivals, partial discovery, a missed scan,
clock and source changes, a zero-pair prediction and the exact deadline.
Compare [waits and misses](VALIDATION.md#process-candidate-arrivals-on-2026-12-29)
for fixed and changing rosters separately.

For `returning` in `--gaps-json`, alternate the two later PID groups.
The same object value can recur with either the original creation time
or a new one. Rebuild the residence intervals separately on each return.
Check first-success timing, both lifetime samples and the shared
comparison. A guarded second call after exit must leave the candidate
unverified. These controls use simulated sources.

<a id="owned-process-candidate-lab"></a>

**Optional owned process candidate lab**

The [Windows run](VALIDATION.md#owned-process-candidates-on-2026-12-29)
used a separate local fixture. The default script creates no process
farm and loads no driver. When repeating the lab, bound the child count,
runtime, job commit and available system memory. Start with the small
control. Use job assignment at launch, a private release event and
kill-on-close. Check PID, job membership, handle state and creation time
before acquiring an owned lifetime. Stop on an unexpected member or an
identity mismatch.

1. Qualify the signed lab driver, connection, selected kernel image and
   matching type packages. Keep the default write policy. Save versions
   and hashes privately. Run the same 24 children with residency changes
   denied and then allowed. Count PID lookups separately from scalar reads.
2. Verify both API inventories in each phase. Restrict the comparison
   lookup set to the selected job members. Keep the roster selection,
   call order, status counts, clock samples and terminal report together.
   Compare actual replacement with alternating membership of live children.
3. Rebuild every interval from the call order using a fresh key per
   residence. Include the interval ending at the next discovery or stop.
   Check the measured gap limit and a limit one millisecond lower. A
   candidate leaving without success must keep the budget check failing.
4. Check every child exit, zero job membership and removal of the
   test-only service. Record missing host-wide inventories separately.

For the [concurrent control](COMMAND_REFERENCE.md#replay-owned-visits),
start the ordinary worker on the same connection with an inactive watch
name and no per-process logging. Wait for its first scan. Use the same
24 waiting children for two denied and ten allowed rounds. Start a
fresh scheduler on the policy change. Space calls by five seconds from
the preceding finish. Keep job admissions separate from ordinary
selection. Stop the worker and compare its unrotated log with the
complete ring export before recording the four file identities.
Retain the original report hash independently. Verify job exit,
driver removal and trace cleanup even when replay returns 3. The
[default checks](../tools/test-owned-revisits.py) exercise simulated
records only.

For a larger fixed roster, verify sustained headroom before the run
and check it throughout launch, sampling and shutdown. Preserve a
failed run separately. A missing report or incomplete job exit
cannot certify coverage. Check the service, traces and remaining
children even if startup succeeded and the last scan returned. The
[isolated pair](COMMAND_REFERENCE.md#replay-owned-visits) uses shorter
spacing and omits the worker. Keep the two [interrupted attempts](VALIDATION.md#fixed-job-rotation-on-2026-12-30)
separate from the [completed 257-child capture](VALIDATION.md#concurrent-257-child-roster-on-2026-12-30).
Check the union of the private before/after intervals and count distinct
children with at least one and at least two positive overlaps. Rebuild
these sets independently of the whole-batch totals. Include a zero-length
pair, an endpoint-only intersection and a pair spanning two scans.
For [1,025 children](VALIDATION.md#concurrent-1025-child-roster-on-2026-12-30)
preserve the same job, memory and elapsed time guards. Allow two
denied and 22 successful rounds on a fixed roster. Check CID
requests against the ordinary scan's own limits. Separate charged
failures, the recorded terminal refusal and later requests without
a receipt. On a copy, change a local cancellation flag and recompute
the digest. The CID reader must reject the contradictory result.

Replay each [isolated replacement trial](COMMAND_REFERENCE.md#owned-replacement-trials).
Check the short control independently. For the changing session,
compare the first and last waiting intervals of each group with
the actual batch starts and final cutoff. Verify that a repeated
ordinal from an older group earns a new first success. Test a missed
group at departure and at cutoff. Neither may pass. Change a reserved
suffix, swap the ordinal range or decrease the cumulative PID reuse
count on a rehashed copy. Require rejection. Keep these
[results](VALIDATION.md#owned-replacement-replay-on-2026-12-30)
separate from concurrent runs.

For [concurrent replacements](COMMAND_REFERENCE.md#concurrent-owned-replacements),
retain the two refusal rounds and all changing rounds in one selected
trace. Verify the report hash, snapshot, recording, epoch and cutoff.
Check the continuing FIFO across each reserved suffix. Compare distinct
overlap counts with a direct intersection per residence, including
repeated ordinal banks. No arrival can overlap twice as one child.
Change the denial roster or supply a fixed report in replacement
mode and require rejection. Keep a [separate verdict](VALIDATION.md#concurrent-replacement-trials-on-2026-12-30)
for the ordinary worker even when all controls pass.

**Closed sessions and controller tests**

Reopen a closed test log with the [session reader](COMMAND_REFERENCE.md#candidate-gaps-across-a-kmon-session).
A fully observed session must pass at its measured maximum and fail
one millisecond below it when positive. With unobserved candidates,
a skipped scan or a prior disconnect, require exit 3 even with a high
limit. Reject inconsistent terminal times. Compare [results and limits](VALIDATION.md#candidate-gaps-across-a-kmon-session-on-2026-12-28).

Check [residence time](VALIDATION.md#candidate-residence-time-on-2026-12-29)
in the same run. Shorten a continuing initial wait by one millisecond
on a copy. Adjust the reported integral by the same amount or transfer
that millisecond to a later arrival. Both should return 1 with no
report. Include an initial departure, a retired lifetime, a pending
wait and several successes on the same tick. Validate the original
log separately and preserve any coverage failures.

Run `--require-initial-revisit` separately and with the interval limit.
Use the two `--gaps-json` distribution cases with identical interval and
last-queue results. A single candidate receiving both revisits must
fail. Splitting the revisits across both candidates must pass. Test
a missing older field, partial session and empty initial cohort. For
[owned candidates](VALIDATION.md#distinct-candidate-revisits-on-2026-12-29),
rebuild each residence from the roster, boundary outcomes and creation
checks. Retain every unattempted candidate even when all attempted
pairs succeeded. Record the actual batch limits and host population.

Run the same log with `--require-batches` alone and together with
`--require-initial-revisit`. Reconcile the four discovery publications
against the source masks. Keep the second API pair separate. Compare
the sum of queue sizes times their elapsed intervals with the terminal
integral. Retain skipped calls, incomplete lists and withheld CID rows.
A complete roster with no qualifying success can pass the first check
and must fail the combination. On separate copies omit one batch,
reverse two, or change a start tick to alter the integral. Expect 3 for
the omission and 1 for each inconsistency. Compare [controlled and device
results](VALIDATION.md#candidate-batch-replay-on-2026-12-29).

Run the [CID check](COMMAND_REFERENCE.md#cid-coverage-across-scans)
with and without the initial revisit requirement. Reconcile all scans,
including those that stopped before returning a candidate batch.
Compare rejected requests, charged calls and recorded transport results.
Confirm that retries preserve the earlier failed attempt and that a
stopped collector cannot publish its observed hints. Check a missing
history and a mixed-origin summary separately. Repeat the [closed-log
controls](VALIDATION.md#cid-coverage-across-scans-on-2026-12-30)
with a changed status count and altered transfer lengths.

Run the [resident image check](COMMAND_REFERENCE.md#resident-image-progress)
on the same closed files. Recompute remaining ranges per resident entry
and keep unloaded references in the denominator. Compare a complete
cycle, a cycle with gaps, the next partial cycle and a replaced reference.
Check omission of the 65th detail and a rotation inside the progress rows.
On separate rehashed copies, change a cursor, overlap failed and skipped
ranges, shift a read across a page boundary, or move a row after the
final drain. Confirm rejection and compare the [recorded results](VALIDATION.md#resident-image-progress-on-2026-12-30).

Run the [publication check](COMMAND_REFERENCE.md#image-publication-diagnostics)
on the same closed files. Compare the per-class reservations, finished
tickets, dropped attempts, original claims and committed batches.
Verify a missing prefix and an unqueued terminal separately. Require
the true trigger only for a terminal manifest. Change the trigger ID,
file label, journal outcome or a retention count on separate rehashed
copies. Keep the [diagnostic result](VALIDATION.md#image-publication-diagnostics-on-2026-12-30)
separate from journal membership and offline replay.

Run `tools/validate-image-reference-preparation.ps1` in Release and
Debug and `tools/validate-reference-blobs.ps1`. Check cancellation,
an incompatible writer, zero length, a one-byte caller cap and
64 MiB plus one. Run `--self-test all` to verify the
[retention diagnostics](COMMAND_REFERENCE.md#reference-retention-failures)
in the saved raw archive after the source lease closes. Test an
unexplained missing reference and an actual empty file separately.
For closed device runs, match the recording and snapshot, verify
each raw payload hash and reconcile capture with publication.
Keep unknown reasons and missing files in the denominator.

For [dynamic relocation diagnostics](COMMAND_REFERENCE.md#dynamic-relocation-diagnostics),
run `tools/validate-process-layout.ps1`, `tools/validate-image-slice.ps1`
and `tools/validate-hidden-process.ps1`. Exercise a valid function
override followed by an unsupported symbol. Check the full symbol
width, payload length and overlap rejection. Require unchanged output
buffers on failure. Compare a recording without the column, an
incomplete column and a fully tagged session. Count each event even
when no recipe was saved. Recheck prior claim publications offline
and compare reported metadata to the retained PE where possible.

For [image read drops](ARCHITECTURE.md#image-read-drop-stages), compare
the closed pipeline breakdown with the final image ledger. Check the
two rejected maxima against their respective byte limits. Test a
reservation refusal separately from a full queue after reservation.
Change a reason while preserving the total, move a peak onto its limit
and introduce a nonzero peak with no corresponding rejection. Require
an inconsistent record to fail. Keep prior logs without the field
readable and leave their specific causes unknown.

For the [recorded range limit](VALIDATION.md#recorded-image-range-limit-on-2026-12-30),
run `--self-test all` and check the `kmon.image_reads` result. Include
clean contiguous pages, a changed last page with fallback, and a
change on each page. Compare ordinals and range boundaries across
turns. Confirm one reference blob, a closed journal, full replay and
the exact changed byte count. For real recordings check the new
archive range counts against their recipes and manifest entries.
Report missing references, unknown tails and elapsed progress even
when the queue dropped nothing. Replay at least one pre-limit slice.

Repeat with `--require-outcomes` alone and with the revisit requirement.
Compare the [decision counts](VALIDATION.md#candidate-boundary-outcomes-on-2026-12-29)
with both lifetime samples in the controlled fixture. Check exit time
only, zero threads only, both signs across different samples, a
reconciliation with unreadable flags and one with a transition. Check
that an unfinished pair contributes nothing. Retain all completed
pairs when the shared comparison fails. On copies, delete one reason,
move a termination to an active outcome and contradict a comparison
flag. Keep a separate control that moves one termination to another
termination reason without changing either total. Check the original
file digest and source evidence for that case.

Check [initial waits](COMMAND_REFERENCE.md#initial-wait-outcomes)
against known membership in a small fixture. Move a missed pair
between a continuing member and a new arrival. Only the latter can
leave every continuing pair guaranteed. Test tied intervals and
a long final wait. Remove a batch or a breakdown and require null
bounds. Keep the [observed active gap](VALIDATION.md#initial-wait-outcomes-on-2026-12-30)
when every pair completes with a terminating outcome.

- Run `tools/analyze-record-events.py --exe $exe --require-complete --require-candidate-sessions`.
  Replay the original private fixture with `tools/test-record-events.py --input`.
  Require two suppressed read rows, a final pipeline row and a single
  candidate end per session. Compare the single file in the measured
  control and the four rotated files in the partial control with their
  respective ring copies. Check three initial revisits in the measured
  control and one in the partial control. Verify that changing a reason
  and updating the digest still fails the known schedule.
- For a separate device trial, save the eight input fields per scan
  before recording and compare with the closed private file. Verify the
  ring copy, byte counts, ACL, encryption, second stop and service cleanup.
  Check the [independent gates](COMMAND_REFERENCE.md#candidate-gaps-across-a-kmon-session)
  separately. A complete set of terminating outcomes can pass the outcome
  check with zero active visits. Track worker and rotation tests separately.
- Compare the private log and its ring copy with `--require-recording`
  and the original file SHA-256. Check `recording.matched` separately
  from `recording.passed` and the initial revisit result. In memory,
  change a collector or replay an operation and update the digest.
  Require rejection. Remove a charged supplement and require a report
  of missing evidence. Preserve the original digest for the balanced
  termination-reason control.
- For [rotated logs](VALIDATION.md#rotated-candidate-recordings-on-2026-12-29),
  save the file order and each SHA-256 separately at close. Replay with
  `--next-log`. Compare all rows and the combined digest with the ring
  snapshot. Then exercise actual slot reuse in a fresh test store.
  Check the surviving suffix against the snapshot, preserve missing
  sequence and batch counts and require exit 3. Reversing files,
  changing one digest or splitting a row must fail without a report.
  Record the rotation threshold, source completeness and actual
  revisit counts independently.
- In a fresh private store, check [default rotation](COMMAND_REFERENCE.md#default-recording-rotation)
  under concurrent publication. Keep the 100 MiB setting and all five
  slots. Count any synthetic rows separately. Verify the ring export,
  digests, byte totals, sequence, final drain, write errors, drops and
  rotation count. Repartition the same bytes a row early and recompute
  both file hashes. Require a failed boundary check. Test equality and
  a one-byte shortfall. Keep log ordering delays separate from evidence
  publication queue waits.
- Check the [discovery period](COMMAND_REFERENCE.md#candidate-discovery-timing)
  against the effective setting. Save the actual dispatch ticks and
  bound each reconstructed return between the end of the callback
  and the end of its turn. Check both the full snapshot and the
  retained rotations. Change the period by one millisecond and
  require a mismatch. Use a direct invocation with supplied due
  ticks as a negative control. Distinguish a dedicated scheduler
  thread from a full background KMON run.
- Run the [concurrent publication test](COMMAND_REFERENCE.md#measure-event-recording)
  through `--self-test record-events`. Check both blocked publishers,
  the abandoned turn, counter wrap, clear and the final file comparison.
  In a separate [device run](VALIDATION.md#concurrent-kmon-file-order-on-2026-12-29),
  retain the original file and export digests after stop. With no drops,
  clears or rotation, compare bytes in their original order. Reject
  an adjacent row swap even with its updated digest. Check recording
  order, source completeness and scan timing separately.
- Run [both pressure controls](BENCHMARK_CORPUS.md#collect-a-writer-wait-control)
  with no driver. Preserve separate digests. Check the delay markers,
  wait before the first removal, crossings and resume. Compare the
  individual and cumulative limits at equality and one microsecond
  above. If no wait occurred, require a missing individual maximum.
  Reject the delayed control as an ordinary campaign recording.
- Check [deadline accounting](ARCHITECTURE.md#candidate-scan-deadlines)
  at 9,999 and 10,000 ms. Include a late dispatch, a late start after
  an on-time dispatch and a deadline after entry with and without
  charged work. Test simultaneous cancellation. Check that a matched
  schedule can still return 3 for incomplete collection. Retain all
  timed budgets when removing an arrival record. Reject work on an
  expired start, even after recalculating the digest.
- Run the [discovery oracle](../tools/test-discovery-scheduling.py)
  with the core and controller executables. Verify the periodic group
  can run alone, alternates under sustained demand and retains the
  original due tick on cancellation. Check the ordered subsequence
  of all nine other groups and the last dispatch flag. Inject one
  25-second delay and keep its missed deadline in the totals.
  Compare [device sessions](VALIDATION.md#periodic-candidate-dispatch-on-2026-12-29)
  at a fixed number of dispatches and a similar observation time.
  Report the number of peer phases alongside candidate coverage.
- For [stop during a driver pass](VALIDATION.md#driver-pass-cancellation-on-2026-12-29)
  keep the request, worker dispatch and join ticks. Count the run as
  an in-flight test only if the request falls inside that attempt.
  Compare the cancelled duration with ordinary return, failure and
  continuation samples. Check the pending mapper phase and original
  due time, the next session reset, file order and cleanup. Record
  stops in a different phase separately. Run the synthetic retry and
  cursor checks even if no live request lands in the target phase.
- For [CPU continuation](VALIDATION.md#cpu-integrity-continuations-on-2026-12-29)
  use the original 85 s workload and its period and age limits.
  Compare dispatch and expiry counts, phase kinds, peer work and the
  next section at stop. Report the CPU phase's continuations separately
  from normal returns. In synthetic controls cross the due time inside
  analysis as well as inside one section. Inject an indivisible delay,
  loss of binding, exceptions and stop. Confirm the next session starts
  at zero and the page phase following a completed pass can still run.
- For [callback continuations](ARCHITECTURE.md#callback-discovery-across-turns)
  replay the measured section durations and a single 25 s stall.
  Check the next mapper phase, position at final drain and that
  the original 64 reference selections span the entire pass.
  Test loss of binding, a different observation epoch, stop,
  exceptions and a full queue. Check that a new session starts
  at the first surface. On the device keep the same process period
  and age limit, count callback returns separately from continuations
  and record incomplete walks and expired targets. Compare each
  process wait with the available phase timestamps. Report any
  periods without enough timing data for attribution.
- For [driver pass timing](COMMAND_REFERENCE.md#candidate-discovery-timing)
  keep the 5 s delay and 10 s age limit. Allow time for initialization
  and teardown outside the active window. Compare a longer run before
  and after instrumentation. Check the first CPU return, subsequent
  page and module dispatches, phase counts, expired waits, calls and
  time outside calls. Verify the overlap against the original budget
  rows, including earlier waits. Test skipped and zero-duration calls,
  false results, cancellation, exceptions, a retry and reset separately.
  Mutate intervals and phase counts and recompute the test digests.
- For [phase overlap](COMMAND_REFERENCE.md#scan-phase-overlap), compare
  the first closed callback snapshot and last driver pass to the waits
  in the original budget rows. Keep the active snapshot and remove the
  first closed one before a later callback. The remaining maximum must
  not supply the first duration. Check a split between the snapshots,
  coincident endpoints, repeated closed snapshots and an inconsistent
  cursor. Record [coverage failures](VALIDATION.md#scan-phase-overlap-on-2026-12-30)
  even if the queue timing agrees.
- Run `tools/validate-symbol-index.ps1` with the [driver inventory](ARCHITECTURE.md#driver-inventory-within-a-discovery-pass)
  controls. Check generation changes, order, expiry on either side
  of the query and loss of inventory separately. In the live test
  read `metadata_state` and each scanner result independently.
  Compare queue delays in all attempts, including deadlines in
  unrelated phases. Preserve older records without the flags.

Run the offline controller with `--self-test timeline` for equal IDs after
clear, short pages and the frozen tail. In `--self-test console`, check
`kmon-lifecycle-regression` for full queues and eviction at the fence.
In `--self-test record-events`, verify the [mixed-source reset case](VALIDATION.md#kmon-collection-across-timeline-clears-on-2026-12-28)
and the reopened log. Confirm that the [source counts](COMMAND_REFERENCE.md#kmon-collection-across-timeline-clears)
exclude pre-arm records and cannot be replayed by an empty second stop.

Run the two offline source schedules on the current controller at `$exe` and
compare the [source breakdown](COMMAND_REFERENCE.md#kmon-timeline-source-groups)
with the shutdown hint counts. Keep the output private.

```powershell
python tools/analyze-record-events.py --exe $exe --require-complete --require-live-sources
```

An older fixture without these schedules is still readable without
`--require-live-sources`. With that switch it must fail. Check that
swapping equal-looking ring and supplied labels fails even when the
overall counts still agree. See the [recording results](VALIDATION.md#kmon-timeline-source-groups-on-2026-12-28).

Require [admission evidence](COMMAND_REFERENCE.md#kmon-timeline-admission)
on the same controller. In the mixed schedule, check two pending rows at
arm, seven received rows, one direct input and one pending row at stop.
Two were abandoned, one ring key was already present and six received
IDs. Verify that the label duplicate stays outside this sum. The driver
counter increases by three and two sequences are absent. With driver
counters the split must be two shed, one overwritten and one unseen.
In the other schedule the generation changes while both old counters
increase. Both interval estimates must be null. Repeat with a legacy
recording. An older admission report without driver counters must pass
the admission check and fail the stricter driver check.

Run the [memory transport test](../tools/test-timeline-drain-counters.py)
from x64 Developer PowerShell. It compiles the queue, drain and reader
function bodies in a temporary directory with simulated OS services.
It opens no device. Test the [counter report](COMMAND_REFERENCE.md#kmon-timeline-driver-counters)
on a matching controller build.

```powershell
python tools/test-timeline-drain-counters.py
python tools/analyze-record-events.py --exe $exe --require-complete --require-driver-counters
```

The fixture checks legacy and negotiated reads, output extents, failures,
reference cleanup and a clear during file work. It cannot test kernel
IRQL or callback teardown. See the [validation record](VALIDATION.md#kmon-timeline-driver-counters-on-2026-12-28).

Check the [drain timing record](COMMAND_REFERENCE.md#kmon-timeline-drain-timing)
in both controlled schedules. Run the independent clock histories
from x64 Developer PowerShell.

```powershell
python tools/test-timeline-drain-time.py
python tools/analyze-record-events.py --exe $exe --require-complete --require-drain-timing
```

For a closed test log, require timing and compare the longest gap with
a limit set before the run. Retest with the observed maximum and one
microsecond below it when positive. With valid replies the first
comparison must pass and the second must exit 3 with the report.
A window without any valid reply must fail even with a generous limit.
Check that an older record succeeds by default and fails the timing
requirement. Verify that gaps sum to the window through the stop fence.
See the [controlled results](VALIDATION.md#kmon-timeline-drain-timing-on-2026-12-28).

Run the [standalone allocation test](../tools/timeline-admission-selftest.cpp)
in a separate executable. Check the [retry and partial insertion results](VALIDATION.md#kmon-timeline-admission-on-2026-12-28).
Keep the replacement allocator out of every controller build.

Exercise the [creation hint accounting](COMMAND_REFERENCE.md#kmon-process-creation-hints)
with the standalone `--hints-json` fixture. Keep a separate denominator
for repeated notifications. Compare the ordered PID list at the 120,000 ms
retention boundary and one millisecond later. Check replacement, eviction
ties, duplicate watches, interrupted lookups and the clock rollback case.
In the [linked controls](VALIDATION.md#kmon-process-creation-hints-on-2026-12-24),
check a skipped scan and a create first ingested in the stop drain.
Reopen the log and compare the final aggregate with the saved ring.

In an authorized native lab, additionally repeat `!hiddenproc` and KMON scans
against an owned candidate source. Verify attempted/deferred counts, maximum
pending queue age, no stale before/after generations, source close/reopen and
stop during acquisition. Separate queue service from successful qualification;
failed reads must not count as successful revisits. Preserve slow API overruns,
incomplete inventories and every unverified candidate. The owned driver-free
controls do not establish this live host result.

## Compiled matrix

Use `python -I -B tools/test-probe-matrix.py --exe <controller> --compiled-only`
to compare the executable with the operation, decoder and constraint tables.
This mode runs the compiled inventory under the default, offline and
observe policies. It leaves the device and saved artifacts unopened.
The `-Product` path below runs this check before the explicit runtime tests.

After an intentional contract change, regenerate with
`python -I -B tools/generate-support-matrix.py --exe <controller>`,
review all tables and repeat with `--check`. Keep the output separate
from the binary. For the six probe modes replace `--compiled-only` with
`--dump <owned-probed-4.dmp> --etl <owned.etl>`. This second test attempts
an existing device connection and checks the scoped rows for the owned
read, native session, processor, full dump, crash and ETL. Record missing
event families and synthetic artifacts separately. See the
[local checks](VALIDATION.md#compiled-matrix-on-2026-12-29).

## Native probe qualification

Run `pwsh -NoProfile -File tools/validate-runtime-capabilities.ps1` for
the simulated calls and the independent JSON check. No driver or product
executable is required. Check both paths on a known test host with
`-Product .\x64\Release\KnLiveDbg.exe -ExpectNative absent` when the
default device is absent. Expect Win32 2 with both queries unsubmitted.

With an approved, already running ABI 17 test service, repeat with
`-ExpectNative legacy` for the read extension alone or `extended` for
both read and translation extensions. Require both 24-byte replies,
matching collector and owner, closed handles and no native sample claim.
In a separate owned process hold a read-only open on the test device
without sending any requests. Run with `-ExpectNative busy`. Require
Win32 170, then close the holder and repeat the positive check. Every
product run also checks the restricted observe route, where native calls
must stay unsubmitted. The test never manages the service. Verify cleanup
of the owned lab service separately and repeat the absent case. See the
[observed results](VALIDATION.md#native-probe-qualification-on-2026-12-29).

## Native session policy

For typed translation, run `tools/validate-translation-receipts.ps1 -Sanitize`
and `tools/validate-dump-source.ps1 -Sanitize`. Pass the latter's owned fixture
directory to `python tools/test-dump-source-cli.py --executable x64/Release/KnLiveDbg.exe --fixtures <directory>`.
Check LA48/LA57 shapes, all three leaf sizes, upper-level permissions, root/entry
replacement, partial PTE reads, shared-budget exhaustion and physical/virtual
domain separation. Compare `/receipts` with the original dump-read bytes and
count every table, recheck and payload attempt. These synthetic dump controls do
not establish real LA57, target MAXPHYADDR/NXE, live root lifetime or CPU access.

Run `tools/validate-dump-source.ps1 -Product <controller>` for the C++
session checks plus the CLI, initialization, [physical links](COMMAND_REFERENCE.md#dump-physical-links)
and capability readers on the same fixture set. Confirm that locking
one entry prevents a payload call, while locking the data page leaves
the walk intact. Compare table offsets and data bytes with the file.
Keep a skipped symlink separate from a tested rejection. Check a stop on
the second page and a later request that would exceed the shared budget.
[Recorded results](VALIDATION.md#physical-reads-across-dump-ranges-on-2026-12-29)
separate callback faults from Windows file locks.

Run `tools/validate-native-read.ps1 -Sanitize` for the production transport's
versioned/legacy responses, request binding, raw NTSTATUS/Win32 separation,
partial prefixes, count/status contradictions, malformed/truncated replies and
refusal to retry an advertised extension through the legacy path. Its real
`DeviceClient` check opens only NUL and verifies failed ABI qualification/close;
this is not a driver read test.

With an explicitly owned matching driver in an authorized native lab, additionally
exercise kernel/process/physical control ranges, unavailable pages, a process
exit and identity mismatch, source close/reopen and stop during a read. Check
the new feature flag, raw NTSTATUS and byte count against the actual copy result,
including zero-byte failures and observed partial copies. Reject malformed input,
short output, wrong kind/identity and missing virtual residency consent. Keep
old clients working against the new driver and test the explicit legacy result
against a qualified old driver. Record final handle/service/driver cleanup and
unresolved or unobserved branches; synthetic transport controls do not satisfy
these native lifecycle gates.

Current main changes native session defaults. In an authorized isolated lab with
the matching EXE/SYS, additionally check a fresh `drvstatus` reports write-off,
mutation requests are denied before `write on`, explicit on/off transitions agree
with `drvstatus`, and exiting MCP leaves write-off. Exercise mismatched older
drivers and failed mode/status replies: startup or engine dispatch must fail
closed. Driver-free fault injection covers the acknowledgment/status decision;
it does not replace these live kernel integration checks.

## Driver-free gates

### Explicit clang-cl sanitizer diagnostics

The hidden-process, native-read and core validation scripts accept an
explicit `-Sanitize -ClangCl <absolute-path-to-clang-cl.exe>` pair.
Use a trusted, complete Windows x64 LLVM distribution. The compiler
must report one absolute resource directory containing the matching
ASan DLL and import libraries. The build checks the copied DLL digest
and the executable's ASan DLL dependency. A Debug clang-cl request
fails before creating build output because this path requires `/MD`.

For a device-free native-read run, use the repository root.

```powershell
$compiler = (Resolve-Path -LiteralPath '.build\kits\llvm\bin\clang-cl.exe').Path
pwsh -NoProfile -File tools/validate-native-read.ps1 -Sanitize -ClangCl $compiler
```

Replace the example compiler location with the verified local distribution.
The selected compiler uses `-O1`, frame pointers and preserved sibling calls
for diagnostics. Each suite writes to its own `Release-asan-clang` directory.
Compiler, dependency and child-process failures must fail the caller.
Keep the original exit status and ASan report. Classify a failed runtime
or suite as unverified sanitizer coverage. The core suite retains its
three optional saved-recording checks when the inputs are absent.
See the [host results](VALIDATION.md#explicit-clang-cl-diagnostics-on-2026-12-30).


### Rename reference and boot trace

Run the [NTFS comparison](VALIDATION.md#directory-renames-observed-in-a-waiting-request)
with the independent observer on a local NTFS volume. Test both slots
in each notification format. Compare the file ID and path digest
before and after the change. The pre-rename callback must run once
for each attempted rename, including a collision. Withhold the
observer acknowledgement and require zero calls.

For the related [boot window regression](VALIDATION.md#controller-compiler-diagnostics-on-2026-12-30),
use `tools/test-etl-whql.py` with `--exe`, `--baseline-exe`, `--oracle`
and `--capture-exe`. The private user-mode trace checks the unqualified
computer case. Keep this separate from a kernel trace on a matched boot.

### Query epoch alignment

Run `tools/validate-query-epoch.ps1` on Windows x64 or use the default
Release run of `tools/validate-kmon-core.ps1`. The dedicated test
uses `/GL` and `/LTCG` with `/WX`. Debug and sanitizer runs of the
core suite skip this additional build. Check both the standalone
link and the Release controller link for C4744.

The [direct caller](../tools/kmon-query-epoch-selftest.cpp) and
[controller include path](../tools/kmon-query-epoch-peer.cpp)
must share a counter. Continue a one-row page in the other translation
unit. Keep the source cursor valid only on the original index.
Require `stale_cursor` after copying, moving or assigning the same
contents to a new owner. Four tasks allocate 64 indexes each. Sort
the combined epochs and check every position. Keep these results
separate from shared-index access, device and sanitizer tests.
See the [compiler results](VALIDATION.md#query-epoch-alignment-on-2026-12-30).

### Inherited trace reads

Run `tools/validate-execution-trace.ps1 -Cli $exe` to include the
[restricted CLI checks](../tools/test-restricted-launch.py). Use the
[read comparison](../tools/test-inherited-trace-inputs.py) directly
with `--exe`, `--previous` and `--interrupts` for old-output comparisons
and two private console trials. The interrupt checks require a real
transfer observed before signalling and a partial byte count in the
report. Keep a missed interval as a failed trial.

Exercise both inherited formats. With a 131,109-byte file, lock the last
byte of each of its three blocks separately. Check the attempted request,
previously transferred prefix and lock error. Check the parent's position
after the child exits. A writer must prevent the lease. A metadata-only
handle, alternate stream or silent pipe must never transfer bytes. A
hard link to the input as output must stay unchanged. Separately verify
a fully read file with a bad digest or an invalid cursor.

### Temporal input reads

Run `tools/validate-temporal-facts.ps1 -Cli $exe -OpenSsl $openssl` with
the local x64 build. The [input check](../tools/test-temporal-input-reads.py)
requires the CLI. Check 32 inputs over four pages, rotating arguments,
then compare all 496 unordered pairs and both identities. Use owned ETW
markers. Keep modeled delivery generations separate from native events.
Try a missing, empty, oversized, malformed and exclusively opened file.
Check the prior attempts and the unattempted suffix on a rejected bundle.
Lock original files after materialization and compare the serialized page.

Pass `--previous-cli` to the input check alongside `--cli`, `--fixture` and
`--recorder` for a separate old-output comparison. Use the two fixtures
from the same temporal build. Verify that a changed stream or failed read
invalidates the detailed cursor. Keep raw results private.

### Other driver-free checks

Run `tools/validate-read-routing.ps1 -Sanitize` for parser selection, retained
failed/partial primary reads, explicit fallback, shared budgets, descriptor and
source changes, guard rejection and cancellation/deadline during guards. Its
Python oracle checks original JSON bytes and receipt links. `--self-test all`
also drives actual KMON image comparisons with owned synthetic PE bytes:
modified/clean/unstable/unreadable cases, original archive publication after
source/reference removal, queue pressure, session byte limits, output collision,
writer failure, exact reference publication/reuse, missing/corrupt references,
queue reservation release and final ledger/fixture cleanup. These are not native
driver or real loaded-module tests. Raw `.knreads` and executable `.knslice`
publication have separate success/failure counters.

Run `tools/validate-image-slice.ps1 -Sanitize` for original direct/secondary
slice capture and replay. The script prints its private fixture directory; use
`python tools/test-image-slice.py --exe x64/Release/KnLiveDbg.exe --fixtures <reported-directory> --cli`
after building to exercise the actual offline command. The independent oracle
checks hashes, receipt selection, relocation values and compared/changed/excluded/
unreadable bytes. Targets are synthetic nonexecuting PE bytes; secondary reference
reads use actual owned `SEC_IMAGE_NO_EXECUTE` views. The original target/reference
are removed before replay. Include missing/corrupt blobs, order/fallback/identity
contradictions, secondary-input tampering, output collision and recipe byte limits.

The same ASan harness also produces original multi-slice sweep fixtures. Run
`python tools/test-image-sweep.py --exe x64/Release/KnLiveDbg.exe --fixtures <reported-directory> --cli`
for independent manifest/leaf digests, byte totals, temporal order and missing
head/terminal controls. Include direct and secondary policies, matching/changed/
excluded bytes, contradictory target/range/time membership, missing/corrupt
declared artifacts, metadata limits and manifest output collisions.

Run `python tools/test-image-sweep-graph.py --exe x64/Release/KnLiveDbg.exe --fixtures <reported-directory> --cli`
for original-policy graph materialization. Check exact artifact/JSON-pointer
provenance and observation intervals, independently known changed/excluded ranges,
unstable reads, lost raw publication, incomplete sweeps, deterministic IDs and
fresh-process pagination. Changed query or evidence identity must reject old
cursors; matching PID/VA/reference bytes across different boot/generation labels
must not share graph nodes. Corrupt inputs and graph limits must fail without a
partial successful graph. Retain the separate `.kncase` graph regression suite.

Run `tools/validate-reference-blobs.ps1 -Sanitize` for exact-handle acquisition
after source rename/path replacement, independent read position, write exclusion,
snapshot survival after source removal, content-addressed reuse at zero new-byte
budget, forged hashes, corrupt existing blobs and owned-file cleanup. Its Python
oracle independently hashes the expected bytes. An existing writable mapping is
a lease-denial control, not a test of privileged mutation through an active lease.

In the native lab, inspect clean, changed and inconclusive initial/background image
slices: match `read_operation_id` and `read_set_queued_id` to `coverage.image_reads`,
then check the final `image-reads/*.knreadledger` after stop. Check v3 reference
capture/recheck/persistence separately, verify the named `image-references` blob,
and inspect reference created/reused/failed/missing counts and zero outstanding
reservations after drain. Keep queue/size/I/O loss and ledger failure explicit.
Verify handle/native receipt linkage and raw status with matching and legacy
qualified driver contracts, including exit,
identity replacement, mapping changes and cancellation. Record final host
cleanup. Replay the published `.knslice` after target exit/reference replacement;
verify separate recipe publication counters and exact policy reproduction.
Do not count raw reads plus a reference blob as successful slice replay or a
replayed slice as full sweep-manifest/graph publication. For `.knsweep` replay,
check missing entries, unknown tail and complete executable comparison separately.
After stop, reconcile started and terminal-observed sweep counts with manifest
publication and metadata losses; an entirely dropped sweep has no manifest.
Run `tools/validate-evidence-journal.ps1 -Sanitize` for exact file/segment hashes,
schema/dependency rejection, observed-stage process interruption, prefix recovery,
restart append, collection-scoped dedup and resumable index publication. The
Python oracle waits for the child to announce the exact stage before termination
and reaps every child. This is a process-interruption test, not a power-loss test.
After KMON stop, use `--offline !kmon journal <log-root>/collections/<id> /index /json`
and reconcile raw-file, journal-commit and final closure counters separately.
An orphan file must not enter recovered membership. Replay a returned sweep root
after source removal, including an incomplete sweep in a closed collection.
Global retention, cross-bundle graph associations and native lifetime validation
remain independent gates.

Run `tools/validate-read-receipts.ps1 -Sanitize` for ordered success/failure,
sparse bytes, explicit fallback permission, shared budgets, metadata capacity,
deadline/cancellation, observed concurrent completion and exception controls.
The owned Win32 control closes the original caller handle, retains readable
prefixes across a later inaccessible page, compares the direct API error, and
checks evidence after freeing the original allocation. Keep emitted JSON private.
The runtime CLI test below verifies that the actual probe uses this recorder.
These controls do not validate native IOCTL status or typed page-table receipts.

For scoped runtime capabilities, build first, then run
`tools/validate-runtime-capabilities.ps1 -Sanitize` and
`python tools/test-runtime-capabilities.py --exe x64/Release/KnLiveDbg.exe --policy-exe .build/runtime-capabilities/Release-asan/runtime-capabilities-selftest.exe`.
The explicit runtime probe reads only a known owned-process range and attempts
an existing native connection without starting a service or loading the driver.
Default-device absence is an accepted unavailable result. A successful native
connection still requires separate owned-driver integration and layout validation.
Check generated docs with
`python tools/generate-support-matrix.py --exe x64/Release/KnLiveDbg.exe --check`.
Regenerate intentionally after a source contract changes; runtime JSON must never
be used as public matrix input. Keep raw probe output in private local evidence.

From the source root, after building the configuration under test, use a shell
that permits the inspected repository scripts. The Windows PowerShell command
below sets its execution policy for that process only.

```powershell
.\x64\Release\KnLiveDbg.exe --help all
.\x64\Release\KnLiveDbg.exe --self-test all
python tools/test-source-capabilities.py --exe x64/Release/KnLiveDbg.exe
.\tools\validate-command-audit.ps1 -Sanitize
.\tools\validate-kmon-core.ps1 -Sanitize
.\tools\validate-kmon-hunting.ps1 -Sanitize
.\tools\validate-analyst-features.ps1 -Sanitize
.\tools\validate-evidence-bundle.ps1 -Sanitize
.\tools\validate-parser-worker.ps1 -Sanitize
.\tools\validate-hidden-process.ps1 -Sanitize
powershell -NoProfile -ExecutionPolicy Bypass -File tools/test-kmon-reference-coverage.ps1
.\tools\validate-minifilter-detach-e2e-selftest.ps1
.\tools\validate-evasion-research-ledger-selftest.ps1
python tools/test-kmon-capture-accounting.py
python tools/test-kmon-layout-names.py
python tools/test-kmon-vctip-audit.py
python tools/test-kmon-image-coverage.py
```

Use the Debug EXE and `-Configuration Debug` on validators that support it when
validating a Debug build. The evidence-bundle validator builds its own Release
or Release-ASan harness.
`--self-test all` runs timeline, MCP catalog, console, command, remote-protocol,
and connect-argument checks before driver/elevation/symbol initialization.
For the [cross-process COW check](KMON_TEST_TARGET.md#automated-primitives),
place the matching `KnLiveDbgKmonTarget.exe` under `tools\` beside the
controller. Require `cross-process COW private page observed` once. Run
a separate copy without the fixture to check the explicit missing-file
skip. Record the child exit and any failure or skip separately.
AddressSanitizer applies to the standalone harnesses, not every command run by
the normal EXE. The hunting validator's PE-sieve comparison is separate and
requires `-PeSieve <path>`; omission is not a successful external comparison.

`--self-test mcp-http` and `--self-test mcp-observe` need HTTP.sys registration
rights. Run them sequentially. Both use loopback port 51768 and the remote
loopback fixture uses 51767. The observe suite checks denied requests leave
the queue idle, runs a retained query and inspects its temporary audit.
Source validators require their toolchain; the package does not imply every
source-only harness is present.

After grammar/help changes, check startup and scoped help, quoted paths,
unknown/duplicate options, nested help completion, local/remote consistency,
and that invalid input fails before side effects. Query-runner `--help` exits 0;
argument errors exit 2 without driver setup or a traceback.

The hidden-process harness uses synthetic kernel lists and lifecycle reads. It
checks PID/EPROCESS/creation-time reuse, incomplete/changed lists, unread fields,
exit transitions, budget stops and an independent JSON oracle. It does not load
a driver. Native `--self-test all` also exercises the policy and existing SPI
parser controls. Live acceptance, when an authorized lab is available, still
needs ordinary creation/exit churn, snapshot clones, missing layouts and partial
reads on each supported build; retain unverified candidates and distinguish
discovery membership from qualification. Do not infer a live pass from fixtures.

The core validator also checks native execution evidence levels and an independent
JSON oracle. Native command self-tests cover typed user-evidence conversion,
bounded observation export, PE32/PE32+ callback widths and VAD thread/APC/stack
references without an execution claim. These controls do not validate a CPU
trace source or live callback execution.

`tools/validate-pending-irp.ps1 -Sanitize` builds the actual reader independently
of a device or symbol session. It checks LA48/LA57, bounded continuations, request
and owner changes, requests without completions, malformed stack bounds, missing
optional fields and an independent JSON/graph oracle. A final successful status,
cancel bit or empty stack must not produce a completed/cancelled outcome. These
controls do not exercise a live IRP lifetime, driver cancellation or wait graph.

`tools/validate-execution-trace.ps1 -Sanitize` builds the actual importer and
bounded artifact reader. Run `python tools/test-execution-trace.py --exe
x64/Release/KnLiveDbg.exe` after the native build to verify public dispatch,
identity/loss/code-version boundaries, immutable paging, Unicode output and
malformed/capped input. These fixtures do not decode raw trace packets or prove
that the producer observed execution. Shared reference-reader changes also
require `tools/validate-image-recipe.ps1 -Sanitize`.

### Image recipe address paths

Run `pwsh -NoProfile -File tools/validate-image-recipe.ps1 -Product <controller>`
with current fixtures. The script creates an isolated run directory and
checks offline v1 image capture and replay. Use both HIGHLOW and DIR64
cross-page controls. Require the four- and five-level dumps to agree with
the independent span hashes and requested address. Verify that a byte
just outside the four-byte field remains comparable. No noncanonical
base may produce a case. The product option does not start a live target.
See the [observed scopes](VALIDATION.md#reader-and-decoder-widths-on-2026-12-29).

The same product run exercises [dump image receipts](COMMAND_REFERENCE.md#dump-image-receipts).
Require every virtual attempt to match the case and each physical attempt
to have one entry or payload owner. Check confirmed changes, absent and
uncaptured pages, actual file locks and partial cross-page comparisons.
Remove the fixture copies before ordinary claim replay. Reject changed
widths, counts, offsets, bytes and source IDs. Check both isolated console
events and a failed stdout write with a replayable case. These controls
use constructed dumps. Record real crash files and hardware separately.

The product run also [replays pinned source reports](COMMAND_REFERENCE.md#replay-a-dump-image-report).
Require the nested replay to match ordinary case replay after removing
the source copies. Include list-head splits, depth conflicts, file errors,
large pages and interruptions. Change the report and supply a new pin
to test internal consistency independently of file integrity. A rejected
report must withhold the image result. Check hard-link aliases of the
report, publication and reference. Both the report and the case must
survive an output failure. Verify that the old process form and one-line
usage diagnostics still work.

For live image receipts, use the resulting fixture directory and run
`python tools/test-live-image-recipe.py --exe x64/Release/KnLiveDbg.exe --fixtures
<image-recipe-run-directory>`. Require canonical v3 recipes, exact original-policy
replay after each observed child exit and reference replacement/removal, denial
before target reads when consent is absent, rejection of independently rehashed conflicting
metadata, and zero remaining owned children. The five child cases use private
non-executable buffers. OS-loaded modules, native fallback, live LA57,
mapping lifetime and background KMON publication require separate controls.
Use `-Sanitize` on a compatible host to test shared budgets, source changes,
receipt gaps and v1/v2 interrupted publication under AddressSanitizer.

<a id="owned-image-replay"></a>

**Owned image replay**

On x64 Windows run `tools/validate-image-recipe.ps1` and
`tools/validate-evidence-journal.ps1` first. Use the recipe run directory
printed by the first command. Supply the Release application with its
runtime files. The product path exercises live process handles without
starting a driver.

```powershell
pwsh -NoProfile -File tools/validate-image-capture-journal.ps1 `
    -ImageHarness "$recipeRun\image-recipe-selftest.exe" `
    -JournalHarness ".build\evidence-journal\Release\evidence-journal-selftest.exe" `
    -Fixtures $recipeRun -Product $product -Mode all
```

Check all four `image.mapped.observation` rows and the final
`image.mapped.journal` line. Compare the original DLL and padded
reference digests separately. Verify that the relocated clean pointer
matches, only the planned byte is approved, the denied read has a
nonzero Win32 error and the interrupted acquisition retains its actual
source-call count. Both incomplete cases must stay gaps after replay.
The test sends Ctrl+Break inside an isolated console after observing
case creation. A missed stop or unexpected console member fails the
trial. Verify child cleanup and retain only private test output.
[Observed results](VALIDATION.md#owned-image-replay-on-2026-12-29)

<a id="private-member-paths"></a>

**Private image member paths**

Use the harnesses and product from the [loaded image test](#owned-image-replay)
with `tools/validate-image-approval-journal.ps1` and the same options.
The validator makes the final capture path 259 UTF-16 units long,
including a supplementary character. Verify the published bytes, closed
retry, file identity, timestamp, refusal of a conflicting file and
recovery after the fixture removes its own sentinel. Check all nine
interruption boundaries and run `tools/validate-evidence-privacy.ps1`
for admitted, uninitialized and mismatched root names. Record EFS
results separately. [Windows results](VALIDATION.md#private-image-member-paths-on-2026-12-29)

## Parser startup

Run `tools/validate-parser-worker.ps1`, `tools/validate-schema-broker.ps1`
and `tools/validate-symbol-index.ps1` without a device. Record each fresh
fixture path. Run `parser-worker-selftest.exe --streams` from that first
Release directory under an ordinary account and, for an authorized
elevated controller, under the same elevation. The fixture compares NUL
and pipe input, end of input, output and error handles, and checks the
child lifetime. Missing or wrong executable digests and an oversized frame
must stop before a child is assigned. The ASan worker can require an
adjacent DLL. Its checks omit the standalone binary frame block.

Use the actual controller to run `--schema create` into distinct new paths
with identical approved local PE/PDB inputs and type names. Compare package
bytes and check the provider and input identities. Run
`tools/test-type-schema-cli.py --exe <controller> --fixtures <broker-run>`
and `tools/symbol-index-oracle.py <index-run>`. Record any skipped link
tests. A verified sandbox with a failed worker is still a failed parse.
See [tested contexts and limits](VALIDATION.md#detached-parser-startup-on-2026-12-29).

## Live-host prerequisites

- Use a Windows x64 lab host/VM with the required signing configuration and
  matching binaries. Record boot time and existing dumps/events before testing.
- Build before loading owned drivers. Run fixture suites sequentially, with
  their owned services absent at entry. Do not rebuild or replace a loaded SYS.
- Confirm ABI 17, controller ownership, symbol/type availability and write mode
  at startup. Missing symbols are incomplete coverage, not a normal empty result.
- Use a disposable owned target for writes. Keep process identity and address
  context consistent from backup through readback/restore.

## Native features

| Area | Required observations |
| --- | --- |
| Lifecycle | Startup/ABI/owner checks; orderly `q`; repeated load/unload; no owned service/process residue |
| Memory and types | Probe-known virtual/physical bytes; process-context reads; sparse/short-read display; guarded writes with exact backup/readback/restore; unsupported fields fail before mutation |
| Modules/drivers | Stable module identities, PE/section and dispatch output; incomplete page-attribute samples remain incomplete; independent stored-byte comparison for reported changes |
| Process/VAD/threads | Controlled positive and normal negative cases, PID reuse/exit, inaccessible processes, unknown module ownership, bounded traversal and explicit read failures |
| CPU/platform | LSTAR and KVA-shadow entry handling, zero CSTAR, group-aware IDT coverage, unsupported mitigation notes, CI nulls/public flags and qualified `Hv#1` leaves |
| Callback/quiet surfaces | Symbol-qualified roots and module ownership; failed or heuristic layouts stay partial/candidate; no mutation of external registrations |
| WFP/ALPC/WNF/firmware | Output against independently visible registrations; unreadable/heuristic structures remain qualified; firmware inspection does not invoke handlers |
| BYOVD/remnants/pages | Benign metadata fixture and exact catalog fields; separate loaded-driver, bookkeeping, page and payload scopes; quiet mapper ledger is not payload absence |
| Snapshot/diff | Same-boot identity, complete comparable domains, protection/attachment controls, malformed/partial import rejection; missing rows do not imply removal when coverage is incomplete |
| TI/timeline | Prerequisite failures, collection/loss counters, ring versus persisted JSONL, export/import and capacity eviction; stopped/unavailable subscription is not complete empty evidence |
| Dumps | Known bytes/header/run metadata, explicit read gaps and strict-mode refusal; successful file creation alone is not a validated complete dump |
| MCP/remote/AI | Mode/origin restrictions, queue timeout outcomes, writes and readback only on owned targets, audit output, disconnect and stop behavior |

Use `help <command>` and [command coverage](WINDBG_COMMAND_COVERAGE.md) for routing.
On a known normal workload, investigate each unexpected result against raw
evidence before changing a detector. A nonstandard but legitimate configuration
may explain a finding; suppressing the finding without checking is not validation.

## Whole-host hunt

```powershell
.\tools\validate-hunt-clean-host-selftest.ps1
.\tools\run-hunt-clean-host.ps1 -Mode Default -Count 3 -RequireClean
```

The live runner requires zero findings **and complete required coverage** to
pass `-RequireClean`; inaccessible scopes still fail that gate. It disables
writes for scanning and checks service cleanup. For deep/TI testing use the
runner's documented `-Mode Deep -EnableThreatIntel` path on the lab host;
it temporarily changes protection/collection state before disarming writes.
Group findings with `analyze-hunt-clean-host.ps1` rather than ignoring intermittent
results. [Hunt fixture](HUNT_TEST_TARGET.md) documents the scenario and external
evidence runners; run only the applicable owned controls.

## KMON all-process validation

Use [KMON_TEST_TARGET.md](KMON_TEST_TARGET.md) for fixture setup and actual-vctip
observation. For the six-control reference regression, run both watch policies
sequentially from an elevated shell with the same monitor and fixture binaries:

```powershell
.\tools\validate-kmon-live.ps1 -AllProcessLayouts -ObserveSeconds 180 `
  -RequireQueueHealth -RequireCompletedWork -OutputDirectory .build/kmon-reference-pid-a
.\tools\validate-kmon-live.ps1 -AllProcessLayouts -NameOnlyFixtures -ObserveSeconds 180 `
  -RequireQueueHealth -RequireCompletedWork -OutputDirectory .build/kmon-reference-name-a
```

The first run registers the fixture name and explicit PIDs; the second registers
only the name. Confirm `fixture_watch_policy` and `all_process_scope_verified`
in `validation.json`. Each child needs an examined reference observation bound
to its creation time and a boot identity inside the observation window.
Compare `user_reference_coverage` visit counts, completed thread inventories,
first-visit delay and maximum gaps, together with positive/negative outcomes.
Unavailable, failed or empty-thread rows must not satisfy the gate. The latest
[six-control results](VALIDATION.md#reference-watch-and-ti-queue-review-2026-10-29)
are bounded observations, not a per-target completion deadline.

The native suite separately checks stale/missing watch identities, name and
extension matching, full TI queue/one-slot admission, source-generation changes,
source-eviction accounting and shutdown across multiple batches. Live queue
peaks must be recorded; a passing run need not have reached full capacity.

For the broader 13-control load, including secondary image views:

```powershell
.\tools\validate-kmon-live.ps1 -AllProcessLayouts `
  -ImageSweepFixtures -SecondaryViewFixtures -ObserveSeconds 600 -ProbeDriver `
  -RequireQueueHealth -RequireCompletedWork -RequireImageCompletion `
  -RequireLayoutNameAccounting -RequireFreshLayouts `
  -OutputDirectory .build/kmon-current-a
```

Repeat with fresh directories and the same frozen monitor binaries. Add
`-ObservedProcessId <actual-vctip-pid>` only after independently identifying its
creation time and real System.Data primary/secondary views. Take before/after
snapshots and run `validate-kmon-vctip.py audit`; passing synthetic controls does
not satisfy that separate real-image gate.

Check exact positive address/file/changed-byte evidence, quiet negative controls,
queue losses, capture accounting, image-name failures, partial exclusions and
final pending work. Use `measure-kmon-image-coverage.py --fixed-cohort` for
compared-address variation across runs. A larger completion count alone is not
proof of wider unique coverage, and background images may still be partial.

## Managed callback control

With the owned fixture loaded, test `!minifilter` and `!callbacks` inspection,
then the supported CREATE `/pre`, `/post`, `/both` and all-body controls.
Require write-mode rejection when disarmed, unchanged registered pre/post
pointers, body rundown before disable returns, counting restored after enable,
and owner-close/termination restoration. Unsupported names, pointer/path-shaped
targets, scopes and IRPs must fail without external callback mutation.

## Pending I/O and runner-failure validation

Run from the repository root in an elevated shell with Python 3.11 or newer and
the matching `x64/Release/KnLiveDbgMiniFilterFixture.sys`. Build before loading the
fixture, keep its service absent at the start, and use a fresh output directory
for each run. Build and run the fixture suites sequentially.

For the generation trace, run `python tools/run-pending-io-trace-e2e.py
--output .build/pending-trace-current` on the fixture volume. Verify two
distinct pending generations, one aborted READ and one matching 4,096-byte
READ. In the re-armed batch require both upper draining observations while
the lower READs are pending. Confirm both original capture pins and the
draining pin replay after unload. Require both ledgers to balance, three
freed trace rings, 16 available ring slots, all page callbacks returned, zero cleanup errors and
absence of the fixture service and filter. [Capture and replay commands](COMMAND_REFERENCE.md#capture-a-cooperative-kernel-io-trace)

Both query runners support `--help` without elevation or fixture setup. Help
must exit 0 without a traceback; missing required arguments and invalid reader
counts must exit 2 before loading a driver.

```powershell
python tools/run-managed-callback-e2e.py --output .build/managed-current --cycles 30
python tools/run-pending-io-e2e.py --output .build/pending-current --cycles 4
python tools/run-pending-query-e2e.py --output .build/query-current --case all --iterations 4 --readers 8 --last-close --reply-change mixed
python tools/run-pending-query-failure-e2e.py --output .build/query-failures-current --iterations 3 --readers 8
```

Repeat the query and supervisor suites with `--readers 2` and `--readers 16`,
changing output paths. Existing batch, partial submission, re-ARM, and target-watch
regressions remain in `run-pending-multiread-e2e.py`, `run-pending-partial-e2e.py`,
`run-pending-rearm-e2e.py`, and `run-pending-watch-e2e.py`; their dated reports record
the exact invocation matrix.

- Confirm the fixture protocol is v7, with a 32-byte request and 528-byte status.
  This does not change the main driver's ABI 17.
- The ordinary query suite must exit 0 and report `passed=true`. Mixed reply
  changes cover PAGE_NOACCESS, PAGE_READONLY, decommit, release/reserve, and content
  overwrite across a page boundary. Expected copy faults return 998 and 0 bytes;
  successful replies preserve the captured snapshot, and readable boundary
  canaries stay intact.
- A live snapshot includes its own query. Require
  `QueryStarted = QueryCompleted + QueryActive` while running. Only the final
  unload ledger requires `QueryActive=0`, all query/gate/context/instance counts
  balanced, `Violations=0`, and zero remaining contexts, workers, connections,
  instances, owner, and reservation.
- The failure supervisor tests ten stages, including partial reader startup,
  exceptions during the race, audit/log errors, and abrupt runner exit. Its root
  result must exit 0, report `passed=true`, and verify `10 * iterations` expected
  failures when `--case all` is selected. Each `verified.json` must contain
  `verified_expected_failure=true`, job active count 0, and no supervisor cleanup
  errors.
- Structured child failures must exit 1 with `passed=false` and the selected
  failure marker. `runner-exit` exits 86 and leaves no child `result.json` because
  it skips Python cleanup; the supervisor must recover the fixture service and
  final audit. Use the supervisor for abrupt-exit testing. Its own termination
  or an OS stop is outside the recorded service-recovery guarantee.
- Check `failure.txt`, `cleanup_errors`, `journal.jsonl`, `unload-audits.json`, and
  supervisor recovery evidence together. An expected test failure is not a
  successful child test, and extra cleanup errors must fail validation. After
  each run, require `sc.exe query KnLiveDbgMiniFilterFixture` to return 1060 and
  the fixture to be absent from `fltmc.exe filters`.
- Record the boot time before and after the test interval and inspect new
  bugcheck/reboot events, dumps, and remaining owned processes/services. Keep
  earlier crashes distinct from new test failures. The
  [latest review](https://github.com/kernullist/kn-live-dbg/blob/v0.0.36/docs/PENDING_QUERY_FAULT_REVIEW_20261025.md) preserves the observed
  interval, binary hash, and complete matrix.



## Collector and shutdown lifecycle

- Stop/restart TI, timeline and KMON while the owned workload produces activity.
  Preserve ring/log/queue loss and coverage; detached display is not stopped collection.
- Check `ti_analysis_dropped`, `source_continuity_lost`, reference expiry/drop
  counters and `shutdown_events_unanalyzed` separately. Queue backpressure must
  preserve the source cursor, and shutdown must either process the frozen source
  tail or report the remaining span. Queue drain alone is not complete image
  or callback coverage.
- Exercise queued versus dispatched transport cancellation separately. A lost
  response or client timeout does not prove an in-flight operation was cancelled.
- Confirm normal `q` stops collectors before closing the device/service. Check
  owned handles, helper processes, ports, jobs and service cleanup after failures.
- Raw `!kmon iotrace` is outside the cooperative fixture contract and retains
  unresolved publication/unload safety. Do not count managed-callback tests as
  closing that gap. See [driver interaction](DRIVER_INTERACTION_TRACKING_DESIGN.md).
- Compare boot time and only events/dumps created during this test interval.
  Preserve earlier crashes separately. A reboot, unbalanced final ledger,
  unexpected cleanup error or remaining callback/service fails the test.

### Timeline admission allocation test

Run in x64 Developer PowerShell from the repository root. Set
`$objDir` to the absolute intermediate directory of a clean matching
Release controller build with /MT and function-level linking. Use
the same compiler. The archive excludes the controller entry point.
The replacement allocator belongs only to this disposable test.

```powershell
$probe = Join-Path $PWD ('.build\admission-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $probe -ErrorAction Stop | Out-Null
$units = Select-Xml -Path user\KnLiveDbg.vcxproj -XPath "//*[local-name()='ClCompile'][@Include]"
$objects = foreach ($unit in $units) {
    $name = [IO.Path]::GetFileNameWithoutExtension($unit.Node.Include)
    if ($name -ne 'main') { Join-Path $objDir ($name + '.obj') }
}
lib.exe /nologo "/out:$probe\modules.lib" @objects
if ($LASTEXITCODE) { throw 'Archive failed' }
cl.exe /nologo /std:c++17 /EHsc /W4 /WX /O2 /MT /DUNICODE /D_UNICODE /DNOMINMAX /DWIN32_LEAN_AND_MEAN /Ishared /c "/Fo$probe\probe.obj" tools\timeline-admission-selftest.cpp
if ($LASTEXITCODE) { throw 'Compile failed' }
link.exe /nologo /incremental:no /opt:ref /opt:icf "/out:$probe\test.exe" "$probe\probe.obj" "$probe\modules.lib" kernel32.lib user32.lib advapi32.lib ole32.lib crypt32.lib bcrypt.lib version.lib psapi.lib shell32.lib ws2_32.lib wintrust.lib tdh.lib
if ($LASTEXITCODE) { throw 'Link failed' }
& "$probe\test.exe"
if ($LASTEXITCODE) { throw 'Admission test failed' }
```

To measure controller timings, repeat the build in a new directory,
substituting [timeline-drain-load.cpp](../tools/timeline-drain-load.cpp)
for the allocation test source. Use separate executables. For each pair
expect 100,000 valid empty replies and then 60,000 valid replies with
10,000 assigned rows. Repeat three times. Keep every maximum and record
competing workloads. The two callers share one I/O mutex.

The test must reach failures after zero, one and two committed rows.
Each retry must restore the same three IDs. The exact allocation count
can vary by build. Return to the [admission results](VALIDATION.md#kmon-timeline-admission-on-2026-12-28)
for the tested configuration.
