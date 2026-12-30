# Remaining work

Scope: the main revision identified in the [documentation index](README.md);
the latest published release is v0.0.36. Implemented features are described in the
[command guide](COMMAND_REFERENCE.md), [architecture](ARCHITECTURE.md), and
[KMON coverage](KMON_DETECTION_COVERAGE.md). Completed implementation plans and
per-commit work logs have been removed from this roadmap.

## Retained investigation path

The [second-attempt CID publication comparison](VALIDATION.md#second-cid-attempt-stop-and-publication-on-2026-12-30)
blocked a third attempt after native reads and retained three observed
hints with zero publication. The shared publication helper was exercised
with a controlled local stop. Natural KMON cancellation remains open.



The [controlled CID terminal-stop run](VALIDATION.md#cid-terminal-stop-with-native-reads-on-2026-12-30)
retained the first failure and blocked a second attempt after actual
native reads. The signal came from a local wrapper. Natural KMON
cancellation timing remains open.


The [explicit clang-cl diagnostic builds](VALIDATION.md#explicit-clang-cl-diagnostics-on-2026-12-30)
passed the simulated native-read and image-permission checks on this host.
The process and core ASan suites still fail. Their root causes and complete
sanitizer coverage remain open alongside the Gate 0 device observations.


The implemented investigation path connects admitted hunting receipts to
retained raw bytes, identity, slots and coverage. The offline reader can query
those publications after the recent index expires or the monitor exits, then
explain the stored facts and missing evidence. This covers the declared read
sets of admitted references, not every scanner or every observation.

VS1 source replay links captured AMD64 export instructions to named or ordinal
imports using the original reads and the retained PE. A saved user-mode dump
can also supply the slot bytes and the module extent containing their value.
Its import declaration can be checked field by field against the retained PE,
including name or ordinal evidence and an explicit count of missing bytes.
The dump, PE and original report can be archived together and replayed after
all three standalone files have been removed.
An interrupted publication can reuse its verified on-disk prefix. Once a
complete member is present, recovery can finish without its standalone copy.
The live capture recipe still needs its own slot reads. Callback and vtable
bindings, the exact destination function and mapping lifetime remain open.
See [source replay](COMMAND_REFERENCE.md#replay-a-process-image-source-receipt),
[user-minidump replay](COMMAND_REFERENCE.md#read-a-loaded-import-slot-from-a-user-minidump)
and [portable replay validation](VALIDATION.md#portable-user-minidump-observations).

| Implemented contract | Acceptance evidence |
| --- | --- |
| Scoped queries | Filter each endpoint before the result limit, retain the other endpoint of a matching relation, expose exact retained-scope counts and bounded continuation. Test targets beyond 256 global results, paging, stale cursors and [index ownership across translation units](VALIDATION.md#query-epoch-alignment-on-2026-12-30) |
| Identity and time | Separate a canonical process key from optional identity assertions; keep delayed receipts without rolling the current view backward; test PID/address reuse and conflicting optional fields |
| Durable evidence | Commit bounded, versioned bundles containing raw spans, validity and acquisition receipts; report missing/corrupt chunks and interrupted publication without claiming complete evidence |
| Offline investigation | Query retained history and replay the available original evidence without opening a live device; explain each finding's evidence and unfulfilled requirements after expiry, eviction and restart |

Keep the existing command and observation import contracts through adapters.
Current-state freshness, historical retention, byte verification, execution
observation and actor attribution are separate claims. Hash equality identifies
stored bytes; it does not establish that the original collector was trustworthy.
Raw captures, local paths and private symbols are local investigation artifacts,
not inputs to source commits or automatic public exports.

The timeline can bind an image load to its callback-time backing file object and replay that edge after exit. A separate process-image capture identifies the file Windows used to create the process by its volume serial and 128-bit file ID. Offline replay can now relate that executable to the target process of an independently archived KMON allocation query. Binding an arbitrary DLL callback to a file ID or establishing the backing of a later KMON page still requires contemporaneous mapping evidence. [Image load backing](ARCHITECTURE.md#image-loads-and-backing-file-objects) · [KMON query process comparison](COMMAND_REFERENCE.md#identify-the-process-behind-a-kmon-allocation-query)

A private archive can now retain both sides of that KMON comparison and the original native output. It reproduces matching, conflicting and incomplete observations after both acquisition directories have been removed. A partially written archive can reuse verified members from a stopped publisher. The original comparison's process and mapping scope carries through replay. [Archive procedure](COMMAND_REFERENCE.md#archive-and-replay-a-kmon-process-comparison)

KMON process comparisons can also retain the size and transfer result for each original file. This preserves the distinction between a missing input, an observed empty file, a failed read and a policy limit. The archive records a separate physical digest for a supplied file whose content the native reader skipped. [File read observations](COMMAND_REFERENCE.md#check-which-kmon-input-files-the-reader-could-read)

Trace/VMI adapters, broad thread-pool layouts, approved reference distribution,
encrypted remote transport and independent corpus comparisons remain separate
work packages below. A local fixture or replay pass does not establish those
capabilities or a comparative detection rate.

## Full-kernel integration design: 2026-11-06

The [2026-11-06 design](KnLiveDbg_full_kernel_security_design_20261106_16c34da.md)
is adopted against `16c34da`. Its P01-P16 packages extend W01-W15 below; they do
not replace existing source, identity, recipe, graph or trace contracts. The
design document is the original assessment, not a record of completed changes.
The implementation must cover its D01-D22 domains and K01-K10/U01-U09 rules
through the package dependencies and four investigation paths (VS1-VS4).

| Package | Next implementation and acceptance | Implementation / integration | Validation / deployment |
| --- | --- | --- | --- |
| P01 Candidate fairness | Separate admission and after queues, reserved comparison window, adaptive batch, failure and cancellation counts | [Boundary service](ARCHITECTURE.md#hidden-process-boundary-service), [active visits](COMMAND_REFERENCE.md#hidden-process-success-revisits) and [retry priority](COMMAND_REFERENCE.md#hidden-process-retry-scheduling) in CLI and KMON | [Retry comparison](VALIDATION.md#hidden-process-retry-scheduling-on-2026-12-24) covers 257 and 1,025 candidates. [Short windows](VALIDATION.md#short-process-qualification-windows-on-2026-12-24) cover interrupted service for 16 continuing candidates. [Candidate departures](VALIDATION.md#process-candidate-turnover-on-2026-12-24) preserve first waits and open revisits at the next scan. [KMON shutdown](VALIDATION.md#process-candidates-at-kmon-shutdown-on-2026-12-24) counts the final queue and isolates restarts. [Create hints](VALIDATION.md#kmon-process-creation-hints-on-2026-12-24) include losses before the first extra lookup. [Session gaps](VALIDATION.md#candidate-gaps-across-a-kmon-session-on-2026-12-28) retain both cohorts through departure, invalidation and shutdown. [Paired reads](VALIDATION.md#paired-process-reads-on-2026-12-28) reduce admissions after consecutive slow comparisons. [Arrival reservations](VALIDATION.md#process-candidate-arrivals-on-2026-12-29) covered every later one-batch candidate in the controlled gap runs at the cost of longer waits for continuing candidates. [Owned Windows jobs](VALIDATION.md#owned-process-candidates-on-2026-12-29) exercised real device calls, policy denials, departures and PID reuse at up to 1,025 selected children. [Discovery counts](ARCHITECTURE.md#process-discovery-membership) separate direct CID observations and extra PID lookups. [Host checks](VALIDATION.md#process-discovery-membership-on-2026-12-29) retained partial inventories after a supplementary call limit. [Elevated parser startup](VALIDATION.md#detached-parser-startup-on-2026-12-29) worked locally. [Snapshot owner PIDs](VALIDATION.md#process-handle-owners-on-2026-12-29) used no supplementary device calls. [CID attempt records](VALIDATION.md#cid-collection-attempts-on-2026-12-29) separated incomplete classification from quota stops. [Distinct revisits](VALIDATION.md#distinct-candidate-revisits-on-2026-12-29) counted successful returns to the same residence, including negative controls on real jobs. [Residence timing](VALIDATION.md#candidate-residence-time-on-2026-12-29) checks continuing initial waits and the time available to departed or invalidated candidates. [Batch replay](VALIDATION.md#candidate-batch-replay-on-2026-12-29) retained all 72 candidate appearances in two device sessions. Neither session satisfied the revisit requirement. [Four later device sessions](VALIDATION.md#candidate-boundary-outcomes-on-2026-12-29) recorded both exit and zero-thread state on all 144 completed pairs. All four had incomplete discovery. [Closed private logs](VALIDATION.md#candidate-recording-through-shutdown-on-2026-12-29) verified a complete baseline and partial turnover with 72 terminating outcomes and zero active visits. [Native recording replay](VALIDATION.md#native-recording-consistency-on-2026-12-29) matched the separately retained file digests for both sessions. Only the baseline passed the outcome requirement. [Five-slot replay](VALIDATION.md#rotated-candidate-recordings-on-2026-12-29) matched a complete device recording and identified the missing first batch on three overwrites. [Scheduled scans](VALIDATION.md#candidate-discovery-timing-on-2026-12-29) matched five isolated scheduler sessions with two successful first observations and zero revisits. [Background runs](VALIDATION.md#concurrent-kmon-file-order-on-2026-12-29) matched the file order and dispatch statistics. [Deadline replay](VALIDATION.md#candidate-scan-deadlines-on-2026-12-29) confirmed four of six dispatches in the longer runs had already expired with no charged reads. With [periodic priority](VALIDATION.md#periodic-candidate-dispatch-on-2026-12-29) both 85 s sessions produced four batches in five attempts. The second attempt expired in each session and no active first observation or revisit was confirmed. [Longer controls](VALIDATION.md#driver-pass-cancellation-on-2026-12-29) also measured expiry after start with and without charged calls. [CPU continuations](VALIDATION.md#cpu-integrity-continuations-on-2026-12-29) let all four second checks collect. Later checks still missed four deadlines and one was cancelled. [Longer runs](VALIDATION.md#driver-pass-timing-on-2026-12-30) reached the page and module phases. Both final process checks expired during a wait overlapping callback inspection. [Driver inventory checks](VALIDATION.md#driver-inventory-checks-on-2026-12-30) kept the fifth scan within its budget in the long run. Both initial cohorts still lacked a first success. [Callback continuations](VALIDATION.md#callback-discovery-continuations-on-2026-12-30) reduced the maximum process wait to 7,063 ms in the first bounded trial. The [final device check](VALIDATION.md#final-device-check-after-the-epoch-correction) reached 4,812 ms and four first successes outside the initial cohort. Each trial still had one expiry after entry, one cancellation and 18 retained initial candidates awaiting their first success. [Initial wait bounds](VALIDATION.md#initial-wait-outcomes-on-2026-12-30) show completed pairs for every original waiter in 162 of 164 batches across twelve recordings. All twelve still failed active revisit coverage. With the real worker active, [24 selected children](VALIDATION.md#owned-visits-during-background-scans-on-2026-12-30) had 24 first successes and 216 revisits. All 18 ordinary initial candidates still waited. In [isolated fixed rosters](VALIDATION.md#fixed-job-rotation-on-2026-12-30) all 257 and 1,025 children had repeated by batches 5 and 17 respectively. Two 257-child trials stopped at the memory guard. In a [fresh concurrent run](VALIDATION.md#concurrent-257-child-roster-on-2026-12-30), all 257 repeated by batch 5. Of those, 249 had at least two positive overlaps with background scans. In the [1,025-child run](VALIDATION.md#concurrent-1025-child-roster-on-2026-12-30) all repeated by batch 17 with a 45,640 ms maximum gap. Two CID calls hit the local admission limit. In both runs the ordinary initial 18 still waited. Saved [phase intervals](VALIDATION.md#scan-phase-overlap-on-2026-12-30) separate deadline misses while queued, after dispatch and after charged calls. Across [103 process operations](VALIDATION.md#cid-coverage-across-scans-on-2026-12-30), 95 returned batches, 92 had complete CID publication and three published partial hints. Timely background coverage, CID coverage under load and a deployment wait bound remain open |
| P02 Read and translation receipts | Ordered attempts/fallbacks, original error domains, operation-wide budgets, typed walk/permission receipts; parser remains all-or-none | Shared recorder, owned probe, optional ABI 17 native status, typed dump reads, saved full-dump initialization receipts and KMON image parser/fallback routing implemented. [Shared dump budgets and file results](ARCHITECTURE.md#physical-reads-across-dump-ranges) cover successive virtual ranges. [Dump image receipts](ARCHITECTURE.md#dump-image-capture-receipts) link the original comparison to both read sets and the opening decision. [Pinned source replay](ARCHITECTURE.md#dump-image-source-replay) recomputes the saved walks and checks file results and covering digests. [Process field reads and PID lookups](ARCHITECTURE.md#process-field-read-receipts) retain per-scan results. [Windows process list calls](VALIDATION.md#process-inventory-calls-on-2026-12-28) retain attempts and cleanup. [Supplementary reads](VALIDATION.md#supplementary-memory-reads-on-2026-12-28) use a bounded ledger. [Handle-owner discovery](ARCHITECTURE.md#process-handle-owners) now uses the native query alone. [Scan limits and handle query outcomes](VALIDATION.md#process-scan-limits-on-2026-12-28) cover process discovery and qualification. [PID replies](VALIDATION.md#process-lookup-replies-on-2026-12-28) separate transport failures from validation and retain the connection epoch. [KMON image permission reports](ARCHITECTURE.md#kmon-image-permission-observations) distinguish valid replies from decisions. [Per-page process checks](VALIDATION.md#process-root-rechecks-on-2026-12-29) requalify the object, directory base and creation time before a decision. [Optional ABI 17 translation receipts](ARCHITECTURE.md#native-translation-read-status) preserve each entry status and transfer count without another walk. [Paired native checks](ARCHITECTURE.md#comparing-two-native-image-translations) withhold changed entries under the four-call slice limit. Continuous stability and other collector migrations remain open | [Eleven permission reports](VALIDATION.md#image-permission-reports-on-2026-12-29) checked with simulated device results. [Process read fixtures](VALIDATION.md#process-field-receipts-on-2026-12-28), owned source/transport, typed walk/root replacement, [saved dump initialization](VALIDATION.md#saved-dump-initialization-receipts-on-2026-11-22), dump CLI and actual KMON comparison fixtures. [Test-signed x64 device](VALIDATION.md#native-connection-tests-on-2026-12-29) exercised close, reconnect, cancellation and a reserved page. [Live per-entry results](VALIDATION.md#native-translation-read-status-on-2026-12-29) covered an owned allocation and a controlled image range on both ABI 17 paths. The [temporal reader](ARCHITECTURE.md#temporal-input-reads) retains original bundle and companion transfers, file failures and unread suffixes on request. The [restricted trace reader](VALIDATION.md#inherited-trace-reads-on-2026-12-29) reported transferred prefixes after real range locks and console interrupts. [Two ABI 17 trials](VALIDATION.md#paired-image-translations-on-2026-12-29) detected a changed private data page. [Owned image cycles](VALIDATION.md#process-image-cycles-on-2026-12-29) verified paired reads, binding and cursor recovery over four mapped pages. [Resetting at the last offset](VALIDATION.md#image-cursor-bounds-on-2026-12-29) reduced paired calls per cycle from 22 to 20. Single replies still used 16. The checker accounts for declared pages and retries and replays both schedules. Full KMON discovery, real LA57 and target architecture gates remain open |
| P03 Live verification transaction | Record the reads that decide a native image comparison; retain reference, exclusions, rechecks and policy; secondary-view recipes | Handle-based live CLI/v3 recipes with original before/after/final mapping queries and conservative conflict/failure gates, compatible v1/v2 replay, atomic direct/slice/sweep original claim publication/replay, journal v3/v4 and dedicated direct-capture membership, original direct/secondary KMON slices, temporal sweep manifests/replay and bounded replayed provenance graphs implemented. Direct approved-change assessment now pins image/manifest/issuer/epoch and before/after hashes to a separate caller policy digest while preserving original claims. A dedicated private collection retains the exact approval inputs and original assessment, with immutable historical retries and separately pinned original/current replay. Direct/secondary slices and temporal sweeps now evaluate exact approved ranges with per-part recipe/time provenance, preserved gaps and original claims. Scoped approval archives now retain the full original dependency closure, resolve exact content-addressed inputs without ambient fallback, and preserve historical assessment across interrupted retries. An externally pinned TUF publisher can endorse an exact policy file through its top-level or delegated targets. Offline provisioning restricts the native policy to one verified image, manifest and issuer and caps its validity at metadata expiry. V2 can also require the verified Windows signer of the exact PE or its membership in an explicitly pinned catalog. The initial TUF root can authenticate consecutive key changes, with an operator-pinned minimum terminal version. The [portable approval archive](ARCHITECTURE.md#portable-publisher-approval-archives) rechecks the signed row and preserves the original Windows verdict alongside a fresh host check. A [QPC loader-window join](TRACE_IMPORT.md#native-loader-intervals-for-image-captures) correlates separately pinned saved ETW evidence with each original read. A [replay receipt](TRACE_IMPORT.md#verify-a-retained-loader-report) carries the original claim and checks a controller or archive signature against the ETL that contains the read marker. An independently pinned previous publisher observation now checks signed root ancestry and timestamp, snapshot and target versions across updates and native archive replay. General mapping-lifetime binding, cross-bundle associations and proof of latest publisher state remain open | Native protection/unmap/remap, unobserved ABA and source-exit controls preserve query provenance without lifetime claims. Owned PE/read oracles and LoadLibrary MEM_IMAGE controls cover source exit/removal, managed replay and exact approved/unexplained changes. Expiry, replaced local references, malformed scopes, input leases, interrupted approval collection and policy/manifest removal are covered; actual local secondary views, cross-page/slice approved changes, temporal validity and leased-root substitution controls retain their stated bounds. [Post-exit Windows replay](VALIDATION.md#owned-image-replay-on-2026-12-29) covers one relocated DLL with preselected change, denied read and interruption through the same direct and source journals. [Offline dump comparisons](VALIDATION.md#dump-image-capture-receipts-on-2026-12-29) cover retained v2 reads, locked files and partial cross-page ranges on synthetic dumps. [Pinned dump replay](VALIDATION.md#dump-image-source-replay-on-2026-12-29) reproduces the virtual claim after input removal and checks the original physical reads. [Reference retention failures](VALIDATION.md#reference-retention-failures-on-2026-12-30) identify the failed file operation and measured sizes in private read archives. [Dynamic relocation diagnostics](VALIDATION.md#dynamic-relocation-diagnostics-on-2026-12-30) separate unsupported PE metadata from missing retained files. Native lifetime, broader approval policy and full VS1 gates remain open |
| P04 Runtime capability | Separate compiled, source opened, layout/read/semantic checks and scoped regression; generate address/backend docs from contracts | [Default device qualification](ARCHITECTURE.md#native-connection-evidence) records each Win32 call and checks the caller, owner, handles and write denial before reporting partial availability. [The saved crash probe](COMMAND_REFERENCE.md#check-a-saved-kernel-stop-and-first-stack-frame) compares a pinned kernel dump with the initial DbgEng stop and first frame. [Per-CPU trace feature checks](COMMAND_REFERENCE.md#check-local-trace-cpu-features), owned-process and native connection probes, saved ETL record-family probes, saved full-dump virtual-range probes and executable-declared probe catalog implemented. The [selected address paths](SUPPORT_MATRIX.md#selected-address-paths) distinguish descriptor and field widths. The [generated matrix](SUPPORT_MATRIX.md#requirements-and-limits) binds requirements and limits to each operation and backend alongside probe scope. Further backends and environment validation remain open | [Two local ABI 17 builds](VALIDATION.md#native-probe-qualification-on-2026-12-29) exercised absent, busy, restricted and reconnected cases. Policy ASan, five ETLs against Windows tracerpt, synthetic LA48/LA57 dumps, output integrity and matrix drift checks. [CPU and switch probes](VALIDATION.md#saved-etl-capability-probes-on-2026-11-22), [disk I/O probe](VALIDATION.md#saved-disk-io-response-times-on-2026-11-22), [hard page fault probe](VALIDATION.md#saved-hard-page-fault-timing-on-2026-11-22), [dump results](VALIDATION.md#saved-dump-capability-probes-on-2026-11-22), [catalog checks](VALIDATION.md#compiled-probe-catalog-on-2026-11-22) |
| P05 Artifact/schema broker | Bind remaining typed consumers and validate exact builds/layout changes | AppContainer brokers, approved artifacts and opaque layout IDs implemented. Pending IRP now retains three exact schema packages, checks loaded PE/RSDS identity before/after object invariants, records original reads and gates callback admission. Approved distribution, other runtime bindings and build validation remain open | [Detached worker](VALIDATION.md#detached-parser-startup-on-2026-12-29) passed elevated and ordinary Windows 11 schema and binary transport checks. Owned DIA, offset, read-byte and private writer coverage is scoped. Remaining build, lifetime and policy cases stay open |
| P06 Journal/index | Append-only publication, content storage, resumable index and global dedup/retention/closure with legacy adapters | Image and typed IRP journals/recovery, private direct-capture and direct/scoped approval collections with exact catalog membership, restart and managed replay, coordinated membership/dedup, closed-root retirement and receipt-bound GC with dependency protection for images, approvals and IRP replay references. Image/IRP priority admission, opt-in private roots with ACL/EFS admission and original-linked image and IRP count redaction with one-use reviewed HTTP disclosure are implemented. The inventory and single-collection [retirement impact report](COMMAND_REFERENCE.md#collection-retirement-impact) support cursor paging. A process can resume original journal checks across a 16,384-entry catalog and use the terminal receipt to revalidate full global denominators. A stopped-store routine budget protects first observations, gaps, unknown roots and shared paths across native image/IRP collections. Physical file windows resume within a file and revalidate the range chain during full inventory, including loose files past the ordinary 1 GiB reader cap. Retirement and explicit GC can recheck terminal catalog and file receipts under the mutation lease. The direct offline legacy builder resumes both construction and bounded original verification. Signed prefixes bind the source generation, index chain and verifier executable before v1 publication. A direct offline closure query reconciles original bundles and ledgers across all v1 query windows, including per-collection byte discrepancies and conflicting ledgers. One closed image approval and its original publisher evidence can be packed and replayed without the source store. Other-family priorities/redaction and inventory beyond the path/aggregate limits remain open | Publication/deletion interruption, exact-byte accounting, publisher admission and replacement preservation covered. Image/IRP priority and private-root ACL/EFS validation are recorded separately. [Two retired copies](VALIDATION.md#collection-retirement-impact) preserve the predicted incoming references. [Peer input checks](VALIDATION.md#store-input-gaps) identify matching files for local gaps. [Input chains](VALIDATION.md#input-chains-across-stores) trace local and peer dependencies to their leaves. [Shared path checks](VALIDATION.md#shared-path-requirements) identify incompatible inputs and original files. [Recovery tests](VALIDATION.md#cross-store-recovery) reconstruct closed journals and replay selected observations in a private workspace. A [new private store](VALIDATION.md#installed-store-verification) can be verified after the source directories are gone. [Checkpoint trials](VALIDATION.md#store-publication-checkpoint) cover process exit on either side of the rename. [Copy trials](VALIDATION.md#restartable-store-copy) cover byte prefixes, committed segments and partial indexes. [Guarded file GC](VALIDATION.md#peer-input-protection) preserves those matches for explicitly named stores. [Pooled routine budgets](VALIDATION.md#pooled-routine-retention) cover two to four named stores. [Legacy case recovery](VALIDATION.md#case-inventory-archive-recovery) covers pinned v1 membership, shared file contents and reindexing. [Direct images](VALIDATION.md#direct-images-in-case-archives) retain exact recipes, shared references and original replay results. [Private member publication](ARCHITECTURE.md#pending-paths-for-private-image-members) preserves a 259-unit capture path when its pending sibling crosses the usual Windows limit. Automatic enforcement across all stores, other formats and media or power loss remain open |
| P07 Temporal graph | Join multiple publications with explicit target, source, lifetime, mapping and clock constraints. Preserve original facts | Local temporal candidates and per-entity order guards. [Snapshot reconciliation](ARCHITECTURE.md#timeline-reconciliation) separates source rows, endpoint candidates and ETW header generations on a verified local boot. [Recent TI ring coverage](TIMELINE_COMMAND_USAGE.md#check-coverage-of-recent-ti-reads) distinguishes assigned sequences lost by the reader, subscriber generation changes and deferred pages. Reconciliation records a [sampled or unavailable kernel ring loss count](TIMELINE_COMMAND_USAGE.md#read-the-kernel-ring-loss-count) and applies it to searches that include kernel events. [TI controller statistics](TIMELINE_COMMAND_USAGE.md#read-ti-session-loss) travel with recent pages from the same subscription generation. The [TI callback provider check](VALIDATION.md#ti-provider-admission) keeps trace metadata out of the ring. [Retained ETW headers](VALIDATION.md#retained-ti-event-headers) preserve descriptor, logger and processor context for each admitted row. [Reader gap receipts](VALIDATION.md#ti-reader-gaps-by-processor) attribute the last local gap to ring overflow or clear and to delivered CPU contexts within a 256-removal window. TI-scoped missing-event findings retain session loss and callback loss notifications across restarts and distinguish unavailable counters from zero. [Cross-collector native image comparisons](TRACE_IMPORT.md#compare-two-retained-native-image-observations) use two controller-bound recordings to order observed bytes at one process range. A [third recorded mapping query](TRACE_IMPORT.md#check-an-intervening-mapping-observation) can establish an intervening free or uncommitted range. An optional [capture clock witness](ARCHITECTURE.md#witnessed-capture-order) binds two source-clock exchanges per original bundle to a shared controller QPC epoch. Disjoint bounds establish capture order across collector namespaces. [Local publication receipts](ARCHITECTURE.md#original-bundle-publication-time) bind the original file rename interval to its bytes and native file ID. [Index arrival receipts](ARCHITECTURE.md#kmon-index-arrival-time) distinguish sampled and inferred ticks and keep delivery order within each index epoch. [Reference clock receipts](ARCHITECTURE.md#kmon-reference-and-verifier-clocks) preserve ETW header, surface scan, queue and verifier times. A delivered ETW event can have a measured upper bound relative to another verifier. [Native ETW delivery identity](ARCHITECTURE.md#etw-ring-delivery-identity) connects several references to one subscriber admission and orders different admissions within one subscription generation. The [temporal file view](COMMAND_REFERENCE.md#temporal-input-reads) binds selected file outcomes to pagination and preserves skipped inputs after failed loads. Other source correspondences, object adapters, mapping continuity and persistent indexing remain open | Delayed paths, eviction and order-guard pressure covered locally. The native image fixture checks same-address reload and replacement. The [owned ETW canary](VALIDATION.md#owned-etw-producer-loss-by-processor) measured rejected writes on pinned CPUs. Upstream CPU loss in other providers, cross-VM clocks and wider provider coverage remain open |
| P08 Object/state claims | Versioned claim requirements for membership, ownership, registration and changes; seven ledgers, refutations and next observations | Deterministic registry/evaluator, IRP adapter and direct/slice/sweep image adapters implemented. Direct, eligible slice/sweep and IRP captures preserve and reproduce original claims through canonical atomic roots. IRP replay distinguishes exact Capture-mode report reproduction from explicit current-policy evaluation. KMON journal v4 binds physical image/IRP claim publications; v1–v3 remain readable. Missing inputs and publication budgets retain explicit raw fallbacks. Direct captures now archive their exact original root/reference under a dedicated private journal policy. Other scanner adapters, their original claim publication/reproduction, qualified cross-capture lifetime joins and lifecycle providers remain open | Owned IRP and image controls, independent field/PE-byte/receipt/interval oracles, report mutations, physical journal binding and writer fallbacks; native build/lifetime and broader claim coverage still required. Current-host ASan startup is blocked after the Windows update; dated prior ASan results do not close that gap |
| P09 Pipeline scheduling | Discovery/qualification/reference/image/layout/capture/publication debt, quotas and per-stage latency | [Publication dispatch](ARCHITECTURE.md#when-the-writer-reads-queue-timestamps) reads queue sizes on ordinary turns and skips page timestamps when no other family has work. The [short request comparison](BENCHMARK_CORPUS.md#compare-short-request-arrival) checks [service at the first full queue](VALIDATION.md#short-request-arrival-on-2026-12-20). The [active writer comparison](BENCHMARK_CORPUS.md#submit-a-short-request-during-writing) measures [both requests after page completions](VALIDATION.md#short-requests-during-writing-on-2026-12-20). The [final page comparison](BENCHMARK_CORPUS.md#compare-final-pages-by-request) separates [queue time and file service](VALIDATION.md#final-pages-by-request-on-2026-12-20) for each request. [Work ahead of the final page](BENCHMARK_CORPUS.md#compare-work-ahead-of-a-final-page) separates [job counts and mean times](VALIDATION.md#work-ahead-of-final-pages-on-2026-12-20). [Registered comparisons](BENCHMARK_CORPUS.md#register-a-pressure-comparison) bind the evaluation plans and development snapshots before [acquisition](VALIDATION.md#registered-pressure-comparison-on-2026-12-20). [Shutdown analysis](BENCHMARK_CORPUS.md#compare-writer-waits-and-shutdown-work) separates [cumulative wait overruns and work left at shutdown](VALIDATION.md#writer-waits-and-shutdown-work-on-2026-12-20). The [owned wake fixture](BENCHMARK_CORPUS.md#locate-a-delay-after-notification) measures [notification return and both stop requests](VALIDATION.md#notification-and-stop-readings-on-2026-12-20). The [post-unlock comparison](VALIDATION.md#consumer-observations-during-late-wakes-on-2026-12-20) separates elapsed time after release from the unlock bracket and checks consumer activity during writer overruns. The [counter comparison](VALIDATION.md#consumer-counter-coverage-on-2026-12-20) checks the duration covered by adjacent observations and separates query time from delayed sampler returns. The [priority comparison](VALIDATION.md#consumer-priority-on-2026-12-20) left both shutdown and page completion overruns. The [page pacing comparison](VALIDATION.md#page-pacing-on-2026-12-20) bounded the final queue on the owned workload. Two paced runs still exceeded the close limit. In the [flush feedback comparison](VALIDATION.md#flush-feedback-on-2026-12-20), both policies exceeded that limit in one of 16 runs. All 50 late pages under adaptive pacing came from the initial fill. The [initial fill comparison](VALIDATION.md#initial-fill-on-2026-12-20) reduced delays for pages 129–192 in every pair. The remaining overruns involved slow flushes after a read grant and a consumer wait that exceeded its deadline. Current main [records the two delays separately](ARCHITECTURE.md#page-and-wait-peaks-in-pipeline-status). [Replay](VALIDATION.md#pipeline-delays-on-2026-12-20) identified when the lead limit tightened after the grant and how much lag followed the notification. The [flush window comparison](VALIDATION.md#flush-windows-on-2026-12-20) added a short window to the read admission rule. Both conditions exceeded a limit once in 16 runs. All 97 late pages preceded the first permit. [Tracing the next analysis call](VALIDATION.md#analysis-progress-after-waits-on-2026-12-20) placed both delays over one second before the wait returned. The longest interval from return to poll entry was 103,777 µs in a different run. In the [queue depth comparison](VALIDATION.md#page-queue-depths-on-2026-12-20), 16 slots reduced the maximum delay for pages 32–128 in all 16 pairs. The full workload took longer in 15 pairs. In the [launch order comparison](VALIDATION.md#writer-launch-order-on-2026-12-20), starting the writer first brought the last initial close forward in 31 of 32 pairs. The first manifest finished later in 22 pairs. Current main [times work after poll entry](ARCHITECTURE.md#work-after-analysis-poll-entry). In the [eight-run check](VALIDATION.md#work-after-poll-entry-on-2026-12-20), two runs exceeded the total writer wait limit. The longest single wait began after the consumer's deadline and before its wake sample. A [separate development run](VALIDATION.md#consumer-deadlines-and-admissions-on-2026-12-20) attributed 361,827 µs of 491,126 µs of writer wait to overlap with late predicate checks. Another missed the image read limit with no writer waits. We kept [consumer deadlines](ARCHITECTURE.md#consumer-deadlines-and-admission-time) unchanged. [Content workers](ARCHITECTURE.md#content-worker-expiry-checks) now schedule idle checks against lease expiry. [Both builds](VALIDATION.md#content-worker-expiry-on-2026-12-20) exceeded a limit in 10 of 16 development runs each. [Replaying both trials](VALIDATION.md#page-closure-and-consumer-waits-on-2026-12-20) showed that seven of the latest 32 recordings had delayed pages in both. During [controlled writer pauses](ARCHITECTURE.md#bounding-reads-while-the-writer-pauses), no pages were overdue at a ceiling of 16 pages in [eight development runs](VALIDATION.md#read-ceilings-during-writer-pauses-on-2026-12-20) but short requests finished later in five pairs. In the [four-ceiling comparison](VALIDATION.md#four-read-ceilings-on-2026-12-20) only 32 pages stayed within the six limits in all eight runs. Short requests still finished later than at 16 pages in five blocks. In [16 pairs without added waits](VALIDATION.md#read-ceilings-without-added-waits-on-2026-12-20) both settings stayed within all limits. At 32 pages the short request finished earlier in ten pairs but the remaining pages took longer in twelve. [Restoring 112 after short completion](VALIDATION.md#restoring-the-read-ceiling-on-2026-12-21) shortened the remaining interval in two of 12 comparisons with fixed 112 and five with fixed 32. The [registered comparison of both ceilings](VALIDATION.md#registered-fixed-read-ceilings-on-2026-12-21) excluded 340 development recordings. Two of 64 runs exceeded the poll limit at 32. Neither arm observed a writer wait. [Replaying all 507 intervals](VALIDATION.md#registered-poll-intervals-on-2026-12-21) placed 230,566 of the 230,574 excess microseconds before the final observed wakes. The [balanced comparison](VALIDATION.md#balanced-read-ceilings-on-2026-12-21) excluded all 404 prior recordings and found one poll overrun in 64 new runs. The smaller ceiling reduced the slowest page time in 24 of 32 same-position pairs but increased the full span in 23. The initial fill and removal rule kept queue depth below the writer threshold. Keep operating settings unchanged. [Queue replay](VALIDATION.md#queue-depth-and-writer-waits-on-2026-12-21) reconciled 468 archived recordings. The bound excluded waits in 388 runs. In 28 of the other 80 runs, 56 observed waits included three over the individual limit. Both registrations still lack a single-wait sample. [Development screening](BENCHMARK_CORPUS.md#exclude-development-recordings) checks [recording reuse](VALIDATION.md#development-recording-checks-on-2026-12-20) before counting evaluation pairs. [Overdue queues](BENCHMARK_CORPUS.md#separate-overdue-queues-by-request) show [which request owned each flush](VALIDATION.md#which-request-owned-the-flush) and [what the writer did outside those flushes](VALIDATION.md#writer-phases-during-overdue-waits-on-2026-12-20). [Worker counters](BENCHMARK_CORPUS.md#compare-preparation-worker-activity) show [how often two readings fit inside the wait](VALIDATION.md#preparation-worker-activity-on-2026-12-20) for the selected worker and its peer. [Preparation workers](BENCHMARK_CORPUS.md#compare-preparation-worker-delivery) link [queue and wait times](VALIDATION.md#preparation-worker-delivery-on-2026-12-20) to each request. [Writer CPU time](BENCHMARK_CORPUS.md#compare-writer-cpu-time-during-capture) links [thread readings and queue delay](VALIDATION.md#writer-cpu-time-during-capture-on-2026-12-20) in the same run. [Idle windows during writing](BENCHMARK_CORPUS.md#compare-idle-windows-during-writing) compares [turns, waits and shutdown work](VALIDATION.md#idle-windows-during-writing-on-2026-12-20) at 200 and 100 ms. [Capture depth during writing](BENCHMARK_CORPUS.md#compare-capture-depth-during-writing) checks [producer waits and both request delays](VALIDATION.md#capture-depth-during-writing-on-2026-12-20) at 384 and 192 pages. [Request timing](BENCHMARK_CORPUS.md#compare-capture-requests) measures service across one or four prequeued ranges and [retains admission uncertainty](VALIDATION.md#capture-request-service-on-2026-12-20). [Shutdown event counts](BENCHMARK_CORPUS.md#trace-shutdown-events-after-a-writer-limit) separate events still queued at the cumulative wait limit from [later arrivals](VALIDATION.md#shutdown-events-after-writer-limits-on-2026-12-20). The [page queue comparison](BENCHMARK_CORPUS.md#compare-capture-queue-limits) checks [producer waits and end-to-end times](VALIDATION.md#capture-queue-limits-on-2026-12-20) at 384 and 192 pages. The [measured page volume](ARCHITECTURE.md#space-on-the-page-volume) supplies [free space at both endpoints](VALIDATION.md#page-volume-observations-on-2026-12-20) for each mixed pressure run. [Earlier flushes](ARCHITECTURE.md#earlier-flushes-and-late-pages) are ranked by duration and accumulated wait across [late pages](VALIDATION.md#earlier-flushes-across-late-pages-on-2026-12-20). The [fixed-depth comparison](BENCHMARK_CORPUS.md#compare-consumer-sampling-at-depth-128) switches consumer sampling off and on at 128 events and [checks both run orders](VALIDATION.md#consumer-sampling-at-depth-128-on-2026-12-20). [Writer wait attribution](ARCHITECTURE.md#when-a-writer-wait-exceeds-its-limit) separates [excess before the first removal](ARCHITECTURE.md#writer-limits-before-the-first-removal) from time through the last downward crossing and resume. [Measured coverage](VALIDATION.md#observation-coverage-within-the-excess) keeps the two limits separate. The [queue replay](ARCHITECTURE.md#arrivals-at-the-writer-threshold) identifies the event that reached 384 and [measures time to the next batch](VALIDATION.md#two-batches-in-slot-24). [Diagnostic queue timing](ARCHITECTURE.md#before-a-diagnostic-removal) separates the lock request and acquisition from removal. [Budget expiry](ARCHITECTURE.md#when-the-diagnostic-budget-expires) separates permission to pop from removal and accounts for the time to the next check. The [writer notification](ARCHITECTURE.md#from-queue-removal-to-record-entry) uses fresh clock readings after unlock and around recording. [Event classification](ARCHITECTURE.md#timing-event-classification) defers three derived fields for capture and publication events. [Paired measurements](VALIDATION.md#classification-during-diagnostic-drains-on-2026-12-20) check output bytes and cumulative writer waits. [Consumer state samples](ARCHITECTURE.md#consumer-state-samples-during-a-late-wake) distinguish ready and waiting observations inside late wakes. [Context switch samples](BENCHMARK_CORPUS.md#inspect-context-switches-during-waits) cover queue delays with consecutive readings in [two paired comparisons](VALIDATION.md#consumer-dispatch-during-waits-on-2026-12-19). The [queue depth comparison](BENCHMARK_CORPUS.md#compare-two-queue-depths-on-one-build) measures entry retries and fresh crossings at 128 and 256 events with the same [six limits](VALIDATION.md#earlier-queue-notification-on-2026-12-19). The [sampled comparison](BENCHMARK_CORPUS.md#compare-queue-depths-with-state-samples) attributes [ordinary poll overruns](VALIDATION.md#poll-gaps-with-consumer-samples-on-2026-12-19) to the measured parts of each gap. A [timed run](BENCHMARK_CORPUS.md#measure-state-queries-and-sampling-waits) distinguishes [observer delays and concurrent work](VALIDATION.md#state-queries-and-sampling-waits-on-2026-12-19). The [optional cycle observer](ARCHITECTURE.md#cycle-samples-during-a-late-wake) checks late wakes and final records in the owned workload. The [diagnostic drain](ARCHITECTURE.md#first-diagnostic-budget-check) charges metadata and each pop attempt to one steady clock. [Paired replay](VALIDATION.md#steady-diagnostic-budgets-on-2026-12-17) checks the original limits. The [owned timing comparison](BENCHMARK_CORPUS.md#compare-fill-timing-on-one-build) tests midpoint service for a fresh fill on one executable. The [two-trigger comparison](BENCHMARK_CORPUS.md#compare-when-to-use-the-extra-turn) keeps both modes at depth 128 and [measures the effect of holding eligible entry backlog and new fills](VALIDATION.md#timing-the-extra-turn-at-depth-128-on-2026-12-20). The [measured runs](VALIDATION.md#fill-timing-on-one-build-on-2026-12-17) leave the live policy unchanged. The [backlog report](BENCHMARK_CORPUS.md#compare-queue-depth-with-the-shutdown-limit) locates the first excess shutdown event and [counts overlapping overdue waits once](BENCHMARK_CORPUS.md#compare-concurrent-waits-of-overdue-pages). Events that always pass the watch filter skip the [watch list snapshot](ARCHITECTURE.md#watch-lists-during-recording). The ring retains [capture and publication contexts](ARCHITECTURE.md#observation-fields-in-the-event-ring) and expands their default fields on output. The owned test records [diagnostic arrivals](ARCHITECTURE.md#arrivals-before-the-next-deadline). Replay checks [when the queue reached 384 again](ARCHITECTURE.md#queue-depth-and-writer-waits-after-an-extra-turn) and divides each writer wait at the next pop. [Page publication](ARCHITECTURE.md#page-read-and-publication-timing) checks the destination on each dispatch and skips redundant directory creation. [Notice waits](ARCHITECTURE.md#notice-publication-and-return) retain the first eligible publication and recheck all pending work after the wait. [Last-record measurements](BENCHMARK_CORPUS.md#inspect-the-last-event-in-an-extra-turn) separate recording from later work and distinguish missing from unchanged thread counters. [Extra drains](BENCHMARK_CORPUS.md#check-queue-depth-after-extra-work) track arrivals through the last decision and after the final removal. [Writer waits](BENCHMARK_CORPUS.md#compare-writer-waits-by-removal-count) distinguish time before the first removal from time to resume. [Capture waits](ARCHITECTURE.md#capture-producer-waits) recheck page depth on removal and timeout. [Worker dispatch](ARCHITECTURE.md#preparation-worker-dispatch) accounts for each preparation start. [Scheduled reads](ARCHITECTURE.md#time-to-scheduled-image-reads) separate movement of the page and first-read times from overlap among pending images. The [page writer](ARCHITECTURE.md#page-writer-pressure) receives a space signal at a record boundary or drain exit. Stop wakes it directly. [Page backlog](ARCHITECTURE.md#time-ahead-of-a-queued-page) separates earlier page service, manifests, other jobs and gaps before dispatch. [Paired pressure accounting](ARCHITECTURE.md#paired-pressure-accounting) separates the delay to first removal from the delay to space and resumption. [Page writers](ARCHITECTURE.md#page-writer-pressure) recheck space under the queue lock on a threshold crossing or stop. [Preparation workers](ARCHITECTURE.md#preparation-worker-notifications) receive work signals when a pending request can use a result slot. [Diagnostic admission](ARCHITECTURE.md#diagnostic-backlog) transfers event ownership from the producer and detects a threshold crossing by an entire batch. [Event ring publication](ARCHITECTURE.md#event-ring-publication) keeps the existing deque by default. A [comparison build](COMMAND_REFERENCE.md#check-event-ring-allocation-and-recovery) groups immutable references in blocks of 256. Both release displaced entries after unlocking. [Allocation and retry checks](VALIDATION.md#event-ring-blocks-on-2026-12-19) cover growth and snapshot failures. [Owned measurements](VALIDATION.md#event-ring-publication-on-2026-12-17) separate publication and eviction costs. [Queue time](ARCHITECTURE.md#time-in-the-diagnostic-queue) covers every timed admission through removal, including shutdown. [Diagnostic retries](ARCHITECTURE.md#diagnostic-backlog) can use one idle turn when the queue is at least half full on entry after an ordinary return or reaches half capacity during the wait. [Shutdown queue measurements](ARCHITECTURE.md#diagnostic-events-at-shutdown) separate arrivals during the last idle interval from records posted after the completion poll. [Deferred file requests](ARCHITECTURE.md#deferred-file-requests) can use a pending metadata notice after a drain runs out of time. [Registered pressure trials](VALIDATION.md#registered-mixed-load-limits-on-2026-12-16) measure poll gaps, first reads, writer waits and shutdown counts against four limits. Capture, execution-reference, image, publication and layout scheduling implemented. [Module startup trials](BENCHMARK_CORPUS.md#compare-child-startup-and-census-spacing) split initial readiness, census pacing and post-admission delay. [Sustained coverage](BENCHMARK_CORPUS.md#measure-sustained-module-coverage) checks per-tier rotation. [Load removal](BENCHMARK_CORPUS.md#compare-the-same-children-before-and-after-churn) tracks the same 12 through baseline, churn and recovery with per-generation selections and skips. [Serial and prepared arrivals](BENCHMARK_CORPUS.md#compare-serial-and-prepared-arrivals) separate readiness, job assignment and census admission for incoming groups. [Concurrent image comparisons](BENCHMARK_CORPUS.md#measure-module-coverage-during-image-sweeps) measure overlap with census and dispatch calls and gaps across shutdown. [Concurrent arrivals](BENCHMARK_CORPUS.md#measure-arrivals-during-image-sweeps) separate the initial gap during launch from coverage after admission. [Foreground censuses](ARCHITECTURE.md#module-censuses-during-child-startup) can continue while a separate launcher prepares incoming children in the controlled workload. [Incremental admission](ARCHITECTURE.md#incremental-admission-of-owned-children) lets ready groups enter consecutive censuses while later arrivals start. [Removal trials](BENCHMARK_CORPUS.md#compare-serial-and-batched-exit-requests) separate exit requests, process waits and membership recovery for each wave. Dedicated metadata and content workers prepare PE ranges and each recorded comparison's source lease/original bytes/hash with quotas, bounded ready results, expiry and stop/join. Comparisons retain final content/identity fences and release source handles before publication. Capture-writer collection timing separates actual closure from job failures, rejected work and unknown acquisition origins. [Page timing](ARCHITECTURE.md#page-read-and-publication-timing) links the successful source call to enqueue, dispatch, write, flush and close. [Artifact timing](ARCHITECTURE.md#evidence-and-image-publication-timing) separates primary file rename, journal acceptance and index work for [owned publication trials](VALIDATION.md#evidence-and-image-publication-on-2026-12-16). The writer can run one independent job before a [ready sweep manifest](ARCHITECTURE.md#image-sweep-publication-turns). [Paired trials](VALIDATION.md#image-sweep-publication-turns-on-2026-12-16) check the queue cost and journal recovery. [Single-read slice validation](ARCHITECTURE.md#slice-validation-within-a-single-read) preserves the independent reopen. [Paired pressure](VALIDATION.md#paired-pressure-after-the-slice-change) measures manifest time and page delays. [Sustained page trials](VALIDATION.md#page-backlog-and-overlapping-calls-on-2026-12-16) check observed read and write overlap, waiting across families and shutdown during an independent page. [Reporting trials](VALIDATION.md#page-reporting-after-file-close-on-2026-12-16) separate stored files from capture events and timing receipts during shutdown. [Consumer timing](VALIDATION.md#diagnostic-event-consumption-on-2026-12-16) maps writer waits to queue removals and records the delay after room becomes available. [Event recording](VALIDATION.md#event-recording-on-2026-12-16) separates ring, file and print work and checks retained UTF-8 bytes on fixed inputs. [Consumer gaps](VALIDATION.md#time-between-drains-on-2026-12-16) track status costs and overlap with writer waits across calls. [Image drain comparisons](VALIDATION.md#image-drain-comparison-on-2026-12-16) measure page and image delays with separate queue and polling controls. [Analysis rotation](ARCHITECTURE.md#observed-ready-intervals) tracks first and repeated dispatch while ready and [checks actual queue service](VALIDATION.md#analysis-rotation-on-2026-12-16). [Image preparation](ARCHITECTURE.md#image-preparation-and-delivery) tracks queue, worker and transfer delay separately for metadata and content. The [controlled comparison](VALIDATION.md#image-preparation-on-2026-12-16) checks how serving other inputs during preparation affects the next image read. File queues can now [wake the analysis worker](ARCHITECTURE.md#analysis-work-during-idle-waits) once during an idle interval. [Owned first reads](VALIDATION.md#analysis-idle-on-2026-12-16) exercise the due time and remaining budget. The [mixed workload](ARCHITECTURE.md#file-notifications-under-mixed-load) compares both file queues with and without notifications. The [paired measurements](VALIDATION.md#file-notifications-under-load-on-2026-12-16) separate image reads, regular polls and diagnostic work. When metadata arrives during a [diagnostic drain](ARCHITECTURE.md#requesting-file-content-during-a-diagnostic-drain), the analysis worker can submit a pending request for file content. The [recorded timings](VALIDATION.md#content-requests-during-drains-on-2026-12-16) distinguish that submission from the next comparison. [Analysis waits](ARCHITECTURE.md#accounting-for-analysis-waits) now use an absolute deadline for each request. [Late returns](ARCHITECTURE.md#time-past-an-analysis-deadline) split the time past that deadline into five parts. [Queue replay](ARCHITECTURE.md#queue-depth-during-a-late-wake) compares depths at entry, deadline and wake with [writer waits and consumer samples](VALIDATION.md#queue-depth-during-late-wakes-on-2026-12-20) from the same run. [Replay on one host](VALIDATION.md#late-analysis-waits-and-writer-delays-on-2026-12-19) measures how much of each part overlapped an actual writer wait. [Repeated comparisons](BENCHMARK_CORPUS.md#replay-repeated-pressure-comparisons) explain each run’s P99 page and compare the two builds with [variation between runs of the same build](VALIDATION.md#variation-in-page-latency-across-repetitions). [Writer file timing](BENCHMARK_CORPUS.md#compare-a-flush-with-the-pages-waiting-for-it) counts page waits during each flush and [measures journal work](VALIDATION.md#journal-intervals-during-image-and-sweep-work) while the P99 page waits. [Member verification](VALIDATION.md#journal-member-verification-on-2026-12-19) separates transaction checks, file opens, streaming reads and content validation. The [publication comparison](VALIDATION.md#reference-reads-and-journal-publication-on-2026-12-20) checks [reference streaming and directory pins](ARCHITECTURE.md#reference-reads-and-journal-publication) with the original limits. The [ranked page report](VALIDATION.md#work-after-the-p99-deadline-on-2026-12-19) accounts for startup, earlier jobs, queue pressure and gaps after the read-to-close deadline. The [wait measurements](VALIDATION.md#analysis-wait-deadlines-on-2026-12-16) split the longest regular poll gap into time inside and outside condition waits. [Page writer pressure](ARCHITECTURE.md#page-writer-pressure) can wake the worker during the same interval. The [writer measurements](VALIDATION.md#page-writer-pressure-on-2026-12-16) track the first removal below the threshold and when the writer resumes. On current main the worker can take a writer hint before the next image sweep while retaining file hints. The [paired trials](VALIDATION.md#writer-wakeups-before-the-image-sweep-on-2026-12-16) split the overlap with each condition wait at its deadline. [Stop-only waits](ARCHITECTURE.md#stop-only-waits) keep file and writer notices pending while the worker waits out the interval. [Timing measurements](VALIDATION.md#stop-only-analysis-waits-on-2026-12-16) separate the return from this wait and reacquisition of the shared state lock. The [event recording](ARCHITECTURE.md#recording-a-diagnostic-event) totals split the work before the first state lock into five parts. [Private measurements](VALIDATION.md#event-preparation-on-2026-12-16) compare those intervals with writer waits and CPU readings around the whole call. Nine analysis stages now share a cooperative turn budget and persistent rotation with explicit readiness, original target fences and measured stage overruns. Discovery now rotates 26 resumable phases across ten groups, retaining original cycle due clocks and mid-cycle requests, isolating faults and preserving cancellation debt. User-hostility inventory now resumes its owned Toolhelp/watch/suspect cohort in 32-operation/25ms quanta with pinned generation/path checks, separate continuation accounting and protection for newer leads/page state. The selected deep cohort now resumes one target per discovery turn, preserving its tail through target/reporting exceptions and recording identity rejection, cancellation and service separately. Capped inventories now walk the full snapshot and reserve one deep slot across snapshot, watch and suspect PIDs, with a fixed upper PID per lap and explicit capacity-event scopes. The scheduler now tracks Toolhelp module debt by process generation and can prioritize an overdue observation every fourth complete uncapped census. Qualified acquisitions provide first-observation and successful revisit intervals. Other synchronous reference checks, within-target inspections and scanner-internal walks, source-wide collection timing and deeper dependency/deadline propagation remain open | Owned capture/drain/image/writer/layout/preparation/analysis controls, independent shared-budget, stage-fairness and discovery-cycle/request/failure models, actual absent-binding worker, native Toolhelp/process-query continuation and joined cleanup, inventory cap/partial/fault/stop/generation controls, independent deep-cohort outcome/clock models and actual dispatcher generation-rejection/native-thread handle cleanup, independent module-debt clocks and slot selection plus native module acquisition/cancellation/exception checks, measured fixed and changing Windows job workloads with child-confirmed lifetimes, missed generations and right-censored gaps, [registered interval replay](BENCHMARK_CORPUS.md#measure-gaps-between-module-observations) with [fixed and changing workload measurements](VALIDATION.md#module-observation-gaps-on-2026-12-16), journal-recovered closure, native lease expiry/release, independent clock/hash/dispatch/fixed/growing/flood/reuse models and [owned page measurements](VALIDATION.md#captured-page-publication-on-2026-12-16) on one native path. [Timeline resets](VALIDATION.md#kmon-collection-across-timeline-clears-on-2026-12-28) account for assigned IDs up to the stop boundary. [Source groups](VALIDATION.md#kmon-timeline-source-groups-on-2026-12-28) distinguish ring input from supplied labels through the first create registration. [Drain accounting](VALIDATION.md#kmon-timeline-admission-on-2026-12-28) separates decoded rows, duplicate keys and admission failures from device counters. [Driver counters](VALIDATION.md#kmon-timeline-driver-counters-on-2026-12-28) distinguish resets, overwrites and pre-sequence thread shedding on negotiated drains. [Drain latency](VALIDATION.md#kmon-timeline-drain-timing-on-2026-12-28) includes the leading and trailing gaps and a configurable limit on time between usable replies. [Periodic process checks](ARCHITECTURE.md#resumable-discovery-scheduling) share dispatch with the rotating peer groups. All ten groups started on the test host. The initial 85 s sessions reached 14 of 26 phases. After [cooperative stop](VALIDATION.md#driver-pass-cancellation-on-2026-12-29) three interrupted driver passes retained pending work. Stop took 3.8 to 5.8 s in those runs. [CPU checks](VALIDATION.md#cpu-integrity-continuations-on-2026-12-29) can resume at a section boundary. All four 85 s runs ended before the subsequent page phase. [Driver timing](VALIDATION.md#driver-pass-timing-on-2026-12-30) separated four calls and processing time. In the longer samples CPU integrity, orphan pages and module inventory each returned. A [single driver pass](ARCHITECTURE.md#driver-inventory-within-a-discovery-pass) can retain metadata after fresh inventory comparisons. The first two runs with both continuations took 3,688 and 3,703 ms for that phase. [Callback discovery](ARCHITECTURE.md#callback-discovery-across-turns) can yield between surfaces while sharing one reference budget. Only a forward step can hold its place in peer rotation. The [connection checks](VALIDATION.md#callback-connection-controls-on-2026-12-30) cover history disposal before inventory lookup and restart at section zero. Individual synchronous calls can still block. [Log turn delays](VALIDATION.md#default-log-rotation-on-2026-12-30) measured during a rotation do not supply evidence publication wait samples. A [delayed consumer](VALIDATION.md#writer-wait-controls-on-2026-12-30) produced measured publication waits under controlled load. Both ordinary runs lacked a wait sample. Broader workloads, other reader paths, measured durability/SLOs and whole-source maximum unobserved intervals remain required |
| P10 Runtime/game lifetimes | TP work/timer/wait/I/O, WOW64, JIT and manifest object generation/secondary-vptr adapters | The CLR observer retains v0–v2 method declarations, distinguishes rundown and checks instance and ReJIT identity on unload. Saved CPU samples can cite a matching CLR load/unload pair in the same recorded process generation. A separate Windows V8 adapter follows reported JS code ranges and can cite body and sample-window hashes from a paired code log. [Game manifest v2](KMON_DETECTION_VERIFICATION.md#game-object-lifetime) checks the game-reported object generation, container member, lifecycle phase and PDB-qualified base subobject before issuing a structural finding | [CLR method range validation](VALIDATION.md#clr-method-range-validation-on-2026-11-22) covers saved traces and versioned controls. [V8 workload validation](VALIDATION.md#v8-cpu-samples-and-recorded-code-bytes-on-2026-11-22) covers one Windows producer. [Game object lifetime validation](VALIDATION.md#game-object-lifetime-validation-on-2026-11-22) covers an owned MSVC multiple-inheritance workload and synchronized address reuse. Production engine registries, virtual or indirect bases, TP/WOW64 layouts, other runtime versions and sample-time byte correspondence remain open |
| P11 ETL/CPU samples | Actual producer context, loss, clock and code binding into normalized trace contracts | [CPU migration checks](TRACE_IMPORT.md#check-whether-a-sampled-thread-changed-cpus) compare a thread’s previous switch-out and current run with process, image and CLR records. [CLR history](TRACE_IMPORT.md#inspect-clr-lifetimes-at-the-same-start-address) separates adjacent lifetimes at one start address and checks their extents against the sampled IP. [Two selected CPU samples](TRACE_IMPORT.md#compare-two-cpu-samples-across-clr-lifetimes) can share one lifetime or refer to separate loads. The [arithmetic workload](TRACE_IMPORT.md#find-cpu-samples-around-arithmetic-address-reuse) writes timed ETW markers. The checker selects candidate pairs from one ETL, compares the scheduler records and preserves missing evidence. [Code observations](TRACE_IMPORT.md#compare-code-at-a-reused-arithmetic-address) compare JIT digests and memory regions across equal-length loads at a reused start. [A supervised comparison](TRACE_IMPORT.md#cross-check-arithmetic-thread-samples-with-etw) checks both processes’ code observations against the same ETL and links EventPipe thread samples to the inner calculation intervals. [Replay with a separate merged ETL](TRACE_IMPORT.md#compare-a-signed-arithmetic-run-with-a-merged-etl) compares 36 observations with the signed run and checks the supervised lifetime before joining CPU and EventPipe pairs. Actual CPU sampling on both sides of address reuse in one signed run remains open. A [separate managed collector](TRACE_IMPORT.md#managed-thread-samples-from-a-separate-process) records its own child's thread samples and JIT declarations. An [optional check](TRACE_IMPORT.md#compare-the-jit-code-around-managed-samples) reads the method at four boundaries. A [signed supervisor receipt](TRACE_IMPORT.md#verify-a-signed-managed-collector-launch) binds the approved collector launch to the observed child lifetime. [Version sampling](TRACE_IMPORT.md#compare-sampled-jit-versions) pairs separate JIT records with reads around each work interval and identifies samples in different code bodies. [Collectible module replay](TRACE_IMPORT.md#check-address-reuse-after-module-unload) checks the old range after release and binds reused addresses to separate work intervals. [Dynamic method replay](TRACE_IMPORT.md#check-individual-dynamic-method-unloads) checks JIT starts, loads and individual unloads when a method ID and address recur within one module. [Six signed runs](VALIDATION.md#individual-dynamic-method-unloads) reproduced twelve sampled pairs. A [pinned file from a rotating ETL recording](VALIDATION.md#rotating-etl-member-read-on-2026-11-22) supplies file-local rows. The [owned writer context test](TRACE_IMPORT.md#check-the-writer-context-against-the-executable) saves 32 executable bytes with a caller context at X1 and compares memory with a pinned PE. [Replay after writer exit](TRACE_IMPORT.md#replay-a-saved-writer-context) checks delivered markers against the closed ETL, native v3 report and retained executable. An optional [parent observation](TRACE_IMPORT.md#observe-the-writer-from-its-parent) independently records the writer lifetime across exit and checks it against the v3 report. [Signed launches](TRACE_IMPORT.md#verify-a-signed-observer-launch) bind the observer PID, lifetime, interpreter, package, challenge and evidence hashes to the supervisor key. A [supervisor lifetime check](TRACE_IMPORT.md#verify-the-etw-writer-lifetime-at-the-supervisor) now compares the live writer process and thread handles before release and after exit. Other targets, runtime attestation and capture-time code verification remain open. A [signed rotation inventory](TRACE_IMPORT.md#verify-an-ordered-rotation-inventory) binds ordered file hashes and distinguishes a controller stop from archive order and missing positions. Saved PerfInfo v2 samples retain event identity, clock and loss. [CPU scheduling at the sample](TRACE_IMPORT.md#check-the-scheduled-thread-at-a-cpu-sample) checks both switches and all competing samples within the observed thread lifetime. Optional Thread v3, Process v2–v4 and Image v2/v3 records can bind a sample and loader range to a file-local process start ordinal. The [saved page reader](TRACE_IMPORT.md#read-process-and-image-records-for-a-saved-sample) rechecks cited process, thread and image records, preserves rundown labels and recomputes the RVA before returning a mapping. An explicit pinned PE can supply a file-window hash at a qualified RVA. Merge-time ImageID and native RSDS markers can identify a build at both loader boundaries and qualify a comparison with the PE's CodeView identity. Rundown and defunct observations retain their source records. Shared capture settings retain group masks, profile interval changes and loss-marker ordinals. Source-zero collection boundaries can identify the reported timer period around a sample. The trace query can also read pinned V8 tick and code logs. The normalized trace query reads saved native CPU pages and retains original event ordinals, including [paired CLR method declarations](VALIDATION.md#cpu-samples-with-recorded-clr-methods-on-2026-11-22). [DiskIo v2/v3](TRACE_IMPORT.md#read-saved-disk-io-response-times) preserves completion response counters and per-operation byte totals. Profile, switch and disk readers can reproduce the complete native page against its SHA-256 and bind it to an [independently keyed controller or archive statement](TRACE_IMPORT.md#verify-a-signed-capture-statement). Thread/CSwitch v2–v4, the 28-byte x64 v5 form and ReadyThread v2 support source-tick CPU residency, off-CPU and ready intervals per numeric TID | Public ETLs checked against Windows `tracerpt` for [recorded capture settings](VALIDATION.md#recorded-capture-settings-in-saved-etls) and [normalized sample fields and exact replay](VALIDATION.md#normalize-and-replay-saved-etl-pages). An owned recorder exercised [signed capture and archive statements](VALIDATION.md#signed-etl-capture-statements). The [private ETW canary](TRACE_IMPORT.md#measure-delivery-from-an-owned-etw-provider) compares producer receipts, session loss and a pinned ETL. [Placement checks](VALIDATION.md#private-etw-marker-placement) also compare CPU, creation times and raw QPC bounds for this provider. The controller [checks the same thread object across exit](VALIDATION.md#etw-writer-lifetime-checks) and bounds accepted and rejected writes. [A public ETL comparison](VALIDATION.md#cpu-samples-between-context-switches) checked all 4,676 samples, including one conflict outside a single-row page. The [process and image comparison](VALIDATION.md#process-and-image-records-for-saved-cpu-samples) separates file-local generations and bound image addresses from numeric PID matches. [Two NetTrace decoders](VALIDATION.md#managed-thread-samples-from-an-owned-process) compare sample leaves and recorded method ranges. [Canary checks](VALIDATION.md#etw-writer-context-and-code-bytes) cover the writer's own site. [Managed code tests](VALIDATION.md#managed-code-observations-around-samples) check mapping and byte changes between reads. [Signed replay tests](VALIDATION.md#supervised-managed-sample-captures) distinguish an observed launch from a verified execution. [Live JIT version comparisons](VALIDATION.md#managed-jit-version-comparisons) distinguished multiple native bodies and withheld conflicting sample pairs. [Controlled unload tests](VALIDATION.md#managed-module-unload-and-address-reuse) observed new bytes at a previously free address. Wait-object identity and causality, external collector trust, uninterrupted tracking of remaps, exact sample-time code binding and independently qualified execution remain open |
| P12 Optional PT/VMI | Raw decoder/provider adapters, exact code versions, authenticity and supported environment gates | [Local PT and IBS flags](ARCHITECTURE.md#local-trace-cpu-inventory) identify candidate hardware modes. [Offline Intel PT replay](COMMAND_REFERENCE.md#replay-a-saved-intel-pt-segment) checks direct and indirect branches and near returns within a retained code version. [Resumed recordings](TRACE_IMPORT.md#code-versions-across-intel-pt-disable-and-enable) use the code valid in each enabled interval. An [ordered series](TRACE_IMPORT.md#ordered-intel-pt-series) checks loss and conflicting code across two to eight segments. [Member signatures](TRACE_IMPORT.md#signed-intel-pt-controller-statement) bind each recording to a session. A [signed inventory](TRACE_IMPORT.md#signed-intel-pt-series-inventory) binds their order to the controller log. | [Trace CPU checks](VALIDATION.md#local-trace-cpu-checks) cover the local CPUID view. [Controlled replay](VALIDATION.md#offline-intel-pt-segments), [branch targets](VALIDATION.md#intel-pt-target-and-return-checks), [signature checks](VALIDATION.md#intel-pt-controller-signature-checks), [series replay](VALIDATION.md#intel-pt-series-replay-checks), [inventory checks](VALIDATION.md#intel-pt-series-inventory-checks) and [disable and resume checks](VALIDATION.md#intel-pt-disable-and-resume-checks) passed. Running collector identity, actual hardware traces, changes while tracing stays enabled and VMI write evidence remain open. |
| P13 Wait/I/O/crash | Typed DbgEng, request lifecycle, concurrent wait cycles, alternatives and provenance-based diagnosis | [Paired WHEA dumps](VALIDATION.md#paired-whea-dumps-on-2026-12-24) compare signed positions across three saved stacks while retaining reader disagreements. [PDB controls](VALIDATION.md#debugger-pdb-controls-on-2026-12-24) separate the reported symbol and mapping changes in 192 pairs of inputs on one dump. [Debugger image sets](VALIDATION.md#debugger-image-sets-on-2026-12-24) cover all 28 pairs of eight settings on one dump, with separate mapping and symbol observations. [Recorded SDK stacks](VALIDATION.md#recorded-debugger-stacks-on-2026-12-24) can be compared separately against calculated positions and reader frames. Missing register output and conflicting returns remain visible. [Driver returns](ARCHITECTURE.md#driver-names-and-calculated-returns) connect opaque WHEA text to calculated callers and locate the first disagreement with the reader. [Fixed epilogs](ARCHITECTURE.md#return-positions-in-fixed-amd64-epilogs) account for pending restores. A zero return slot ends the projection without adding a caller. [Cross-module returns](ARCHITECTURE.md#following-returns-across-signed-images) follow AMD64 stack steps and chained records across up to eight signed images. [Single-image checks](ARCHITECTURE.md#calculating-saved-return-positions) stop at the first module boundary. [Frame register recovery](ARCHITECTURE.md#recovering-amd64-frame-registers) follows saved integer registers across calls. [Epilog checks](VALIDATION.md#epilog-registers-on-2026-12-24) cover paired restores in Windows controls and caller recovery across selected V2 and V3 returns in two kernel builds. [Machine frames](ARCHITECTURE.md#resuming-an-interrupted-amd64-stack) resume within the original stack or a separately captured block. Parent transfers, privilege changes and other canonical frame types remain open. [Signed image comparison](ARCHITECTURE.md#comparing-saved-code-with-a-signed-image) checks one saved AMD64 instruction window after base relocation. Resident image identity and runtime changes remain unverified. [Saved IP windows](ARCHITECTURE.md#saved-bytes-at-the-reported-instruction-pointer) compare overlapping dump blocks with a bounded debugger read. [Saved stack words](ARCHITECTURE.md#saved-stack-words-and-return-slots) distinguish range hits from agreement with conventional return slots. [WHEA stack coverage](ARCHITECTURE.md#whea-driver-names-and-returned-frames) links text hits to confirmed frame ranges and leaves incomplete negative comparisons open. [WER and dump comparison](COMMAND_REFERENCE.md#compare-a-kernel-dump-with-windows-error-reports) checks the five saved stop fields against two selected reports and an optional restart. [Storage resets](COMMAND_REFERENCE.md#compare-a-storage-reset-with-a-saved-restart) place a saved warning between boot markers and report stop and driver name matches separately. [Driver name comparison](COMMAND_REFERENCE.md#compare-driver-names-with-opaque-whea-sections) checks saved module names against opaque record bytes and leaves reporting identity open. [Exception stacks](COMMAND_REFERENCE.md#compare-a-saved-stack-with-the-exception-context) compare stop-linked context bytes and reconstructed frames with the initial debugger selection. [Fault site](COMMAND_REFERENCE.md#locate-the-reported-instruction-in-a-saved-kernel-dump) compares the reported instruction and reference with loaded ranges and saved frames, preserving uncertainty about the first writer. [Caller pauses](COMMAND_REFERENCE.md#compare-two-caller-delays-at-a-worker-join) compare worker delay changes over four runs, retain missing blocks and separate equal-setting controls. [Resume order](COMMAND_REFERENCE.md#compare-ready-and-resume-order) compares paired Ready and switch-in records, counts repeated final episodes once and leaves a common dependency unverified. [Synchronous message waits](ARCHITECTURE.md#windows-synchronous-message-waits) retain the sender and receiver generations in single and paired WCT traversals. Thread-linked IRP observations bind schema/image/object checks to original read captures; v2 offline replay checks ordered calls and canonical results against retained images. Typed journals retain captures/references and require the final IRP ledger before closure. First-state/gap/repeat partitions preserve separate capacity and unavailable denominators. [Windows wait-chain capture and replay](COMMAND_REFERENCE.md#capture-a-windows-wait-chain) derives potential mutex and critical-section cycles and [thread termination dependencies](ARCHITECTURE.md#windows-thread-termination-waits) within one generation-fenced traversal. [Paired WCT queries](COMMAND_REFERENCE.md#repeat-a-wait-chain-from-two-threads) corroborate a directed cycle only when both roots observe it within overlapping measurement intervals. Replay retains each original edge and every unissued slot. The [offline wait diagnosis](COMMAND_REFERENCE.md#compare-explanations-for-a-recorded-wait) compares cycle persistence with observed lock contention and cites supporting and contrary facts for the primary thread. [Directory I/O request lifetimes](ARCHITECTURE.md#directory-io-request-lifetimes) preserve submission, pending, completion, cancellation and retirement evidence for operations issued through retained handles. [Directory notification timing](ARCHITECTURE.md#directory-notification-timing) bounds each accepted request's completion signal and accounts once for each shared wait. [Paired issuing-thread observations](ARCHITECTURE.md#thread-state-evidence-during-directory-io) associate each original wait-any roster with Windows thread-state samples inside that call and preserve unobserved waits. [Completion-port capture](ARCHITECTURE.md#completion-port-request-lifetimes) joins a dequeue to its submitted directory request through the original port, handle, key and operation pointer, including failed packets and completions racing cancellation. [Saved disk I/O](VALIDATION.md#saved-disk-io-response-times-on-2026-11-22) identifies the first longest completion per operation and counts starts independently. [Saved hard page faults](TRACE_IMPORT.md#read-saved-hard-page-faults) retain QPC endpoints, observed read bytes, untimed records and the longest measured fault. A [single-fault scheduling query](TRACE_IMPORT.md#scheduling-during-a-hard-page-fault) measures the part spent on and off CPU when the saved switches cover the entire interval inside a recorded thread lifetime. A [recorded activity window](TRACE_IMPORT.md#hard-faults-inside-an-activity-window) measures the union of overlapping hard faults on the bracketed thread between two selected source markers. The [cross-recording comparison](TRACE_IMPORT.md#comparing-activity-windows-across-recordings) calculates exact elapsed-time and observed fault-time differences for two selected windows with matching event descriptors. An [optional pinned Microsoft TraceProcessor query](TRACE_IMPORT.md#traceprocessor-marker-correspondence) corroborates both endpoints against independently decoded generic-event table rows. A [paired caller and worker workload](TRACE_IMPORT.md#paired-timing-of-an-owned-thread-handoff) measures a known thread-termination dependency across repeated fixed-work runs. It reports activity duration and the overlap of two observed wait calls, including missing pairs and results by execution order. A [scheduler query for one recorded activity](TRACE_IMPORT.md#thread-scheduling-inside-an-activity) partitions the emitting thread's complete marker window into on-CPU and off-CPU intervals and identifies the portion with a dispatchable ReadyThread witness. Pagination retains the full-window totals. A [ReadyThread origin query](TRACE_IMPORT.md#cpu-context-at-a-readythread-event) links a single waiting-to-ready transition to the observed source CPU and both thread lifetimes. DPCs and incomplete lifetimes withhold thread attribution. [Whole-activity wait accounting](TRACE_IMPORT.md#waits-across-one-activity) partitions the complete off-CPU duration, measures overlap with the final source CPU slice and optionally corroborates original switches against three pinned Microsoft CPU tables. [Thread-handle probes](TRACE_IMPORT.md#critical-path-at-a-joined-worker) bound worker termination around caller arrival, identify the last prerequisite and compare the exposed worker time across paired runs. The [owned scheduling study](TRACE_IMPORT.md#scheduler-evidence-at-a-thread-join) now bounds the on- and off-CPU portions of the caller join and worker timer using current-thread dispatch counts and sampled Windows wait chains. [Independent handoff replay](TRACE_IMPORT.md#independent-table-rows-and-phase-timing-for-a-thread-handoff) retains the SDK table coordinates for the whole activity, its own QPC frequencies and loss counts, and independently timed paired phase differences. [Interrupt overlap](TRACE_IMPORT.md#interrupt-handling-during-a-marked-threads-cpu-residency) measures exclusive SDK DPC and ISR fragments on the CPU where a marked application thread was scheduled and links the intersections to native switches. The optional disk adapter matches pending reads, writes and flushes from the marked thread to native ETW endpoints and measures their union during scheduler waits. [Disk request overlap](TRACE_IMPORT.md#disk-requests-during-a-thread-activity) The [file operation comparison](TRACE_IMPORT.md#file-operations-enclosing-disk-requests) checks enclosing reads, writes and flushes against their original FileIo endpoints and exposes the file completion status and transfer size. The [hard fault and I/O comparison](TRACE_IMPORT.md#hard-faults-and-reads-during-a-thread-activity) checks fault offsets, transfer sizes and reported object values across both I/O layers and measures their overlap by scheduler state. The [owned timer study](TRACE_IMPORT.md#timer-signal-on-the-callers-join-path) bounds time from caller arrival to worker exit spent before the timer set, pending its signal and after the signal. [Joint replay](TRACE_IMPORT.md#caller-time-off-cpu-during-a-pending-timer) bounds caller time off CPU while the worker timer was pending and compares these ranges across paired recordings. A complete switch and ready-thread timeline for this handoff, product workload equivalence and application-wide critical-path impact remain open. [Saved kernel dump diagnosis](COMMAND_REFERENCE.md#diagnose-a-saved-kernel-dump) compares the pinned header with typed DbgEng stop data, bounded stack frames and module ranges. The [WHEA record query](COMMAND_REFERENCE.md#read-the-whea-record-from-a-saved-bugcheck) binds the stored address to CPER section hashes, severity and available machine-check bank status. The [saved Windows event comparison](COMMAND_REFERENCE.md#compare-a-saved-whea-event-with-the-dump) checks the complete payload against separately pinned WHEA-Logger XML. A separately pinned System event can corroborate or contradict the dump stop code and its four parameters. [Kernel-Power 41 comparison](COMMAND_REFERENCE.md#compare-a-reboot-event-with-a-saved-dump) [Cooperative kernel I/O traces](ARCHITECTURE.md#cooperative-kernel-io-request-lifetimes) bind fixture dispatch, pending and disposition records to request and instance generations. The recorder and replay passed user-mode validation. Live Filter Manager delivery, cross-provider IRP identity, host and boot provenance, incident validation using actual hardware events, frozen wait snapshots, additional wait semantics, verified unwind and allocation history remain open | Owned two- and three-thread mutex rings, mutual thread termination waits and a mixed mutex/thread wait, topology change after discovery, exit during sampling and generation mismatch, plus IRP read/journal/priority controls. [Directory notification controls](VALIDATION.md#directory-notification-timing-on-2026-11-22) include two requests completing on one change and a completion during cancellation. [Recorded network activity](COMMAND_REFERENCE.md#measure-saved-network-activity) links TCP and UDP byte counts to observed process brackets and shared windows. [Shared off-CPU time](COMMAND_REFERENCE.md#account-for-shared-off-cpu-time) counts each guarded tick once and keeps the observations for both actors. [Issuer CPU paths](COMMAND_REFERENCE.md#follow-the-issuer-from-readythread-to-dispatch) separate concurrent DPC activity from the schedule on the eventual dispatch processor. [Disk completion and resumption](COMMAND_REFERENCE.md#compare-disk-completion-with-readythread-and-dispatch) compare request timing with issuer waits, ReadyThread stacks and dispatch. [File lifetimes in shared waits](COMMAND_REFERENCE.md#compare-file-lifetimes-in-shared-waits) compare observed opens, missing boundaries and later name records across both issuers. [File operations and faults](COMMAND_REFERENCE.md#check-file-operations-and-hard-faults-in-shared-windows) compare file and disk fields separately for each overlapping read. [Disk requests in shared waits](COMMAND_REFERENCE.md#compare-disk-requests-with-shared-wait-windows) preserve separate packet uses and measure overlap with the issuer's hard faults. [Process generations](COMMAND_REFERENCE.md#check-process-generations-in-scheduler-windows) bind each contributing thread to adjacent process records in one saved trace and preserve unresolved Ready time. [CPU activity during Ready time](COMMAND_REFERENCE.md#measure-cpu-activity-during-ready-time) compares CPU table rows with adjacent switches and bracketed thread lifetimes, preserving idle and unresolved time. [Interrupts during waits](COMMAND_REFERENCE.md#measure-interrupts-during-scheduler-waits) measure DPC and ISR overlap on each next dispatch processor. The comparison matches raw PerfInfo events with exclusive table fragments and separates Waiting from Ready time. [Hard faults across two waits](COMMAND_REFERENCE.md#measure-hard-faults-during-scheduler-waits) match thread lifetimes and dispatch records, count concurrent fault time once, and compare Waiting and Ready explanations against individual fragments. [Memory during waits](COMMAND_REFERENCE.md#check-system-memory-during-scheduler-waits) matches native memory records and typed SDK rows inside guarded phase windows, retaining sample counts, gaps and optional byte thresholds. [Paired scheduler phases](COMMAND_REFERENCE.md#separate-simultaneous-waiting-and-ready-phases) distinguish simultaneous Waiting, Ready and uncertain transitions at a selected QPC tick with optional SDK corroboration. An [owned mutex retry on Windows Server 2025](VALIDATION.md#named-mutex-waits-in-a-live-kernel-trace) linked both named waits to overlapping kernel scheduler spans. [Externally observed named mutexes](ARCHITECTURE.md#retained-handles-for-named-mutex-waits) now have a verified lifetime while the collector holds a selected handle. [Directory wait graphs](COMMAND_REFERENCE.md#replay-directory-wait-conditions-as-a-graph) preserve complete event conditions and distinguish a queue wait from the packet returned for a request. [Fixed worker queues](COMMAND_REFERENCE.md#measure-worker-queue-waits) require a common wait across the entire roster before reporting a potential capacity cycle. [Shared and recursive lock graphs](COMMAND_REFERENCE.md#measure-shared-and-recursive-lock-waits) distinguish compatible readers, recursion depth and overlapping cycles with one writer. [Mutex graphs](COMMAND_REFERENCE.md#replay-mutex-ownership-and-wait-cycles) separate potential cycles from ordered calls in two cooperative threads. [Single-journal graphs](COMMAND_REFERENCE.md#replay-a-saved-object-wait-graph) preserve complete any/all conditions and resolve wait and parent signal edges to original record bytes. [Owned event and semaphore waits](ARCHITECTURE.md#observing-a-parent-signal-during-a-wait) can correlate one parent call with a sampled Waiting thread and a satisfied native return. [PSS owner samples](ARCHITECTURE.md#mutex-owner-observations-around-wct) bound changes for named and explicitly inherited unnamed mutexes. Cross-provider IRP identity, unselected object lifetimes and continuous ownership between samples remain open |
| P14 Modes/transport | Operating modes, observer actions, TLS/principal scopes, durable operation outcomes | The [one-shot CLI](COMMAND_REFERENCE.md#restricted-one-shot-launches) reads saved traces and [one inherited kernel dump](COMMAND_REFERENCE.md#diagnose-a-kernel-dump-in-restricted-offline-mode) with [up to two inherited event files in offline mode](COMMAND_REFERENCE.md#compare-inherited-events-with-a-kernel-dump), supports a consented self-read and [samples query-only inherited events and semaphores](COMMAND_REFERENCE.md#collect-approved-event-and-semaphore-samples) with an explicit observation budget. [Inherited trace reads](COMMAND_REFERENCE.md#inspect-inherited-trace-reads) preserve lease refusals, short transfers and cooperative stops without moving the parent cursor. [Lab waits](COMMAND_REFERENCE.md#approve-one-lab-wait) require a separate approval for one bounded wait on unnamed inherited objects. The [local launcher](COMMAND_REFERENCE.md#recover-a-local-lab-wait-operation) records one approval, the native journal and independent effect checks for new disposable objects. A new process can recover status by operation ID without repeating the wait. [An optional signal](COMMAND_REFERENCE.md#signal-one-object-during-a-lab-wait) binds one slot and one parent action to the approval digest and the same no-retry rule. [Restricted launches](VALIDATION.md#restricted-launch-and-inference-output) keep rejected commands' diagnostics off disk and check report destinations against the inherited input. [Guarded artifact commands](COMMAND_REFERENCE.md#redirected-diagnostics-for-saved-artifacts) retain the syntax or output-guard outcome in the command transcript. The timeline records [TI controller requests](TIMELINE_COMMAND_USAGE.md#inspect-this-controllers-ti-requests) and [live callback control results](TIMELINE_COMMAND_USAGE.md#inspect-live-callback-control-results), including rollback errors. Automatic callback startup preserves prior event history and reuses active collections. [Process handle records](TIMELINE_COMMAND_USAGE.md#inspect-process-handle-ownership) cover the self-probe, shared identity lookup, handle-backed source, TI image resolution, KMON user inventory, layout collection and verification, image sweeps, reference verification, user-page capture, PID-only diagnostics, watch maintenance, [watched handle scans](TIMELINE_COMMAND_USAGE.md#trace-a-watched-handle-scan), process logging handles, and public image, session and package lookups in hunt. Watch cleanup requires a recorded successful request for the same process generation. [Logging requests](TIMELINE_COMMAND_USAGE.md#inspect-kmon-process-logging-requests) retain native and driver results. An unconfirmed enable holds further attempts for that watch generation. Expired layout and reference candidates retain their outcomes without opening the process. Reference failures keep the queued generation. Retained queries use [evidence and receipt permissions](MCP_SERVER_DESIGN.md#evidence-and-operation-permissions), divided budgets, [process-lifetime grants](MCP_SERVER_DESIGN.md#process-lifetime-observation) and [scoped HTTPS](MCP_SERVER_DESIGN.md#https-for-scoped-observation). Loopback and HTTPS journals have separate protection domains. [Native TLS and receipt recovery](VALIDATION.md#native-https-and-mcp-receipt-recovery) passed with two clients on the same host. [Private journal upgrades](VALIDATION.md#private-mcp-journal-upgrades-on-2026-12-21) preserved receipts from two earlier revisions across writer interruption and a failed admission on one host. | Native callback registration and unload under live delivery, direct handle opens in other collectors and target effects beyond the tested guard page need validation. Cross-host HTTPS access and recovery remain unverified. Kernel collection rights and I/O budgets, additional producer and target roles and authorization for other resources remain open. |
| P15 Evidence-checked AI | Typed bounded plans, evidence IDs, competing hypotheses, deterministic claim checks and offline egress policy | The [signed broker path](BENCHMARK_CORPUS.md#record-signed-local-broker-executions) reserves one approved call per slot and reports an unknown outcome after an interrupted return. The controller can [bind the development split](BENCHMARK_CORPUS.md#bind-a-development-split-to-signed-trials) to every approval and require it again for independent scoring. The [recorded answer evaluator](BENCHMARK_CORPUS.md#evaluate-recorded-model-choices) separates model agreement with registered labels from independent replay of each proposal. It can [reject reuse of registered development originals](BENCHMARK_CORPUS.md#exclude-development-originals-from-claim-evaluation) across questions, budgets and configurations. WCT replay checks seven wait claims, including synchronous message waits, and reproduces the six-claim v1 policy for archived proposals. The [mutex policy](COMMAND_REFERENCE.md#check-a-selected-mutex-in-a-saved-wait-capture) checks three wait claims for a retained name and five more claims for sampled ownership. The [event and semaphore policy](COMMAND_REFERENCE.md#verify-event-and-semaphore-claims) distinguishes readiness, native selection, consumption and the predicted change at one slot. The [directory request policy](COMMAND_REFERENCE.md#check-claims-about-a-saved-directory-request) checks final results separately from cancellation, shared waits and packet delivery. Both policies can [replay a reviewed copy of the same journal](COMMAND_REFERENCE.md#check-a-restored-journal), compare earlier predictions and verify new evidence IDs. The offline and interactive commands evaluate three image and five IRP claims against historical counts and require the full set of evidence IDs. The [investigation plan](ARCHITECTURE.md#choosing-an-observation-for-an-inconclusive-claim) groups missing evidence for the selected claims and suggests at most one follow-up. For a missing IRP report, the operator can [review a publication of the same capture](COMMAND_REFERENCE.md#replay-a-missing-irp-report), reproduce the original verdicts and verify a separate receipt. For a completed image sweep with missing entries, the operator can [verify a full copy of the same sweep](COMMAND_REFERENCE.md#check-restored-image-sweep-entries) and check the match again. Both paths [compare earlier predictions and check new citations](COMMAND_REFERENCE.md#resolve-claims-after-a-follow-up) against the reproduced receipt. The optional local model can [propose one reviewed verdict](COMMAND_REFERENCE.md#check-a-local-model-proposal) for independent checking. [Local WCT proposals](COMMAND_REFERENCE.md#review-a-local-model-proposal-for-a-wait-chain) cover same-process and peer waits, retained mutexes and sampled owners. [Tests with owned threads](VALIDATION.md#local-model-proposals-for-wait-chains) check citations, exits and owner changes. [Local wait proposals](COMMAND_REFERENCE.md#review-a-local-model-proposal-for-a-wait) cover the eight event and semaphore hypotheses across native journals and retained lab operations. [Local directory proposals](COMMAND_REFERENCE.md#review-a-local-model-proposal-for-a-directory-request) cover ten questions across wait-any, wait-all and port journals. A separate replay checks the selected verdict and citations. Its free-form explanations remain advisory. HTTP disclosure retains destination review and durable intent. Additional claim families, other image gaps, live follow-ups and egress confinement for other transports remain open | [Journal recovery checks](VALIDATION.md#restored-journal-claim-checks) cover dropped lines, restored claims, approval scope and publication failures. [Directory request checks](VALIDATION.md#directory-request-claim-checks) cover late completion, wait-all timeouts and conflicting packet identities. [Directory proposal tests](VALIDATION.md#local-model-proposals-for-directory-requests) compare actual model choices with the standalone checker and restored observations. [Wait object checks](VALIDATION.md#event-and-semaphore-claim-checks) cover partial returns and concurrent releases. [Mutex selection checks](VALIDATION.md#claims-about-one-recorded-mutex) cover ambiguous ownership and gaps between observations. [Wait claims](VALIDATION.md#evidence-checked-wait-claims-on-2026-11-22) and [synchronous messages](VALIDATION.md#synchronous-window-message-waits-on-2026-11-24) cover missing counterevidence, foreign citations and budget exhaustion. [Historical package claims](VALIDATION.md#historical-image-and-irp-claim-checks), [follow-up selection](VALIDATION.md#follow-up-selection-for-package-claims), [IRP receipt checks](VALIDATION.md#reviewed-irp-report-replay), [restored sweep checks](VALIDATION.md#restored-image-sweep-entries), [local model claims](VALIDATION.md#local-model-claim-checks), [follow-up resolution](VALIDATION.md#follow-up-claim-resolution), [console routing](VALIDATION.md#private-claim-checks-in-the-console) and [local evidence checks](VALIDATION.md#local-explanations-of-reviewed-evidence) cover incomplete evidence, private input and stale approvals |
| P16 Independent evaluation | Verify source artifacts and truth, compare matching scopes and measure safety and overhead | [Writer wait replay](VALIDATION.md#writer-wait-limits-on-2026-12-19) reconciles each interval with both registered limits. [Diagnostic lock timing](VALIDATION.md#diagnostic-lock-timing-on-2026-12-19) compares two builds under the same pressure limits. [Diagnostic budget replay](VALIDATION.md#diagnostic-budget-expiry-on-2026-12-19) checks work still queued when the allowance expires against the final survivors. [Paired state sampling](VALIDATION.md#consumer-state-observations-on-2026-12-17) measures coverage and query cost with cycle sampling on both sides. [Diagnostic residence](VALIDATION.md#diagnostic-queue-time-on-2026-12-17) compares each event with gate wakes and checks final survivors at the deadline, wake and return. [Idle entry tests](VALIDATION.md#idle-entry-backlog-on-2026-12-17) check both sides of the half-capacity threshold after an empty poll and after a drain to empty. [Producer progress](VALIDATION.md#producer-progress-on-2026-12-17) compares queue admissions with sampled consumer cycles. Most intervals lacked a comparable pair. [Deferred notification tests](VALIDATION.md#deferred-writer-notifications-on-2026-12-17) check release decisions and writer returns separately. [Two builds](VALIDATION.md#event-classification-on-2026-12-17) retain identical fixture exports and expose the elapsed time of classification. A [single-build comparison](VALIDATION.md#consumer-cycle-observations-on-2026-12-17) measures the effect of sampling on the six registered metrics. [Writer waits](VALIDATION.md#writer-waits-after-extra-turns-on-2026-12-17) are compared around the first end deadline in both launch orders. [Shutdown comparisons](VALIDATION.md#diagnostic-arrivals-and-shutdown-on-2026-12-17) identify when each surviving event arrived. [Page overruns](VALIDATION.md#page-setup-and-overruns-on-2026-12-17) separate delays after the read-to-close limit from each late page's full history. [Writer handoffs](VALIDATION.md#notice-publication-and-return-on-2026-12-17) separate time through notification, wait return and state lock reacquisition. [Consumer profiling](VALIDATION.md#dispatch-around-the-last-record-on-2026-12-17) observed switches around 22 of 78 final records with unchanged CPU time. [The 50 ms experiment](VALIDATION.md#diagnostic-time-during-idle-windows-on-2026-12-17) exceeded at least one limit in eight runs versus three at baseline. [Wait limits](VALIDATION.md#writer-waits-and-removal-counts-on-2026-12-17) are checked both at the first removal and at resume. [Capture progress](VALIDATION.md#capture-progress-on-2026-12-17) compares read and close times against writer startup. [Preparation timing](VALIDATION.md#preparation-worker-dispatch-on-2026-12-17) checks queue delays against file work. [Paired image timing](VALIDATION.md#scheduled-image-reads-on-2026-12-17) compares waiting images and elapsed time by launch order. [Diagnostic wake timing](VALIDATION.md#diagnostic-wake-timing-on-2026-12-17) measures time after a threshold crossing and accounts for refills before a writer wait. [Queue replay](VALIDATION.md#page-dispatch-on-2026-12-17) counts overlapping page waits separately from the time spent by the writer. [Alternating pressure trials](VALIDATION.md#paired-pressure-on-2026-12-17) compare cumulative waits and read-to-close latency across two builds. [Writer waits](VALIDATION.md#page-writer-space-on-2026-12-17) distinguish the first and last threshold crossings from resumption. [Metadata application](VALIDATION.md#preparation-worker-signals-on-2026-12-17) separates result transfer and application from the rest of diagnostic setup. [First budget checks](VALIDATION.md#diagnostic-queue-entry-on-2026-12-17) distinguish a budget exit before any removal from a delay after the check. [Per-image measurements](VALIDATION.md#metadata-notices-after-budget-exhaustion-on-2026-12-16) distinguish the preceding image, admission and file request intervals. [Mixed load campaigns](BENCHMARK_CORPUS.md#register-mixed-load-limits) retain unsuccessful attempts and count both samples and runs above the limits. [Module campaigns](VALIDATION.md#module-observation-gaps-on-2026-12-16) retain incomplete slots and compare measured gaps with a limit registered in advance. [Eight startup trials](VALIDATION.md#module-startup-and-census-spacing-on-2026-12-16) compare two startup modes and two census intervals on one host. [Sustained runs](VALIDATION.md#sustained-module-coverage-on-2026-12-16) keep whole-lifetime limits separate from phase-specific measurements. [Recovery trials](VALIDATION.md#module-coverage-after-load-removal-on-2026-12-16) vary population and replacement frequency while reversing workload order. [Arrival trials](VALIDATION.md#serial-and-prepared-arrivals-on-2026-12-16) track both modes on the same original children and retain pre-admission waits. [4 and 32 MiB sweeps](VALIDATION.md#module-coverage-during-image-sweeps-on-2026-12-16) compare quiet, pressure and recovery intervals on the same children. [Arrival and sweep trials](VALIDATION.md#module-arrivals-during-image-sweeps-on-2026-12-16) measure first visits to newcomers and gaps in the original cohort against two single-load controls. [Startup measurements](VALIDATION.md#module-coverage-during-child-startup-on-2026-12-16) compare original coverage and newcomer waits with and without censuses during launch. [Batch measurements](VALIDATION.md#incremental-module-admission-on-2026-12-16) compare whole and four-child admissions during continuous observation. The [claim evaluation](BENCHMARK_CORPUS.md#read-the-denominators) compares one or two configurations on the same roster. [Windows checks](VALIDATION.md#recorded-model-choice-evaluation) cover missing attempts and reference conflicts. The submitter supplies the reference labels. An optional [controller signature](BENCHMARK_CORPUS.md#verify-a-signed-snapshot) binds a verifier challenge, registration and each broker receipt. [Broker checks](VALIDATION.md#signed-local-broker-executions) distinguish observed broker lifetimes from worker execution. A [mixed evaluation](BENCHMARK_CORPUS.md#freeze-references-for-a-mixed-cohort) binds all three reference sources to the challenge before dispatch and [counts each registered question once](VALIDATION.md#mixed-reference-comparisons). Optional [worker receipts](BENCHMARK_CORPUS.md#record-a-worker-decision) bind the inherited model and approved question to a specific worker. [Replay checks](VALIDATION.md#recorded-worker-decisions) distinguish CPU choices from probes. Optional [dispatch accounting](BENCHMARK_CORPUS.md#measure-dispatch-costs) retains failed attempts and compares measured pairs by starting order. [Local tests](VALIDATION.md#signed-dispatch-costs) cover partial measurements. An optional [second round in reverse order](BENCHMARK_CORPUS.md#compare-two-models-in-both-orders) counts a question once across four calls. [Two-model observations](VALIDATION.md#repeated-model-comparisons) cover the local fixture. For [interprocess waits](BENCHMARK_CORPUS.md#check-wait-paths-against-participant-journals) the participant journals check direct WCT paths and distinguish retries. [Windows controls](VALIDATION.md#participant-references-for-wait-paths) cover one-way waits and interrupted participants. For [directory completions](BENCHMARK_CORPUS.md#check-directory-completions) a second thread's packets corroborate the issuer's result words. [I/O tests](VALIDATION.md#directory-completion-references) cover conflicting results and ambiguous bindings. For [owned waits](BENCHMARK_CORPUS.md#check-wait-answers-against-parent-probes) the reader checks submitted labels, native verdicts and signed answers against the parent's own probes. [Windows tests](VALIDATION.md#owner-probes-and-model-answers) cover observable decrements, ambiguous effects, missing trials and conflicting labels. A [retained imported corpus](BENCHMARK_CORPUS.md#retain-and-recover-imported-originals) binds the original plan and recovers source files. [Publisher comparison](BENCHMARK_CORPUS.md#verify-a-file-against-a-publishers-release) checks whole files against externally anchored, signed TUF metadata, including consecutive root revisions and path-scoped delegations, and retains missing or contradictory truth. [Partial file acquisitions](BENCHMARK_CORPUS.md#compare-observed-file-ranges) can disprove whole-file equality at verified offsets while retaining every missing byte in the denominator. [Signed Windows read receipts](BENCHMARK_CORPUS.md#record-the-file-offsets-windows-actually-read) bind transferred bytes and file offsets to the collector, its source handle and a registered case challenge. A [second Windows process](BENCHMARK_CORPUS.md#corroborate-a-capture-from-a-second-windows-process) can sample the shared file position and process I/O counters and independently reread the captured ranges. Pinned module workloads and [registered acquisition runs](BENCHMARK_CORPUS.md#register-and-evaluate-repeated-acquisitions) with job costs, missing-package denominators and [paired collector costs](BENCHMARK_CORPUS.md#measure-paired-collector-costs). [Saved ETL reader pairs](BENCHMARK_CORPUS.md#compare-two-readers-on-a-saved-etl) retain the trace and both tools’ outputs for offline comparison. A [registered ETL cohort](BENCHMARK_CORPUS.md#register-a-cohort-of-saved-etls) fixes each source, both reader hashes and two or three event families before acquisition. Replay counts unused slots, failed acquisitions and missing evidence. A [pinned corpus](BENCHMARK_CORPUS.md#evaluate-development-and-heldout-etls-separately) binds the slots to development or heldout cases and retains separate family and group denominators | [Ten publisher file cases](VALIDATION.md#publisher-file-comparisons-on-2026-11-24) produced six independent file verdicts, one contradicted label and four unknowns. A [replay from an older root](VALIDATION.md#retained-publisher-root-history-on-2026-11-24) verified 11 public Sigstore transitions and reproduced those verdicts. [Six native wait recordings](VALIDATION.md#retained-corpus-originals-on-2026-11-24) replayed after recovery, including two missing originals in a partial package. Owned completion, startup failure, timeout and observed supervisor loss exercised. Fixed-job census and visit measurements include paired native time, round trip, CPU, I/O and sampled working-set change. A [ten-slot Windows ETL run](VALIDATION.md#registered-etl-reader-cohort-on-2026-11-22) agreed on 15 of 30 planned family comparisons and all 15 comparable pairs. The [partitioned study](VALIDATION.md#partitioned-etl-reader-study-on-2026-11-22) retained the heldout rotating-file rejection, wrong-partition input and unissued slot. [CID read totals](VALIDATION.md#cid-collection-attempts-on-2026-12-29) agreed with the separate supplementary ledger for nine device scans. [Revisit checks](VALIDATION.md#distinct-candidate-revisits-on-2026-12-29) reconstructed six sessions from job membership, birth checks and per-call times. [Temporal input checks](VALIDATION.md#temporal-input-reads-on-2026-12-29) reconstructed membership and query digests and compared all 496 pairs after argument rotation. The [closed-log reader](VALIDATION.md#candidate-residence-time-on-2026-12-29) rejected coordinated changes that preserved the reported population integral. [Batch checks](ARCHITECTURE.md#reconciling-candidate-batches) compare discovery publications, scheduling time and the final queue, including collector stops with no whole-scan stop. [Boundary outcomes](ARCHITECTURE.md#outcomes-at-completed-candidate-boundaries) separate on-time calls from active visits. [Writer and shutdown checks](ARCHITECTURE.md#recording-candidate-sessions-through-shutdown) matched six pre-publication digests in two private device recordings. [The native file check](ARCHITECTURE.md#binding-a-closed-candidate-recording) reconciles collector, connection, operation and supplemental charges through shutdown. [Forced rotation](VALIDATION.md#rotated-candidate-recordings-on-2026-12-29) preserved the distinction between collection loss and file eviction. [Schedule replay](COMMAND_REFERENCE.md#candidate-discovery-timing) distinguishes direct scan calls from matching final discovery statistics. [Concurrent publication](ARCHITECTURE.md#order-of-concurrent-kmon-file-writes) preserved the order of 2,556 rows from three background sessions after a real file inversion. [Stop accounting](ARCHITECTURE.md#candidate-scan-deadlines) separates queue expiry from later deadlines with and without charged work. [Policy replay](VALIDATION.md#periodic-candidate-dispatch-on-2026-12-29) matched all 4,035 new rows while retaining four dispatch expiries. [Cancellation checks](VALIDATION.md#driver-pass-cancellation-on-2026-12-29) compared the stop clock to phase accounting and excluded a session that stopped before entry. [CPU cursor replay](VALIDATION.md#cpu-integrity-continuations-on-2026-12-29) matched all 5,433 new rows and retained the failure status on 12 older sessions. [Driver pass replay](VALIDATION.md#driver-pass-timing-on-2026-12-30) checked overlap with an earlier wait and retained both failures across 4,471 new rows. [Metadata replay](VALIDATION.md#driver-inventory-checks-on-2026-12-30) kept a failed type list separate from metadata retention. The native inventory fixture checks live handle ownership and balanced counts without accessing a closed handle. [Callback cursor checks](COMMAND_REFERENCE.md#candidate-discovery-timing) reconcile the mapper position, phase outcomes and service samples at shutdown. Two [default rotation runs](VALIDATION.md#default-log-rotation-on-2026-12-30) matched the file boundaries and all 2,278 rows, including 640 synthetic pressure rows. A [writer wait control](COMMAND_REFERENCE.md#check-one-writer-wait-control) checks per-page relief against the ordered queue while keeping ordinary evaluations separate. The [concurrent job reader](COMMAND_REFERENCE.md#replay-owned-visits) rebuilds visit intervals independently of the ordinary candidate verdict. Isolated fixed trials also check admission order and distinct per-child service across changing batch capacity. The [replacement replay](VALIDATION.md#owned-replacement-replay-on-2026-12-30) separates the continuing FIFO from one-round arrivals and keeps missed departures in the denominator. [Concurrent replacements](VALIDATION.md#concurrent-replacement-trials-on-2026-12-30) reached every continuing child twice and all 744 arrivals once across the two controlled runs. Both ordinary workers retained 18 candidates awaiting a first success. The [phase check](COMMAND_REFERENCE.md#scan-phase-overlap) compares first callback and last driver timing with process waits. The [CID check](COMMAND_REFERENCE.md#cid-coverage-across-scans) retains pre-batch stops and retries and reconciles supplementary charges. A [stop before retry](VALIDATION.md#cid-retry-stops-on-2026-12-30) preserves the previous CID outcome and withholds its hints. The [resident image check](COMMAND_REFERENCE.md#resident-image-progress) separates the current cursor from the last completed cycle and reconciles byte counts. The [publication check](COMMAND_REFERENCE.md#image-publication-diagnostics) matches reported reservations, dropped slices and terminal manifests. [Drop stages](ARCHITECTURE.md#image-read-drop-stages) separate size checks, ticket refusals and queue failures when the recording includes a breakdown. [Recorded image turns](VALIDATION.md#recorded-image-range-limit-on-2026-12-30) cap retained work at 32 ranges and keep larger historical slices replayable. Complete background collection, natural turnover and full-size slot reuse, host-wide overhead, game latency, provenance for other truth sources, authorized detection cohorts and broader independent comparisons remain open |

Gate 0 connects P01/P04 and the baseline P14/P16 contracts. Gate 1 completes
VS1 through P02 -> P03 -> P06. Gate 2 connects P05/P07/P08/P10/P13 for VS2/VS3.
Gate 3 adds P11/P12 only where actual execution evidence is needed. Gate 4
combines P09/P15/P16 with operational transport, retention and measured workloads.
Every meaningful step is reviewed, corrected, validated and committed separately.

P16 distinguishes a [cross-process copy-on-write sample](VALIDATION.md#cross-process-cow-samples-on-2026-12-29)
from a skipped fixture. The Windows user-mode result applies to the owned
child only. A live driver, KMON event delivery and general detection coverage
need separate evidence.

P09 and P16 use [console reference timing](VALIDATION.md#console-reference-timing-on-2026-12-23)
to separate preparation of the test input from the two asynchronous lookups.
The [delivery clocks](ARCHITECTURE.md#delivery-clocks) cover worker dispatch,
execution, publication and collection. The console fixture records incomplete
intervals when a lookup times out. The [admission checks](VALIDATION.md#reference-admission-on-2026-12-23)
separate synchronous file operations from request submission and require
an observed metadata difference after the append. Production workload
acceptance remains open.

For recorded comparisons P09 defers a due synchronous open until
[the content worker publishes a result](ARCHITECTURE.md#when-a-routed-comparison-rechecks-the-file).
The [P16 replacement test](VALIDATION.md#routed-reference-recheck-on-2026-12-23)
checks the pending return, invalidation and first read of the new episode.
The cost of the final recheck still counts against the turn.

P15 and P16 distinguish [provider output](AI_ASSISTED_WORKFLOWS.md#reading-provider-output)
from console status lines. [Loopback checks](VALIDATION.md#ai-console-display-on-2026-12-22)
cover command previews, evidence replay, model completion tokens and the
connectivity marker. [Destination tests](VALIDATION.md#ai-disclosure-destination-fields-on-2026-12-23)
cover control characters in provider URLs, models and reasoning settings
before disclosure approval. [Approval lifetime checks](VALIDATION.md#ai-disclosure-approval-lifetime-on-2026-12-23)
cover settings changes before and after the intent record and separate
provider sessions. [Private console checks](VALIDATION.md#private-ai-share-commands-on-2026-12-23)
cover the share dialogue with an unredacted transcript and verify the
separate transfer records. Live provider and interactive terminal coverage
remains open.

The [remote AI queries](REMOTE_SETUP.md#ai-queries-from-b) in P15 and P16
return a limited status or static help. [Listener and engine checks](VALIDATION.md#remote-ai-queries-on-2026-12-22)
cover denial before queueing and the local operator's control of requests,
evidence and approvals.

P15 and P16 require [one-time local approval](AI_ASSISTED_WORKFLOWS.md#approve-local-tools)
for model-selected catalog tools. [T29 tests](VALIDATION.md#ai-tool-approval-on-2026-12-22)
exercise a synthetic observation, plan replacement and partial execution.
[Local session tests](VALIDATION.md#local-ai-session-views-on-2026-12-23)
check that invalid views cannot become provider prompts and malformed
tool confirmations and cancellations leave the review available.
[Preflight tests](VALIDATION.md#ai-tool-preflight-on-2026-12-22) also check
later-step arguments and process references before any tool runs.
[Reviewed timeline windows](VALIDATION.md#reviewed-timeline-windows-on-2026-12-22)
bind retained observations and a scan budget to the local review.
[TI ring tests](VALIDATION.md#reviewed-ti-ring-on-2026-12-22) cover
the separate bounds for recent events, PID and task filters, text search
and statistics. [Snapshot approval tests](VALIDATION.md#reviewed-snapshot-inputs-on-2026-12-22)
cover session baseline replacement and separate permission to read files
before approving execution. [Dump approval tests](VALIDATION.md#reviewed-dump-inputs-on-2026-12-22)
cover replacement checks before dispatch, verified block reads and
stopping after a malformed input. [Symbol review tests](VALIDATION.md#reviewed-symbol-metadata-on-2026-12-22)
cover retained indexes and type layouts, cache misses and expiry on a
symbol path reset. [Device session tests](VALIDATION.md#reviewed-device-sessions-on-2026-12-22)
cover reconnects and changes to the selected address context. Remaining
work includes handler-specific value checks, live process and module
generations and device state changes within a connection.

P14 and P16 publish [debugger output schemas](MCP_SERVER_DESIGN.md#debugger-output-schemas)
for the 68 tools listed with writes locked. The [contract tests](VALIDATION.md#mcp-debugger-output-schemas-on-2026-12-22)
cover native report formats, captured text, errors and operation receipts.
The [shared write result schema](MCP_SERVER_DESIGN.md#write-result-schemas)
marks effects as unverified and rules out automatic retries for 12 additional tools.
[Offline checks](VALIDATION.md#mcp-write-result-schemas-on-2026-12-22)
cover refusal, failure and a late engine return. Per-write approval remains open.

P14 and P16 support [catalog pagination](MCP_SERVER_DESIGN.md#catalog-pagination).
The [pagination tests](VALIDATION.md#mcp-catalog-pagination-on-2026-12-22)
compare page order with the full list and check permissions, cursor lifetime,
the two stdio protocols and reservation accounting.

P14 and P16 publish [observe tool output schemas](MCP_SERVER_DESIGN.md#observe-tool-output-schemas)
for the current grant. [Contract tests](VALIDATION.md#mcp-observe-output-schemas-on-2026-12-22)
cover the five shared tools, narrower grants, both protocol revisions,
timeout responses and recovered receipts.

P14 and P16 cover [session progress and cancellation](MCP_SERVER_DESIGN.md#session-scan-progress).
In [debugger sessions with writes locked](VALIDATION.md#mcp-debugger-session-scans-on-2026-12-22),
`timeline.status`, `timeline.query` and `graph.query` can stop while
reading retained events. Receipts last only in memory. Interrupting
live debugger commands remains open.

The [session checks](VALIDATION.md#mcp-session-scans-on-2026-12-22) distinguish a
lost connection from a cancellation request for observe timeline and graph reads.
Shared observe sessions also support [TI status progress](VALIDATION.md#mcp-ti-status-progress-on-2026-12-22).
The engine checks cancellation between [lock attempts](VALIDATION.md#mcp-ti-lock-contention-on-2026-12-22)
and after encoding the reply. A failed attempt releases all locks and
leaves cached session loss unchanged. Reading counters uses no event budget.
The [HTTPS stdio bridge](MCP_SERVER_DESIGN.md#session-queries-over-https-stdio)
forwards scoped session query progress and explicit stops.
[Loopback checks](VALIDATION.md#mcp-session-bridge-on-2026-12-22) cover both
static and OAuth access. Cross-host recovery still needs a provisioned listener.

P14 and P16 [test controller replacement](BUILD_AND_RELEASE.md#rehearse-an-mcp-package-upgrade)
with the journal outside the installation. [Two development builds](VALIDATION.md#mcp-package-replacement-on-2026-12-21)
preserved receipt ownership across a failed directory switch, an upgrade
and a return to the old reader. A full pair of release packages remains open.

P14 [checks session protocol negotiation](MCP_SERVER_DESIGN.md#session-protocol-negotiation)
on the listener and scoped HTTPS bridge. [Loopback checks](VALIDATION.md#mcp-session-negotiation-on-2026-12-21)
cover incompatible versions and preservation of live target and reservation
state. Current main also supports an opt-in [2026-07-28 stdio adapter](MCP_SERVER_DESIGN.md#per-request-stdio-adapter)
over the scoped HTTPS session. A [two-principal test](VALIDATION.md#mcp-stdio-adapter-on-2026-12-21)
checked the timeout receipt, late return and evidence-only results.
The scoped listener also accepts [per-request HTTP](MCP_SERVER_DESIGN.md#per-request-http)
directly. [Native checks](VALIDATION.md#mcp-per-request-http-on-2026-12-21)
cover routing, mixed clients, lease expiry and receipt recovery.
For scoped HTTPS observation, operators can enable the
[OAuth protected resource](MCP_SERVER_DESIGN.md#oauth-protected-resource).
[Local validation](VALIDATION.md#mcp-oauth-resource-on-2026-12-21) covers
signed synthetic tokens, discovery and authorization responses. Operators
can select [automatic signing key rotation](MCP_SERVER_DESIGN.md#automatic-signing-key-rotation)
with a fixed HTTPS URL for public keys. [Key set checks](VALIDATION.md#mcp-signing-key-rotation-on-2026-12-21)
cover overlapping keys, removal and replacement under an existing key ID.
The [interactive Windows client](MCP_SETUP.md#sign-in-from-a-windows-stdio-client)
supports both stdio revisions after browser consent. [Client validation](VALIDATION.md#mcp-oauth-client-on-2026-12-21)
uses a temporary issuer and browser substitute. The client [ends pending reads](MCP_SERVER_DESIGN.md#oauth-expiry-during-a-request)
on expiry or HTTP 401. [Expiry tests](VALIDATION.md#mcp-oauth-expiry-on-2026-12-21)
check both stdio revisions, concurrent requests and a signed token before
and after expiry. With `--refresh`, a new protected request after local
expiry can [renew the grant](MCP_SERVER_DESIGN.md#oauth-token-rotation).
[Rotation tests](VALIDATION.md#mcp-oauth-rotation-on-2026-12-21) cover
successive exchanges, session continuity and refusal to reuse tokens.
With `--revoke-on-exit` the launcher [requests revocation](MCP_SERVER_DESIGN.md#oauth-revocation-on-exit)
for the latest tokens when stdio ends. [Revocation tests](VALIDATION.md#mcp-oauth-revocation-on-2026-12-21)
distinguish the issuer's recorded state from local JWT acceptance.
An OAuth listener with `--oauth-introspect` [checks the issuer's status](MCP_SERVER_DESIGN.md#oauth-token-introspection)
for each eligible request. [Introspection tests](VALIDATION.md#mcp-oauth-introspection-on-2026-12-21)
cover a revoked JWT, unavailable status and the last stream frame. Live
revocation timing on a provisioned HTTP.sys listener remains unmeasured.
The [MRTR form](MCP_SERVER_DESIGN.md#choosing-a-timeline-limit)
lets users choose a timeline limit before admission on both 2026 transports.
[Loopback tests](VALIDATION.md#mcp-timeline-forms-on-2026-12-21) check the reservation
and budget across both rounds. [Timeline tasks](MCP_SERVER_DESIGN.md#timeline-query-tasks)
connect per-request polling and cancellation to the original operation ID.
[Task checks](VALIDATION.md#mcp-timeline-tasks-on-2026-12-21) cover both orders of
cancellation and dispatch. [Task subscriptions](MCP_SERVER_DESIGN.md#task-status-subscriptions)
deliver state changes over SSE and stdio. [Stream tests](VALIDATION.md#mcp-task-subscriptions-on-2026-12-21)
cover independent subscriptions, disconnection and authorization changes.
[Synchronous query progress](MCP_SERVER_DESIGN.md#query-progress)
reports admission and dispatch on the initiating request.
[Loopback tests](VALIDATION.md#mcp-query-progress-on-2026-12-21) cover disconnection
before and after dispatch. [Cooperative cancellation](MCP_SERVER_DESIGN.md#stopping-a-dispatched-query)
can stop a retained timeline scan before its next event or while building a reply.
[Interruption checks](VALIDATION.md#mcp-query-interruption-on-2026-12-21)
compare the final receipt with observed work and reopen the journal after
publication failures. Other tools, external sign-in and cross-host
verification during issuer key changes remain open.

P14 and P16 cover [interrupted journal replacement](VALIDATION.md#mcp-journal-publication-on-2026-12-21)
in three local storage modes. The Windows test checks the previous receipt
before replacement and the newly installed receipt before the writer returns.
See [recovery steps](MCP_SERVER_DESIGN.md#recover-after-an-interrupted-journal-write).
With a journal and both read permissions, clients on current main can
[reserve a timeline query ID](MCP_SERVER_DESIGN.md#reserve-an-operation-id-before-querying)
to look up an operation after losing the first reply. The
[loopback test](VALIDATION.md#mcp-query-reservations-on-2026-12-21)
checks owner isolation, duplicate submissions and late completion.
Power loss, installed package changes and cross-host HTTPS recovery remain open.

On current main, P09 and P16 can [replay retained game, CLR and Defender studies](BENCHMARK_CORPUS.md#recheck-game-clr-and-defender-studies).
The [December 21 recheck](VALIDATION.md#timedemo-log-compatibility-on-2026-12-21)
reopened eight of eleven studies. Six met all registered conditions.
The [reader cost check](VALIDATION.md#reader-costs-and-scan-gaps-on-2026-12-21)
also accounts for terminal counters and the gaps between native scans.
[CLR v2](VALIDATION.md#clr-reader-accounting-on-2026-12-21) adds reader
costs to new private arithmetic studies. A disabled CLR provider leaves
the study incomplete even if the reader counters are available.
[Paired CLR requests](VALIDATION.md#paired-clr-requests-on-2026-12-21)
compare controller and declaration intervals with the same CLR provider
and alternate the order of runs with and without a reader.
[Dispatch timing](VALIDATION.md#overlapping-clr-waits-on-2026-12-21)
distinguishes time spent waiting on earlier requests from gaps between
them. [New clocked pairs](VALIDATION.md#clr-worker-intervals-on-2026-12-21)
separate the worker interval from the time until the controller
records the reply. Three missed cutoffs fell after the result was
ready. Only one pair qualified for measuring reader differences.
[Paired CLR batch replay](VALIDATION.md#paired-clr-workload-coverage-on-2026-12-21)
now checks both paired formats alongside individual studies and keeps
eligible reader time when the corresponding baseline misses a deadline.
[CLR checkpoint replay](VALIDATION.md#clr-checkpoint-replay-on-2026-12-21)
preserves the plan and all sealed results after an interruption. In one
stopped capture two of four runs had sealed, covering six of twelve
registered requests. The other two contributed no measurements.
[Native publication recovery](VALIDATION.md#native-clr-publication-recovery-on-2026-12-21)
can now recover scans from an open CLR observation when the reader
published an independent notice.
[Per-arm CLR progress](VALIDATION.md#clr-replies-and-reader-exits-on-2026-12-21)
can independently recover acknowledged replies and the cost of a reader
whose exit the controller observed. Requests beyond the last durable
receipt, trace coverage and eligibility remain unknown for an open arm.
[Recording cost comparisons](VALIDATION.md#clr-progress-recording-costs-on-2026-12-21)
now separate controller write intervals from request latency and
reader costs. On one host, all scheduled requests met a 400 ms slot
budget. At 5 ms spacing there were two missed cutoffs without
recording and nine with recording, out of 128 requests per setting.
Independent investigation labels, other host environments and display
latency measurements remain open for Gate 4.

For Gate 4, P15 and P16 can [exclude related claim sources](BENCHMARK_CORPUS.md#exclude-related-claim-sources-across-partitions)
using a registered corpus. A shared sample family or independence
group blocks a development and heldout split even when the originals
have different digests. The [Windows checks](VALIDATION.md#claim-corpus-partitions-on-2026-12-21)
cover declared relationships. [Group scoring](BENCHMARK_CORPUS.md#score-whole-claim-groups)
counts each registered group once, including groups that span sample
families. Missing answers and unknown labels stay in the full denominator.
Discovering omitted relationships and measuring accuracy on independently
approved samples remain open.

P15 and P16 also support [timed evidence review](BENCHMARK_CORPUS.md#time-a-private-claim-review).
A separate signer records verdicts and proposed next steps with or
without a model's recorded choices. Windows controls cover interruption,
missing evidence and replay. A [paired review](BENCHMARK_CORPUS.md#compare-two-assigned-claim-reviews)
binds two distinct reviewers' keys to one comparison and matches verdict
times on the same questions. An evaluator can [register acceptable next
steps](BENCHMARK_CORPUS.md#grade-follow-up-choices) before capture and
measure agreement separately from verdict accuracy. The optional
[signed record](BENCHMARK_CORPUS.md#sign-follow-up-decisions-before-assignment)
preserves each reason and both the declared decision time and local
recording time. Assignment and comparison check the evaluator's key
against the controller and both reviewers. [Role-specific
packets](BENCHMARK_CORPUS.md#isolate-the-review-hosts) let reviewers
sign answers without receiving reference labels or scores. Optional
[console readback](BENCHMARK_CORPUS.md#verify-the-console-before-timing-a-response)
separates presentation and verification costs from response time.
[Follow-up review](BENCHMARK_CORPUS.md#record-the-results-of-follow-up-work)
records attempts, failures, revised decisions and time spent after the
first review. Optional [observation checks](BENCHMARK_CORPUS.md#check-readings-against-retained-observations)
compare the reviewers' typed measurements with retained parent probes,
terminal I/O results or participant records. The [four-person assignment](BENCHMARK_CORPUS.md#compare-review-groups-with-and-without-measurements)
separates access to those measurements from access to recorded advice.
[Automated checks](VALIDATION.md#review-material-contrast-on-2026-12-23)
verify the comparison on shared questions. A [joint release](BENCHMARK_CORPUS.md#verify-four-first-passes-before-releasing-measurements)
checks all four initial reviews before issuing the additional measurements.
[Replay tests](VALIDATION.md#joint-observation-release-on-2026-12-23) also
cover replacement of another reviewer's checkpoint. An independent study with
retained evidence is still needed to measure expert time savings and
decision quality.

For Gate 4, P16 can replay a registered Windows event corpus and check every
allocated event in its EVTX files for overlap between development and heldout
partitions. The report retains missing selections, conflicting group assignments
and source witnesses for shared events. [Event corpus replay](BENCHMARK_CORPUS.md#check-windows-events-across-partitions)

Version 4 applies one registered provider GUID and event ID per task to both
the retained EVTX and the reader's XML for the same event. It reports label
and submission disagreements separately and keeps unobservable cases in the
planned totals. [Event type adjudication](BENCHMARK_CORPUS.md#adjudicate-a-recorded-windows-event-type)

P16 can also run the installed Windows Event Utility against the registered
EVTX selections. A signed record binds each process to the reader image,
arguments, exit and original output. The evaluator reports scores for this
fresh run and checks which submitted XML observations the same reader
reproduced. Attribution of the historical submission, host provenance and
detection performance on independently labeled workloads remain open.
[Reader capture and replay](BENCHMARK_CORPUS.md#capture-and-verify-a-windows-event-reader-run)

For the cooperative minifilter, P13 can now [replay successive page streams](COMMAND_REFERENCE.md#replay-successive-kernel-io-traces)
from one connection. Earlier records can preserve pending stages overwritten
in the final ring snapshot. The combined result cites each source file and
event offset and leaves unresolved gaps visible. [User-mode tests](VALIDATION.md#replaying-successive-kernel-io-traces)
cover overlapping requests and loss. A fixture result alone cannot establish
the operating system's final completion or link a separate IRP capture.

For the owned READ pair, P13 can also [compare each caller reply](COMMAND_REFERENCE.md#compare-pending-read-results-with-the-caller)
with the upper and lower results. The collector observes one admission
before submitting the next read and confirms both are pending together.
This detects exchanges that preserve the batch's overall status counts.
[Validation](VALIDATION.md#comparing-caller-replies-with-pending-reads)
covers Windows file reads and synthetic ring snapshots. The revised
collector still needs a live minifilter run.

For the same pair, P13 can [measure time inside the caller's reads](COMMAND_REFERENCE.md#measure-time-inside-pending-reads)
and intersect each API phase with the recorded lower pending interval.
The combined elapsed time counts overlapping holds once. An event probe
supplies one observation of signal state. CPU blocking attribution still
needs scheduler evidence. [Windows controls](VALIDATION.md#timing-pending-reads-on-windows)
cover actual overlapped reads with simulated filter observations.

P13 now [compares explanations for each controlled READ](COMMAND_REFERENCE.md#explain-a-pending-read).
Pinned caller and layer records can distinguish a cancelled request,
a complete transfer with matching contents and a drain with an unknown
upper result. Timing can exclude some event orders. The [offline checks](VALIDATION.md#pending-read-explanations-on-windows)
leave the actual wake cause, live minifilter integration and deployment open.

For the same fixture, P13 [samples both issuing threads](COMMAND_REFERENCE.md#observe-workers-during-pending-reads)
and checks each worker generation, scheduler state, API phase and pair of
thread I/O flags. [Windows tests](VALIDATION.md#worker-samples-during-pending-reads)
cover real child processes with controlled pipe reads and synthetic
provider pages. Live filter timing remains open.

The optional [scheduler comparison](COMMAND_REFERENCE.md#compare-pending-reads-with-a-saved-scheduler-trace)
matches middle samples to a single issuer launch and reports ranges
for Waiting, Ready and simultaneous Waiting inside the recorded holds.
The [offline checks](VALIDATION.md#pending-reads-and-scheduler-episodes)
cover a separate Windows archive and controlled scheduling records.
A positive same-run ETL with the live filter and proof of the wake cause
remain open.

For P13 the [return comparison](COMMAND_REFERENCE.md#explain-the-gap-between-two-read-returns)
now separates the order of observed layer results from the order of API
returns. It also identifies how much time passed in the selected Waiting
and Ready intervals after a result. The [controlled replay](VALIDATION.md#read-return-comparison)
tests ties, reversed returns, unknown upper status and partial ETL coverage.

P13 now [records the lower worker's wait](COMMAND_REFERENCE.md#inspect-the-lower-read-wait)
on an opted-in fixture connection. It distinguishes the effective wait
result from later checks for cancellation and stopping. [Replay tests](VALIDATION.md#lower-read-wait-replay)
cover elapsed deadlines and signals that precede entry. Live capture
and measurement of recording overhead remain open.

The [paired READ graph](COMMAND_REFERENCE.md#inspect-the-read-queue)
links issuer generations, request generations, filter instances, the
single-worker queue and observed wait conditions. It bounds the delay
behind the earlier READ and tests whether queue time accounts for most
of the second lower hold. [Controls](VALIDATION.md#paired-read-queue-graphs)
include partial scheduler matches. The optional `--queue-timing` mode
records lower READ removal and separates queue residence from time
before the worker enters its wait. [First notification timing](COMMAND_REFERENCE.md#inspect-the-first-read-notification)
preserves the initial event set across later wake changes and compares
it with the issuer's Waiting and Ready intervals. The optional
[ReadyThread stack check](COMMAND_REFERENCE.md#check-readythread-stacks-for-pending-reads)
retains the recorded call path for each matched READ when a unique inline
stack exists. [Completion event checks](COMMAND_REFERENCE.md#check-read-completion-events)
tie each submitted event to its slot and read round, then bound the change
in state against Ready time. The [optional scheduler recorder](COMMAND_REFERENCE.md#record-the-scheduler-with-pending-reads)
now brackets both fixture batches and binds the launch to the original
ETL. [Controlled clock tests](VALIDATION.md#pending-read-clock-controls)
cover incomplete sessions and conflicting markers. The [run comparison](COMMAND_REFERENCE.md#verify-a-pending-read-run-after-teardown)
rechecks both final ledgers and reports cleanup gaps independently of
clock agreement. The [controlled tests](VALIDATION.md#pending-read-teardown-replay)
cover stale counters, incomplete callbacks and failed cleanup. The
[paired cost procedure](COMMAND_REFERENCE.md#compare-scheduler-costs-on-the-read-fixture)
now fixes the recording order before the first run and rechecks the
original READs and teardown records for both arms. [Controlled trials](VALIDATION.md#pending-read-cost-controls)
exercise comparison and exclusion rules. An elevated run with the live
filter, confirmation of the callback counts on that host and actual
off/off and off/on measurements remain open.

The [optional page audit](COMMAND_REFERENCE.md#verify-individual-page-requests-after-unload)
checks each reply header and rejection after unregister. A v2 cost plan
requires these checks in both arms. [Controlled tests](VALIDATION.md#pending-read-page-receipt-checks)
caught exchanged denials with unchanged totals. The third registry value
and the actual probe order still need verification on the isolated host.

A [driver-free pipe control](COMMAND_REFERENCE.md#check-cancellation-on-a-windows-pipe)
checks both cancellation orders before the surviving READ receives data.
Its [replay](VALIDATION.md#pipe-read-cancellation-controls) separates
thread I/O pending flags from Waiting and Ready observations. The
optional ETL comparison tests whether one Waiting interval covered the
surviving thread on both sides of cancellation. The
[same-run Windows test](VALIDATION.md#pipe-reads-and-scheduler-markers)
matched the pipe samples to the original scheduler ETL using clock
markers recorded around the launch. This test covers only the pipe
workload. A [paired study](COMMAND_REFERENCE.md#measure-pipe-scheduler-collection-cost)
compares elapsed time and job resources with scheduler tracing off and
on. It repeats the same work with both loggers off to measure variation.
The filter fixture still needs a separate recording and cost study.

The [pipe event observer](COMMAND_REFERENCE.md#observe-both-pipe-completion-events)
now verifies which event satisfied a wait for either slot and whether
both were set after the write. A retained thread handle and native
samples distinguish successful event waits from observations of a
blocked thread. [Validation](VALIDATION.md#independent-pipe-event-waits)
The [scheduler replay](COMMAND_REFERENCE.md#compare-the-pipe-observer-and-reader-waits)
also bounds the time both issuers and the observer spent Waiting
together. Linking the wake to a specific kernel request remains open.

For Gate 2, P13 now compares file and disk name keys in saved Windows
traces and retains each matching name event with its time and original
record number. In the SDK recording, four later rundowns provide names
for keys observed during six reads. The path at the time of each read
and its contribution to the wait remain open.
[Recorded file names](VALIDATION.md#recorded-file-names-on-2026-12-02)

P13 also follows an individual file object's recorded Create and Close and
checks the open and I/O completion packets. Three selected reads in the SDK
trace had complete intervals. The six marked reads above had traceable I/O
completions and zero matching Create, Cleanup or Close records.
[Opened file object lifetimes](VALIDATION.md#opened-file-object-lifetimes-on-2026-12-02)

The native [file and disk comparison](COMMAND_REFERENCE.md#compare-file-and-disk-request-lifetimes)
now checks two original record numbers in one pinned ETL. It follows
each packet separately and verifies that the same issuing thread covers
both intervals. In the SDK trace, two different file writes each enclosed
the same disk write. A time match leaves request identity and the cause
of a wake unresolved. [Measured pairs](VALIDATION.md#file-and-disk-request-lifetimes)

The [activity wait query](COMMAND_REFERENCE.md#place-file-and-disk-completions-around-a-wait)
checks those lifetimes against switch-out, ReadyThread and switch-in.
In four marked windows all six disk reads finished during Waiting and
the enclosing file reads finished after redispatch. The report counts
overlapping waiting time once and retains gaps in each pair's evidence.
[Original records and durations](VALIDATION.md#file-and-disk-completions-around-a-wait)

The [DPC comparison](COMMAND_REFERENCE.md#compare-disk-completions-in-the-readythread-dpc)
checks all recorded disk completions on the ReadyThread processor,
including other issuers. Each of the six waits had one completion in
that DPC. A separate dispatch in the same trace had two. The query
retains both candidates and leaves the cause open.
[Original events and counting limits](VALIDATION.md#disk-completions-in-the-readythread-dpc)

For all six reads, the target's ReadyThread now has a recorded storage DPC
stack between disk completion and redispatch. Original loader records and
independently matched public symbols identify the NTFS completion routine
and kernel event signal. The ETL leaves the signaled object's identity and
the IRP that caused each wake open. [Six recorded wake stacks](VALIDATION.md#storage-completion-stacks-at-six-readythread-events)

For directory requests submitted by KnLiveDbg, P13 now links a sampled
Waiting state inside a completion-port dequeue to the packet the same call
later returned. Windows pending-I/O flags on both sides of the sample give
separate evidence about the issuing thread. The kernel wait object and the
request responsible for waking it remain open in those live runs.
[Completion-port thread validation](VALIDATION.md#thread-io-during-completion-port-dequeues-on-2026-12-02)

For the collector's own event waits, the original directory request now stays
linked to the actual waited event. The live wait-any test identified the sole
signaled request at two returns. The ordered wait-all test identified the last
signal while a second process independently observed the other event already
signaled. Attribution to the signaling actor, kernel dispatcher object and IRP
remains open. [Directory event validation](VALIDATION.md#identifying-completion-events-in-directory-waits)

In a separate public scheduler ETL, P13 follows a directory change request
through its original OpEnd, then finds a ReadyThread for the recorded TID
20 QPC ticks later. A further 102 ticks elapsed before dispatch. The trace
establishes the scheduled thread on the completion CPU and lacks an opening
boundary for the requester. Gate 2 still needs the same-run evidence that
identifies the signaled object and which request woke the waiting thread.
[Directory packet and scheduler validation](VALIDATION.md#directory-requests-and-scheduler-records-on-2026-12-02)

On local NTFS, P13 can identify the user thread that renamed a newly created
file and the directory request whose event satisfied the wait. Two live trials
selected opposite members of the same two-directory workload. Each result
matched the returned old and new names, file ID and parent ID against held
handles. The kernel signaling thread, dispatcher address and IRP generation
remain open in these runs. [NTFS rename validation](VALIDATION.md#directory-renames-observed-in-a-waiting-request)
The [controller regression](VALIDATION.md#controller-compiler-diagnostics-on-2026-12-30)
checks both notification formats, the normalized name digest and the
pre-rename callback on success, collision and missing acknowledgement.

In two Windows Server 2025 captures, P13 matched the kernel rename path
to the held file and the issuing thread's Waiting, ReadyThread and dispatch
to its native event wait. Both file providers recorded zero directory
notifications in these extended-API runs. [Same-run kernel measurements](VALIDATION.md#kernel-traces-of-controlled-directory-renames)

In the follow-up API comparison, both providers recorded the two basic
directory submissions in each Windows Server 2025 trace. Each record named
the issuing thread and fell inside the corresponding native call. The two
extended traces recorded zero notifications. Basic notification buffers
contained the names and actions. The retained handles supplied the file
and parent IDs. The final comparison followed all four basic requests to
their manifest OperationEnd. In each trial, the selected packet completed
with 168 bytes and the other was canceled.
[API comparison](VALIDATION.md#basic-and-extended-directory-notification-apis)

Two further basic-API traces captured the stack at the issuing thread's
ReadyThread. Each had 24 mapped frames and the rename caller's PID and TID.
The successful notification completed 16 and 14 QPC ticks before the
respective ReadyThread events. A repeat measured 21 and 16 ticks. In
each repeat stack, 17 frames mapped to the kernel image and five to NTFS.
[Controlled wait stacks](VALIDATION.md#readythread-stacks-in-controlled-directory-waits)

Current `main` can compare the original directory wait with a same-host
image-ID merge and pinned Windows symbols. In two Windows Server 2025 trials,
13 kernel frames and four NTFS frames in each 24-frame stack had verified names. Both
contained `IofCompleteRequest` and `NtfsCommonSetInformation`.
[Function names on the controlled wait](VALIDATION.md#function-names-on-the-controlled-directory-wait-stack)

Driver I/O tracing identified two distinct notification IRPs per run for
both APIs. Each packet had nested dispatches and returns during its native
submission, followed by a completion call, a completion routine and a return.
Both APIs now retain the system-written terminal status for each original
operation and the successful transfer count. The private completion-port
mode checks a second copy delivered by Windows. The evidence for a
file-provider terminal is tracked separately.
[Terminal result trials](VALIDATION.md#terminal-results-for-controlled-directory-notifications)

For two owned directory watches, current `main` can retain both wait events
in the rename process and query each through issuer exit. Replay can identify
the selected event and link it to the same-run scheduler interval and request
completion. Gate 2 still needs the routine that signaled that event and an
observation tying its signal call to the selected object.
[Retained-event trials](VALIDATION.md#retained-events-in-controlled-directory-waits)

The retained-event capture can now record a ReadyThread stack for the same
wait. Replay checks the thread that readied the issuer and names bounded
stack frames using the capture host's matching symbols. P13 continues to
track direct observation of the event argument at the signaling call.
[Combined observation](COMMAND_REFERENCE.md#trace-the-thread-that-readied-the-directory-issuer)

For the same retained event, P13 can measure how long the issuer was blocked
and how long it was ready before it next ran. The optional replay verifies
the original scheduler transitions against Microsoft TraceProcessor.
[Directory wait timing](COMMAND_REFERENCE.md#measure-blocked-and-ready-time-for-a-retained-directory-event)

Repeated directory waits can be compared in independent baseline/candidate
pairs. The comparison records unmatched conditions, reused sources and
missing measurements alongside the differences for comparable runs. Two
distinct issuer images can be compared using their ordered hashes and a
common replay reader for both original waits. A registered live campaign
also counts pairs for which the supervisor completed only one capture or
never started either role.
[Paired wait comparison](COMMAND_REFERENCE.md#compare-paired-directory-waits-across-recordings) · [Issuer build comparison](COMMAND_REFERENCE.md#compare-ntfs-waits-from-two-product-builds) · [Register live pairs before capture](COMMAND_REFERENCE.md#register-live-ntfs-wait-pairs-before-capture)

For an owned NTFS rename, a controlled pause can be timed inside the
issuer's blocked interval. Paired replay compares the measured pause and
the remaining blocked time against an explicitly marked baseline.
[Controlled rename delay](COMMAND_REFERENCE.md#measure-a-controlled-delay-before-a-directory-rename)

The Gate 1 [interruption trial](VALIDATION.md#interrupted-native-image-captures-on-2026-11-24)
follows a cooperative stop through the original reads, the final mapping
checks and post-exit replay of the published case.

The direct process-image collector also preserves the
[source acquisition and failure receipts](COMMAND_REFERENCE.md#replay-a-process-image-source-receipt)
needed to distinguish a denied open, a mismatched process generation and
a reference failure after a successful open.

In P07, a [saved snapshot comparison](ARCHITECTURE.md#boot-evidence-for-snapshot-comparisons)
can bind both documents to the same locally observed Windows boot. Earlier
snapshots retain their inventory comparisons with an unverified origin.
Associating snapshots from other installations or independently administered
collectors still requires an explicit correspondence.

The live executable region catalog preserves the last observed PFN, allocation
base and backing object across samples that omit those fields. A conflicting
sample starts a new generation and identifies the earlier source and observation
time. Unobserved reuse between samples remains open.
[Mapping generations](ARCHITECTURE.md#executable-region-mapping-generations)

P13 now covers one issuing thread waiting for all of its submitted directory
notifications. The journal and scheduler samples identify the same call and
request generations. A timeout can coexist with a completed request.
[Wait-all validation](VALIDATION.md#directory-io-wait-all-on-windows)

For selected Windows events and semaphores, P13 can now sample signal state
and counts or record the collector's own wait-any or wait-all call. Each slot
can be replayed with verifiable byte ranges in the saved journal. Recovering
another application's wait array and linking it to a kernel request remain open.
[Selected object validation](VALIDATION.md#selected-windows-event-and-semaphore-waits)

In P13, comparing saved crash and reboot times can expose an event that
precedes a dump even when the stop fields agree. An operator can inspect
recorded clock steps preceding Event 41 in the same EVTX, including gaps
in a filtered export. The boot-window comparison checks whether the dump
falls between the last two recorded OS starts and whether its uptime
supports the older start. Linking the dump to that host, boot and clock
still requires incident-specific evidence.
[Clock history](COMMAND_REFERENCE.md#read-clock-changes-preceding-a-reboot-event),
[boot window comparison](COMMAND_REFERENCE.md#compare-a-dump-with-the-previous-boot-window)
and [validation results](VALIDATION.md#saved-boot-window-comparison).

P13 can [compare critical path changes](COMMAND_REFERENCE.md#compare-changes-along-the-critical-path-of-a-worker-join)
in registered worker joins. It tests competing phases across the
allowed timings and measures how much opposing changes can cancel.
The [Windows controls](VALIDATION.md#critical-path-changes-across-worker-joins)
cover both directions and unchanged worker settings. The workload
and evidence do not establish a product regression.

P13 can [compare simultaneous disk requests](COMMAND_REFERENCE.md#compare-concurrent-requests-on-the-same-disk)
from all recorded issuers during shared waits. The
[ten saved selections](VALIDATION.md#concurrent-requests-on-the-same-disk)
distinguish overlap within the selection from requests outside it.
The [service comparison](COMMAND_REFERENCE.md#compare-disk-service-estimates-and-queue-counts)
checks the SDK queue counts against complete request histories.
[Recorded estimates](VALIDATION.md#disk-service-and-queue-comparison)
retain their partial flags. Physical service and device queue
intervals still require independent device records.

P13 can [compare available memory around hard faults](COMMAND_REFERENCE.md#compare-system-memory-before-and-after-hard-faults)
of two selected threads. It retains missing observations and counts
a shared pair of samples once. [Saved trace results](VALIDATION.md#memory-samples-around-hard-faults)
cover changes between observations. Continuous pressure and the
contribution of an individual thread remain open.

For a hardware error, P13 can compare the [selected WHEA event](COMMAND_REFERENCE.md#compare-a-whea-record-in-a-saved-system-log)
in a pinned System EVTX with the complete record saved in an AMD64
dump. The comparison requires matching typed and XML views of one
event. The [validation](VALIDATION.md#whea-comparison-from-a-saved-system-log)
covers a synthetic record. An incident with independent host and boot
evidence remains open.

The [joint boot comparison](COMMAND_REFERENCE.md#place-a-whea-event-between-saved-boot-markers)
places the saved WHEA publication by record ID and timestamp, then
bounds its distance from the dump second when the evidence agrees.
[Two publications with identical payloads](VALIDATION.md#whea-publication-across-a-saved-restart)
exercise the previous boot and the receiving startup. Physical fault
time and component attribution remain open.

With System and Application exports, an investigator can also compare a
Windows bugcheck report with its BlueScreen submissions by the recorded
report GUID and stop tuple. A selected Event 41 can be corroborated across
an unbroken interval in the same System log. Dump contents, acquisition
identity and component attribution require further evidence.
[Cross-channel report comparison](COMMAND_REFERENCE.md#compare-windows-error-reporting-records-across-saved-logs)

The [source collection](COMMAND_REFERENCE.md#archive-a-process-image-acquisition)
retains the original acquisition report and its image dependencies in one
private journal. It also closes attempts that produced no image. The
original report can be removed after verifying the archive and retaining
its digest. The [cross-collection retention budget](ARCHITECTURE.md#cross-collection-routine-budget)
protects a complete copy of each distinct set of original files, including
failed acquisitions, and accounts for the named bytes of extra copies.

P06 now includes a read-only [retirement impact report](COMMAND_REFERENCE.md#collection-retirement-impact)
for one closed collection in a stopped store. It traces declarations from
surviving image, approval and IRP records to the inputs they still name.
[Retired copies](VALIDATION.md#collection-retirement-impact) exercise the
distinction between losing an owner and losing the last reference.
A [pooled budget](ARCHITECTURE.md#pooled-routine-retention) can select one
routine closure across the specified stores. Application rechecks the
selection while holding all participating stores. The receipt records the
combined reduction in active routine ownership.
The [routine file selector](ARCHITECTURE.md#routine-file-selection) can use
all pages of a new inventory and the original budget retirement receipts
to prepare one bounded GC batch. A [comparison of two to four stopped stores](COMMAND_REFERENCE.md#compare-stopped-stores)
separates duplicate names within a store from repeated content across stores
and reports the strongest active priority per digest. The [input gap report](COMMAND_REFERENCE.md#find-missing-inputs-in-other-stores)
traces missing and mismatched image, approval and IRP inputs to matching
paths in the other stores. [Guarded file GC](COMMAND_REFERENCE.md#protect-inputs-in-other-stores)
checks the specified peers again before applying or resuming a file policy.
The [chain report](COMMAND_REFERENCE.md#trace-input-chains-across-stores)
follows committed and loose declarations through matching inputs and
identifies incomplete branches. The [path report](COMMAND_REFERENCE.md#check-shared-paths-across-stores)
checks whether each relative path has a file satisfying all recognized
inputs and active journal requirements. A [recovery rehearsal](COMMAND_REFERENCE.md#rehearse-recovery-across-stores)
rebuilds compatible closed journals together, rechecks global ownership
and replays selected IRP captures, direct images, source reports, slices
and sweeps in private storage. [Direct image trials](VALIDATION.md#direct-image-replay-during-store-recovery)
check the original assessment and distinguish journal membership of the
capture from that of its shared reference. [Source replay trials](VALIDATION.md#image-source-replay-during-store-recovery)
check original outcomes and separate repeated copies from ledger counts.
The [installer](COMMAND_REFERENCE.md#install-and-verify-a-recovered-store)
can keep that combined store under a new private root and recheck
the installed copy without its sources. A [publication checkpoint](COMMAND_REFERENCE.md#resume-a-prepared-store-installation)
allows a prepared copy to be published or verified after a lost
response with no source stores present. A [copy plan](COMMAND_REFERENCE.md#restart-an-evidence-store-copy)
supports an earlier restart from a verified byte prefix while the
originals are available. On current main, [copy inspection](COMMAND_REFERENCE.md#inspect-an-interrupted-evidence-store-copy)
reports verified prefixes, sealed originals and index coverage without
continuing the copy. Planned retries check for conflicts beyond gaps
before writing. If preparation stops after writing the checkpoint,
the [reply recovery command](COMMAND_REFERENCE.md#recover-a-lost-preparation-reply)
can rederive its digest from the pinned plan, staged bytes and originals
before publication. [Interruption trials](VALIDATION.md#lost-preparation-reply)
cover missing locks, damaged indexes and lost replies. Optional
[retention checks](COMMAND_REFERENCE.md#compare-retention-before-and-after-recovery)
bind each origin's closure times and class totals and recheck the
recovered store separately. [Windows trials](VALIDATION.md#retention-during-store-recovery)
cover shared journals and changes to file times. A [recovery allowance](COMMAND_REFERENCE.md#limit-routine-bytes-in-a-recovered-store)
can block publication based on the verified union and up to three
explicitly retained stores. [Recovery tests](VALIDATION.md#journal-recovery-allowances)
cover repeated observations that emerge only after merging.
[IRP replay coverage](COMMAND_REFERENCE.md#count-irp-observations-after-recovery)
reports selected paths and distinct original captures. The
[recovery checks](VALIDATION.md#irp-observations-after-recovery)
retain unqualified observations and unknown outcomes. Linking these
snapshots to independently observed completion events remains open.

Recovery of other formats,
automatic coverage of other stores, power-loss testing and automated
policy for other priority classes remain open.

The [case archive](COMMAND_REFERENCE.md#archive-and-restore-case-inventories)
keeps the v1 membership of up to four stopped sources. Equal original bytes
share an object. Each occurrence, each source's gaps and the combined
publication totals survive reconstruction under a new directory identity.
[Windows trials](VALIDATION.md#case-inventory-archive-recovery) cover
interrupted writes and previous-reader replay. Optional
[direct image selections](COMMAND_REFERENCE.md#include-direct-images-in-a-case-archive)
can also stand alone. Restore commits a native journal per selection
and verifies its ledger, derived indexes and retained original assessment.
A [restore plan](COMMAND_REFERENCE.md#restart-a-case-archive-restore)
can continue from a checked byte prefix, reuse complete journals and verify
a publication after a lost reply. The [inspection command](COMMAND_REFERENCE.md#inspect-an-interrupted-case-restore)
checks stopped work without resuming it. A retry checks existing
index files and prefixes before rebuilding missing pieces.
[Recovery trials](VALIDATION.md#planned-case-archive-restore)
cover the v1 and v2 formats. Current main can also
[pack acquisition reports](COMMAND_REFERENCE.md#keep-acquisition-reports-in-a-case-archive)
with their recorded claims or their original failures. The
[acquisition restore tests](VALIDATION.md#case-archive-acquisition-recovery)
compare the new ledgers with the supplied reports and a previous reader.
[Combining sealed inputs](COMMAND_REFERENCE.md#combine-sealed-case-archives)
adds cross-package sharing, per-input closure and recovery of a selected
input with its original numbering.
The [case restore budget](COMMAND_REFERENCE.md#limit-routine-bytes-during-case-recovery)
can refuse a restore above the routine allowance. Forecast and native
counts must agree before publication when this option is enabled.
On current main, callers can [share this allowance](COMMAND_REFERENCE.md#share-a-case-restore-allowance-with-existing-stores)
with up to three stopped stores. A pinned plan checks their inventories
in order on every retry. The check reserves no space between calls.
Other companion records, live publication and automatic retirement of
archive files remain open.

P06 also covers interrupted publication at the 8 GiB user-minidump input
limit. The reader holds the selected checkpoint while hashing it. Recovery
checks that digest and the original inputs. [NTFS recovery trials](VALIDATION.md#sparse-minidump-recovery-at-8-gib)

Implementation, integration, validation and deployment readiness are independent
states. A package stays open when its required adapter, raw evidence, compatible
environment or independent truth is missing. Preserve T01-T30 failure, negative,
interruption and compatibility controls from the design. Synthetic and owned
user-mode checks never imply native driver, LA57, VTL1, hardware, game or corpus
validation. Build/toolchain/binary-specific evidence belongs in [validation](VALIDATION.md).

P13 can also replay a phase-marked Windows pool trace. It compares equal
work on an identified thread, measures surviving allocations from each
round, and checks for frees after cleanup. The result records the observed
duration and any missing evidence. [Kernel pool lifetimes](COMMAND_REFERENCE.md#compare-kernel-pool-lifetimes-across-repeated-work)

For an individual tag and pool type, P13 compares repeated retention,
warmup and delayed release. Each supporting or contrary fact cites the
selected group's original observation. The report records the ownership
and behavioral evidence still needed for causal attribution.
[Pool diagnosis](COMMAND_REFERENCE.md#compare-explanations-for-a-kernel-pool-allocation-group)

For the same group, [allocation age](COMMAND_REFERENCE.md#compare-pool-allocations-at-a-fixed-age)
separates observed frees from allocations followed for too little time.
It reports bounds on surviving bytes and byte-time for each birth round
and combines the steady rounds separately from warmup.

The optional saved ETL platform probe records the source Windows build, CPU
architecture, per-processor feature masks and boot security configuration when
their original rows are present. The CPU vendor option records each processor's
reported identifier and checks coverage before reporting a common value.
A source-only digest supports replay across reader hosts. Kernel loader and
merge records can also identify the build
and qualify a supplied image or PDB by its recorded fields and file hash.
Establishing the original in-memory bytes or an update installed after
boot requires another source.
[Saved ETL platform evidence](COMMAND_REFERENCE.md#read-platform-evidence-from-a-saved-etl),
[CPU vendor identifiers](COMMAND_REFERENCE.md#read-cpu-vendor-identifiers-from-a-saved-etl)

With an accompanying System EVTX, the probe can attach the QFE recorded at
boot to a trace whose original computer, boot FILETIME and OS build all
match. The source receipt covers both pinned files and the selected record.
[Boot event comparison](COMMAND_REFERENCE.md#match-a-saved-etl-to-a-windows-boot-event)

With a pinned CodeIntegrity/Operational archive and a record ID, the reader
can report the policy type or GUID, option words and hash bytes recorded at
one policy load. It compares the recorded computer and timestamp with the
original trace and retains the event when the trace cannot establish a match.
[Archived policy loads](COMMAND_REFERENCE.md#compare-an-archived-code-integrity-policy-load-with-a-saved-etl)

Boot signing evidence includes the WHQL requirement that Windows recorded
in Code Integrity events 3084 and 3085. The reader attaches that setting to
the saved trace when its recorded computer and boot interval match and the
retained reports agree. It preserves conflicting records and leaves the
setting unknown when attribution fails.
[WHQL boot reports](COMMAND_REFERENCE.md#read-the-whql-driver-signing-requirement-for-a-recorded-boot)

For an individual driver, a saved image-load or rundown record supplies
the loader's signing level and type when its layout includes them. A matching
ImageID/FileVersion merge record supplies the recorded binary version.
Operators can compare the selected record with a pinned PE's build fields,
RSDS identity and fixed file version. Capture-time file hashes, signer
identity and certificate trust remain open.
[Individual driver metadata](COMMAND_REFERENCE.md#read-a-driver-version-from-a-saved-etl)

The saved-file reader can also verify the embedded signatures of the
supplied PE, including nested file signatures. It records each signer's
certificate SHA-256 and compares the signed image digest with the digest
Windows calculates from that file. A separately pinned catalog can
corroborate the supplied PE through its signed member rows. Certificate
chain and timestamp trust and the signer at load time remain open.
[Embedded reference signatures](COMMAND_REFERENCE.md#verify-the-embedded-signature-of-a-driver-reference)
· [Supplied driver catalogs](COMMAND_REFERENCE.md#verify-a-driver-against-a-supplied-catalog)

A saved Code Integrity file evaluation can now be read from either the
policy decision or its signature detail. The reader preserves the recorded
signing level, signature type, verification error and certificate fields,
and checks the activity against the computer and time bounds in the ETL.
An incomplete archive retains its original evidence. A recorded `.sys`
basename or flat SHA-256 has its own comparison with the requested driver.
The load outcome and the signer of the loaded image remain open.
[Recorded file evaluations](COMMAND_REFERENCE.md#read-a-recorded-code-integrity-file-evaluation)

The saved ETL reader can also compare selected System Wininit events with
the recorded boot window and computer. It retains Credential Guard configuration,
isolated-process startup or failure, secure-kernel absence and UEFI read errors
per event. Running state at trace end and VTL visibility still require separate
evidence. [Credential Guard configuration and startup](COMMAND_REFERENCE.md#read-credential-guard-configuration-and-startup-records)

An archived Kernel-Boot VBS policy can now be associated with a particular
Windows boot. The reader checks the Kernel-General boot anchor, the
intervening System record numbers and the ETL's own computer and clock.
It preserves the requested VSM policy bits and the recorded enablement
reason alongside independent Credential Guard evidence. VBS running at
trace end and VTL visibility remain open. [Recorded VBS boot policy](COMMAND_REFERENCE.md#read-the-vbs-policy-reported-during-windows-boot)

The opt-in Security event 4826 reader reports the kernel debugging and
signing switches, VSM and hypervisor launch settings, and the original
message IDs. It compares the audit's computer and timestamp with the ETL
and keeps debugger attachment unresolved. [Recorded boot configuration](COMMAND_REFERENCE.md#read-boot-configuration-settings-from-a-security-audit)

Sysmon's archived driver load event records the image name, configured
hashes and the signature reported by the provider. The reader compares the
source's two clocks with the ETL and can check a supplied file against the
recorded SHA-256. [Recorded Sysmon driver loads](COMMAND_REFERENCE.md#read-a-recorded-sysmon-driver-load)

## Open engineering work

## Kernel investigation platform

The 2026-10-29 full-kernel security architecture proposal is adopted as the
following dependency-ordered work packages. Existing observation identity,
catalogs, image verification and v1 evidence remain the migration base. A command
route, successful fixture or supported page-table format alone is not a validated
backend/build/security-state combination.

| Package | Implementation and acceptance scope | Dependencies |
| --- | --- | --- |
| W01 Baseline/capability | Compiled contracts, owned-process reads, native connection checks, saved ETL records and saved full-dump ranges have scoped probes. Further backends and a measured build/security matrix remain open | None |
| W02 Address/identity | Address descriptor now covers hunting admission/page scheduling, pending IRP reads and evidence replay; source/epoch isolation, remaining scanner migration and real LA57 validation remain open | W01 |
| W03 Read-set source | Bounded source interface connects selected native kernel readers, the handle-based user image reader, immutable bundle replay and full-dump reads. The shared recorder supplies explicit fallback links and operation deadlines; selected dump receipts include typed translations, initialization and [file checks per physical attempt](VALIDATION.md#physical-reads-across-dump-ranges-on-2026-12-29). DbgEng, initialization in other collectors and live root/lifecycle integration remain open | W02 |
| W04 Schema broker | Offline/live layout and symbol-index consumers use approved handles, bounded worker output and parent artifact checks. Workers have unique zero-capability AppContainer identities, checked code copies, profile recovery, provider pathname pins and job/time/output limits. Explicit-offset inherited reads and private type packages preserve bytes, nested paths and gaps. Runtime observation binding, approved distribution and fixture attestations remain open | W02-W03 |
| W05 Proof/coverage | Unique interval accounting gates complete comparison; selected image replay now evaluates typed range-match/difference claims with seven separate ledgers and resolvable read references. Generic object/cross-view/causal policies and live temporal coverage remain open | W02-W04 |
| W06 Evidence store v2 | Image and IRP collections add journals, derived chunks, coordinated membership/dedup, closed-root retirement and explicit per-file GC receipts. Legacy adapters remain available. Images have first-difference/gap/routine budget partitions. Images and IRPs have original-linked count redaction with one-use HTTP approval. Private roots enforce ACL/EFS admission. Inventory detail pages bind the complete catalog and artifact digests. Routine-budget retirement of eligible closed KMON roots binds current ownership and complete inventory digests. Catalog windows resume across processes and bind a fresh full inspection. Physical file scanning resumes at the last acknowledged byte range and verifies its terminal receipt under the original-file leases. Retirement and GC now revalidate supplied receipts before applying the original policy or retrying an operation. Legacy builds resume checksummed construction windows. The optional `/verify-entries` pass signs progress inside each chunk and completes original verification across invocations. The generation catalog and construction-chain walk must still fit each call. Other-family priorities/redaction and larger store path/aggregate budgets remain open | W03,W05 |
| W07 Exact reference replay | Direct captures retain reference, ordered reads, normalization and original claims in an atomic publication; original-policy replay is distinct from current reanalysis. KMON direct/secondary slices and sweeps retain eligible original claims with journal v3/v4 membership and explicit claim-publication gaps. Direct captures and their separately pinned approval inputs/results have private journal archival, exact historical retries and managed replay. A signed top-level or delegated publisher policy can provision a bounded approval for direct and scoped replay. Embedded Authenticode and explicit SHA-256 catalog sources now bind a file signer to the approved PE. Offline archive replay verifies the original publisher receipt and complete native closure after source removal. The saved loader-window join accepts the direct case and its managed archive. Live system-provider validation and continuous mapping identity remain open | W04-W06 |
| W08 Scheduler SLO | Capture, reference, image, layout and publication policies retain scoped debt and service diagnostics; nine analysis stages share a cooperative budget and persistent rotation. Discovery groups now retain phase cursors and separate periodic/request due clocks. Scanner-internal continuation, deeper dependency/deadline propagation and real six/thirteen-control latency validation remain open | W03,W05 |
| W09 Entity graph | Single-bundle process/address-space, memory and evidence nodes expose retained static references with provenance. Origin-bound v2 bundles add explicit local-collector temporal candidates and content/query-bound pair continuations. Cross-collector correspondence, mapping lifetime, other object families and hypothesis/claim adapters remain open | W03-W06 |
| W10 Kernel rules | Process cross-view candidates now require complete fresh inventories and matching PID/EPROCESS/CreateTime/lifecycle samples; unverified and reconciled records are retained. Other object families, raw-read replay, unowned-code/device-channel and security-state rules remain open | W07-W09 |
| W11 User/runtime | Selected native references now report X0/X1 or unqualified, retain PSS thread/time metadata and separate VAD reference correlation from execution claims. Additional callback/thread-pool/WOW64/JIT layouts and game-object lifetimes remain open | W07-W09 |
| W12 Wait/I/O diagnosis | Selected native IRP snapshots now preserve requests without completions and expose per-observation thread/request/stack/reference graphs, optional state fields and unknown outcomes. The directory notification provider records request lifetimes through final completion and the paired WCT source replays scoped potential cycles. The offline DbgEng source binds stop tuples and stack locations to a pinned AMD64 dump. Kernel IRP generations, dispatch joins, frozen wait graphs and causal crash attribution remain open | W04,W09 |
| W13 Trace/VMI | Bounded offline normalized-sample import preserves source identities, clocks, loss and retained code bytes. [Intel PT replay](TRACE_IMPORT.md#single-segment-intel-pt-input) independently checks branch decisions, [indirect targets and returns](TRACE_IMPORT.md#intel-pt-branch-targets) and optionally verifies the controller's signed session. [Resumed recordings](TRACE_IMPORT.md#code-versions-across-intel-pt-disable-and-enable) keep the disabled time between paths visible. [Series replay](TRACE_IMPORT.md#ordered-intel-pt-series) distinguishes boundary gaps from missing slots in the [controller log](TRACE_IMPORT.md#signed-intel-pt-series-inventory). Authenticated live providers, wider raw trace support, VMI and platform tests remain open. | W02-W09 |
| W14 Security/AI | Kernel sessions default to write-off with verified mode transitions. Optional loopback grants isolate sessions, query budgets and receipts by source or retained TI process lifetime. Evidence queries and operation lookups can be granted independently. Target handles expire and rotate. Saved WCT investigations validate typed proposals against original evidence. Full mode isolation, protected transport, scoped remote outcome lookup, command-specific idempotency and general AI plan verification remain open | W01 onward |
| W15 Independent validation | The private corpus evaluator checks family/group/artifact partition leakage and reports missing/failed denominators, per-family precision/recall and imported latency by scope. Retained whole-file cases can be adjudicated against signed publisher metadata using an independent trust root. The ETL adapter replays native and Windows tracerpt descriptor counts on one pinned file, including loss, failed attempts and a registered family absent from an older reader. Two-build ETL campaigns register both executables, launch order and repeats before acquisition. Their denominator includes interrupted and unissued slots, and each file retains its own elapsed and CPU differences. Authorized security cohorts, truth for other tasks, independent uncertainty estimates, broader tool comparisons and live safety/overhead remain open. [Registered build comparison](BENCHMARK_CORPUS.md#register-a-two-build-etl-comparison) | Each package |

Integration proceeds through source/address/proof and observe/collect boundaries,
then durable replay and scheduling, then entity/rule/diagnostic queries, and
finally optional execution adapters. Package completion requires usable public
contracts, capability/error/coverage reporting, bounded lifetime and retention,
negative controls, independent replay or an alternative oracle, and current
help/API documentation. Unsupported external adapters remain explicit gaps.

### Compiled capability inventory

`KnLiveDbg.exe --capabilities` exits before driver, service, symbol or live-monitor
initialization. Its `kn.capabilities.v1` JSON includes the binary version, main
ABI, selected source contracts and command routes generated from the registry.
`inventory_complete=false` means the selected operations are not the entire
product inventory. `implementation` describes code, while default `availability`
remains `not_probed`; OS build, active address width and security state are not inferred.
The output preserves unsupported native VTL1 access and live trace/VMI paths, experimental
dispatch interposition, bounded inventory and incomplete image replay.

Use `python tools/test-source-capabilities.py --exe x64/Release/KnLiveDbg.exe`
after building to check JSON, registry/ABI agreement, unsupported contracts,
strict arguments and startup help. This gate does not establish live support.

Explicit `--capabilities --probe` reports a known owned-process read and an
existing native connection/ABI/session. Availability is restricted to those
observations and never implies layout, semantic or environment validation.
The [generated matrix](SUPPORT_MATRIX.md) follows the executable's architecture,
driver ABI, address contracts, probe invocations, requirements and limits.
The [compiled check](VALIDATION.md#compiled-matrix-on-2026-12-29) verifies
each term against the declared operation and backend. The
[reader and decoder checks](VALIDATION.md#reader-and-decoder-widths-on-2026-12-29)
separate virtual address shape from the width of individual fields. The standalone
`--capabilities --probe-etl` path checks CPU samples, context
switches and disk I/O in a pinned file. Each family retains its own record counts and
qualification. The standalone `--capabilities --probe-dump` checks an actual
virtual range from a header-pinned full dump and preserves holes and read errors.
The default module list head also exercises reciprocal links.
The [local trace CPU probe](COMMAND_REFERENCE.md#check-local-trace-cpu-features)
reports PT memory output and both IBS sampling modes per logical processor.
Its [coverage checks](VALIDATION.md#local-trace-cpu-checks) leave activation
and operating system policy unverified.

## Remaining domain work

| Area | Remaining work | Evidence required before claiming completion |
| --- | --- | --- |
| KMON coverage under churn | Extend the six-control reference-scheduling and queue improvements to large background images, transient targets and longer workloads | Preserve the six-control PID-and-name/name-only regression; add fixed-cohort compared-address metrics, 13-control all-process runs and independent vctip audit on the new binary, retaining partial/failure results |
| Image reference trust | Stronger provenance for the exact reference bytes and remaining relocation exclusions | Wrong/replaced-file, identity, relocation-only and ordinary-byte controls; no promotion of excluded bytes to verified |
| Address model | Consistent extended virtual-address support across classifiers, catalog, scanners, and replay | Real LA57 coverage plus boundary/large-page/alias tests; a five-level walk alone is insufficient |
| Execution surfaces | Broader typed layouts for thread-pool, WOW64 KCT and other callback roots | Exact layout/identity validation, unsupported-state reporting, owned positives and normal-workload negatives |
| Historical evidence | Extend durable retention to additional scanner families and correlated case graphs; add explicit lifecycle/retention policy across sessions | Reconstruction beyond the current admitted-reference read sets, bounded storage, missing-input and restart controls |
| IRP interposition lifetime | Resolve dispatch publication-before-entry and unload contracts for raw `!kmon iotrace` | A supported lifetime mechanism and isolated live races; an object reference and active-count drain alone do not prove publication safety |
| External callback control | No supported external callback mutation path exists | Provider-owned publication, entry, pending-completion and unload lifetime contract before any restoration |
| Remote/MCP | Authenticated encrypted transport, clearer dispatched-operation outcomes, uniform output/pagination where useful | Compatibility and disconnect/timeout/retry tests; no silent downgrade or duplicate mutation |
| Normal-workload validation | More Windows builds, protected-process/game compatibility, long-running and verifier stress | Independent ground truth with separate misses, false positives, inaccessible scope, and side effects |
| Historical open findings | Fast I/O/process-read gaps and WinHTTP Event-handle retention | Reproduction and closure evidence for the specific observations in the native-feature report |

The latest [reference and queue review](VALIDATION.md#reference-watch-and-ti-queue-review-2026-10-29)
records bounded six-control passes, with background image work and layout/capture
failures still present. Earlier 13-control and vctip observations identify their
own binaries; they are not fresh validation of the newer implementation.

The `offline` AI policy blocks provider HTTP requests, catalog refresh and
external AI processes. The `private` preset can still start an external CLI
under `local-only`. Current `main` requires an approved absolute path and
[executable SHA-256](VALIDATION.md#external-cli-executable-on-2026-12-23)
at every launch. The operator also sets a [local working directory](VALIDATION.md#external-cli-working-directory-on-2026-12-23).
The provider checks its identity again before resuming the CLI.
It checks the [single-process job and child creation policy](VALIDATION.md#external-cli-child-processes-on-2026-12-23)
at startup. It limits inherited settings to 19 path variables and
blocks launch for six nonempty routing overrides.
[CLI environment tests](VALIDATION.md#external-cli-environment-on-2026-12-23)
cover the launch boundary. Child network confinement remains open.

Offline AI commands check disk output before writing and
repeat the check after inference. [Output rules](AI_ASSISTED_WORKFLOWS.md#run-a-local-model)

The local CPU worker takes operator text or an approved
prompt derived from a private image or IRP package. The review binds the
model, worker, manifest, facts and exact prompt. Local integration for the
interactive planner and other evidence families remains open.
[Local evidence workflow](AI_ASSISTED_WORKFLOWS.md#explain-a-reviewed-image-or-irp-package-locally)

## Validation rules

- Retain the [release and development evidence](VALIDATION.md) as dated,
  binary-specific results. A documentation or research refresh is not a new
  runtime validation.
- Use [owned fixtures](MANUAL_TEST_CHECKLIST.md) for deterministic controls.
  Real samples, protected workloads, and comparison tools need their own scope
  and ground truth; synthetic passes are not a detection-rate estimate.
- Keep failed, deferred, unsupported, excluded, and unread scopes visible.
  Zero findings is not complete coverage.
- Keep proposals distinct from the current command/API catalog. New capabilities
  require help, schemas, cleanup behavior, and applicable validation together.
