# Architecture

## Observation address contract

`AddressSpaceDescriptor` separates x64 canonicality from an optional OS user
ceiling/kernel floor and actual mapping validity. The main driver's ABI version
response supplies the active four/five-level paging mode. An unopened, failed
version query or closed `DeviceClient` has an unavailable descriptor; the native
path does not silently select LA48. Physical address width remains unknown until
a source supplies it.

Hunting admission, executable-page scheduling, selected hunting readers and the
pending-IRP parser use this descriptor. KMON receipts carry it through `.kncase`
publication and offline replay. Legacy v1 receipts without `address_space` use
an explicit `legacy_assumed=true`, LA48 compatibility contract. Parsing still
checks exact canonical serialization and checksums for each supported form;
unknown widths, malformed descriptors and noncanonical spans are rejected.
New files include the additive descriptor and require the updated reader.
Importing a legacy file does not rewrite it; exporting it with the new metadata
produces a different content hash.

These changes do not establish a system-wide LA57 support claim. Other scanners,
source/VM/epoch identity, translation permissions and actual LA57 Windows
compatibility remain separate acceptance work in [W02](FEATURE_PLAN.md#kernel-investigation-platform).

## Runtime source capability probes

The selected source/address contracts in [the generated support matrix](SUPPORT_MATRIX.md)
come from the same `--capabilities` JSON used by clients. The default mode still
opens no device. An explicit `--capabilities --probe` reads a 32-byte known range
in its own process through the owned `ProcessObservationSource`, then attempts
the default existing native device's open, ABI and session-status queries. It
does not create/start services, load a driver, enable collection, change write
mode or fetch symbols. Another controller or a differently named cloaked device
can leave the default device unavailable; this does not imply host-wide absence.

The owned range uses an explicit legacy LA48 shape and does not detect active
paging. Only a successful native version query supplies the native 48/57-bit
descriptor in the probe. Source open, sample read, layout, semantic validation
and environment regression remain separate stages. A successful process probe
marks availability for its control range only; native connection checks are at
most `partial`. Unsupported VTL1/VMI stays unsupported, other backends stay
unprobed, and no result grants a validated OS/CPU/security-state combination.
Handles close before publication; this is a timestamped observation, not a lease
for subsequent commands. The connection/status queries used by this probe do
not expose raw NTSTATUS; it preserves their explanation without inventing one.
`native_read_observation_contract` reports the optional read feature flag only
after a valid version reply; it does not perform or validate a native read.
Runtime reports contain
identity/address evidence and are rejected by the public-content scanner.

### Local trace CPU inventory

The standalone [trace CPU check](COMMAND_REFERENCE.md#check-local-trace-cpu-features)
uses `IsWow64Process2` to require native x64. It obtains the active logical
processor masks from Windows before and after the scan. For each active group
it creates one short-lived worker and joins it before proceeding. The worker
checks process group membership. If needed, it requests a
[preferred processor](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-setthreadidealprocessorex)
in the requested group and verifies the resulting primary group. It intersects
the initial thread, process and system masks, then sets its own
[thread affinity](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-setthreadaffinitymask)
to each permitted bit. It checks the current group and processor on both sides
of the CPUID reads. No worker survives the second inventory or publication.
The caller's affinity stays unchanged. Matching endpoint masks cannot rule
out an intervening topology change. The scan accepts up to 64 groups of
64 processors and has no hard scheduling deadline.

The `kn.trace_cpu_probe.v1` payload retains decimal masks in group order,
individual processor results and the selected raw registers. An excluded CPU
(`outside_affinity`), a failed pin or an unexpected CPU leaves the row in the initial denominator with null
`trace_cpuid`. A changed or missing final mask keeps every feature partial.
Missing architecture or initial topology evidence prevents a positive result.
Only the three `cpuid` rows receive evidence. Other probes and the compiled
catalog do not run the worker.

* [Intel CPUID][intel-cpuid] leaf 7, subleaf 0, EBX bit 25 gates leaf 14h.
  ECX bits 0 and 2 of subleaf 0 identify ToPA and single-range output.
  Trace transport alone cannot satisfy a memory output requirement.
* [AMD CPUID][amd-cpuid] leaf 80000001h ECX bit 10 gates 8000001Bh.
  EAX bit 0 must be set before bits 1 and 2 can describe fetch and operation
  sampling. These are independent sampling features.

The reader respects the maximum leaves for the advertised vendor. An
advertised feature with a missing detail leaf or invalid IBS flags yields
unknown for the affected mode. The summary distinguishes `advertised_all`,
`advertised_subset`, `not_advertised`, `partial` and `unavailable`.
The feature check describes the local CPUID view, including any filtering
by the hypervisor. It gives no trace session, VBS, VTL or execution guarantee.

[intel-cpuid]: https://www.intel.com/content/dam/develop/external/us/en/documents/architecture-instruction-set-extensions-programming-reference-806695.pdf
[amd-cpuid]: https://www.amd.com/content/dam/amd/en/documents/archived-tech-docs/design-guides/25481.pdf

### Saved crash capability probe

The [saved crash probe](COMMAND_REFERENCE.md#check-a-saved-kernel-stop-and-first-stack-frame)
uses the same file lease, AMD64 header decoder and typed DbgEng
session as `--crash-diagnose`. It changes only the
`diagnostics/crash_diagnosis/dbgeng_dump` row of the capability report.
The ordinary inventory lists the probe contract without opening a file.
The full dump virtual read probe and live debugger have separate scopes.

- `source_opened` records acquisition and hashing of the local file.
  A pin mismatch stops before layout inspection. The maximum input is
  16 GiB, with a 30-second budget per hash pass.
- `layout_qualified` checks the complete header, signatures and AMD64
  machine field. The debugger separately reports its input open result,
  target class, qualifier and execution status.
- `sample_read` requires the initial break, bugcheck tuple and a nonempty
  stack. The probe retains call results and a frame count capped at 32.
  It withholds the sample if rechecking file identity and digest fails.
- `semantic_validation` checks the tuple and the first frame against the
  saved control context. A register mismatch also prevents success.
  Missing register reads stay visible independently. An unknown attribute,
  a live or offline-generated dump, zero stop code, missing control context
  or unconfirmed session end leaves the comparison inconclusive.

The controller reports `available` only for this comparison. An admitted
kernel dump with incomplete or conflicting evidence remains `partial`.
A failed pin, unrecognized header, unavailable debugger source or failed
recheck leaves the row `unavailable`. Environment validation always
remains unperformed. The sample contains no instruction addresses,
module names, raw stop arguments or file paths.

### Saved ETL and dump capability probes

The standalone `--capabilities --probe-etl <file> --sha256 <digest>` path
checks CPU samples, context switches and disk I/O in one traversal. It holds the file
and its parent directories through the Windows ETW read, checks the file
identity and hashes the retained handle again before using the counts. The
probe reports the SHA-256 measured at open. `source_revalidated` records the
result of the final check and is null if the scan never reached it.

The `execution/cpu_profile/etl`, `execution/context_switch/etl` and
`io/disk_io/etl` rows carry `record_evidence`. Their ordinals refer to
the same traversal. For each family with a supported layout, the callback
copies its first complete payload into a fixed 52-byte buffer. The report includes its length and SHA-256. Each
family qualifies its own sampled payload and recognized layout. Unsupported
layouts and absent families stay visible. Buffer count discrepancies, unknown
buffer accounting and reported loss limit the observed families to
`partial`. The other rows remain unprobed. Process and driver probing require
the separate live invocation. The private saved report records
`target_probed=false` and leaves platform regression and event semantics open.

The standalone `--capabilities --probe-dump` uses one read-only handle to a
local AMD64 full dump. It leases the parent directories and rejects reparse
points and files marked offline or recall-on-access before reading data. It verifies the SHA-256 of the complete 8,192-byte
header before interpreting the physical runs or following a list pointer.
`kn.dump_capability_probe.v1` carries the original initialization receipts
and the paging depth selected from the saved evidence. A mismatch stops after
the header read. The cost of pinning is independent of file size.

The `memory/read_virtual/dump` row describes one subsequent typed read of
1–4,096 bytes. It reports each page walk, sparse span offsets and digests,
physical-read charges and any underlying Win32 read failures. The reader
checks the open file identity again after the sample. A complete sample can
be compared with a caller-supplied digest. In default mode the second read
must also reproduce the 16-byte list head whose forward and backward links
were checked at initialization. When saved context independently qualifies
the paging depth, missing neighbors leave a fully read head inconclusive and
contradictory links fail the check. If depth qualification fails, sampling
stops at initialization. A caller-selected range leaves semantic validation
unprobed. The private report retains `target_probed=false`.
Dump producer authenticity, CPU access permissions and platform regression
require independent evidence.

The owned read also publishes a `process_read_set` from the shared recorder
described below. Its single receipt is the same observation as `process_read`;
the probe does not reread the control range to construct evidence.

`tools/generate-support-matrix.py --exe x64/Release/KnLiveDbg.exe --check`
detects documentation drift without probing a target. The compiled inventory
exposes `probe_contracts` with each standalone invocation, availability scope
and observation. Each operation's `probe_contract` names its entry or is null.
Help, saved-file dispatch and capability qualification share these definitions.
The two live entries use the same invocation. The native entry covers an
existing device connection and its ABI and session queries. An unsupported
operation receives no probe contract or observed source stage. Restricted
observe mode still identifies the launch policy that excluded its native backend.

The generator publishes the catalog and per-operation bindings from unprobed
compiled JSON. It rejects inconsistent or private stage data, dangling
references and duplicate JSON keys before replacing the Markdown output.
Older inventories without a catalog still produce their address and backend
rows with the missing catalog identified.

## Ordered read receipts and operation budgets

`RecordingObservationSource` wraps `IObservationSource` without changing the
4 KiB admission or parser all-or-none contract. A scope begins before admission
and completes for success, sparse reads and every returned admission failure.
Receipt IDs reserve attempt order; concurrent completions may arrive in another
order. Snapshots expose pending, abandoned and unrecorded attempts separately.
Exceptions propagate and mark the reserved receipt abandoned. Failure to reserve
recording capacity prevents source invocation and leaves an explicit gap count.

All wrapped sources in one `ObservationReadOperation` share requested-byte,
source-call, receipt-count, stored-span and elapsed-time limits. Failed delegated
calls consume quota; fresh per-read budgets do not replenish it. Sparse metadata
reserves its worst-case span count before delegation and refunds unused slots
after completion. The elapsed interval includes time between reads, including
parser and queue delays, but does not measure those costs separately. Cancellation
and deadlines are cooperative: an in-flight synchronous call can overrun; its
original bytes/status remain in evidence, later calls stop, and cancellation or
an observed deadline overrun prevents parser consumption. These are delegated
source-call counts, not underlying device or disk I/O counts.

Each receipt retains the request, admitted source/address descriptor, validated
sparse spans, raw status domain/code and source-validation reason. Malformed or
identity-changed bytes are withheld while the original status remains available.
An explicit fallback link must identify a completed failed/partial/unavailable
read of the same range and address domain on another source, with a reason and permission. Cancelled,
identity-changed, policy-denied and budget-deferred reads cannot authorize fallback.
The next source still passes its own admission and residency consent. Receipts
remain separate; their bytes are not combined into an atomic snapshot.

The recorder owns shared operation state. Callers retain source objects and must
serialize source close/replacement with use according to each adapter's contract.
Operation bookkeeping is thread safe; that does not make an arbitrary adapter
concurrent. Target/address-space labels are caller-declared, not independently
qualified by the recorder. `kn.read_set.v1` is private observation JSON, not an
authenticated or durable publication format. Production consumers include the
owned-process capability probe, optional dump read receipts, the live image CLI
and KMON image comparisons below. Other scanner/fallback migration, native typed
translation and durable replay remain P02/P03 work. Native read status
transport is described below; existing direct `DeviceClient` collectors still
require migration to the observation/recording path.

`ObservationReadRouter` binds each serialized parser request to its primary
receipt and the receipt actually selected. An explicitly enabled fallback gets
the same operation budget, range, address descriptor and user/kernel policy;
it keeps its own source ID, consent and raw result. The parser receives only a
complete single-source result. A rejected mapping/identity guard, cancellation
or a deadline reached during a guard leaves the raw result intact and denies
parser input. Source initialization and guard internals are not byte receipts;
guard status does not establish an atomic mapping snapshot.

KMON's initial user/kernel image comparisons and background image continuations
use this router, including handle-to-native fallback. A slice shares limits of
16 MiB requested bytes, 4,096 source calls/receipts, 65,536 spans and five seconds;
the existing 25 ms sweep yield remains cooperative. Clean, changed and inconclusive
slices queue their original attempts and parser selections as `kn.image_reads.v3`
under `image-reads/reads-<collection>-<id>.knreads`. The private payload has a
SHA-256 integrity hash, not collector authentication. The writer uses create-new
atomic publication, with eight admitted/in-flight items, 2 MiB per file and
128 MiB of raw files per session, partitioned by the
[retention policy](#image-retention-priority). Overflow is counted, never
silently replaced by a fresh target read.
`coverage.image_reads` reports publication; `coverage.pipeline` and the hunt
JSON `image_read_store` report counts. A final `.knreadledger` records queued,
written, failed, dropped and pending totals after producer/writer drain. Live
snapshots are not final ledgers. These counters do not alter `.kncase` inventory.

The sweep pins its reference before the first target read. Retention reopens
that exact file object with an independent read pointer, captures up to 64 MiB,
and rechecks its bytes before releasing the lease. Queued snapshots keep the
bytes and original file identity, not a handle that would pin the source file
until publication. The writer publishes or verifies
`image-references/<sha256>.knblob` before committing the referring archive. It
holds a write/delete exclusion lease on the verified blob through that commit.
Existing content must match both hash and bytes; a corrupt blob is never replaced.
The hash is content identity, not an approved reference or collector identity.

New reference blobs have a separate 192 MiB session limit (64 MiB per retention
class); reuse of a verified blob is allowed at its class limit. Admission reserves
up to 64 MiB of reference bytes per class, conservatively charging each queued or
in-flight item even when snapshots share storage. The aggregate reference-memory
charge is at most 192 MiB, allowing every class to hold one largest supported
reference. This is not a total process-memory bound. Capture and publication status,
created/reused/failed/missing counts, new bytes and outstanding reservations stay
separate from raw archive counts. A missing or failed reference does not discard
the raw reads or imply replay readiness. Acquisition/rechecks and existing-blob
verification still read full file contents per slice; caching and reference-stage
latency budgets remain P09 work. The 25 ms yield is not an end-to-end deadline.

V3 raw archives also retain the executed slice schedule and original local
secondary-view reads, including incomplete inputs that cannot form a recipe.
Raw archive publication alone does not establish successful policy replay.
Single-source v2 recipe validation remains strict; routed fallback sets cannot
be substituted into it.

## Image retention priority

KMON routed image publication uses `kn.image_retention_partition.v1`. A first
observed byte difference is a retention candidate, not a maliciousness claim.
Three independent admission lanes keep routine traffic from consuming the
capacity reserved for that candidate or for an observation gap:

| Class | Admitted/in-flight slots | Reference memory | New raw files | New reference blobs | New recipes |
| --- | ---: | ---: | ---: | ---: | ---: |
| `first_difference` | 4 | 64 MiB | 64 MiB | 64 MiB | 64 MiB |
| `observation_gap` | 2 | 64 MiB | 32 MiB | 64 MiB | 32 MiB |
| `repeat_or_clean` | 2 | 64 MiB | 32 MiB | 64 MiB | 32 MiB |

The writer visits nonempty lanes in round-robin order and preserves FIFO order
inside each lane. Admission does not evict an already queued original. Slots and
reference charges remain owned until the final item owner releases them, even
after a dequeue. A class cannot borrow another class's budget. Successful new
physical publications consume their class/stream bytes; verified reference reuse
does not. These are accounting limits, not filesystem space reservations or
hard latency guarantees.

First-difference keys bind exact observed/expected page hashes, reference hash,
RVA/base and relocation basis, route/source IDs, identity assertions and the
collector's image-work episode. There are at most 8,192 keys per recording session
and 256 per read set. Unknown identity or fingerprint failure retains first
priority without a reusable key. A key-capacity refusal is counted explicitly;
it does not silently classify a new difference as routine. These keys neither
prove an atomic mapping lifetime nor join evidence across sessions.

A pending duplicate uses ordinary capacity. A saved key is earned only after
the original read file, required reference and recipe all publish and the
corresponding journal batch commits. A partial batch does not earn that key.
After all unsuccessful pending attempts release their reservations, the next
attempt can use first priority again. Reference requalification or a new
collector image-work episode starts distinct keys. Retention keys are not a
persistent cache: restarting a collection starts new priority accounting.

Unrecorded or rejected parser reads, cancelled/deadline-limited read sets,
missing/unstable references, ineligible recipes and unverified page results use
the gap lane when they do not contain a new difference. Raw originals remain
useful when a reference or recipe cannot be retained. The archive records its
retention class and episode; `coverage.image_reads` exposes the class. Live hunt
and pipeline summaries and the final protected `.knreadledger` include
`kn.image_retention.v1`: per-class attempts, admission refusals, abandoned/finished/
complete outcomes, high-water/in-flight counts and each stream's named bytes.
The final ledger is published outside those data budgets, so exhausted or dropped
work stays in its denominator. Filesystem or closure failure is still reported;
the policy does not reserve physical disk space or guarantee crash-time closure.

This policy applies to the routed image pipeline. Committed artifact protection
continues to come from journal membership and the store's GC rules. Priority
admission and transfer/redaction controls for other evidence families remain
separate P06 requirements. Closed routed-image and IRP collections participate
in the [cross-collection routine budget](#cross-collection-routine-budget).

## Original KMON slice replay

Eligible AMD64/PE64 slices publish a separate `.knslice` beside the raw archive.
`kn.image_slice.v1` records `kn.executable_slice.direct.v1`; `kn.image_slice.v2`
records `kn.executable_slice.secondary.v1`. Both preserve the exact reference
hash, original routed target reads, executed range schedule, previous relocation
basis, per-range normalization and original typed results. Clean ranges are
retained along with changed and inconclusive ranges.

Secondary policy records the original owned `SEC_IMAGE_NO_EXECUTE` view's reads,
mapping-open outcome and selected relocation basis. Those reads use a distinct
source/address space with a 4 MiB, 1,024-call/receipt, 65,536-span, five-second
budget, separate from the target's 16 MiB/4,096-call budget. They do not form an
atomic snapshot with the target. Replay consumes recorded parser selections in
their original order, including failed attempts and explicit fallback links. It
does not read the live target, reopen the original reference path or create a
new secondary image view. It executes the recorded range count rather than
recreating the original cooperative wall-clock yield.

The writer holds the verified reference blob lease through raw and recipe
publication. Recipes have a separate 2 MiB/file and 128 MiB/session limit.
Recipe queued/written/failed/unavailable counts and bytes remain separate from
raw archives and reference blobs in publication events and final ledgers.
Collisions are never overwritten. A raw archive can survive recipe failure.
The hash provides integrity checking, not collector authentication.

`!kmon replay-image <slice.knslice> /json` returns `kn.image_slice_replay.v1`.
It verifies the retained blob and normalization, runs the shared comparison
policy, requires exact receipt consumption and reproduces the recorded results.
Its `kn.image_slice_proof.v1` reports matching/differing ranges and separate
compared/excluded/unreadable byte totals for executed slice ranges. Even a
successfully replayed inconclusive slice does not prove a match. Whole-sweep
completion, approved reference provenance, atomic mapping lifetime and execution
are not established. `/current` explicitly returns unavailable for slice recipes;
existing v1/v2 single-range recipe behavior is unchanged.

Cross-bundle graph associations, KMON slice initialization receipts, other KMON reader paths,
crash recovery/global retention, reference caching and native lifecycle validation
remain open. These slices do not complete VS1.

## Temporal image sweep manifests

KMON assigns a distinct ID to each recorded sweep and advances its slice ordinal
before queue admission. It publishes `image-sweeps/sweep-<id>.knsweep` using
`kn.image_sweep.v1`. The manifest binds original raw payload and recipe hashes,
reference identity, executable range indices, declared target identity and
per-slice monotonic observation intervals. FILETIME anchors permit wall-clock
correlation; elapsed observation time uses the collector's steady clock.
Reference replacement and a restarted sweep receive a new ID.

The writer records actual raw/recipe/reference publication outcomes. Missing
ordinals remain missing. On orderly shutdown it publishes an incomplete manifest
for any retained group without a terminal observation; the unobserved tail and
final completion time remain unknown. Traversal completion does not imply that
every byte was compared. Publication alone sets `complete_replay_established=false`.
This is temporal membership, not an atomic mapping or code-version snapshot.

Metadata is bounded to 128 active groups, 8,192 retained entries overall and
2,048 entries per group. Admission and entry losses have separate counters.
Manifests have a 2 MiB/file and 128 MiB/session limit, independent of raw, recipe
and reference budgets. A sweep whose every slice misses the raw queue has no
manifest; session started/terminal-observed counts retain that denominator.
Inspect the final `.knreadledger` after drain, including metadata failures,
publication failures and pending groups. Live counters are not a closure proof.

`!kmon replay-image <sweep.knsweep> /json` verifies the manifest, declared artifacts,
exact shared reference and executable schedule. It binds each recipe to its
target, range and original observation interval, checks raw/recipe agreement,
rejects duplicate or overlapping ranges, and runs each retained original slice
policy. The shared reference lease remains held through the replay. Secondary
observations must fit inside their enclosing target transaction interval.

`kn.image_sweep_replay.v1` reports `kn.image_sweep_proof.v1` with separate missing
entries, unknown tail, unobserved ranges, excluded/unreadable bytes and raw
publication loss. A replayable subset can succeed while whole-sweep completion
remains false. A missing or contradictory artifact declared as published fails
without proof. The match claim covers the scheduled executable ranges only;
it does not cover every PE section or prove execution, approved provenance or
an atomic lifetime. `/current` is explicitly unavailable for manifests.

Replay admits up to 256 MiB of raw/recipe JSON inputs, matching their combined
session limits. Slice replay still performs full reference verification per
slice; shared physical storage does not provide an I/O cache or a latency bound.
The [image collection journal](#image-collection-publication-journal) records
collection membership separately from these files. Retention and cross-bundle
joins remain separate work. Individual atomic file publication is not a
multi-artifact transaction or a power-loss durability guarantee.

## Image collection publication journal

The KMON writer publishes original reference/read/recipe files, then a journal
record under `collections/<collection-id>/journal-segments/`. A sweep root is
committed only after every artifact it declares as published belongs to an earlier
record. Commit and recovery derive the required paths from each slice's
`raw_written`, `recipe_written` and `reference_written` flags. The dependency
list must match those paths exactly. For a read or slice the verifier checks
the original payload SHA-256 inside its envelope. For a PE reference it checks
the physical bytes. Each read batch or direct capture must include its own
declared PE. Reads that recorded a persistence failure contribute no PE path.
IRP captures and their retained references use `irp_capture` transactions;
the final IRP ledger uses `irp_ledger`. When IRP work was admitted, dropped or
unavailable before encoding, the
writer requires that ledger's commit before publishing the read-session closure
with an explicit ledger dependency. A failed IRP ledger leaves the collection
open. The existing `persistence` and file counters describe individual
files; `journal_read_batches_*`, `journal_sweeps_*` and final pipeline
`image_journal_closed`/`image_journal_close_failed` describe collection publication.
A read batch can retain a reference or recipe even when raw-file publication
failed; consult both sets of counters. Closure does not imply complete target
observation or successful comparison/replay.

`session.knsession` (`kn.evidence_session.v1`) fixes the collection ID and
policy. Current KMON writers use `kn.image_irp_claim_collection_journal.v4`, which
also admits `kn.irp_claim_publication.v1`. Image-only v1, image/IRP v2 and
image-claim/IRP v3 sessions remain readable. V3 admits original slice/sweep claim
publications but rejects the new IRP publication; v1/v2 reject both new forms,
and v1 also rejects IRP transaction kinds. A writer cannot reopen a session under
a different policy.
Each create-new `.knjseg` record
(`kn.evidence_journal_segment.v1`) binds its sequence, preceding **physical-file**
SHA-256, transaction ID, members and prior dependencies. Members bind their exact
physical bytes, lengths and original schemas. These hashes differ from canonical
payload/recipe hashes. The writer pins verified files against writes/deletion,
checks local directory components against reparse redirection, and owns an
exclusive collection lock. An exact retry of a committed transaction is
idempotent; conflicting IDs, paths and appends after closure are rejected.
Journal I/O converts validated local paths to normalized extended paths, including
backslash separators, so long temporary/index names do not depend on a system
setting. See the [Windows path contract](https://learn.microsoft.com/en-us/windows/win32/fileio/maximum-file-path-limitation).

`!kmon journal <collection-directory> /json` locks the stopped collection and
returns `kn.evidence_journal_recovery.v1`. It validates the session, consecutive
segments, schemas, chain and exact original member files. Missing/corrupt input
stops recovery before that transaction; later files are not included. Pending
segments and unreferenced raw files remain uncommitted and are never deleted or
automatically adopted. Recovery returns the verified prefix, explicit issue and
whether a writer can resume at the next sequence. An absent terminal record is
an unknown tail: the hash chain has no authenticated external anchor proving
that a tail was not removed. Closure is accepted only for an entirely verified
terminal sequence. A successful recovery establishes membership, not replay;
the returned sweep paths can be passed to the existing replay/graph commands.

Indexes are derived. The writer publishes a content-named `.knjindex` chunk after
each journal record, and an immutable head after closure. `/index` reuses exact
completed chunks and publishes missing chunks plus a head for the recovered
prefix. A corrupt existing index is reported without replacement; it does not
invalidate original journal membership. Restart revalidates the entire prefix
and original files, so resumed publication is not an incremental I/O cache.
Legacy `.kncase`, `.knverify` and `.knindex` readers remain unchanged.

This version bounds recovery to 8,192 segments, 16,384 unique member paths,
65,536 member/dependency references, 2 MiB per JSON record except for explicitly
typed IRP capture members (16 MiB), 64 MiB per reference
blob and 1 GiB of total file reads. Writer read accounting lasts for the open
journal; recovery/index accounting lasts for that invocation. The 120-second
deadline is checked between synchronous operations, not an I/O cancellation
guarantee. Index reads share this budget. Logical reference bytes and unique
content bytes cover only the verified collection prefix; they do not measure
physical disk allocation, orphan volume or global cross-collection retention.
The stopped-store inventory, closed-collection retirement and explicit GC below
cover image and IRP members. Remaining family priorities, large-store
continuation beyond these bounds and media/power-loss testing remain P06 work.
Files are flushed before create-new
rename; the observed-process-interruption tests do not establish power-loss
durability or collector authenticity. All journal/index/recovery artifacts are
private evidence.

## Image store membership inventory

`!kmon store <artifact-root> [/artifacts] /json` returns private
`kn.evidence_store_inventory.v1` for the root's `collections`, `image-reads`,
`image-references` and `image-sweeps` namespaces, plus reserved IRP files directly
under the root. Scope is `image_and_irp_collection_namespace`. Root names starting
with `irp-`, or using `.knirp`/`.knirpledger`, enter this inventory; malformed and
pending entries remain protected. Unrelated root files are outside its scope.
Legacy `.kncase`/`.knverify`
and immutable `.knindex` stores retain their existing adapters and are excluded
from these denominators. This command creates a zero-byte `store.knstorelock`
in an existing local root if needed; it requires write access to that lock.

Participating KMON writers take a shared store lease before publishing any
original/reference/recipe/sweep/ledger file and retain it through closure,
including when journal publication fails. Journal writers/recovery also take a
shared lease. Inventory takes an exclusive lease first, then pins the catalog,
collection journals and exact original files together. A live publisher makes
inventory unavailable (`store_busy`). Conversely, a newly publishing KMON writer
is denied during inventory, counts `store_admission_failed` (final pipeline:
`image_store_admission_failed`) and retains the ordinary file/ledger failure
counts. It does not retry by reacquiring target memory. Inventory is intended for
stopped stores. This coordination is not an ACL, authentication boundary or
protection against an older/nonparticipating publisher.

Each accepted journal prefix contributes original member references. The report
distinguishes reference multiplicity, unique paths per collection, unique paths
across the store and unique content hashes. Shared paths are hashed once while
their immutable leases remain held; equal content at distinct paths is still
read separately. These are named-file byte counts, not allocated disk blocks,
compression, filesystem hard-link accounting or target coverage. Root receipts
and sorted artifact rows have separate canonical JSON hashes; neither is an
authenticated external anchor. Membership/schema/hash verification is not image
policy replay. Index contents do not establish membership.

`membership_complete` requires a complete observed catalog and every root to
verify as closed. An open root, malformed catalog entry or corrupt journal
protects unattributed files; verified non-ledger files receive
`unresolved_membership_protected`. Files
outside accepted prefixes never become committed by discovery. Committed
reference blobs, original observations and failure ledgers have distinct
protected retention reasons. A verified unattributed file under entirely closed
roots remains protected if it is a session failure ledger, including when its
journal was never created. A published direct or scoped image approval can also
retain originals before its first journal commit. The inventory checks its
payload SHA-256, collection ID and input hashes repeated in the assessment,
then resolves the declared capture or scoped
inputs, reference, policy and change manifest against the pinned files.
Each present input lists its uncommitted approval referrers by path and physical
SHA-256. An uncommitted input receives `uncommitted_approval_input_protected`.
Journal and failure-ledger protections take precedence. The root reports
`inputs_incomplete` when an input is missing or differs in size or schema.
The summary counts these occurrences once per root and physical input.

A physically verified approval with an unreadable catalog protects possible
inputs in its own families as `unresolved_approval_input_protected`.

The inventory also follows loose direct captures, reads, slices and sweeps.
It checks each payload seal and the enclosing claim publication when present.
For each named input, the detailed row records the referring file's path and
physical SHA-256, the expected input digest, its basis and the match result.
A sweep can refer to a loose or committed child. Each surviving read or slice
independently retains its PE even after an operator withdraws the sweep.
Missing inputs and mismatches are counted once per referring root and named path.
Present loose inputs receive `uncommitted_image_input_protected` unless a journal,
ledger or approval already protects them. An unreadable image declaration
protects possible PE references. An unreadable sweep also protects loose reads
and slices as `unresolved_image_input_protected`. Unreferenced, verified loose
files remain `uncommitted_requires_policy`. An unreadable file or incomplete enumeration
makes the physical inventory partial and blocks GC.

For each loose or journaled IRP capture the inventory reads the original
`reference_captured_bytes` field. A positive length binds the external PE to
the image SHA-256 shared by the three sealed type-schema packages.
A claim publication also binds its original capture and the digest recorded
in the claim. An explicit zero reports `not_captured`. A missing PE or a
length mismatch reports `inputs_incomplete` on each affected capture.
The PE lists its referring capture paths, physical hashes, expected lengths,
match results and journal membership. Even a PE that arrives after collection
closure receives `irp_replay_reference_protected` if a surviving capture names
it. A legacy or unreadable declaration protects candidate IRP reference files as
`unresolved_irp_reference_protected`. The image namespace is independent.
`kn.retain_committed_and_unresolved.v1` is an inventory classification policy,
not a GC policy. Reports release all leases on return and always declare
`deletion_authorized:false`. The separate [explicit GC operation](#explicit-uncommitted-artifact-gc)
revalidates its own policy and leases. Closed collections can also be evaluated
under the [routine retention budget](#cross-collection-routine-budget).
Local ACL/EFS admission is described under [private evidence roots](#private-evidence-roots).

The optional `/scan-catalog` route enumerates up to 16,384 names, then opens
and verifies only the selected window of at most 1,024 journals. It checks the
same session, segment chain and original member bytes as journal recovery.
The namespace digest covers the store and catalog directory identities and
every ordered entry's exact name, file identity, creation time and entry
type. Each call checks this namespace again before returning a cursor. A
missing catalog and an empty existing directory have distinct identities.

A `kn.store_catalog_scan.v1` page contains historical per-collection receipts.
A cursor carries the next offset and a running SHA-256 over the canonical
recovery rows. The check value binds the cursor to its namespace and purpose.
A resumed process re-enumerates the names and reads the next window's
journals. It can change the page size. A namespace mismatch requires a new
scan. A failed or interrupted page can be retried from the preceding cursor.
Store these cursors and receipts as private evidence.

The terminal `scan_receipt` enables a full `store /scan-receipt` inspection.
Under one newly acquired exclusive lease it rereads the original membership,
requires the same recovery rows, inspects the physical artifacts and checks
the namespace again. This produces the existing `kn.evidence_store_inventory.v1`
contract, including cross-collection deduplication and optional retention.
A previous window can still be historical when an original changes. Final
revalidation then fails. These checks apply to participating publishers and
observed identities. A receipt grants no deletion authority.

The physical scanner uses the same managed image folders, reserved IRP names
and per-format size limits as the inventory. With `/scan-files` it orders the
paths, reads fixed 64 KiB blocks and reports the offset, actual length and
SHA-256 of each block. The last block can be shorter. An unsupported name,
nonregular entry or out-of-format size consumes one position and produces a
gap row. A read error withholds the checkpoint for the entire window.

Each window pins the store directories and checks the namespace before and
after reading. Its digest covers directory presence and identity, exact entry
names, volume and file identity, creation, change and write times, entry
type and length. The private cursor carries the index, byte offset and running
digests of the completed paths and current file's blocks. A new process seeks
directly to that offset. The cursor checksum detects mismatched positions and
namespaces. Anyone with the fields can recompute it.

The terminal file receipt can accompany a catalog receipt, retention query or
artifact detail page. Under one exclusive lease the inventory checks the range
hashes as it reads journal members and loose files for its ordinary whole-file
SHA-256 and schema checks. It compares the full ordered chain and checks the
namespace again before reporting completion. Forged history or changed bytes
cannot produce a verified inventory even when the recorded file metadata
matches. A late namespace change moves previously absent retired paths into
the unobserved count. Ownership, deduplication and retention come from the
original journals and the full inventory. The page reports historical ranges and gaps.

Inventory, retirement and GC allow 1,024 catalog entries by default and
up to 16,384 with a reverified terminal catalog receipt. Full
inventory modes bound work to 65,536 managed artifact paths/observed directory
entries, 262,144 accepted member/dependency references and 8 GiB aggregate reads.
The unattributed-file reader ordinarily stops at 1 GiB. When revalidating a
physical file receipt it draws on the same aggregate 8 GiB as the journals.
Each journal keeps its 1 GiB read limit. Root enumeration has a separate 65,536-entry cap, including
entries outside the reserved IRP namespace. The shared 120-second deadline is cooperative between
synchronous operations. Exhaustion yields partial/unavailable status; separate
flags distinguish verified journal membership from an incomplete artifact scan.
`/artifacts` emits complete rows in path order within a 16 Mi UTF-16 code-unit
array budget. `/limit` can reduce the page to 1–4,096 rows. A verified page
with remaining rows returns `next_artifact_cursor`. Its digest binds the
complete catalog, the complete ordered artifact array and the next offset.
Each call reacquires the stopped-store lease and recomputes both digests.
Changes to either digest invalidate the cursor. A reader can change its page
size between calls and verify the concatenated rows against `artifacts_sha256`.
The cursor identifies matching content across inspections. Physical file
identity and deletion eligibility are checked independently by GC.

The page reports its starting row, emitted count and remaining rows.
`artifact_rows_omitted` counts every row outside the current page, including
earlier rows. A partial initial inspection can report observed rows. It
withholds a cursor. An oversized single row returns `row_exceeds_budget`.
Resuming the physical scan beyond the collection, path, reference, byte or
time budgets remains open.

## Closed collection retirement

An operator can end the retention of a closed image or IRP journal through
`--offline !kmon retire-collection <root> <policy.json>`. The policy names the
collection ID, exact session and closing segment hashes, a reason, minimum age
of the closure file and a ceiling on exclusively owned nonledger bytes. During
preflight the collector holds the stopped-store lease, validates each journal
and scans the managed files. It counts each selected path once, partitioned by
sole active owner, additional active owners or failure-ledger membership.
These counts describe ownership at that observation. Surviving archive inputs
can still protect a file whose journal owner was exclusive.

Retirement and explicit file GC can take either or both terminal scan receipts.
Under the exclusive store lease each operation reopens the originals, verifies
the supplied catalog rows or physical byte ranges, and checks the namespaces
again before evaluating its policy. The physical namespace check precedes the
final catalog enumeration when both receipts are supplied. A nonparticipating
writer can still change a directory after its last check.
The same lease and pinned originals cover
the policy decision and publication. An incomplete store or a receipt mismatch
stops the operation before it creates a retirement record or GC intent.
On retry, the caller refreshes any receipt whose rows or file set changed.
Existing withdrawal records, GC intents and outcomes continue to identify
the original operation.

`/apply` publishes the create-new `collections/<id>/retirement.knretirement`
receipt. It includes the exact policy, observed closure and evaluation times,
both complete inventory digests and the path and byte totals. Closure age uses
the filesystem last-write time. Retrying the same policy returns the existing
receipt. A different policy for that collection is denied. The session,
segments, original files, derived indexes and failure ledgers remain in place
when the receipt is written. Apply recalculates ownership and age even after a
successful preflight. Later recovery validates the historical chain,
receipt and original failure ledgers. It reports `retired_manifest_membership`
and `original_set_verified:false` and declines index rebuilding.

The store counts active and retired membership separately. Present historical
paths identify their retired owners. An exact original can have active owners
or surviving dependencies. A different verified file at the same name is
protected. An unreadable file or an incomplete physical scan leaves affected
paths unobserved. A complete scan can establish a path's absence. Attribution
of a deletion requires its own operation history.

Releasing an eligible original requires a separate `kn.evidence_gc_policy.v2`
selection bound to the retired collection and the receipt's exact SHA-256.
Each apply and intent retry checks other owners, surviving archive declarations
and physical identity. A still-present retired capture, sweep or approval can
keep its inputs reachable. Withdrawing that referrer in an earlier operation
allows the next inventory to evaluate its inputs again. Failure ledgers stay
protected. The receipt records the reason supplied by the operator. Its
integrity depends on the local store's access controls and trusted writers.

## Cross-collection routine budget

`store <root> /retention` reconstructs the priorities of closed collections
under the stopped-store lease. Open collections, unresolved membership or an
incomplete artifact scan make this assessment unavailable. Each native KMON
image and IRP closure ledger supplies recording-session admission, completion
and loss counters. They are reconciled with committed transaction counts.
Image read tickets, slice membership, retained references and sweep ranges
also participate. A first-state or first-difference attempt protects the
collection, including an attempt that failed. Loss and interrupted traversal
protect gap collections. Missing, older or inconsistent priority records can
leave a collection unclassified. Direct captures and approval journals use
their own closure formats and stay outside routine selection.

For a native acquisition archived with `journal-image-source`, the store
groups active, closed copies by the exact SHA-256 values of the report,
claim file and reference PE. A failed acquisition has only the report.
The lowest numeric collection ID retains a copy of each set of originals.
A report recording a qualified comparison over the full requested range
receives first-observation protection.
A failed or interrupted acquisition, or a recorded comparison with gaps,
receives observation-gap protection. Unrecognized results stay unclassified.
An additional byte-identical copy with a recognized outcome is routine.
Two collections that share a PE or an inner recipe can still have different
original files. Each closure ledger preserves its own supplied-attempt count.

Source replay can also project a static `references` relation from an AMD64
export entry to a declared IAT slot. It binds the acquisition report, original
claim, reference digest and read sequences from one operation. The original
mapping queries must support a native image at the recorded base. The complete
RIP-relative jump instruction must have been compared, agree across original
reads and match the retained PE outside normalization ranges. The export table
supplies the instruction boundary. The import descriptor, terminated thunk
tables and IAT directory must identify one slot. The report names the imported
symbol as declared in that PE. Delay imports, forwarded exports, the loaded
slot value and execution require other evidence. [PE format](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format#import-address-table)

The offline user-minidump reader can recover the loaded slot when one AMD64
dump contains the importing image headers, RSDS identity, the export's jump
instruction, the import descriptor and all eight bytes of the slot. The reader
matches the reference PE to one module row by image size, COFF timestamp,
checksum and RSDS GUID/age. It checks the captured PE identity, export, import,
IAT and debug directories, and the original instruction against that reference.
Each retained byte of a separate lookup cell must match the PE. The reader
reports how many of its eight bytes the
dump retained. When the lookup is missing or shares the IAT cell, the pinned
PE supplies the declaration.

The original memory descriptors supply file offsets for every instruction
and slot byte. A complete slot yields a SHA-256 of its eight bytes. A pointer
inside a listed image extent yields the corresponding module row and basename.
A null or unlisted destination keeps the slot observation. This evidence
describes the contents of one file. The dump timestamp and optional process
creation time have one-second resolution. Authentication, read ordering,
actual execution and module lifetime require separate evidence.
[Memory64 lists](https://learn.microsoft.com/en-us/windows/win32/api/minidumpapiset/ns-minidumpapiset-minidump_memory64_list) and
[module records](https://learn.microsoft.com/en-us/windows/win32/api/minidumpapiset/ns-minidumpapiset-minidump_module)

The optional declaration check uses the source instruction and the selected
ordinary import to locate up to four fields in the pinned PE. Each field must
have one file-backed mapping. The reader compares the descriptor, terminated
DLL name and lookup cell. For a named import it also compares the hint and
function name including its terminator. A shared lookup/IAT cell contributes eight
excluded bytes because binding replaces the on-disk entry.
[PE import tables](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format#the-idata-section)

The check partitions each field by its original dump descriptors and byte
equality. A captured span identifies its descriptor index, file offset,
length and SHA-256. Gaps retain their lengths and field offsets. The byte
totals cover distinct image bytes in the selected declaration. Pooled names
can share an original span. The report gives both the sum of the field lengths
and the number of distinct reference file bytes. Header qualification, the
export instruction and the loaded slot have separate roles. Resolving the final
function, observing its execution and identifying a writer require further evidence.

For portable replay, a private archive retains the exact native stdout, PE
and user dump. Its fixed header records the three lengths, the EFS requirement
and the digest of the reader that verified the report at publication. The
report supplies the expected PE and dump digests. The bounds are 1 MiB for the
report, 64 MiB for the PE and 8 GiB for the dump. The publisher streams the
files to an exclusive handle, verifies the sealed digest and publishes by
rename to a new name.

Replay takes independent digests for the archive, report and installed reader.
It verifies the archive before writing private scratch files under fixed names.
The reader must reproduce the original stdout and native exit status from
those files. The replay result records both reader identities. This permits a
compatible reader to verify an older observation. The store's ACL and EFS
requirements apply to both the temporary files and the published archive.
[Windows file encryption](https://learn.microsoft.com/en-us/windows/win32/fileio/file-encryption)

During an interrupted minidump publication, the pending file can contain
anything from an empty prefix to all the verified bytes. Recovery requires
the operator to select and pin that file in its original private store. An
exclusive handle binds its owner, protected DACL, encryption, link count and
single unnamed data stream. Only the portions missing from the prefix require
standalone originals. Recovery hashes the canonical members, compares the
retained bytes and reproduces the exact native report before the first append.
It flushes and verifies the completed file and publishes the same file
identity under a new name. A competing destination keeps its own contents.
[Windows file streams](https://learn.microsoft.com/en-us/windows/win32/api/winbase/ns-winbase-file_stream_info)
[Windows handle-based rename](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-setfileinformationbyhandle)

When the native reader needs a retained member, recovery materializes it
under one of two private names derived from the selected pending filename.
A retry verifies any surviving copy against the same retained bytes before
using it. It checks the file identity and contents again before removing the
copy. An unexplained copy stays in place for inspection. Verification copies
close before writes to the main pending file resume. The returned byte counts
describe the retained prefix and the appended suffix of that file.
[Recovery command](COMMAND_REFERENCE.md#recover-an-interrupted-minidump-archive)

On an ACL-only NTFS store, a sparse source dump lets the publisher mark the
archive sparse. When an append consists entirely of zeros, the writer can
advance the logical end of a sparse file. Extraction can preserve these holes
in temporary copies. The archive digest includes every logical byte through
the end of the file. EFS stores keep their encrypted representation.
[Windows sparse file operations](https://learn.microsoft.com/en-us/windows/win32/fileio/sparse-file-operations)

For a held local sparse file, hashing, member transfers and prefix checks
query the allocated ranges on the same handle. Each query covers up to
64 MiB and accepts up to 128 ranges. The reader clips them to the requested bytes, reads
their contents, and supplies zeros for gaps reported by the file system.
A failed, incomplete or malformed range query falls back to ordinary reads
for that window. Each pass obtains a fresh map, including the hash after the
last flush and before rename. The native minidump reader also rechecks its
original SHA-256 using ordinary reads. [Windows allocated-range semantics](https://learn.microsoft.com/en-us/windows/win32/api/winioctl/ni-winioctl-fsctl_query_allocated_ranges)

Each active named path is charged once across the store. A path shared by
collections takes their strongest protection in the order first observation,
observation gap, unclassified, routine and empty. Failure ledgers have a
separate path and byte total. The routine total includes shared routine
paths. The exclusive bytes for one collection count only the routine paths
that lose their final active journal owner when it retires. File allocation,
loose archive inputs and historical copies have different denominators.

When the routine total exceeds an operator's target, the policy helper
selects one eligible collection with positive exclusive bytes under the
operator's per-collection ceiling. It takes the oldest eligible closure
last-write time, then the numerically smallest collection ID. The v2 policy
binds the target, age, ceiling, reason, collection head and session, and both
complete inventory digests. Native preflight and apply recalculate the choice.
A v2 retirement receipt records the routine total before and after withdrawal.
An identical retry returns the same receipt. Each additional withdrawal
requires an updated inventory and policy. Earlier readers that do not
recognize the v2 receipt report incomplete membership. Physical removal uses
the separate receipt-bound file GC operation and checks surviving referrers.
Cross-session observation identity, automatic background reclamation and
storage quotas for other evidence families remain open.

## Pooled routine retention

With [an explicit group of stopped stores](COMMAND_REFERENCE.md#share-a-routine-budget-across-stopped-stores),
the v3 policy sums the same routine charges over two to four local
directories. Two copies in separate stores contribute twice. A path with
an active, stronger owner within its store contributes nothing to this
budget. The total measures named bytes under active ownership. It says
nothing about allocation, independent backups or space that file GC can
reclaim.

The policy generator matches each inventory to the corresponding
comparison source and ranks eligible closures at the earliest reported
query time. It orders by last write time, numeric collection ID and
directory digest. The selected directory comes first in the policy.
Each entry binds the directory, catalog, artifact list, routine byte count
and SHA-256 of the compact UTF-8 retention object in native field order.
Only the query's `observed_filetime` is set to the string `0` for hashing.
Every closure time remains in the digest.

Native preflight and application take the other store leases in policy
order, then the target, sharing one inspection deadline. The caller supplies
all paths. The reader rechecks identities, recomputes each charge and ranks
the candidates at a single current time. The operation publishes at most
one receipt in the target. Its combined debit equals the selected root's
exclusive routine bytes. An exact retry checks the same ordered directories
and complete stores, then returns the historical receipt without another
budget decision. Peers may have changed since that receipt. Additional
selections need fresh reports. Scan receipts, if supplied, cover the
target only. Peers must fit the ordinary inspection bounds.

A v3 retirement is visible to the journal and inventory readers. An older
reader that cannot interpret the receipt cannot verify membership. The
[automatic routine file selection](#routine-file-selection) requires a
fresh comparison with the same directories in policy order. It produces
a guarded file policy. Explicit local policies remain separate.

## Explicit uncommitted-artifact GC

`--offline !kmon gc <root> <policy.json>` preflights a private
`kn.evidence_gc_policy.v1` selection. `/apply <operation-id>` applies or resumes
that exact policy. GC is available only through this offline CLI, not the live
controller/MCP command route. `tools/new-evidence-gc-policy.py` creates a policy
from explicitly selected `/artifacts` inventory rows; it performs no deletion,
refuses protected/missing rows and never overwrites an existing policy. The
collector independently revalidates the current store and original bytes.
Its scope is `explicit_uncommitted_image_and_irp_artifacts`. Both image and IRP
failure ledgers are rejected by policy validation even if uncommitted; all
committed captures/references remain protected. Legacy image-only inventory
reports are still accepted by the policy helper, which grants no deletion authority.

Policy `kn.gc_explicit_uncommitted.v1` binds a reason, minimum file age, total
named-byte ceiling and sorted exact path/hash/size/schema members. Policies use
canonical UTF-8 JSON and string-encoded unsigned integers; unknown fields or
schemas are rejected. The helper emits this form. A policy is an operator
selection, not a signature, priority inference or authentication credential.
Bounds are 128 members, 128 KiB policy input and 128 MiB selected bytes, within
the existing store budgets and cooperative deadline.

Every captured collection must verify closed and the complete artifact scan
must succeed. The v1 policy selects only `uncommitted_requires_policy` members;
committed originals/references, all failure ledgers, unknown artifacts and open
or unresolved membership remain protected. All selections are preflighted before
the first deletion. Exact files are held against writes/path replacement, and
apply requests DELETE access on the selected unmatched files during verification.
Read-only files, hard links, missing 128-bit file IDs/creation times, future mtimes and files
younger than policy age are denied. Age uses the filesystem last-write timestamp;
it does not establish acquisition time or trustworthy provenance.

Under the exclusive store lease, GC publishes and verifies
`retention/<operation-id>/operation.kngc`, then `<ordinal>.kngcintent` before each
deletion. The operation binds the exact policy and physical root identity; each
intent binds the selected member, volume/128-bit file ID/creation time, last-write time,
catalog hash and observation time. It marks the same verified handle for
deletion with `FileDispositionInfo`, closes it, observes the named path and
publishes `<ordinal>.kngcreceipt`. Windows requires DELETE access for this
[handle operation](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-setfileinformationbyhandle).
GC requires `FileIdInfo`; the legacy 64-bit ID is
[not guaranteed unique on ReFS](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/ns-fileapi-by_handle_file_information).
No recursive/path-based cleanup is used. A receipt-publication failure cannot
undo a deletion; the durable intent remains and the result is incomplete.

Resumption verifies immutable operation/intent/receipt bytes and the current
roots. A present original with the same file identity can resume; even an
identical-byte replacement after an intent is preserved. An absent file after an
intent but before a receipt becomes `absent_after_intent`, with deletion actor
unknown. It is not counted as a newly confirmed deletion. Valid terminal receipts
are reused without repeating the operation. `completed` describes the historical
operation, not current path absence: a later replacement is retained. Failed or
unknown outcomes remain explicit and are never silently retried by a completed
receipt. Corrupt or colliding audit files are preserved and block continuation.

Reports and receipts record selected named bytes and deletion reasons; they do
not establish reclaimed disk blocks, secure erasure or power-loss durability.
Each preflight, including retry after an intent, checks surviving image archives,
direct and scoped approvals, and IRP replay references. Selecting a root together with a
protected input denies the entire policy. A separate operation can withdraw an
eligible loose root. The next inventory checks every remaining referrer.
Legacy IRP declarations can leave the exact dependency unknown. The result
retains `uncommitted_dependents_resolved:false` across the full store.
GC selection for other priority classes, dependencies outside the observed formats,
transfer and redaction controls for other families and large-store continuation
remain open. All policies, audits and reports stay private.

## Routine file selection

The [private policy helper](COMMAND_REFERENCE.md#select-files-after-routine-retirement)
connects the routine budget to file GC. The catalog and artifact hashes
inside a routine retirement receipt describe the store **before** retirement.
The helper matches the original receipt bytes, collection ID, session and
journal head to a **new** inventory. It checks the recorded budget reduction,
recomputes the current catalog and artifact digests, and reconciles the
ordered pages with the current ownership and presence counts. It needs
every page even when enough files appear on the first one.

Only verified, matching `retired_requires_policy` originals qualify.
An active owner, surviving declaration, unresolved input, replacement or
failure ledger keeps the file out. Every former owner must have a reviewed
v2 routine receipt. Among receipts with a file that fits, the earliest
recorded retirement wins. Numeric collection ID breaks ties. Within that
collection the helper considers larger files first, breaking ties by path.
It skips files that exceed the remaining byte allowance and stops at 128
selections. This greedy rule makes the batch reproducible. It offers no
guarantee of maximum space recovery.

The output uses the existing `kn.evidence_gc_policy.v2` format. It binds
the winning receipt and exact members in path order. Other supplied
receipts inform selection only. The native consumer checks the named
receipt, identity, age, live owners and current dependencies again. It
cannot infer the operator's priority decisions from a saved file policy.
A new policy requires a fresh review. Resume an interrupted operation
with its original policy and operation ID. The [disposable store checks](VALIDATION.md#routine-file-selection)
cover shared ownership and successive groups of eligible files.

## Dependencies of one closed collection

On current main, `store /impact` projects what still names a file if one
active closed collection gives up its membership. It reads the same stopped
store under the inventory lease. The journal verifier also records declared
inputs of committed images and approvals. The inventory already supplies
loose declarations and IRP inputs. This matters when a committed sweep becomes
a loose file. Its declaration survives retirement.

Each selected path appears once, even if several transactions mention it.
Rows link to physical files in the full artifact inventory. A matching
reference uses the declaring format's digest basis. A mismatching reference
still counts as a reference. The graph follows declarations from a file to
its inputs, keeping ledgers, other owners, outside referrers and potential
inputs of unreadable catalogs in that order of precedence. It propagates
those holds to their inputs before computing the longest remaining chain
from any row with no incoming declaration. A cycle and everything still
waiting on it stay unranked. Only mismatches, uncertainty or unresolved
cycles affecting this selection make a returned graph partial.

The extra declarations share the 262,144 reference budget with the inventory.
The report is private. It covers the observed image and IRP formats within
one store and measures bytes by name. It cannot establish relationships in
other stores or grant authority to retire a collection or delete files.
See [the offline command](COMMAND_REFERENCE.md#collection-retirement-impact)
and [the comparison with retired copies](VALIDATION.md#collection-retirement-impact).

## Content shared across stores

On current main the [offline comparison](COMMAND_REFERENCE.md#compare-stopped-stores)
uses two to four stopped local roots. Each inspection takes an exclusive
publisher lease before reading and enters the next inspection while the
lease and verified files are still held. Lock acquisition fails immediately
on contention. This keeps earlier inventories pinned through verification
of the last root. Coordination applies to participating publishers. A
missing zero-byte coordination file may be created under an existing root.

Each store uses the ordinary full inventory limits. All inspections and row
generation share a cooperative 120-second deadline. The comparison accepts
no scan receipts. An open collection, an incomplete inventory, a busy
directory or an unavailable directory identity prevents the entire report.
Unreadable loose catalogs, missing inputs and mismatched inputs have separate
counts for each store. Verified file membership alone cannot establish replay.

The accounting key is SHA-256 of the original file bytes. A digest must have
one size. Each store contributes that size once per digest, plus the bytes
of any additional names within it. Matching digests across stores contribute
one global copy plus one repeat per additional store. Hard links still count
by name. These figures establish neither allocation nor independent backups.

A path with current owners counts as active. A matching retired original
without an active owner counts as retired only. Other present paths count
as unattributed. The strongest active class follows the local priority order
of first observation, gap, unclassified, routine and empty. With no active
owner the class is `none`. Failure ledgers and unresolved local holds count
separately. `catalog_referrers` counts the approval, image and IRP referrer
entries present in the ordinary artifact rows, including mismatches. It
does not reconstruct dependencies across directories or change local policy.

Rows sort by digest. A page holds at most 4,096 groups and 16 Mi UTF-16
code units of detail. The cursor binds the offset, the digest of the full
row array and the ordered source records. These include hashed directory
identities, collection catalog digests and artifact list digests. A copied
directory with identical file bytes still has a different identity. The
cursor checks consistency across reads and grants no authority.

## Declared input gaps

With [`/compare ... /gaps`](COMMAND_REFERENCE.md#find-missing-inputs-in-other-stores),
the inventory records the declarations behind its missing and mismatched
input counters. This covers loose image archives, direct and scoped approval
publications and IRP capture references. Committed originals must still pass
ordinary journal verification. If a committed file fails that check, the
entire comparison is unavailable. A matching file elsewhere cannot satisfy
the journal's local membership requirement.

Each declared input uses its exact relative path. All three families check
the expected hash and any specified byte count and schema. A sweep can
name a read or recipe by its unwrapped payload digest. In that case a
peer must supply the digest from the verified payload. A matching file
digest alone is insufficient. IRP and image references use different
paths even for identical bytes. An unreadable catalog yields a single
uncertainty row. An IRP capture that explicitly recorded zero reference
bytes yields a separate `not_captured` row. The report makes no inference
about undeclared inputs or coverage beyond these formats.

Resolution runs while all selected inventories are held. A matching peer
can itself have an unresolved declaration. `peer_has_input_gap` describes
its immediate catalog status. A match establishes neither a complete
dependency chain nor authority to replace an original.

`with_peer_match` and `without_peer_match` count known local declarations.
`only_policy_matches` counts those whose matches all have the local label
`uncommitted_requires_policy` or `retired_requires_policy`. These files
deserve review before local cleanup. The `matched_peer` and `policy_peer`
path and byte totals count each store and artifact position once across
all requesting records. A policy label grants no deletion permission.

Rows sort by store, publication position and declared path. All selected
stores share a ceiling of 262,144 gap rows including uncertainties. Exceeding
it withholds the report. The ordinary comparison deadline and page bounds
apply. The cursor uses a separate digest domain and binds the ordered source
identities, catalog and artifact hashes, full row digest and offset.

## Retention during store recovery

With [retention checking](COMMAND_REFERENCE.md#compare-retention-before-and-after-recovery),
the offline reader requests `/retention` on every artifact page. The
inventory's observation time may advance between calls. The class
totals, collection assignments and closure times must stay unchanged.
The [retention reader](../tools/store_retention.py) checks the terminal
segment hash and Windows last-write time through the same open handle.
Each origin keeps its own observation even when several stores contain
the same journal history.

The reader counts the full set of verified named paths using the
[store priority order](#cross-collection-routine-budget). Failure
ledgers have a separate total. A path shared by several owners uses
their strongest class. Unowned files remain in the artifact inventory.
The reader checks the native totals, including each owner's routine
paths and exclusive routine bytes. It repeats the calculation on the
merged inventory, where ownership and duplicate source archives can
affect classification. Adding the individual store totals would count
shared data more than once.

The version 2 copy plan binds a digest of the ordered source observations.
Preparation checks them again before returning progress or a result.
The version 2 checkpoint includes the observations for each source
directory digest and the prepared snapshot digest. Its 2 MiB limit
allows up to four source observations of each of 1,024 journals.
Publication checks every original collection ID and head digest against
the copy. It takes the original times and totals from the pinned record.
A stand-alone snapshot check can attest only to the recovered store.

The version 2 snapshot binds the copy's own closure times and retention
counts. Recovery never backdates the closing segments. Minimum-age
decisions continue to use each store's local file times. A change to
one of these times after preparation stops publication or verification.
The checks assume stopped stores and the usual filesystem clock semantics.
There is no independent proof of when a collector observed an event.

## IRP observations after recovery

[Optional IRP coverage](COMMAND_REFERENCE.md#count-irp-observations-after-recovery)
starts with the checked union of physical paths. Explicit selections
retain their order. The full selection appends remaining IRP paths in
ordinal order before the plan or first copy. The v4 plan and checkpoint
bind both the choice and resolved list. Earlier formats still apply
when coverage is omitted. The installed digest also covers the results
and the scope of the denominator.

The [replay helper](../tools/store_irp_replay.py) holds each selected
capture and its exact reference while the pinned reader replays it.
The file digest identifies the outer object, which may be a publication.
The inner digest identifies the original capture and can match a bare
file at another path. The recorded claim and current evaluation retain
separate digests. Journal membership is checked separately for each file.

Per-path counts include repeated copies. Capture totals count the same
original once and retain cancelled scans, incomplete enumeration and
observations that failed qualification. Each retained request has an
unknown outcome. Reuse of an address or a matching content hash supplies
no request lifetime or completion event. These
[offline checks](VALIDATION.md#irp-observations-after-recovery) apply
only to selected originals in this restored store.

## Journal recovery allowances

The [recovery budget](../tools/store_budget.py) checks the
[verified union](COMMAND_REFERENCE.md#limit-routine-bytes-in-a-recovered-store).
Each committed history enters the union once. Shared artifacts use the
strongest active owner. A source report that occurred once in each
input may become a repeated observation only after merging. The
installer reads back the merged journal, checks the native classes
against named originals and uses the resulting `routine_only` total.
Rehearsal applies the same test to a disposable copy.

For each explicitly retained store, `recovery_store_retention_sha256`
binds its directory identity, optional local policy, catalog and artifact
digests and checked retention observations. A retained input counts in
its own right as well as contributing to the union. Other inputs have
no separate charge. There is no content credit across destinations.

The helper pins existing coordinators and compares the file trees on
both sides of the native read. A retained input also needs to participate
in native source comparison. The helper releases its exclusive lease
for that part of the operation, keeps the coordinator identity pinned,
then reacquires the lease and compares the complete tree again. It holds
all peers through publication and final verification. Writers must stay
stopped. An interrupted call can leave a private stage. No lock or space
reservation persists between calls.

With an allowance or retained peers, version 3 copy plans and checkpoints
bind the ceiling and ordered observations. The version 3 installation
digest also binds the verified merged and pooled amounts. A new checkpoint
or a final name requires a successful budget check. A later publication
checks the checkpoint and the current store contents again. Without
either option the earlier plan, checkpoint and snapshot formats apply.

## Case inventory archives

On current main the [offline archive helper](COMMAND_REFERENCE.md#archive-and-restore-case-inventories)
binds selected v1 snapshot digests and direct images to an installed reader.
The operator supplies a trusted reader digest and retains the package
digest separately. The helper checks native global closure before capture and before
publication. Each archived source keeps its manifest, chunks, member names
and a separate publication assessment derived from the originals.
Later directory entries do not join the group. A valid incomplete
publication history can be transported. A missing, changed or invalid
listed original prevents a verified transfer.

A snapshot-only `.kncasepack` begins with `KNCASEP1` and a compact JSON
header binding reader, encryption requirement, snapshot order and any
immediate source and index policy digests. Header, manifest and chunk frames
each use a little-endian 32-bit byte count. The manifest precedes its chunks.
Each chunk is followed by its rows in order. Every row carries a 32-byte
SHA-256 of the complete original with its optional UTF-8 BOM. The first
occurrence also carries the original bytes at the length given in the row.
Later references share that object across all snapshots. The raw file hash
therefore serves a different purpose from the case payload digest used
to reconcile publications. Even equal filenames across stores retain
separate occurrences and can represent distinct content.

A new private root has a different filesystem identity. The original
v1 index remains in the package for provenance. Restored names encode the
one-based source number and zero-based row ordinal, for example
`s2-000007.kncase`. The helper never extracts paths from archived names.
It builds a new native v1 index and compares each name, byte count,
whole-file hash and logical digest. It also checks global closure against
the union of all logical publications and checks the private tree before
and after publication. A later verification compares the same material
without the sources. Creation times, file identities and original recording
conditions cannot be reconstructed from the package.

Limits are 8 GiB of named original bytes, 9 GiB including archive metadata
and 65,536 private audit entries. For N restored snapshot files reserve four entries
for the policy, two directories and manifest, plus one chunk per started
group of 128. Each native build and closure retains its own 120-second
cooperative deadline. The helper has a 30-minute cooperative limit and
a 180-second cap per reader process. It requires stopped inputs and a
private workspace with no competing writers. Checks at separate read
times cannot provide an atomic snapshot, collector authentication,
permission to transfer or delete data, or a power-loss guarantee.

### Direct images in case packages

Selecting [direct images](COMMAND_REFERENCE.md#include-direct-images-in-a-case-archive)
uses the `KNCASEP2` prefix. The same length-prefixed header now records
zero to four snapshot descriptors and one to 64 ordered image descriptors.
Each records the complete root and reference digests and byte lengths,
the inner recipe digest, source policy digest when present, original
claim status, replay report digest and new collection ID. The packer
holds the selected files through publication. It runs the pinned reader
against the originals and checks the recorded policy before writing.
The header is limited to 64 KiB. Each recipe file is limited to 4 MiB
and its reference to 64 MiB, subject also to native format limits.

After the snapshot frames, each selection contributes its exact recipe
file followed by its reference. Lengths come from the header. Only the
first occurrence of each image object consumes space. Later occurrences
resolve by SHA-256 and length. All occurrences count toward the shared
8 GiB input budget. Selections remain independent of case membership.
Packaging them together establishes no process identity, causal link or
common capture time.

Restore materializes one pair at a time in a private temporary directory
and invokes the native [journal writer](#direct-image-capture-collections).
The store shares hash-named references across collections. Each selection
gets a separate capture and ledger. Image storage adds four common audit
entries, 14 per collection and one per distinct reference. A package
containing only images needs the private policy and these entries.
There are no synthetic case files or empty snapshots.

Before and after publication the helper independently derives the
expected session, capture and closure transactions, ledger, index chunks
and head. It checks all names, counts, bytes and coordinator files before
asking the native store reader to verify membership and ownership. It
then replays each managed capture under the original policy and compares
the full report digest with the one recorded at pack time. Missing
coordinators or derived files stop verification before a reader can
recreate them. A committed journal alone cannot establish that the
original assessment was reproducible.

### Acquisition reports in case packages

The [packer](COMMAND_REFERENCE.md#keep-acquisition-reports-in-a-case-archive)
writes `KNCASEP4` only when a report is selected. The standalone layout
keeps the inventory frames and raises the header limit to 128 KiB for
the additional receipts. The package still allows four snapshots, 64
image selections in total, 8 GiB of logical payloads and 9 GiB on disk.
Packages without acquisitions retain their v1 or v2 encoding.

For each report, the [input reader](../tools/case_image_inputs.py)
checks the original file hash and length, capture status, initialization
outcome, open status and original replay digest. A recorded or interrupted
attempt has a nested direct claim descriptor. The native reader matches
the operation and result against the original publication. A failed
attempt carries just the report. The file order is report, optional
publication and reference. Payloads with identical hashes and sizes
share storage across selections, including direct recipes.

Each selection becomes a separate collection in the recovered copy.
The [journal checks](../tools/case_image_journal.py) derive the expected
members, closure ledger, two segments and indexes independently of the
native writer. Verification checks those files and the shared reference
owners before repeating the native replays. Original paths, collection
IDs, ledger timestamps and live attempt totals cannot be inferred from
the new journals. The original report and claim bytes survive recovery.
A planned restore passes the sealed report to the native writer in place.
The writer resolves the managed claim and reference from that report.
Interrupting a source commit requires no additional scratch copies.

In a combined package the outer framing stays v3. A completed report
with acquisitions uses v4, including when the selected input has them.
Per-input counts are local. The combined distinct count uses the union
of report hashes. Selecting one input restores its own collection numbers.
Older helpers that lack v4 support cannot process a group containing it.

### Case restore retention budget

The [case budget](../tools/case_retention.py) projects the destination
after input selection, collection renumbering and path sharing. It uses
the [closed collection priority rules](#cross-collection-routine-budget)
on the selected acquisitions. Direct recipes stay unclassified. For
each distinct combination of report, claim file and reference hashes,
the lowest numeric ID protects one set of originals. Recognized
duplicates are routine. Unknown classifications remain protected.
An interrupted or failed acquisition protects an observation gap even
when no publication was possible.

Charge each restored image path once at its strongest owner's priority.
One shared reference can serve several new journals. Charge each
collection's generated closure ledger separately, including those for
routine copies. Legacy case and ledger names remain outside these image
classes. Each restored name counts even if its content occurred just
once in the package. `case_retention_named_bytes` adds these legacy
names, the image paths and generated ledgers. `case_restore_total_bytes`
excludes the generated ledgers. Neither value measures space allocated
on disk.

The [assessment](COMMAND_REFERENCE.md#limit-routine-bytes-during-case-recovery)
checks the archive digest, framing and member bytes. It forecasts
charges without running a restore or asserting successful native replay.
By default the ceiling applies to the `routine_only` class in one
destination. It cannot authorize deletion or change retention policy
for the source, archive or other stores.

With retention enabled and no peers, a plan uses `kn.case_inventory_restore_plan.v2`.
It binds the ceiling, if any, and the SHA-256 of the compact UTF-8
`case_retention` object. The totals, per-collection heads, priorities,
keeper IDs and routine charges must survive every retry. File times
belong to the installed copy and stay outside the projection. Before
the final rename and during each verification, the helper compares
the restored image paths, owners, native retention roots, source copy
groups and failure ledger totals with this projection. It checks the
native closure file times against the corresponding terminal segments.
The separate inventory check covers legacy names, hashes and closure.
A disagreement stops publication. An existing stage remains available
for inspection. Omitting all retention options retains the original
v1 plan and report behavior.

### Case recovery across stopped stores

The [case budget reader](../tools/case_budget_pool.py) accepts an ordered
list of existing stores from [the caller](COMMAND_REFERENCE.md#share-a-case-restore-allowance-with-existing-stores).
The destination remains a separate store. Each participant keeps its own
first observations and shared path accounting. A collection that has
finished retirement stays in the catalog. Its former originals contribute
only through surviving active owners. Recovery of a store from source
journals still refuses retired sources.

The helper pins the existing coordinator name before the native reader
takes its exclusive lock. It reads all artifact pages, checks the serialized
catalog and artifact digests, and recomputes the priority totals from
owners and paths. It checks the terminal segment bytes and last-write
time of each active closure. After the native read it takes an exclusive
handle to the same coordinator. All peers remain locked through destination
publication and verification. A busy store stops the request.

A temporary comparison covers the local trees on both sides of the
handoff, before publication and before returning success. It covers
directory identities, file identities, lengths, last-write times and
content hashes. The coordinator itself must remain an empty single-link
file. Each walk permits up to 65,536 entries, eight levels below the
root and 16 GiB of file data. This comparison includes files outside
the routine allowance. Writers outside the native coordination protocol
must also be stopped.

For each peer, `case_store_retention_sha256` binds directory identity,
the local privacy policy digest when present, the catalog and artifact
digests and the checked active retention summary. The ordered digests
and charges enter `kn.case_restore_retention.v2`. A
`kn.case_inventory_restore_plan.v3` binds that summary digest and the
optional shared limit. A retry rechecks all participants. Without peers
the previous summary and plan formats still apply.

### Planned case archive restore

The [restore plan](COMMAND_REFERENCE.md#restart-a-case-archive-restore)
accepts the same v1, v2, v4 and combined packages as one-step restore. Before copying any
payload, the [planner](../tools/case_inventory_restore.py) initializes a
private sibling and publishes a small `.kncaseplan` with a fresh stage ID.
The record binds the archive digest, reader digest, protection policies,
record and destination names and parent identities. The initialized
policy binds the volume, file ID and creation time of the stage.
A retry opens the plan exclusively, checks its independently retained
SHA-256, rebuilds the expected record and requires the exact bytes.

Each attempt checks the entire archive. The restore order comes from
the snapshot rows followed by the physical image paths in selection
order. Each completed file must match its length and digest. Only the
next path may have a partial file. Its `.kncasepart` name includes a
digest of the relative path. The helper compares every existing byte
with the held archive before appending. It reads back a paused prefix
and seals a complete file under its final name without replacement.

After all originals match, the native builder derives fresh chunks for
the staged cases directory in private scratch space beside the plan.
The helper checks every retained chunk, manifest and partial index
file against this build before filling any gaps. It seals missing
chunks before a missing manifest. The native image writer can reuse
the restored captures and references. A complete journal bypasses the
writer only after every expected file matches. The final checks still
include closure, journal membership, original-policy replay and private
tree verification. A second check follows the directory rename.
No original collection directories are required.

[Inspection](COMMAND_REFERENCE.md#inspect-an-interrupted-case-restore)
takes the same exclusive plan lock as a retry. It checks the stage
identity, exact names and retained bytes without creating payload
directories, extending a prefix, installing journals or renaming the
stage. It accounts for an unsealed prefix separately from completed
names. Both the inspector and the writer require the store coordinator,
the matching ledger and every expected collection file to count a
journal as complete. The inspector runs the full verification on a
complete stage and repeats it on an already published destination.
A staged result never confirms publication. The pinned plan format and
the retry command remain unchanged.

A retry refuses a missing or conflicting stage and destination, a
different plan binding, foreign entries and changed retained bytes.
Each attempt remains subject to the archive limits and deadlines.
Only planned work can continue. The plan carries no authorization to
delete, replace or publish an unchecked directory.

### Combined case archives

The [combiner](../tools/case_archive_group.py) reads two to four sealed
v1, v2 or v4 inputs under private file handles. It checks their hashes, reader
binding and protection before use and again before publishing. It compares
an existing prefix on retry and replays the distinct direct images and
acquisition reports with the pinned native reader before sealing. No original source directories
are needed. Inputs and output must remain under exclusive operator control.

`KNCASEP3` adds a length-prefixed compact header with ordered input hashes,
lengths and store policy observations. Each embedded package retains its
header, manifest and chunk frames and all raw digest fields. Only the first
occurrence of a distinct payload is stored across the group. On read, a
later reference uses that payload's earlier offset. The reader hashes the
reconstructed bytes of every original package and checks each length before
accepting even a single selected input. It never follows a nested v3 group.

The [combined report](COMMAND_REFERENCE.md#combine-sealed-case-archives) uses
zero-based source and image offsets in `case_pack_inputs`. Each offset
counts preceding entries of that kind. Full recovery numbers the sources
and image collections consecutively from one. Repeated snapshots and image
selections keep their own positions. The restore plan binds any selected
input number as well as the digest of the entire combination.

* `case_pack_named_bytes` counts each occurrence. Subtract
  `case_pack_within_input_duplicate_bytes` to count each payload once per
  input. Subtract `case_pack_cross_input_duplicate_bytes` as well to get
  `case_pack_object_bytes`, the global distinct payload total.
* `case_pack_shared_bytes` counts each payload present in multiple inputs
  once. Each input's `case_input_exclusive_bytes` counts distinct bytes
  present only there. Their sum across inputs plus the shared bytes equals
  the global total.
* `case_pack_input_file_bytes` includes original framing and metadata.
  The output also carries metadata, so the payload savings alone cannot
  predict the change in file size or disk allocation.

The 8 GiB named, 9 GiB packaged and 65,536 audit entry limits apply to the
entire group. Four inputs can describe up to 16 snapshots and 256
image selections within those limits and the native deadlines. Combining
does not establish physical independence, completeness of live collection
or permission to discard an input. Restoring recomputes native closure
and checks the generated journals against the selected records.

## Restartable store copy

The [planned copy](COMMAND_REFERENCE.md#restart-an-evidence-store-copy)
places a new private staging directory beside the intended destination.
It records a separate protected `.knstoreplan` file before copying the
first original. The plan binds the ordered source identities and private
policies, the path survey digest, the executable and target, both private
roots, encryption mode, staging identifier, publication record name and
selected replay paths. The operator retains the plan digest independently.

Each preparation call holds the plan exclusively, checks its canonical
bytes against that digest, and repeats source inventory and journal
planning. The [copy worker](../tools/store_copy.py) reads the named
originals in the same order. It compares a previously sealed file to the
held original and checks its private descriptor, link and stream count.
For a partial copy, it checks every byte up to the stored length. Only a
matching prefix can be extended. A prefix longer than the original or
the simultaneous presence of both file names stops the copy.

A provisional filename uses the digest of the entire relative name and
the suffix `.knstorepart`. The writer never truncates an earlier file.
At a requested pause it flushes the active file and verifies its prefix
hash. At the end of a file it flushes and rehashes the full contents,
renames the file by handle without replacement and reads it back.
A process stop can leave fewer bytes than the last attempted write.
The next pass verifies the bytes actually present.

The [journal reader](../tools/store_recovery.py) rechecks sessions,
segment order, predecessor digests, transaction membership and the
terminal hash even for reused files. A planned retry may reuse part of
a derived index. Native recovery checks every existing index entry
against the originals and creates missing entries. A second pass must
reuse them all. The empty comparison peer lives outside the planned
stage. Final inventory, accounting, local input chains, selected replays,
source recheck and private audits precede the
[publication checkpoint](#store-publication-checkpoint).

The original 8 GiB copy limit includes reused bytes. The optional write
budget applies separately to each invocation. It does not limit the
bytes read, CPU time or writes of derived indexes. A plan alone cannot
authorize publication. Loss of a trusted plan digest, inconsistent
files or damage to the source stores may require a fresh recovery.
These checks assume stopped inputs, a trusted local owner and normal
filesystem behavior. They do not establish power-loss durability.

## Checking an interrupted store copy

The [inspector](../tools/store_copy.py) runs before a planned preparation
continues. The [inspection command](COMMAND_REFERENCE.md#inspect-an-interrupted-evidence-store-copy)
stops after this check. Both calls pin the existing coordinator in each
source before native comparison, then hold the plan exclusively during
the stage check. Missing source coordinators stop the call. The native
comparison would otherwise create them.

The reader walks the private stage, checks the individual streams and
hashes the original files, temporary prefixes and indexes. A separate
pass over the ordered input union follows the journal links and derives
the expected chunks and heads from the original transactions. It checks
every present entry, including those that follow missing files. It
rejects extra names, conflicting final and provisional files and any
mismatch before creating a directory, extending a prefix or invoking
native index recovery on the stage.

The final comparison covers the source survey, stage tree and protection
policy. The inspection uses the original 8 GiB bound independently of
the preparation pass. Counts cover all verified positions, including
prefixes past a hole. An inspection does not establish replay results,
authorize publication or reserve the stage after the plan handle closes.

## Recovering a preparation reply

A process may stop after the checkpoint rename but before its digest
reaches the caller. [Recovery of the reply](COMMAND_REFERENCE.md#recover-a-lost-preparation-reply)
starts with the independently pinned plan, the original input stores
and the original CLI digest. The [installer](../tools/restore-evidence-store.py)
holds the checkpoint against writes and deletion and the plan exclusively.
It takes the staging identifier and replay order from the verified plan.
It checks that the destination is absent and the staged root matches
the recorded policy.

Before a native inventory can open a coordinator, the installer checks
the expected directories, lock files, sessions, segments, indexes and
members against the source plan. It verifies one data stream per file
and the private file descriptor on each copied original. The
[reader](../tools/store_copy.py) hashes the source bytes again and
reconstructs the expected JSON for each index chunk and head from
the original transactions, segment order and collection totals.
It compares lengths and hashes without invoking the index builder.
A missing lock or damaged index prevents recovery.

The reader repeats the ownership counts, local dependency checks and
selected replays. It verifies the staged tree again and rechecks the
sources. From the resulting snapshot and the original bindings it
computes the exact checkpoint bytes. Only a byte match with the held
record returns the preparation report and digest. The record format
and the separate [publication check](#store-publication-checkpoint)
are unchanged. Recovery does not authenticate the original writer or
establish when the file was created.

## Store publication checkpoint

The [two-step installer](COMMAND_REFERENCE.md#resume-a-prepared-store-installation)
uses the same verified reconstruction and native index reuse checks as
[one-step installation](#installed-store-verification). Preparation stops
before the directory rename. The caller retains the preparation report
and separately pins the checkpoint digest. Source selection and accounting
are checked during preparation or recovery of the reply. Publication can run with all input
stores offline.

By default, the [checkpoint writer](../tools/store_checkpoint.py) serializes
one canonical UTF-8 `kn.evidence_store_checkpoint.v1` document of at most
128 KiB. [Retention checking](#retention-during-store-recovery) selects
version 2. Both versions bind the planned absolute destination and the volume, file
ID and creation time of its parent, the staging identifier, both private
root policies, the CLI digest, the prepared snapshot digest and the
ordered replay paths. It stores the hash of the target binding. It
contains no absolute source or destination path. The writer creates a
private file exclusively, flushes and rehashes it, publishes by handle
without replacement and rereads the result. An EFS stage requires an
EFS checkpoint root.

Resumption holds the checkpoint file and checks its owner, protection,
encryption, single link and stream, byte digest and canonical encoding.
The stage name is derived only from a bounded lowercase hexadecimal
identifier. The reader requires a matching target and exactly one
candidate under the held parent. The candidate policy must match before
inventory and replay. The reader recomputes the snapshot without
constructing indexes or supplying any peer data.

If the staging name remains, the installer renames the verified directory
by identity. An open file inside the store can briefly prevent the
rename. For access or sharing errors, the installer keeps the same
directory handle and retries for up to two seconds while the destination
is absent. It then reopens the final path and checks the snapshot and
absence of the staging name again. If the final name already exists, resumption
can only verify it. This handles an acknowledgement lost after a successful
rename. A checkpoint authorizes no replacement, repair, cleanup or source
deletion. The check depends on a trusted retained digest and stopped
stores. The checkpoint file flush and directory rename give no guarantee
of persistence through a power failure.

## Installed store verification

The [installer](COMMAND_REFERENCE.md#install-and-verify-a-recovered-store)
shares the [reconstruction logic](../tools/store_recovery.py) and limits
of the [rehearsal](#cross-store-recovery). It initializes a fresh private
sibling with the pinned native CLI. The new root has its own identity,
policy and coordinator files. An empty peer is temporarily created there
for the local chain check. Source policies and stale indexes stay with
the sources. A private audit covers the reconstructed tree.

Before publication the installer walks the tree twice around inventory,
native index reuse and selected replays. It requires exactly the original
names in the combined inventory, sessions, ordered segments, corresponding
chunk and head indexes, coordinators and local policy. It also checks
the directory names. Each walk allows at most 65,536 entries and 16 GiB
including indexes. The 8 GiB original copy budget still applies.
File digests cover unnamed streams. They exclude alternate streams,
timestamps and allocation details. The policy audit checks permissions
and required encryption separately.

After rechecking the inputs the installer opens the staging directory
for rename. Its volume, file ID and creation time must match the original
private root. The same handle publishes the directory without replacement.
The installer then reopens the final name and compares the result with
the staged snapshot before returning success.

The snapshot digest binds the private root identity, sorted relative
file names with lengths and SHA-256 values, executable digest, protection
mode, file and index counts, catalog and artifact digests and ordered
replay records. A later check reads the tree twice, repeats inventory,
audit and selected replay, and compares against the retained digest.
It requires existing coordinators and skips index construction.
The initial source mapping, accounting and chain survey belong to the
installation report. Independent verification cannot reconstruct those
source decisions.

All participants must stay stopped. Native calls can create empty lock
markers on input stores. The checks assume a trusted owner and local
filesystem. Writes between checks, lost responses, external custody and
power failure remain outside the guarantee. A failed attempt may leave
a private directory under the staging or final name. The installer
neither deletes nor reuses that directory.

## Cross-store recovery

The [offline rehearsal](COMMAND_REFERENCE.md#rehearse-recovery-across-stores)
uses a pinned executable and the ordered [path survey](#shared-path-requirements)
to identify sources. The summary covers all paths even with a one-row
detail page. A partial result is eligible only when the combined files
cover all inputs and local gaps remain. Every name must have exactly one
file version. Each paged artifact table must reproduce its native digest
and match the catalog and artifact digests in the survey.

An active closed journal is identified by its collection ID, session
hash and terminal segment hash. Identical journals are restored once
and keep all source positions. Different histories under one ID cannot
occupy the same collection directory. The recovery reader copies only
the original sessions, ordered committed segments and observed files
in the native image and IRP namespace. It checks each hash chain and
file digest. Loose files stay outside journal membership unless a
participating journal already names that exact original.

The temporary root inherits protection from the private workspace.
Fresh coordinator files allow the native reader to open the copies.
A first native index pass must create every chunk and the head. A
second process must reuse them all. The restored inventory must agree
with the union of segments on owners and multiplicities. Logical bytes
count every reference, collection bytes count each name per collection,
path bytes count each committed name once and content bytes count each
committed digest once. `recovered_named_bytes` also includes loose
files once per name. An empty peer lets the chain reader check that
everything now resolves locally. The workspace audit and any selected
native replays run before cleanup.

For a selected direct image, the reader holds both the managed
`.kncapture` and the `.knblob` addressed by its recipe through native
replay. It verifies both files against the recovered inventory and
checks the [original-policy result](../tools/direct_image_replay.py)
against the recipe and reference digests. A publication must reproduce
its recorded assessment. A bare recipe has no recorded assessment.
The capture file digest covers its physical bytes, including any wrapper.

Collection IDs come from the verified transactions for each path.
A reference shared by two collections gives neither collection ownership
of a loose capture. The installer repeats these checks from the verified
inventory. Its snapshot binds the ordered results, including both lists
of collection IDs. A plan or checkpoint carries the selected paths in
order. It cannot substitute a replay result for the next verification.

When [source replay](COMMAND_REFERENCE.md#verify-recovered-image-source-reports)
is selected, the [source reader](../tools/store_source_replay.py) checks
the report digest in the filename against the inventory and the held
file. A published claim has a separate physical digest even though its
filename contains the **report** digest. The reader holds that file and
its recipe's reference while checking both original-policy image replay
and native source replay. The latter verifies the operation, target,
original result and interruption state. The result includes the two
native output digests separately. A failed acquisition needs only its
source report for replay.

For a journal member the reader also checks the owning collection,
the complete original input set and the exact closure ledger. Only that
ledger contributes an archived attempt. The snapshot binds the ordered
results and counts for selected report paths and distinct report bytes.
A loose report can resolve its claim and reference across the recovered
store without gaining an owner. These counts cannot establish how many
live attempts went unreported.

The reader allows 8 GiB of copied original data, 1,024 collections,
65,536 observed paths, 262,144 journal references and 8,192 segments
per collection. The native readers retain their own limits. A shared
30-minute deadline covers the operation with checks between blocks and
queries and a 180-second maximum per native process. Cleanup can outlast
the deadline.

Each native comparison holds its participating publishers together.
The Python process keeps directory handles and the executable open,
checks copies against the first survey and repeats that survey after
cleanup. Separate native calls leave intervals between those barriers.
The result describes the verified inputs at those checks. It cannot
certify continuous quiescence, publication authority or crash durability.
Source readers may create the usual empty coordination marker. No source
index, retirement policy or deletion receipt is installed in the copy.

## Shared path requirements

The [path query](COMMAND_REFERENCE.md#check-shared-paths-across-stores)
joins the full inventory of each participant to every named input,
including inputs absent everywhere. It includes committed and loose
image and approval declarations and IRP references. A declaring file
contributes once per input path in its store. One or more active
journal references to a verified file in that store add one requirement
for the original file digest, schema and size. Retirement removes that
requirement when the last active reference goes away. A remaining file
can still declare inputs or supply a match.

File and inner payload hashes are separate constraints. Missing type
and length constraints accept any value. For each conflicting field
the report gives the first specified value and the first different
one, ordered by store and declaring path, with the journal after the
declaration at an identical position. Each copy is checked against
every requirement at that path. Distinct file hashes count as variants,
even when both files wrap the same payload. A copy with no requirements
counts as a file only.

`unsupported_path_inputs` counts named declarations with no matching
file anywhere. A zero count can coexist with conflicting requirements,
or with individual matches that no single file can provide together.
Unreadable catalogs and uncaptured references prevent a positive
`input_paths_covered` result without inventing a required path.
The query reconciles missing and mismatched local counts with each
inventory while all participating publisher barriers overlap.

The union of observed and required paths and the number of declarations
including unknowns each have a separate limit of 262,144. Journal
requirements are bounded by the participating inventories. Rows sort
by relative path. Every page binds the complete row digest and ordered
sources to its cursor. The ordinary comparison deadline and page limits
apply. This checks recognized requirements under the image and IRP
namespace. It cannot establish that the journals can be merged, that
a dependency cycle can be resolved, or that a replay will succeed.

## Input chains across stores

The [chain query](COMMAND_REFERENCE.md#trace-input-chains-across-stores)
uses the same participating publisher barriers as the gap report. Each
file is identified by store and inventory position. Two copies of the
same content can have different local inputs. The query takes committed
image and approval links from journal verification, loose links and IRP
references from inventory, and alternative providers from the
[gap survey](#declared-input-gaps). A matching local input stays local.
For a missing or mismatched input, each exact peer match is a candidate.
Unreadable catalogs and explicitly uncaptured references have no candidate.

The computation starts at files with no recognized inputs. Each input
needs one complete provider. Each declaring file needs every input.
The next provider is chosen by the smallest maximum number of store
crossings on a branch, then the smallest maximum depth, then store and
artifact order. Depth counts file links, including local ones. A local
link adds no crossing. Each selected peer link adds one. Both maxima
are taken over the selected branches of a file. A closed cycle cannot
prove itself. A complete alternative can break a cycle. Unresolved
files have null depth and crossing count.

The three file totals count declaring files that resolve locally, need
peers or remain blocked. A choice can be valid for one input while a
sibling branch remains blocked. `chain_peer_choices` counts all direct
peer choices including those in blocked publications. The path and
named byte totals count each selected peer file once, regardless of
the number of consumers. They do not estimate storage savings.

The combined limit is 262,144 rows including matched local links and
unknown declarations. The existing per-store inspection limits and
comparison deadline also apply. Rows sort by store and declaring
file position, then by gap position followed by matched local input
position. Cursors bind the ordered sources, complete row hash and
offset in a distinct domain. All file and catalog lookups finish
under the overlapping barriers. Only copied records and positions
are used to serialize the result.

Choices describe individual declarations. Different declarations may
require incompatible bytes at one path. The report cannot establish
that a merged directory would be consistent, that replay would work
or that unlisted stores have no dependencies.

## Peer input protection

The optional `kn.evidence_gc_policy.v3` policy wraps one canonical
uncommitted or retirement-bound selection. Its `guarded_stores` list
contains the target followed by one to three distinct peer directory
digests from the [comparison](COMMAND_REFERENCE.md#compare-stopped-stores).
Only the command supplies paths. The collector checks each digest against
the directory handle it holds. A copied store at the same path cannot
replace an enrolled directory. Local v1 and v2 policies retain their
original encoding and local scope.

At preflight, apply and resume, the collector takes the participating
publisher barriers for peers in order, then the target. It holds them
through the last outcome record. Busy stores fail immediately. All scans
share one deadline. Peer inventories must be complete and their gap counts
must reconcile within the shared 262,144-row limit. An unreadable catalog
blocks the operation. An explicitly uncaptured IRP reference has no file
key. Every pending member must pass local eligibility and the
[declared input checks](#declared-input-gaps). A single matching peer need
protects the file even if a third store has another matching copy.

The operation manifest binds the entire policy. Each new intent and
receipt records the ordered peer directory, catalog and artifact digests
observed on that attempt. Recovery verifies the checksums and the ordered
identities. Historical snapshot digests may differ from current ones.
The collector evaluates all unfinished work against current inputs under
the barriers. Completed receipts remain historical outcomes. A denial
leaves all pending files untouched.

This protection covers the named, stopped stores and recognized direct
declarations. It cannot discover unlisted stores, guarantee cooperation
by arbitrary writers, repair missing inputs or establish a complete chain
of dependencies. See [operator steps](COMMAND_REFERENCE.md#protect-inputs-in-other-stores).

## Private evidence roots

Offline `!kmon init-store <new-root>` initializes a local root with a protected
DACL granting inheritable full file access only to the effective current token's
user SID and SYSTEM. EFS is required by default. `/acl-only` explicitly selects
access control without requiring encryption; failed EFS initialization never
downgrades to that policy. Existing roots are neither adopted nor modified.

Only fixed, removable and RAM-disk local drive paths are admitted. UNC/mapped
network roots, alternate streams, device names and ambiguous trailing dots or
spaces are rejected before output creation. Unicode names and spaces within
normal components are supported. Initialization creates a randomly named private
sibling, checks its owner/DACL
and full 128-bit file ID, volume and creation time, enables EFS, then verifies
the encrypted attribute. Only then does it publish `store.knprivacy` with
`kn.evidence_private_store.v1`, the selected policy, principal and physical root
identity. The directory is renamed by its held handle without replacement.
A reader of the newly written policy can temporarily prevent publication.
Access-denied/sharing failures have a two-second retry budget with the same held
directory and parent pins. Existing destinations stop the retry, and the root's ACL/encryption is
rechecked. Persistent failure retains the private staging directory and returns
the Win32 publication failure; permissions are never relaxed. A
collision preserves both outputs; interruption can leave a private staging
directory, whose path is reported on ordinary failure. There is no automatic
recursive cleanup. Directory pins request data/list access as well as metadata
access so that Windows enforces their no-delete sharing. Write sharing remains
necessary for normal child publication. Policy handles deny write/delete sharing.

EFS protects the stored file while Windows exposes the original plaintext to an
authorized reader. Existing original-byte hashes, journals, CAS references and
replay formats therefore stay unchanged. Newly created descendants inherit EFS
and the private DACL. These behaviors follow Windows
[file encryption](https://learn.microsoft.com/en-us/windows/win32/fileio/file-encryption)
and [EncryptFileW](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-encryptfilew);
the initializer verifies the resulting metadata instead of treating API success
alone as an encryption guarantee. Filesystem support and the account's EFS key
availability remain prerequisites. No key export, backup or recovery provisioning
is performed.

`!kmon privacy <root>` verifies the canonical policy, current principal, physical
root, protected root DACL and policy file. `/audit` also walks the existing tree,
rejecting reparse points, multiply linked files, extra ACL principals, directories
that do not propagate the private grants, and unencrypted objects when required.
The walk holds active ancestor directories, permits at most 128 descendant levels
and 65,536 entries, and checks a cooperative 120-second deadline. `checked_entries`
counts descendants, including the policy once. A root-only inspection is not a
successful tree audit. Enumeration/permission failures and exhausted bounds remain
explicit failures; there is no partial-success audit.

KMON `/private-log <root>` requires this initialized policy and a successful
initial tree audit before logging or starting acquisition workers. It binds all
session writers to the audited absolute root, retains the root/policy guard
through rotation and worker drain, and validates each opened JSONL file's handle
before writing. The guard is released after stop. A failed subsequent Start call
cannot discard an existing session's guard. `/log` remains available without
privacy admission, and cannot be combined with `/private-log`. The offline init
and audit commands do not start a controller or expose a live/MCP initialization
route.

This is an observed OS access-control boundary. The owner, SYSTEM, administrators
and configured EFS recovery agents are trusted. A privileged actor or the owner
can change security descriptors, encryption and reparse metadata; an audit is
not an atomic snapshot or continuous tamper monitor. Handle-based
[GetSecurityInfo](https://learn.microsoft.com/en-us/windows/win32/api/aclapi/nf-aclapi-getsecurityinfo)
does not remove that concurrency limit. Parent directory permissions may also
allow deletion: confidentiality does not establish availability. Ordinary exports,
console logging and copies outside the private root need their own policy. This
does not authenticate the collector, prove power-loss durability or authorize
external transfer. The separate image disclosure path below implements a bounded
minimization/approval workflow; other evidence families, key recovery operations
and broader P06 retention remain open. Reports and
`.knprivacy` files, including pending files, are private evidence; no automatic
external upload is added.

## Minimized image disclosure

Offline `!kmon redact-image <recipe-directory|knslice|knsweep> <new-private-root>`
replays the original policy before creating a derivative. The new root uses the
private-root controls above: EFS is required unless `/acl-only` is explicit.
`facts.knshare` contains canonical `kn.minimized_image_facts.v1` under
`kn.image_counts_redaction.v1`. Its closed vocabulary includes only a random
derivation ID, range/slice/sweep scope, byte denominators and fixed qualification
limits. Paths, addresses, process/source identities, hashes, symbols, timestamps,
raw bytes and source-controlled free text are omitted. Counts cover the recorded
scope only; a zero-byte rejected slice remains unqualified with `changed_bytes`
null. Null also preserves an unestablished direct-range comparison. Zero is not
substituted for unknown. Retained references are not approved distributions, and
no execution, maliciousness, atomic-state or collector-authenticity claim is made.

The private `redaction.knredact` sidecar binds the exact original file hash,
recipe/manifest semantic hash, fresh replay proof hash and derivative hash to the
physical root and current principal. Originals are read under a lease and are
never modified. Facts publish first and the manifest last through create-new,
flushed files. A partial package cannot be reviewed for sending. Inspection can
read a completed historical package without reacquiring a target or reopening
the original; the linkage is not an authenticated collector signature.

### Minimized IRP disclosure

`!kmon redact-irp <capture.knirp> <new-private-root>` replays the original
ordered reads before creating a package. Its `kn.minimized_irp_facts.v1`
derivative reports supplied and visited threads, IRPs inspected, requests
retained and unstable observations. Coverage is limited to the supplied
inventory. The output records whether the fixed sibling PE was verified and
whether the replay qualified. A missing reference can leave reproducible raw
counts with qualification and coverage both false.

A raw `kn.irp_capture.v2` has `recorded_claims` set to null. An embedded
`kn.irp_claim_publication.v1` must reproduce its entire capture-time report.
The derivative then includes possible, emitted and omitted claim counts and
the four outcome counts. An empty recorded report has zero counts. An
unavailable or changed original report prevents package publication. Request
addresses, identity, activity times, bytes, symbols and free text stay local.

The private `kn.redaction_manifest.v2` links the physical source, original
capture, semantic publication, recorded report when present, native replay
result and minimized file by SHA-256. For raw v2 inputs the physical and
semantic source are the same file. The loader checks the family and original
report presence against the derivative. The preceding image-only reader
denies this package. The existing v1 image package format remains readable.
The release copier rejects capture, report, private-package and transfer
files by their managed names, including interrupted writes. The repository
content scanner also checks renamed derivatives and detached count records.

### Reviewing a private disclosure package

`ai share preview <root>` pins the audited root, facts and sidecar, and displays
the exact facts, system instructions, HTTP endpoint/model and OAuth refresh
endpoint when applicable. It sends nothing. `ai share send <review-id> confirm`
requires the pending opaque review and unchanged settings/credentials, publishes
a private `.knsend` intent, and consumes the approval before transport. A failed
intent blocks dispatch. A `.knsendresult` records `not_dispatched`,
`completion_received` or `outcome_unknown`; missing/colliding result records leave
the intent unresolved. No automatic reapproval or application retry follows a
failure. A new preview and confirmation are required. OAuth may refresh and retry
one logical completion at the displayed endpoints; this is not an exactly-once
HTTP delivery guarantee. Recipient processing, storage and deletion remain unknown.

The local dispatcher classifies `ai share` before history insertion and
before starting a progress display. It omits the whole command event from
the AI transcript even when arguments are invalid or output redaction is
off. A preview may quote a path. A send requires one unquoted line whose
parsed arguments match the dispatch arguments. A syntax rejection at this
boundary leaves the pending review untouched. Once the handler accepts
the send syntax it consumes the pending review even on an ID mismatch.
[Private command tests](VALIDATION.md#private-ai-share-commands-on-2026-12-23)
also verify that the separate intent and result files remain available.

The input editor can echo fragments before the dispatcher knows the
command. The console skips the output log while reading any interactive
line and while handling `ai share`. This setting is local to the writing
thread. Other threads keep their file sink and the operator still sees
the review ID. The preview JSON and advisory use direct output.

Each provider runtime owns a private object that identifies its current
configuration. An evidence grant retains that object along with its existing
payload and destination checks. A provider, policy, model, base URL, reasoning
effort or loaded API key change replaces the object. A full settings reload
does so even when it resolves to the same values. Neither restoring a value
nor starting another runtime restores the previous identity.

The console releases a stale preview after the settings command. The provider
checks identity independently before publishing intent and after consuming
approval, before dispatch. A mismatch before intent leaves no transfer record.
A mismatch after intent consumes approval and attempts to record
`not_dispatched`. [Approval lifetime tests](VALIDATION.md#ai-disclosure-approval-lifetime-on-2026-12-23)
cover serial changes. This mechanism does not monitor external files between
reads or cancel a request already in flight.

The [destination check](VALIDATION.md#ai-disclosure-destination-fields-on-2026-12-23)
uses the console's control character rules. The shared URL parser rejects
these characters before passing a URL to WinHTTP. The disclosure provider
also checks the model and reasoning effort before issuing a review ID
and when it checks the destination again. It compares the original values.
Display escapes stay in the rendered output.

The endpoint must be HTTPS, except numeric loopback HTTP for owned tests. Redirects,
implicit Windows authentication and automatic cookies are disabled using
[WinHTTP request options](https://learn.microsoft.com/en-us/windows/win32/winhttp/option-flags#winhttp_option_disable_feature).
OS proxy/DNS configuration and local administrators remain trusted. HTTP provider
credentials are bound privately and never placed in preview or audit records.
Before dispatching operator text to the external CLI, the provider takes
read and directory leases on the configured local executable, computes
SHA-256 and checks the approved digest. It supplies the resolved path as
the application name and quotes the same path for the first argument.
The launcher creates a suspended process with explicit standard handles
and `DETACHED_PROCESS`. The [Windows child process policy](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-updateprocthreadattribute)
requests denial of child creation. A separate [job limit](https://learn.microsoft.com/en-us/windows/win32/api/winnt/ns-winnt-jobobject_basic_limit_information)
allows one active process. Before resuming the thread, the launcher checks
membership of that job, the active limit, kill on close, absence of both
breakaway flags and the child policy without a secure-process exception.
It compares the reported image path with the resolved path, checks the
file ID and hashes the leased file again.
A mismatch ends capture before thread resume or prompt delivery. The
leases last through capture. The [executable check](VALIDATION.md#external-cli-executable-on-2026-12-23)
does not authenticate dependencies or restrict the child's network access.
The [child process tests](VALIDATION.md#external-cli-child-processes-on-2026-12-23)
exercise direct process creation. The CLI runs as the user, outside the
AppContainer used for offline inference. Other processes and services
acting on its behalf remain outside this check.

`RunProcessCapture` builds a Unicode environment from
[explicit path variables](AI_ASSISTED_WORKFLOWS.md#configure-a-provider).
It never changes the parent environment. If the path lookup fails, the
launcher stops before creating pipes. A missing variable is omitted.
The CLI provider checks for six routing overrides at dispatch and refuses
to start if one is nonempty or the check fails. The child retains
the user's access to profile files.

The provider requires an explicit local directory for
[`CreateProcessW`'s `lpCurrentDirectory`](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-createprocessw).
It leaves the debugger's working directory unchanged. Before creation
it leases the configured directory and its parents through capture.
The first check records the volume serial number and file ID. Later
requests and the check just before thread resume must match both.
Reloading the same normalized path retains that identity. Changing the
configured path or starting a new session establishes trust again on
first use. The [directory tests](VALIDATION.md#external-cli-working-directory-on-2026-12-23)
cover replacement between requests. The check does not inspect the
child's current directory after launch, authenticate directory contents
or confine file access.

External CLI evidence transfer is rejected because that process's file access
and egress are not confined. `local-only` also blocks reviewed HTTP disclosure.
Only the local operator can approve a disclosure. The remote listener accepts
[fixed AI queries](REMOTE_SETUP.md#ai-queries-from-b) and rejects other AI
commands before queueing. The controller verifies the origin and compares
the console tokens with the remote tokens before rendering a limited reply.
It never routes these queries through the prompt handler. A nested AI plan
cannot invoke approval, and no MCP approval tool is exposed.

The interactive model router can only propose tools in its advertised
catalog. It has no device handle. It accepts one complete v1 plan, rejects
truncated replies and mixed `assistant.answer` steps, and stops on invalid
input. The shared MCP parser retains its separate tool contract. A valid
`assistant.answer` on its own can still route the operator's question to
the advisory answer path.

The [AI preflight](../user/AiToolPreflight.inl) walks the entire proposal before
creating a review ID. It checks scalar and field values, mutually exclusive
options, required arguments, selected numeric bounds and process dependencies.
One flag per earlier step records whether success would yield a process list.
An address-only type description cannot supply that list. The pass reuses
the timeline filter builder and process filter parser without consulting a
device, symbol engine or target file. Inexpensive built-in playbooks pass
the same checks before direct execution.

The [local review dispatcher](VALIDATION.md#local-ai-session-views-on-2026-12-23)
checks `ai show`, `ai go` and `ai no` before changing the pending tool
review, adding to history or starting progress output. It parses the
original line again for every local AI command and checks for balanced
quotes, embedded nulls and agreement with the dispatch arguments. Even a
damaged verb must pass this check before free-form routing. Preview
paths in `ai share` can contain spaces.
Confirmation and cancellation of a tool plan require one unquoted line.
An unknown session view has no route to free-form planning. Only valid
views reach the session renderer. Existing transcript and output log
settings still apply to successful views.

The console holds one immutable list of typed steps and arguments under a
fresh [local review ID](AI_ASSISTED_WORKFLOWS.md#approve-local-tools).
Only a matching direct approval takes ownership of the list. The controller
consumes it before dispatch, including when a later step fails. Model arguments
do not set the target hints for future queries. The cost shortcut applies only
to built-in playbooks. The review captures the debugger radix. A mismatch
consumes the review without dispatch. The individual handlers retain their
own parsing and target checks. The process or file can change after review,
and earlier effects survive a later runtime failure.

For a retained timeline read, the controller captures a
[review window](../user/TimelineStore.h) under the store mutex. The window
holds the retained prefix identity, row count, end IDs and status metadata.
Creation does not scan or copy event bodies. The store appends at the back
and retires the identity on a clear or front eviction. A review holds the
old identity alive, so even a clear followed by reuse of every event ID
cannot restore the old approval.

The controller checks retention after consuming the approval. Each scan
also validates the identity under the lock that protects its iterators.
Newest-first scans start at the reviewed end. Status, graph totals, TI
coverage and reconciliation use the same prefix. The plan shares a visit
budget equal to the reviewed row count times the number of retained reads.
An expired window or a handler that never reaches the store stops the plan.
No row is kept in the store solely for a review. Live status can change.
MCP reads keep their existing budgets and use the current store.

For `ti.query`, [TiSubscriber](../user/ThreatIntelSubscriber.cpp) captures
a separate ring prefix and the number of approved TI reads. The controller
captures the timeline and TI bounds under their respective locks. They can
describe different instants. Each ring insertion appends to the deque.
A clear, even on an empty ring, or a front eviction retires the prefix
identity under the ring lock. Reusing sequence numbers cannot restore it.

The controller checks both identities before starting the plan. The ring
reader rechecks its prefix and reserves one pass while holding the same
lock it uses for the read. The scan bound is the reviewed row count times
the number of `ti.query` steps. A filter that matches nothing and a read
of an empty ring each consume one pass. The handler must make exactly one
successful reservation per step. A failed check stops dispatch and leaves
the previous evidence available. The histogram and text search still hold
the ring lock for their scan. Direct console and MCP queries use live data.

A [snapshot review](../user/AiSnapshotReview.h) records the identity of
the immutable session baseline if a step reads it. Replacement consumes
the pending approval before dispatch, even for an identical replacement.
A read after a capture in the plan depends on that capture succeeding.
The controller checks that the capture actually installed a new baseline.

For snapshot inputs the initial review resolves each argument against the
working directory without opening a file. The first confirmation permits
local reads and parsing only. The controller pins the parent directories,
opens each resident file with a read lease and feeds the hashed bytes
to the same [snapshot parser](../user/SnapshotJson.cpp) as the file reader.
The parser retains the boot receipt checks. The controller charges each
distinct argument once against a combined 64 MiB input limit. Different
spellings can count separately. Each lease ends after the consistency check.

Only a complete set of documents earns a fresh execution ID. The second
review shows the paths, byte counts and digests. The handlers take their
inputs from that set and reject a missing key. They never reopen the
approved paths. Both confirmations recheck the timeline, TI ring, radix
and any session baseline. Discarding the plan releases its documents.
Direct console and MCP commands retain their usual snapshot readers.

For [dump inputs](../user/ReviewedDumpInput.h), the first approval
records the resolved local path, file identity, byte count and SHA-256.
Reading the file does not invoke the analyzer. The controller holds no
dump handles while waiting for input. A mixed plan uses the same two
confirmations for all snapshots and dumps.

On the second confirmation, the controller acquires a read lease for each
dump. A different file identity or size stops the plan before hashing the
replacement. It recomputes SHA-256 over the entire file and hashes each
1 MiB block from the same buffers. Both the initial pass and this recheck
have a 30-second budget across all dumps, checked between reads and at
completion. A synchronous read can outlast the budget.

Only after all checks pass can a tool run. The [analyzer](../user/DumpAnalyzer.cpp)
reads through the leased handles. Each dump keeps its block digests and
one cached block. A failed block check discards the requested range and
invalidates that reader, including during optional reads. A malformed
dump stops later steps. A direct console or MCP request still uses the
ordinary file reader. The dump digest covers the dump bytes. The console
reviews the symbol engine separately.

A pending plan retains a [device session identity](../user/DeviceClient.cpp)
and copies the active process and cached kernel address contexts. The
identity contains the local observation epoch, with zero for a closed
device. A close or open attempt revokes the identity even when the epoch
returns to zero. Holding the identity keeps no handle open.

The console compares the selection flags, PIDs, process objects and both
page table bases. It checks the session at confirmation, after preparing
file inputs and again at dispatch. A busy or replaced session fails
closed. Only the synchronous execution holds the session lock across
tool calls. Open and close take it before the callback lock. A tool
must never reopen or close its own client while it holds this lock.

The command thread owns the debugger state. A first lookup can populate
an empty system process cache during execution. The dispatcher then
checks that value after subsequent steps. The [session tests](VALIDATION.md#reviewed-device-sessions-on-2026-12-22)
cover stored contexts. A live process can exit or a query can resolve
a different process without a change to those stored fields.

A pending local tool plan owns a [symbol engine view](../user/SymbolEngine.cpp).
Capture takes the symbol lock before copying the module list, lookup tables
and index eviction order. The view shares immutable index payloads and
schema packages with the source. It has no symbol search path. A cache
miss cannot enumerate host modules or enter the image, PDB or provider
acquisition paths. Newly cached data and eviction in the source engine
leave the pending view unchanged.

The local digest covers the ordered module identities and image paths,
index eligibility and index digests, followed by the qualified type roots
and package digests. A separate generation token expires on a path reset,
module refresh or shutdown. Reusing a path or rebuilding equal metadata
cannot revive an approval. The console checks the source generation on
each confirmation, after file preparation and around each tool step.
Refreshing during a running step can stop later steps. It cannot undo
output or effects of the step already in progress. The view does not
observe kernel module unloads independently of the debugger's module list.

The [approval tests](VALIDATION.md#reviewed-symbol-metadata-on-2026-12-22)
exercise both cache replacement and generation expiry. Ordinary symbol
commands and MCP handlers retain the session engine.

At the provider boundary, collected stdout/stderr and unclassified requests are
denied for every provider, including CLI. Operator-authored questions and planning
prompts remain explicit provider requests; automatic symbol paths, module counts,
last-target hints and session-expanded addresses/dump paths are withheld from
those requests. Local command interpretation can still use the session context.
Model output from disclosure is advisory text and is never executed as a plan.
The console displays the advisory reply as a JSON string. It escapes terminal
controls and bidirectional formatting marks in both the reply and errors.
The [AI display rules](AI_ASSISTED_WORKFLOWS.md#reading-provider-output) apply
at the output boundary. Review digests, approved request bytes and stored
evidence use their original representations. A rejected command plan cannot
replace the raw reply associated with an earlier accepted plan.
This is not offline inference or a general egress sandbox for MCP, remote console,
operator-pasted content, external tools or other evidence families. The owner,
SYSTEM and administrators remain trusted; approval and hashes are not external
authentication. All packages, previews and transfer records remain private,
including renamed JSON and pending files. Approved recipient disclosure does not
make an artifact safe for public publication.

### Local inference on a private disclosure package

`--offline ai preview` audits the package on a fixed local volume and rejects
reparse points and files marked for recall. It returns the SHA-256 of the
canonical UTF-8 request containing the worker, model, manifest and facts
digests and the exact prompt. After the operator reviews it, `--offline ai explain`
reconstructs that request and checks the digest. The controller keeps the
files open, gives the worker a read-only model handle and sends only the
family instructions and canonical facts on the input pipe. The same digest
can be used again for unchanged inputs. The response includes the validated
counts and marks the model's interpretation as unverified.
[Local evidence workflow](AI_ASSISTED_WORKFLOWS.md#explain-a-reviewed-image-or-irp-package-locally)

### Historical package claim policy

`kn.disclosure_claim_policy.v1` evaluates one validated package per invocation.
The controller loads the same resident private store as local inference. The
only observations available to the checker are the canonical historical counts
and qualification flags. The checker stops after three image hypotheses or
five IRP hypotheses. It issues no new queries or provider requests.

| Claim | Decision from the package |
| --- | --- |
| `difference_in_compared_bytes` | Requires a nonempty comparison and a known change count. A positive count supports the claim and zero refutes it. |
| `recorded_extent_fully_compared` | Requires a nonzero extent. Any excluded, unreadable or unobserved bytes refute full coverage. |
| `qualified_match_across_recorded_extent` | Requires a qualified reference and a known comparison. A difference refutes the claim. Support requires complete coverage with zero differences. |
| `supplied_inventory_marked_complete` | Uses the recorded completeness flag for the supplied thread inventory, with both thread counts and replay qualification. |
| `requests_retained` | Tests whether the capture retained at least one request among the inspected IRPs. |
| `unstable_observations_recorded` | Tests whether the reported instability count is positive. |
| `original_claims_omitted` | Tests the original report's omitted count against its possible and emitted counts. |
| `contradiction_in_emitted_claims` | Tests whether any emitted claim was contradicted. |

Missing prerequisites produce `inconclusive`. A null `recorded_claims` leaves
both report claims inconclusive. An empty recorded report refutes both. These
decisions concern the historical package. They establish no continuous
coverage, collector authentication, malicious intent or request lifetime.

The `kn.disclosure_investigation.v1` report maps each evidence ID to a JSON
pointer relative to `facts`. The ID is SHA-256 over four UTF-8 strings joined
by a single LF, with no trailing newline. In order these are
`kn.disclosure_fact.v1`, the manifest SHA-256, the facts SHA-256 and the
pointer. Digests use lowercase hexadecimal. The proposal hash covers the
submitted UTF-8 JSON including any whitespace received over the input pipe.
The checker compares the submitted verdict and complete ID set with its
own decision. The report retains the submitted IDs, verdict and result
for each row. [Command and proposal format](COMMAND_REFERENCE.md#check-claims-against-private-package-counts)

The interactive dispatcher reserves `ai investigate`, `ai check-claims`,
`ai propose`, `ai follow-irp` and `ai follow-image`
before general question routing. It checks the command origin and the
remote-session flag before opening the files. The console pins the parent
directories of a named proposal and reads a resident local file through the
same bounded reader as a redirected offline proposal. The console's command
stream remains separate. None of these actions installs a plan or approves a
disclosure. [Local console commands](COMMAND_REFERENCE.md#review-a-package-in-the-local-console)

### Checking a local model choice

`ai propose` accepts the name of one of the three image or five IRP
hypotheses in a private package. The console builds two complete
proposals from that hypothesis's required witnesses. Both alternatives
cite the same package-bound evidence IDs. The prompt contains a fixed
question, the corresponding count or flag values, and the meanings of A,
B and C. A missing IRP report appears as a single null value. The local
model receives no package path, capture identity, hashes or policy verdict.

The review digest hashes the compact UTF-8
`kn.offline_claim_request.v1` object without a newline. It binds the
worker and model hashes, manifest and facts hashes, selected claim,
prompt, citations, choices and budget. The approved operation uses the
same isolated process and read-only model lease as local explanation.
It supplies the prompt through the private input pipe. Each invocation
permits at most one worker call.

The worker's `--claim-v1` entry evaluates the prompt once. Each of A, B
and C must encode to a distinct ordinary token that decodes to that
letter. The worker compares the three finite next-token scores. A unique
maximum for A selects support, and one for B selects refutation. C and
ties abstain. The fixed 76-byte reply contains a format marker, prompt
token count, choice and the SHA-256 of the received prompt. The console
rejects unexpected fields, lengths, digests, counts and labels. An older
text-only worker cannot supply a claim decision.

For A or B the console sends the exact reviewed proposal through
`InvestigateDisclosure` while holding the package lease. It returns the
proposal and the checker's report in `kn.offline_claim_assessment.v1`.
Only the submitted claim is eligible for verification. C supplies no
claim and establishes no conclusion. Model output cannot add a witness,
invoke a follow-up or change the original facts. Ordinary `ai explain`
text still has no verified claims.
[Checks with a real model and controlled replies](VALIDATION.md#local-model-claim-checks)

### Checking a local choice against a wait journal

The [Windows wait proposal tool](COMMAND_REFERENCE.md#review-a-local-model-proposal-for-a-wait)
starts with the same bounded investigation as
[standalone wait replay](#claims-about-a-recorded-event-or-semaphore).
It accepts one pinned native journal or a pinned checkpoint chain for
one [local lab operation](COMMAND_REFERENCE.md#recover-a-local-lab-wait-operation).
The latter first validates the chain and takes its available native
journal. The investigation budget counts committed native lines.
It does not limit the integrity checks on the enclosing operation.

The tool creates a fixed question for one slot. For sample claims the
model sees signal values or counts and any object-identity conflict.
Wait claims use the raw return value, number of slots and, where needed,
the wait mode, selected index under review, object kind and reset mode.
For a transition it adds before and after values and whether the clocks
strictly bracket the call. For approval it supplies only the recorded
decision category. Missing values remain unknown. The model receives no
names, paths, process or thread identities, clock values, citations or
policy verdict.

The review digest covers the compact ASCII JSON serialization of
`kn.wait_claim_request.v1` in writer order with one final LF. It binds
the current user, source hash and identity, broker, worker, model,
question, budget and both candidate proposals. A journal file and each
executable or model are bound by file identity, opened path digest, size
and content digest. A lab operation is bound by its store, operation ID
and checkpoint head. The tool leases the inputs, checks the broker image
before sending the prompt, and checks the operation head again after the
reply. Publication of a newer checkpoint after that check can still
supersede the reported head.

The broker's `--offline ai propose choice` endpoint reads a local pipe
and requires EOF within five seconds. It verifies 1–8192 UTF-8 bytes
against the supplied SHA-256 before starting the
[isolated choice worker](#checking-a-local-model-choice). The output
pipe carries a `kn.offline_choice.v1` record. Its choice is always
unverified. Interactive dispatch refuses this pipe operation.

The tool fixes one ID per required witness group for both alternatives.
For an inconclusive claim it uses the available relevant observations
and leaves the decision to the existing checker. A or B submits the
corresponding proposal for a second replay of the same bytes. Only
complete replay and verification of the selected claim can set
`model_claims_verified` on the outer assessment. C supplies no proposal.
These checks cannot establish collector identity or reproduce missing
observations. [Validation](VALIDATION.md#local-model-proposals-for-waits)

### Replaying a registered set of local choices

The [claim evaluator](BENCHMARK_CORPUS.md#evaluate-recorded-model-choices)
binds each question to its original bytes, selection, hypothesis and
budget. One plan fixes those inputs and a separate reference for all
configurations. The reference and its basis stay in the private plan.
The model sees only the proposal command's existing projection.

A reviewer can [register the development plans](BENCHMARK_CORPUS.md#exclude-development-originals-from-claim-evaluation)
before collecting answers. The split digest covers the compact ASCII
JSON record in writer order with a final LF, before adding the digest
itself. The fields are `schema` (`kn.claim_cohort_split.v1`),
`plan_sha256`, `development_plans_sha256` (sorted distinct plan digests),
`development_originals` and `evaluation_originals` (distinct counts).
The two sets of original digests must be disjoint. The digest binds the
roles even when changing a question would leave the counts unchanged.

With a [source corpus](BENCHMARK_CORPUS.md#exclude-related-claim-sources-across-partitions),
the claim reader reuses the benchmark corpus validator. The validator
checks the partition of every artifact, sample family and independence
group before the reader matches the roster to the plans. The union of
the two sets of original digests must match the corpus exactly. Each
original has a single whole-file case and one source type. Several
questions can refer to that case. A shared development source must
have the same type in every plan. Heldout cases must share a layer.

The grouped split changes the schema to `kn.claim_cohort_split.v2`
and appends `claim_corpus_sha256`, `claim_evaluation_layer`,
`development_sample_families`, `evaluation_sample_families`,
`development_independence_groups` and `evaluation_independence_groups`
before computing `split_sha256`. The digest binds the original
corpus bytes, including the assignment of each case. A different
assignment with the same counts still changes the digest. The corpus
stays external. No sample labels or groups are sent to a worker.
The question and source denominators stay unchanged.

After replay, [group scoring](BENCHMARK_CORPUS.md#score-whole-claim-groups)
uses the same validated corpus in memory. It joins each question to
its original by digest and checks that case identity and arm order
agree across rounds. Each question contributes once per arm. The reader
groups the heldout questions separately by independence group and sample
family so a group can cross several families. A group earns verified
credit only if every answer matches the selected label and passes the
evidence check in every round. A second score requires CPU receipts
throughout. The summary binds the full report by digest and keeps
the parent command's completion flag. It adds no fields to the package,
signed registration or approval request.

For either split, `kn.claim_cohort_package.v2` adds `split_sha256` to the
envelope. The reader requires the external split pin and reopens all
supplied development plans under the same input leases as the evaluation
data. It checks declared digests and hashes all present original files
before scoring or publishing. The `kn.claim_cohort_report.v2` result
includes the recomputed registration in `split`. No development paths,
source lists, reference text or plan bytes enter the package. The
ordinary v1 reader accepts only the original envelope.

On Windows the writer holds file and directory handles, checks a closed
directory against the expected filenames and keeps the bytes of each
present file. It writes and flushes a temporary package, renames it
without replacement and reads it back. Writers must finish before
sealing. The directory listing is not a transactional snapshot.
The package carries the exact plan, originals and per-attempt records.
Neither the package nor its contents can name files to open on replay.

The reader requires separate plan and package pins. It checks the
complete slot list and reproduces the canonical package. For each
available original it reruns the corresponding claim policy even if
the model abstained. It reconstructs the fixed question, alternatives,
citations and review digest, then checks the retained response against
the broker contract and recomputes the complete assessment. A changed
outcome or supporting observation invalidates that attempt. A missing
review cannot be replaced by an assessment alone.

The pins protect the supplied bytes. A recorded identity, answer or
label remains an assertion by the submitter. A consistent reconstruction
cannot authenticate execution, establish that no attempts were omitted
before registration or prove that the reference is correct.
[Validation and limits](VALIDATION.md#recorded-model-choice-evaluation)

### Controller evidence for local broker calls

The [signed path](BENCHMARK_CORPUS.md#record-signed-local-broker-executions)
stores a predeclared cohort under the controller's Windows user identity.
A verifier pins the plan, a dedicated Ed25519 public key, a fresh
challenge and the registration digest. The registration contains the
original bytes and file identities, including explicit gaps. Every
signed envelope covers its schema name, a zero byte and the compact
ASCII JSON body with a final LF. The admission binds the registration,
one-based case and arm, reviewed proposal and outer approval digest.

With a [registered development split](BENCHMARK_CORPUS.md#bind-a-development-split-to-signed-trials),
the controller checks source exclusion before creating the store. It
signs `kn.claim_execution_registration.v5` with two additional fields.
`trial_schema` selects the exact v1–v4 registration fields and rules.
`split_sha256` binds the evaluation plan and the verifier's development
roster. The development plans stay outside the snapshot. The offer
still binds the entire signed registration through its digest. No
development material goes into a prompt.

Each command reopens the pinned development plans and any registered
source corpus. It checks the split against the signed evaluation plan.
This includes recovery after a lost reply and all four readers that
check independent references.
Missing originals participate in exclusion. Every retained original
must match its declared hash before a trial or score can use it. The
registration receipt and the top-level execution report carry the
recomputed `split` record, once for both rounds of a repeated study.
Legacy registrations require the original arguments without split
options.

A temporary exclusive file serializes the store. The controller
publishes each private record by flushing and checking the bytes
through an exclusive handle and renaming without replacement. It
reopens the record and holds it until the command exits. The admission
must survive this round trip before dispatch. The normal broker path
still checks the running image before passing the minimized prompt.
It checks both the watchdog signal and the 90-second monotonic deadline
before starting the pipe write. A timeout cannot retract bytes already
in flight. Late responses receive no credit.
An interrupted call leaves its slot occupied. No read path retries it.

Each signed return binds its admission, broker observations, bounded
standard output and the digest of the assessment when one could be
made. The reader verifies the entire chain, rebuilds the offer against
the registered original and hashes a fresh assessment. A repeated
broker PID and creation time cannot count as a second trial. A valid
process lifetime can accompany a failed result. The report distinguishes
those cases from an absent return and an unanswered question.

A separately signed snapshot fixes all slots, including gaps, at
publication. Retain its digest independently. The trust boundary is
the controller's account and signing key. A locally writable store
cannot prove its own continuity against rollback by its owner.
[Validation](VALIDATION.md#signed-local-broker-executions)

### Within-question model comparisons

The [repeat option](BENCHMARK_CORPUS.md#compare-two-models-in-both-orders)
uses v4 trial rules and offers. The enclosing registration is v4
or v5 with a split. It fixes two different model digests,
the same broker and worker digests, matching worker roles and a
two-round order. Each question has four separate admissions, with one
approval per invocation. The signed order contains the round and a
position across the whole registration. The prefix commits to the
previous digest, case, round, arm and entire slot in dispatch order.
The second round reverses the first for that question before the next
question begins.

The package keeps both rounds in round, case and arm order. A 32 KiB
limit per admission or return accommodates 256 slots within the same
34 MiB package limit. Replay shares a process generation set across
both rounds and checks the monotonic windows again in global order.
It reconstructs the two cost reports and a combined execution report
v2. The mixed reference reader also emits report v2 for this mode.
Single-family adjudicators reject repeated packages. Older registration
formats keep their original layout and scoring.

A question contributes at most once to repeat agreement or repeated
correctness. The same choice can include two abstentions. Repeated
verification requires both choices to match a known label and both
assessments to verify it. Source-level credit requires success on every
registered question for that source. Cost comparison requires four
complete measurements with matching prompt digests. Failed calls still
contribute to observed spending in the individual rounds.

### Ordered dispatch accounting

The [cost option](BENCHMARK_CORPUS.md#measure-dispatch-costs) selects
registration and offer v3 and return v2. Each registration fixes worker
roles, starting arm, Windows build, Python version and pointer width.
A hash of the challenge and boot identifier binds new dispatches to
the registration boot. Replay uses only the signed inputs.

The store lease covers admission through publication. For two arms the
starting arm alternates by question. A single arm follows question
order. The prefix starts at the registration digest. Each step replaces
it with the digest of the canonical array containing the previous
digest, case number, arm number and complete slot in dispatch order.
This includes empty slots and admissions without a reply. The next offer
binds that prefix, its position and counts of skipped and lost trials.
Replay rebuilds the sequence from the case-major package. Later
admissions prevent retroactive edits to the earlier slots in that
history. Independent registration and snapshot pins still matter. A
controller can withhold a suffix or produce a different history.

The controller borrows its own job handle for two accounting samples
around dispatch. The job starts with the controller alone. After
reaping the broker it checks for the other members to leave for up to
five seconds. The broker and worker may each add a console host. The
final sample must show a single active process and a cumulative
population consistent with the observed processes. A failed query or
unexpected final population leaves coverage incomplete. Replay checks
the controller generation, nondecreasing counters, elapsed time
inside the monotonic window and nonoverlapping windows. The signed
observations depend on the controller and host. They cannot establish
the identity of every auxiliary process.

### Evidence from a model worker

[Worker recording](BENCHMARK_CORPUS.md#record-a-worker-decision)
selects a v2 signed registration and v2 approval offer. The registration
fixes one role per arm. A worker digest has the same role throughout
that registration. The outer approval covers the role. Admissions,
returns and packages keep their existing signed envelopes. Readers
that know only v1 registration reject the new registration.

The approved broker passes the signed admission digest to the worker.
The prompt stays on the input pipe. Before resuming the worker the
broker checks the process image path against its pinned runtime copy.
It holds the process handle through exit and records the PID, creation
and exit times and CPU counters. The worker checks its own PID and
creation time, hashes its inherited model file and rewinds that same
handle for the decoder.

The x64 worker returns a 256-byte little-endian frame. The broker
validates it and includes its exact bytes in the private pipe reply
alongside the original choice and the broker's observations. The
controller signs the broker output in the return.

| Byte offset | Contents |
| --- | --- |
| 0 | Four bytes `KNR1`, 32-bit PID, 64-bit creation time and 64-bit model length |
| 24 | 32-bit worker kind, 1 for CPU decode or 2 for the test probe |
| 28 | Three distinct 32-bit token IDs for A, B and C |
| 40 | Three finite binary32 logits in that order |
| 52 | Original 76-byte `KNC1` reply with prompt token count, choice and prompt digest |
| 128 | 64 lowercase ASCII hexadecimal bytes for the model digest |
| 192 | 64 lowercase ASCII hexadecimal bytes for the admission digest |

Replay requires the worker lifetime to fit inside the broker lifetime
and rejects a repeated process generation across all observed workers
and brokers. It checks the raw frame against the prompt, model,
admission and registered role, then recomputes the choice. A strict
lead for A or B selects it. All other outcomes select C. The ordinary
claim checker evaluates the resulting proposal. A probe returns
controlled scores to exercise the same path. Its choices cannot earn
CPU inference credit.

These checks depend on the pinned executables, controller and host.
The worker has no private signing key. Replaying three token scores
does not independently compute all model weights or prove the honesty
of the runtime.

### A graph of one recorded object wait

The [graph reader](COMMAND_REFERENCE.md#replay-a-saved-object-wait-graph)
works on one immutable journal. Its scope includes the original byte
digest, run, boot, counter frequency and process and thread generations.
The collector thread and each retained object have IDs within that scope.
Only a successful handle comparison binds aliases. Equal names, identical
state observations and reuse of the same slot in another run give no
such identity. Unavailable comparisons leave identity unresolved. A
disputed group cannot supply a wait operand.

A returned `WaitForMultipleObjects` call supplies one condition and
one `waits_for` edge per operand. The group requires either one member
or every member. If any member loses its identity, replay withholds the
entire expression. Timeout leaves selection and consumption unknown.
A zero-timeout call can test the condition without blocking. Each edge
records the counter interval, timeout, cancellation semantics and the
absence of an exclusive owner. The first qualified snapshot begins after
the handles are open. Its start and the native return bound the portion
of handle retention used here. The handles record itself starts before
the opens. A missing close leaves cleanup unconfirmed.

A [verified parent signal](#observing-a-parent-signal-during-a-wait)
adds a separate thread generation and a `signals` edge to the same object.
The edge names the corresponding wait edge, the final Waiting observation,
the API interval and the bounds to return. The parent holds its own
handle through the call and compares its duplicate on either side.
A valid child journal alone supplies no signaler. Partial operations keep
their recorded state and any qualified child edges.

Each evidence ID resolves through `source_records`. Journal positions
are one-based in the continuous prefix. Checkpoint positions are
zero-based in the pinned operation chain. Each entry records the source
digest (journal or chain head), byte offset, length and digest of the
exact record. Resolve JSON pointers relative to that record. A gap ends
the usable prefix even if later bytes parse. A graph digest protects
these bytes under the supplied pins. It cannot certify who collected
the evidence, establish continuous blocking or exclude other wait cycles.

### Observing a parent signal during a wait

The [optional signal](COMMAND_REFERENCE.md#signal-one-object-during-a-lab-wait)
has its own request role and v2 checkpoint chain. The parent keeps the
original unnamed handle and passes only the query and synchronization
duplicate to the child. One initially unavailable slot determines
whether the wait can succeed. The approved action adds exactly one unit
of readiness to this slot. The original first snapshot stays unchanged.

The parent waits for the approved native intent, checks the boot and
counter frequency, binds the issuing thread by process, thread and
creation time, and compares the target with its duplicate. It takes at
most eight native thread samples. An 8 ms wait on the retained thread
between samples allows the child to run. Only two consecutive live
Waiting observations qualify for the next check. The parent rechecks
its own generation, the issuing thread's liveness and the deadline
measured from intent before one call on the original handle. Descheduling
can still move the call past the native timeout.

Replay checks the exact six-line prefix digest, native field bytes,
sample order, before and after liveness, caller generation, API result,
duplicate comparison and handle cleanup. The final sample must start
after the actual wait began and finish by the start of the signal call.
The call must begin before the satisfied wait returns. For return tick
`R` and signal interval `[A, B]`, the possible interval to return in
counter ticks is `[max(0, R-B), R-A]`. The API can finish after the
waiter returns on another CPU. These bounds identify neither the
kernel wakeup time nor the time spent ready to run.

The original journal remains independently replayable. The additional
receipt is stored with the engine return. A crash before publication
leaves the action unknown and the admission spent. A missing effect
check leaves even a well-timed call unverified. A separate pin protects
the local history against replacement after the pin was taken.

### Checking the effect of an owned wait

The [owner reference reader](BENCHMARK_CORPUS.md#check-wait-answers-against-parent-probes)
connects a v1 cohort plan to independently pinned lab checkpoint
chains. Collection reads each operation under the issuing principal's
private store policy. An archive contains the exact plan, manifest
and checkpoints. Replay checks chain order, directory and principal
identity, request and head digests, the issued offer, the child
generation and the original journal digest. Two operations cannot
reuse a collector process generation.

The rule for an effect uses the approved initial states and a
separate observation channel. After the child exits the parent probes
its handles with zero-timeout waits. Each remaining permit or set
auto-reset event gives one success before timeout. A set manual event
gives two successes and retains its state. The probes themselves can
consume remaining signals and permits.

For a successful `any` on these fixed objects the first ready slot
must win. For `all` every slot must be ready. The reader checks that
every affected consumable object lost exactly one unit, every other
count stayed unchanged and each manual event retained its state.
At least one decrement must be visible. This establishes the effect
only under the lab assumptions of fresh unnamed objects, one approved
wait and no other actor changing their state. A manual event selected
in a corroborated `all` is selected without being consumed.

A missing approval write, probe failure, cleanup failure, inconsistent
state or lack of visible effect leaves the answer unknown. Even a
correct timeout record gets no independent timeout label from these
probes. The child return, PSS states, submitted labels and model
answers never decide which effect the probes establish. Disagreements
remain visible even when the existing lab result is `verification_failed`.

The manifest binds each reference to the same source as the signed
registration through the exact plan bytes and source digest.
The reference evidence ID commits to the request, final head, journal,
slot, claim and owner verdict. Only the controller's answers have
signatures. The lab checkpoint hashes must come from an independently
trusted record. A signature on the answer does not certify the lab
parent, the environment or the underlying evidence.

### Checking the final status of a directory request

[Directory completion checks](BENCHMARK_CORPUS.md#check-directory-completions)
use the result word pair sampled by the issuer and the status and
information dequeued by a second thread. Both observations come from
the same local collector. The issuer samples only after a signalled
event and a reported success or abort. This limits what can be checked
independently of the Win32 result.

The reader requires two distinct directories, two initial pending
observations, consistent event and operation identities, an ordered
issuer clock and successful retirement. A separate check joins both
packets to the private port by association, key and operation context.
The receiver clock must advance in dequeue order. Receipt can precede
or follow the issuer's final read. Packet order does not select a
generation.

The reader interprets the original little-endian words at the captured
pointer width. It compares the full information value with the packet.
On success it also compares the reported byte count within the buffer
limit. On cancellation the information value has no byte-count meaning.
The normalized result is checked only after deriving the terminal
outcome. The response cites the exact submit, result and end lines by
byte range and digest, with the packet index in the end record.

Signed replay supplies the unchanged assessment and the original journal
bytes from the same registration. Repeated questions can use one request
without increasing the source count. Distinct sources with the same run
identifier lose both sets of labels. This check cannot establish why the
I/O ended, which wait consumed a signal or whether a model worker ran.

### Checking wait paths against participant records

The [WCT reference reader](BENCHMARK_CORPUS.md#check-wait-paths-against-participant-journals)
reads a sealed evaluation and separately pinned cooperative mutex
captures. The original WCT bytes in each capture must match a registered
source. When the registration lacks those bytes the corresponding
question stays unknown. Reused runs, process generations or WCT digests
cannot supply additional trials.

The existing [acquisition reader](#cooperative-mutex-lifetimes)
validates the package and reconstructs the actors' call and ownership
intervals. The reference check reads the original WCT nodes and
timestamps directly. It does not take the policy's path classification,
the scenario name or the model response as a label. Both retained
mutex names must match the run and session, even when only one
appears in a wait. The observed object must match the peer's retained
name. Process and thread generations must remain live across the query.

The check leaves one tick of uncertainty across threads. A direct
observation must lie inside both a completed wait call and the peer's
ownership. Reciprocal observations also need two blocked endpoints
and overlapping parallel traversals. Consecutive observations require
the same pair of attempts, adjacent rounds and the planned pause.
Only query overlap is measured. These records cannot establish an
uninterrupted scheduler wait or a permanent deadlock.

The actor reference points to the original acquisition, actor transcript
digests and relevant rounds. Direction zero belongs to the primary
thread. Each direct observation gives the actor's attempt and wait
lines and the peer's acquisition and ownership boundary lines. A
negative reference cites every round and requires an entire participant
journal without a peer call.

### Freezing references before a signed comparison

[Mixed comparisons](BENCHMARK_CORPUS.md#freeze-references-for-a-mixed-cohort)
reuse the three family readers and the existing signed registration.
The verifier supplies a fresh nonce and a pinned plan, controller and
observations. The reference archive retains the exact bytes of that
plan and those observations, the nonce and the approved controller
digest. Its sources are the original wait journals, directory records
and WCT bytes extracted or checked during replay.

The verifier commits to two hashes with one challenge. The first
covers the archive. The second covers the ordered source and question
arrays produced by replay before registration. It includes the
independent decisions, evidence identifiers, native verdicts and
conflict flags. Exclude the later `registration` and `matches_independent`
annotations when checking these arrays in an adjudication report.
The challenge hashes the JSON array containing
`kn.claim_references_challenge.v1` and those two lowercase hashes in
that order. Both array encodings use compact ASCII JSON in emitted
field order followed by one LF.

Each broker receipt binds its signed registration. Replay checks the
challenge against the recomputed hashes before reading the snapshot.
A different interpretation of the same bytes therefore needs a new
comparison. The verifier must retain the approved challenge and
registration digest independently. The records establish neither the
chronology of issuance nor the integrity of the acquisition host.

### Signed evidence review

The [review reader](BENCHMARK_CORPUS.md#time-a-private-claim-review)
first repeats mixed adjudication. It constructs the presentation from
the matched registration bytes through the same observation policy as
the model. Only the selected arm's recorded choices can be added.
The signer commits to the full adjudication digest, the ordered review
tasks including presentation hashes and citations, the verifier nonce,
reviewer public key digest, input channel and view. The review key must
differ from the execution controller's key.

The owner-protected directory receives cumulative
`kn.claim_review_receipt.v1` files. A file contains the binding and
a prefix of the eligible cases with verdict, next step and relative
monotonic intervals. Each file has its own Ed25519 signature and an
independent digest. Replay rechecks the signed execution, recomputes
the presentations and validates case order, disjoint time intervals,
permitted responses and terminal events. A historical prefix cannot
prove whether more decisions arrived later. The signer and measurement
host remain trusted for elapsed time. Console access alone cannot
establish reviewer identity, expertise or attention.

### Binding two review sessions

A [paired review](BENCHMARK_CORPUS.md#compare-two-assigned-claim-reviews)
uses a private `kn.claim_review_assignment.v1` file by default. The two entries bind
the same signed execution and frozen independent references to distinct
reviewer keys and session IDs. One reviewer sees the evidence alone. The
other sees the same questions with one arm's recorded choices. Both use
the same input channel. The evaluator retains the digest before capture.

Each `kn.claim_review_receipt.v2` signature covers the digest of the
entire assignment, including the other participant's role. Capture and
replay reconstruct both sets of displays. Comparison repeats that check
and validates each supplied checkpoint using the key assigned to its
role. Replacing a partner invalidates the original pairing. A declared
missing checkpoint leaves every registered question in the report and
contributes no paired times. An invalid checkpoint fails verification.

The evaluator must establish when the assignment was frozen, who held
each key and whether the participants had seen the answers. The paired
time difference is descriptive. It cannot separate the effect of the
recorded choices from differences between reviewers.

An optional [follow-up rubric](BENCHMARK_CORPUS.md#grade-follow-up-choices)
binds an ordered set of acceptable actions to the independent reference
archive. The evaluator retains the rubric and its digest. Assignment v2
includes only the digest, so the existing v2 receipt signatures cover
the grading criteria without exposing the answers during review.
Comparison v2 verifies the original rubric and reports agreement
separately from verdict accuracy. The rubric requires a nonzero 32-byte
nonce to make guessing small answer sets from the digest impractical.
The verifier checks its encoding but cannot prove randomness, secrecy,
independent authorship or when the labels were chosen.

An evaluator can [sign the reasons for each choice](BENCHMARK_CORPUS.md#sign-follow-up-decisions-before-assignment).
The evaluator replays the reference archive before signing. The signed
record binds the exact UTF-8 draft, a fresh nonce, the plan, controller,
archive and challenge to the evaluator's key. The challenge covers the
archive and the replayed reference decisions. Signing accepts no trial
package or reviewer responses.

Both assignment and comparison verify the signature against a separately
approved key digest. They reject reuse of the controller or either
reviewer's key, an invalid reason, or a decision time later than the
recording time. The recording time must also be no later than the local
verification clock. These checks establish the order of the recorded
values. They cannot establish the identity of the person at the keyboard
or when that person first saw the evidence.

Assignment v2 or v3 commits to the complete signed file through the
existing rubric digest. The reviewer signs the assignment digest. A new
signature with a fresh nonce requires a new assignment, even for the same
draft. Comparison v5 adds the evaluator and draft digests and both UTC
values. It retains the timing fields of the selected review mode.
The reasons stay in the evaluator's private records. Earlier unsigned
rubrics keep their existing comparison formats.

### Isolated review packets

The [isolated workflow](BENCHMARK_CORPUS.md#isolate-the-review-hosts)
keeps adjudication on the evaluator host. The evaluator generates both
sets of displays from the same inputs as a standard assignment. The v3
assignment contains a fresh private nonce so its digest also commits
to an unpredictable value when both session IDs are known. The evaluator
publishes the two packets first and the assignment last. Each reviewer
receives only their assigned packet and independently approved scope and
digest. The assignment itself remains private to the evaluator.

A packet contains the assignment digest, the reviewer's own scope,
the registered count and the exact ordered screens for eligible cases.
The reviewer checks the packet digest, scope, case order, printable
alphabet and view before presenting a question. The trusted digest
identifies the approved wording. A v3 checkpoint signs the scope, both
digests and the cumulative timed responses. The same event validator
runs on both hosts. Only evaluator replay reconstructs the native and
independent answers, regenerates the expected packet and scores the
verified responses. This prevents a locally reissued packet with altered
wording from scoring against the original assignment.

### Console review timing

The optional [console readback mode](BENCHMARK_CORPUS.md#verify-the-console-before-timing-a-response)
is part of the isolated assignment and both reviewer packets. Before
accepting input, the reviewer process compares the ordered question rows
with the active Windows console buffer. It reads the current input queue
without consuming events and stops if a key press is waiting. Neither
screen contents nor queued input become part of the receipt.

The v4 receipt adds `review_ready_ns` to each signed event. The reviewer
and evaluator check that the start, ready and finish timestamps are in
order and intervals do not overlap. The local v2 response summary and
the evaluator's v4 report derive both intervals from these timestamps.
The v4 comparison uses the same paired subsets for presentation and
response costs. Earlier receipts retain their original timing semantics.
The host and clock remain trusted. A successful check describes the
console buffer at readback and cannot attest to physical display or
human attention.

### Review outcomes after follow-up work

A [second pass](BENCHMARK_CORPUS.md#record-the-results-of-follow-up-work)
starts with an isolated reviewer packet and one signed response checkpoint.
The reader verifies the checkpoint against the packet and derives an
ordered subset of questions where that reviewer requested more work.
The reviewer sees the same evidence and, if assigned, the original model
choices. The display also shows the earlier answer and selected action.
The new signature covers the original packet binding and the exact
response digest, so changing the first pass invalidates the second.

Both passes share the ordered event, stop and timing checks. Each
reassessment includes an observation. A failed attempt includes a reason
and has no verdict. The private checkpoint retains the note, while the
evaluator comparison reports only its UTF-8 digest. The evaluator repeats
verification after reconstructing the displays and first-pass results.
An unknown reference cannot earn correctness credit or change the count
of known transitions.

The v6 comparison keeps the original review scores and any rubric
attestation. It measures follow-up intervals separately and computes
combined time question by question. An explicit decision to stop at the
first answer retains its verdict and time. A missing, failed or unfinished
attempt leaves the final verdict and combined time unknown. A completed
second pass can still include abstentions. See the [validation cases](VALIDATION.md#follow-up-work-and-reassessment-on-2026-12-23).

### Replaying supplementary measurements

The [observation workflow](BENCHMARK_CORPUS.md#check-readings-against-retained-observations)
uses the original reference archive and one verified first-pass
checkpoint. Replay retains the parent probe sequences, two-channel
terminal results and participant observations in memory. These private
records stay outside the frozen report and its challenge. The evaluator
projects only the selected slot, request generation or observed path
directions for questions where the reviewer requested more work.
A missing source has no numeric substitute.

A measurement packet binds the signed first-pass digest to the original
reviewer scope, session, assignment and display packet. Its display
vocabulary is limited to checked integers, fixed symbols and fixed text.
The reviewer signs a v2 investigation checkpoint covering the measurement
packet digest, typed values, notes and intervals. Evaluator replay
regenerates the packet independently. The earlier v1 investigation
format remains available for studies without additional measurements.

A v7 comparison requires v2 for each supplied follow-up checkpoint.
A disagreement with a retained value is a scored observation. Invalid
signatures or bindings stop the comparison. The [observation tests](VALIDATION.md#follow-up-observation-checks-on-2026-12-23)
distinguish reading agreement, independent verdict accuracy and the
intersection of both. A correct value establishes agreement with the
selected retained measurement only.

### Comparing access to follow-up evidence

The [four-reviewer workflow](BENCHMARK_CORPUS.md#compare-review-groups-with-and-without-measurements)
uses one v4 assignment containing two isolated pairs. The evaluator
reconstructs both pairs from the same archive and execution package. It
checks the four distinct reviewer keys, the four sessions and two isolation
nonces, matching first-pass displays for each role, the selected arm,
the review mode and the rubric commitment. Both pairs use the digest of
the entire assignment in their packets and signatures. Reversing the
groups after collection changes that digest.

The packet leaves the group label on the evaluator host. A review host
can sign a second pass in either format. At replay the standard pair
must supply v1 investigations. The observed pair must supply v2, which
bind the measurements reconstructed from the archive. Missing checkpoints
are explicit and produce a partial report. Verification errors reject
the comparison.

The [contrast report](VALIDATION.md#review-material-contrast-on-2026-12-23)
retains each pair's results, matches the same role across groups and
computes the difference in advice gaps on common questions. A question
can contribute to a same-role comparison even when the other role lacks
a final choice. It cannot then contribute to the four-person gap.
Distinct keys establish separate signing identities. Reviewer recruitment,
assignment, packet delivery and the timing of disclosure require independent
oversight.

### Joint release of retained measurements

A [v5 assignment](BENCHMARK_CORPUS.md#verify-four-first-passes-before-releasing-measurements)
requires both pairs to finish the first pass. The evaluator verifies all
four checkpoints against the original assignment, reconstructed displays
and assigned keys. It checks the rubric when one was committed. Each
review must contain a decision and a next step for every registered case.
Availability of an independent reference is scored separately.

The evaluator computes `review_set_sha256` over the canonical encoding
of a `kn.claim_review_first_pass_set.v1` record with the assignment
digest and a `first_checkpoints` map. The four keys are the group and role
joined by a hyphen. Each value is the digest of that person's entire
signed first pass. Both v2 observation packets carry the common digest.
Neither packet includes the map. The reviewer checks the separately
accepted set and packet digests before presentation. The existing v2
investigation signature covers the entire packet through its digest.

The evaluator reconstructs the set and both packets when checking
observed follow-ups. A [v2 contrast result](VALIDATION.md#joint-observation-release-on-2026-12-23)
separates the set digest from the roles with verified follow-up checkpoints.
The set can be computed before any packet leaves the evaluator. A verified
role can have a partial or empty checkpoint. This proves which files the
signature covered. Actual disclosure time and access outside the study
remain unobserved.

### Choosing an observation for an inconclusive claim

The optional `plan` member of the v1 investigation report uses
`kn.disclosure_investigation_plan.v1`. It identifies the source schema,
manifest and facts by the same pins as the report. The checker evaluates
one package with up to three image or five IRP claims. It can suggest one
observation and has no budget for additional reads or collection.

An investigation selects every hypothesis. A proposal selects only its
submitted claims, in policy order. The planner groups the inconclusive
ones by their first missing prerequisite. It chooses the group affecting
the most selected claims. Ties favor recorded extent, known change count,
reference qualification, remaining comparison coverage and the original
IRP report, in that order. Reordering a proposal cannot change this choice.

For incomplete comparison coverage the largest missing byte count determines
the suggested review. Ties favor unobserved, unreadable, then excluded bytes.
All three field IDs accompany this choice. Excluded bytes call for review
of the comparison scope. The sizes alone say nothing about the contents of
those ranges. The suggestion cannot change a verdict or combine evidence
across packages.

An investigation stops with `all_claims_decided` or
`package_evidence_exhausted`. A proposal stops with `proposal_verified`
or `proposal_not_verified`. If the selected claims are decisive, the next
observation is null even when a proposed verdict or citation is wrong.
[Selection tests](VALIDATION.md#follow-up-selection-for-package-claims)

### Replaying restored image sweep entries

`ai follow-image` regenerates the investigation from the leased package
and optional proposal. It accepts only `unobserved_range_coverage` for an
inconclusive match over a temporal sweep. The original file hash, schema
and manifest or claim publication digest must match the package.

Both manifests must describe a completed traversal. The restored manifest
must have every observed ordinal, a common reference and contiguous
nonempty ranges in schedule order. Removing only the previously missing
ordinals must reproduce the original canonical manifest, including all
identity fields, timestamps, terminal state and retained row digests.
Both inputs must use the same publication format.

Preview parses these manifests through leased handles. It resolves only
the fixed read-set and reference names under the operator's artifact
directory. The inputs digest hashes UTF-8 starting with
`kn.image_followup_inputs.v1` and LF. For each required relative name in
ascending ordinal string order, append the name with forward slashes,
LF, the lowercase SHA-256 of the file bytes and LF. Input counts and
bytes include the reference and exclude the two separately hashed
manifests. The review digest covers the compact UTF-8
`kn.image_followup_request.v1` object without a newline.

After approval, the original-policy reader uses one closed set of pinned
paths for both replays. The original must reproduce the saved proof digest
and every minimized field. The restored replay must establish complete
membership and reproduce any recorded claim reports. Only its projection
supplies the new counts. The claim policy still checks reference
qualification, differences and comparison coverage. A remaining exclusion
or unreadable byte prevents a positive match.

The `kn.image_followup_receipt.v1` object includes both proof hashes.
`result.updates` concerns only the selected match. Each evidence ID hashes
four UTF-8 strings joined by LF without a final newline, in order
`kn.image_followup_fact.v1`, `review_sha256`, `restored_proof_sha256`
and a JSON pointer relative to `result.observation`. Verification rebuilds
the entire receipt. The check establishes consistency with the declared
recording. It cannot authenticate the collector, prove journal membership
or establish an atomic image or execution.
[Command limits](COMMAND_REFERENCE.md#check-restored-image-sweep-entries)

### Replaying a selected IRP report

`ai follow-irp` reopens the private package and regenerates the investigation
for each invocation. Only a raw `kn.irp_capture.v2` package with a selected
`capture_time_claim_report` observation qualifies. A proposal narrows the
selection. A saved plan cannot choose files or initiate a replay.

Preview opens the operator's publication and optional reference with
read-only sharing. The `kn.irp_followup_request.v1` object binds their
file hashes to the capture digest, package hashes, complete investigation
digest, optional proposal digest, selection and budget. The review digest
is SHA-256 of the request as emitted in compact UTF-8, without a newline.
The preview makes no assertion about the report's contents.

Run, verify and resolve compare this digest with the operator's approval before
parsing the publication. They use the open handles for one original-policy
replay. The embedded capture must reproduce the saved raw replay digest
and the recorded report must match the recomputed report exactly. Removing
the new counts from the projection must restore the package facts byte
for byte, including reference status and coverage. A new reference cannot
silently improve the old inventory.

The `kn.irp_followup_receipt.v1` receipt retains the request, replay
digests, report digest and seven claim counts. Only selected unresolved
claims get new verdicts. Positive omitted or contradicted counts support
the corresponding claim. Zero refutes it within the recorded scope.
Each evidence ID hashes four UTF-8 strings joined by one LF with no final
newline. In order they are `kn.irp_followup_fact.v1`, `review_sha256`,
`recorded_report_sha256` and the JSON pointer relative to `observation`.
The old proposal and package remain unchanged.

Verification reconstructs the receipt from independently supplied inputs
and approval. The verification digest covers the canonical receipt without
its line ending. The check establishes reproducibility under the recorded
policy. It cannot authenticate the collector, prove when the publication
was made or establish journal membership. No live source, model or transfer
is involved. [Operator procedure](COMMAND_REFERENCE.md#replay-a-missing-irp-report)
and [verification results](VALIDATION.md#reviewed-irp-report-replay)

### Resolving follow-up claims

The `followup_resolution` capability covers the two historical replays
above. Each `resolve` invocation repeats the same approval, input and
receipt checks as `verify`. The reader compares the entire saved receipt
with the new one before opening a revision. It derives verdicts and
evidence IDs from the replay. No field of the supplied receipt selects
a path, grants approval or supplies evidence to the checker.

The `kn.followup_resolution.v1` record binds the package, exact
investigation, original proposal if present, review and receipt. Only
previously inconclusive claims selected for this operation appear in
`updates`. The old proposal keeps its original check. Agreement with
later evidence is a separate comparison. The stop reason is
`updated_claims_decided` if all updated claims have a decision and
`evidence_exhausted` if any still lack evidence. Neither reason describes
unselected claims or the validity of a proposed answer.

The optional `kn.followup_claim_proposal.v1` binds both review and
receipt digests. The checker uses the same citation and verdict rules
as for package claims, with the scope restricted to updated hypotheses
and their new evidence IDs. Pointers refer to the resolution's
`observation`. The revision digest covers all supplied UTF-8 bytes,
including whitespace. Each report stands alone. No result rewrites
the earlier investigation or starts a new operation.
[Command and file format](COMMAND_REFERENCE.md#resolve-claims-after-a-follow-up)
and [validation](VALIDATION.md#follow-up-claim-resolution)

### Recovering missing journal records

Event, semaphore and directory request investigations can suggest one
`restore_same_journal` observation. The planner considers only selected
inconclusive claims, in policy order. A complete journal, a deferred
replay or an incorrect citation on an established claim cannot trigger
a new observation. The suggestion describes a possible source of
evidence. It has no permission to collect data or run a command.

The planner uses the remaining operations in the original plan.
A skipped wait has no second snapshot. A rejected directory submission
can still have outstanding close results. Shared wait qualification
can depend on later records from another member after the selected
request has closed. A timeout recorded for a wait on events or
semaphores cannot establish which slot won.

The operator specifies each input file. On Windows the reader holds
the local parent directories and opens the inputs without sharing write
or delete access. The original reader checks the incomplete journal,
its pin and any original proposal. The review binds that investigation,
the issuer, selector, source, hashes and the mapping of retained records
to the complete copy. Every retained line must match byte for byte at
its original sequence number, including lines after gaps, the original
line terminators and any initial BOM. An uncommitted tail must match
the start of the next sequence after the last retained record.

The review hash covers the compact ASCII JSON serialization of the
`kn.journal_followup_request.v1` object in emission order with a final LF.
It covers the two file digests and the exact original proposal digest
when supplied. Preview checks this correspondence before any restored
claim evaluation. After separate approval the original policy replays
the complete copy once. It must end with a committed terminal record
and have no sequence gaps. The original format limits still apply.
Complete framing can coexist with an unavailable result.

`run` publishes a new private receipt of at most 128 KiB. Both
`verify` and `resolve` regenerate it from the inputs and approval and
compare every byte. A supplied receipt never selects an input path
or policy. Only previously inconclusive claims selected by the
observation appear in `updates`. A prior prediction can agree with
later evidence while retaining its original failed check. If more
records change a previously decisive selected verdict, the receipt
records both verdicts and their separate IDs in `changed_prior_verdicts`.
Revised proposals bind the review and receipt hashes and must cite
the complete copy's evidence. Matching retained bytes cannot
authenticate the producer or establish the origin of newly supplied
records.
[Review a restored journal](COMMAND_REFERENCE.md#check-a-restored-journal)

## Replayed image sweep graph

`!kmon graph <sweep.knsweep> /json` projects a successful original-policy replay
as `kn.image_sweep_graph.v1`. It connects the sweep assessment, manifest, declared
target context, exact reference artifact, slice recipes, published read archives,
slice observations and executable-range comparisons. Every node and `derived_from`
edge names a retained artifact digest, a JSON pointer where applicable, the
original slice ordinal and observation interval. Binary references have no JSON
pointer. These are provenance edges; no callback, dispatch, execution or writer
relationship is inferred from an image difference.

Range nodes report compared, changed, excluded and unreadable ranges and byte
totals from newly recomputed comparisons. A failed original reference qualification
cannot become a graph match. Missing slices remain unobserved in the sweep
assessment. A missing raw archive has no retained-archive node, even when a recipe
still contains enough original reads to replay; publication completion remains
separate from comparison completion. Missing/corrupt declared artifacts or failed
replay produce neither a materialized graph nor a successful assessment.

Graph IDs bind the graph policy, exact manifest digest and recomputed proof.
Even a shared reference digest does not merge target nodes across sweeps. The
target identity remains collector-declared, and the monotonic interval describes
observations, not a pinned mapping lifetime. The graph establishes neither
approved distribution provenance nor collector authenticity.

The existing bounded graph query handles both graph kinds. A sweep projection
admits at most 256 nodes, 512 edges and 2 MiB of provenance/detail JSON, in addition
to the replay input limits. Oversized projections fail explicitly; replay remains
available separately. Cursors bind the graph, root, depth and record limit.
`/budget-ms` covers materialized traversal only, not reference I/O or policy
replay. Page/depth completion is unrelated to target or publication coverage.
The legacy `.kncase` graph contract is unchanged. Qualified cross-bundle
process/mapping/code-version joins and relationships to callback/dispatch evidence
remain P07 work; global P06 retention and native lifecycle gates remain open.

## Typed translation receipts

`IObservationSource` distinguishes virtual and physical address domains.
Physical admission uses an explicit 32..52-bit address ceiling and does not apply
virtual canonicality or user/kernel classification to a physical address. A
changed address descriptor, domain, residency policy or other source contract
invalidates the current read even if its source ID stays the same. The caller
must still serialize contract/lifecycle changes; these checks do not create a lease.

`TranslateObservedAddress` reads every PML5/PML4/PDPT/PD/PT entry through one
recorded physical source and operation budget. Its root carries source, target,
address-space, root and epoch identities; the operation's target labels must
match. Each `kn.translation_receipt.v1` contains entry addresses, raw values and
the original read receipts, including failures. The walker supports 4 KiB,
2 MiB and 1 GiB leaves, validates fixed reserved/alignment bits, and applies
MAXPHYADDR, NXE and 1 GiB checks when that target context is known.

Every successful path is read again, in root-to-leaf order, within the same
budget. A changed root/epoch, changed entry, incomplete read, cancellation,
deadline overrun or missing receipt withholds the mapping and permission result.
Both versions of a conflicting entry remain in evidence. Matching rechecks do
not rule out ABA, pin mappings or establish an atomic snapshot.

Paging write/user bits are reduced across all levels; any upper NX bit denies
the paging execute attribute. Unknown architecture context yields nullable
permissions. These are paging-chain attributes, not effective CPU access or
execution evidence: CR0.WP, CR4 features, CPL, protection keys, second-stage
translation and other access controls are not evaluated. The decoder assumes
ordinary IA-32e physical addresses; encrypted-address encodings and EPT/NPT are
not additional supported profiles. See the
[Intel system programming manual, paging and access rights](https://www.intel.com/content/www/us/en/developer/articles/technical/intel-sdm.html).

The root callback checks retained provider metadata; acquisition that establishes
that context belongs in the provider's own evidence/budget. Native live root
acquisition, lifecycle leases and scanner migration remain open. The current
saved-dump command records either the caller's range (`/receipts`) or both file initialization and that range (`/init-receipts`).

Virtual image-recipe capture rejects physical sources and stops after a source
contract change or deadline overrun. The v1 recipe format refuses an overrun
flag it cannot preserve. Runtime sample availability also requires a completed,
identity-qualified read without cancellation or an observed overrun.

## Native read status transport

ABI 17 retains all existing IOCTLs and layouts. The optional
`KNDBG_VERSION_FLAG_READ_OBSERVATION` advertises `IOCTL_KNDBG_READ_OBSERVATION`
(function 0x818, buffered, read access). Version 1 accepts a fixed 64-byte request
and returns a 96-byte header plus the transferred bytes, at most 4 KiB. Kernel
virtual, identity-qualified process virtual and regular physical reads have
separate kinds. Reserved fields, exact version/size, request echo and returned
length are checked. The collector connection epoch is echoed for correlation;
the driver does not authenticate that client-supplied epoch.

Delivery success means the envelope arrived. Its NTSTATUS remains the original
operation result; partial/failing copies retain their reported transferred count.
Outer failures retain the raw Win32 transport error and an unknown copy count.
The result distinguishes an unknown copy attempt from a known false flag.
Explicit identity-mismatch and policy-denial flags remain `identity_changed`
and `policy_denied`; neither can authorize an alternate-source fallback.
Structurally bound but contradictory success/count pairs retain their raw status
and count while withholding bytes from parsers. Valid partial prefixes remain
sparse evidence and cannot enter an exact parser read.

The WDM handler copies the buffered input before clearing its bounded output.
It checks IRQL before lookup/attach/copy, references the expected process object,
matches PID/EPROCESS/creation, and pairs attach/detach and reference/release on
success, failure and exceptions. The device retains its SYSTEM/Administrators ACL
and the new IOCTL requires read access. No mutation or MDL fallback is introduced.
Virtual reads require explicit residency consent. The existing
[`MmCopyMemory` contract](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-mmcopymemory)
requires a nonpageable destination and IRQL at most APC_LEVEL, reports bytes copied
on failure, and may make virtual memory resident. Physical reads use that routine's
regular-memory behavior; no MMIO mapping fallback is added.
[`METHOD_BUFFERED`](https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/buffer-descriptions-for-i-o-control-codes)
shares one kernel buffer between input and output. The process copy is kept within
a short [`attach/detach` interval](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-kestackattachprocess).

`DeviceClient` must first qualify the driver version. Close or a failed version
query clears the optional contract. A qualified older driver uses the original
IOCTL and explicitly marks raw NTSTATUS unavailable; a legacy failure does not
invent transferred bytes. An advertised extension's failed or malformed reply
does not trigger a legacy retry. `NativeObservationSource` uses this path and
also supports a PID/EPROCESS/creation-bound process source. Existing direct
read/fallback call sites are not automatically migrated. Object identity binding
does not pin virtual mappings, establish a boot/VM identity, authenticate the
kernel, or prove execution. Native driver load/lifecycle validation remains a
separate gate from the transport's synthetic tests and driver build.

## Process cross-view qualification

`!hiddenproc` first discovers PID candidates from ActiveProcessLinks, SPI,
Toolhelp, handle owners and CID entries. Those observations and image labels
remain discovery hints. A second, bounded comparison binds each admitted
candidate to `(PID, EPROCESS, CreateTime)` before and after fresh kernel/SPI/
Toolhelp inventories. Each boundary sample brackets lifecycle reads with repeated
identity reads and CID resolution. No fixed EPROCESS layout or reserved SPI
creation-time offset substitutes for a missing symbol field.

The kernel walk requires unique PIDs, bounded canonical pointers from the active
address descriptor, reciprocal back links, return to the list head and unchanged
head links. A sampled cross-view discrepancy requires all three comparison
inventories to finish, matching lifetime samples, readable ExitTime/ActiveThreads
at both boundaries and no observed exit/delete/rundown transition. Kernel-only
candidates also require stable AuxiliaryProcess state. Confirmed auxiliary
clones, terminating objects and reconciled candidates remain auditable records.
Missing fields, failed reads, identity changes and budgets produce `unverified`.
SPI and Toolhelp share a process-list dependency and do not count as two
independent proofs. Equality of sampled fields is not an atomic snapshot or an
authentication of a potentially compromised kernel.

At most 128 candidates enter confirmation per scan under a cooperative
five-second budget. CLI and KMON each retain a session scheduler across scanner
instances, bound to the device connection epoch. Pending candidates rotate after
each actual attempt, including failures; unattempted selections keep their place.
At least three of four selection slots serve the oldest queue entries; new
API-unlisted candidates may use the fourth. Departed candidates are pruned.
The queue stores PID scheduling hints, never lifetime samples or identity proof.
Every batch starts with fresh before/after state and fresh inventories.

Recent inventory/lifetime costs reduce the batch size and reserve time for the
comparison and after reads. The before phase has its own smaller deadline;
in-flight IOCTLs and API calls are not interrupted, and discovery remains outside
the qualification budget. Cancellation and source replacement leave unfinished
candidates unverified; a source replacement invalidates all claims in that batch.
The additive `scheduling` report retains candidates, selected/attempted/deferred
counts, completed boundary attempts and maximum served/pending queue waits.
These are queue service metrics, not successful lifetime revisit measurements or
an achieved latency SLO. Excess candidates stay in the result. The
additive `lifetime-cross-view-v2` policy in `kn-live-dbg.hidden-process.v1` separates
discovery membership from qualification views, before/after samples and failure
reasons. Unknown lifecycle values are null inside qualification; legacy scalar
fields require their `has_*` flags. `inventory_complete` describes discovery;
`coverage_complete` also requires no unverified candidates. Neither establishes
that every hidden process was discoverable. Raw backing reads, generic proof
ledgers and offline replay for this scanner remain open.

KMON emits admitted discrepancies as `process.hidden` with a sampled-discrepancy
summary, and unverified candidates as `coverage.process_cross_view`. Candidates
without a bound lifetime are emitted per scan; a PID alone cannot deduplicate
them across scans. Only admitted lifetimes enter suspect tracking. A subsequent
raw EPROCESS capture is explicitly outside the qualification window and does not
extend its lifetime guarantee.
No state establishes deliberate hiding, execution, a writer or an actor.

## Native execution evidence levels

The selected native user-evidence adapters now emit `kn.execution_evidence.v1`.
TLS/VEH/VCH registrations, configured debug registers and APC argument candidates
remain X0 references. Thread-start metadata, raw stack values, queued APC routines,
saved trap context and captured PSS context are X1 metadata when their declared
scope is available. Neither grade sets `execution_observed`, `write_observed`,
`control_flow_observed` or `actor_attributed`. Unknown source kinds, process
identity, address formats or required captured-context fields stay `unqualified`.

PSS conversions preserve thread creation time, capture time and pointer storage
width. The [PSS thread entry contract](https://learn.microsoft.com/en-us/windows/win32/api/processsnapshot/ns-processsnapshot-pss_thread_entry)
defines those timestamps and a captured context; it does not supply a current
CPU identifier. The adapter therefore keeps CPU/code-version fields null and
does not promote a saved RIP to an X2 CPU execution sample. Missing context
timestamps and reversed creation/capture order remain unqualified. The selected
native user readers still use their explicit legacy LA48 address format; the
assessment reports that assumption and does not extend their live LA57 support.

Hunt exports up to 128 typed native observations per process with total and
truncation fields. KMON retains the existing `process.execution` event category
for compatibility, but summaries and `execution_evidence_json` identify the
actual reference or metadata kind. These are deduplicated reference records,
not a complete instruction history; known PSS thread generations participate in
the key. VAD correlations use `execution_reference_observed`, `wx_reference_observed`
and `permission_range_reference_observed`; the corresponding legacy execution
booleans are false. Detection heuristics still use those reference correlations.
Trace/VMI producers, X2-X4 validation, additional runtime layouts and game-object
lifetimes remain separate work.

### CLR method ranges in hunt output

The user-mode tracker collects CLR declarations for a watched PID and process creation
time. Runtime method load and unload events use IDs 141–144. Runtime v0
inventory events use IDs 137–140. The separate rundown provider uses IDs
141–144 for start and end inventory. Both inventory directions describe
methods present during enumeration. The decoder checks the provider, task,
opcode, event ID, version and payload length.

| Manifest version | Range identity fields |
| --- | --- |
| v0 | Method ID, module ID, start, size, token and flags |
| v1 | v0 fields and CLR instance ID |
| v2 | v1 fields and ReJIT ID, including an explicit zero |

Hunt JSON keeps the `execution_evidence.runtime_ranges` count and adds
`runtime_method_ranges` for the retained declarations. Each row gives its
provider, event ID, version, load or rundown origin, observation FILETIME
and range identity. Unsupported fields appear as JSON `null`. Addresses
and 64-bit IDs use hex strings. The FILETIME uses a decimal string. The
`jit_flag` field mirrors bit 0x8 of the reported method flags. The output
also gives collection availability, truncation and failure count.

The tracker uses event timestamps to order declarations at a start address.
An older unload leaves a newer observation in place. An unload whose extent,
flags or generation conflicts with the current record fences the cache through
the conflict and requests fresh inventory. Matching unloads retain a
tombstone with the declared identity and extent. Collection loss also
invalidates positive coverage. These rows establish what the CLR declared
during observation. Matching the code bytes to a historical CPU sample
requires separate capture-time evidence.
[.NET runtime event manifest](https://github.com/dotnet/runtime/blob/d7a6547f2a039031d9c29180bb95541a06a86276/src/coreclr/vm/ClrEtwAll.man)

Saved CPU profiles can use the same declaration reader. A sample is attributed
to a reported method only when an actual matching load and unload surround it
within a file-local process generation. The native page preserves both
original method record ordinals and the sample's offset. The normalized
query carries this reported method separately from verified code identity.
[Saved CLR method evidence](TRACE_IMPORT.md#match-a-cpu-sample-to-a-clr-method)

### Managed thread sampling

In the [managed sample experiment](TRACE_IMPORT.md#managed-thread-samples-from-a-separate-process),
Python holds the approved collector image, checks the file identity of the
running process and records its lifetime. The [collector](../tools/ManagedSamples/Program.cs)
keeps the [target](../tools/ManagedSamples/Target.cs) process and main
thread handles from before session start through exit. It checks the image
path, thread owner, creation times, wait states and exit codes. A random
challenge binds two marker payloads to the command sent after startup.
The target waits for the collector to stop and drain the session before
exiting. QPC orders observations and events. Windows creation and exit
times constrain lifetimes separately.

TraceEvent reads the live session bytes in memory. It checks the method
token against the build and uses a temporary ETLX index to resolve stack
leaves. The collector hashes sorted tuples of QPC, sampled thread ID,
sample type and leaf address, including duplicates. The tuple uses little
endian fields of 8, 4, 4 and 8 bytes. A missing leaf contributes zero.
Only newly captured data takes this path. Python publishes the NetTrace
and the receipt into a new directory and reopens both for comparison.

The [Python reader](../tools/managed_sample_trace.py) handles a restricted
[NetTrace format](https://github.com/microsoft/perfview/blob/main/src/TraceEvent/EventPipe/NetTraceFormat_v5.md)
with a v4 header, x64 stacks, compressed events and a final sequence
point. Limits include 4 MiB and 32,768 events. The v1 through v6
comparisons accept one sequence point and up to 4,096 samples. The
[arithmetic comparison](#arithmetic-observations-in-two-processes)
also handles intermediate sequence points. The reader
compares counts, marker ticks, method fields and the stack digest.
It counts gaps per recording thread, separately from the thread sampled.
A gap, reported loss, overlapping load or unresolved method transition
withholds offsets throughout the recording. A positive association needs
a sample on the target thread strictly between the marker calls and after
the sole matching JIT load. The method's upper address bound is exclusive.

Both decoders use the same session. They give no independent observation
of the code bytes or mapping at the sampling instant. The recorder CPU
cannot establish the sampled thread's CPU. CPU, VTL, address space and
code version remain unverified. The result stays outside the normalized
execution claims.

#### Observing the owned JIT method

The [optional code comparison](TRACE_IMPORT.md#compare-the-jit-code-around-managed-samples)
uses a second, short EventPipe session during preparation. Its
[method load](https://learn.microsoft.com/en-us/dotnet/fundamentals/diagnostics/runtime-method-events)
must identify the expected namespace, method, token in the collector build
and method handle reported by the child on its main thread. Only this
live session supplies the address for the [reader](../tools/ManagedSamples/CodeWindow.cs).
The two sessions can stamp the load at different QPC ticks. Both must
lie within preparation and agree on the method, including the flags.

The collector retains the original child process handle. It queries
the mapping with [VirtualQueryEx](https://learn.microsoft.com/en-us/windows/win32/api/memoryapi/nf-memoryapi-virtualqueryex)
before and after each [read](https://learn.microsoft.com/en-us/windows/win32/api/memoryapi/nf-memoryapi-readprocessmemory).
The entire method must fit within one committed, readable executable
private or mapped region and at most 1,024 bytes. A short read or a
mapping change during a read fails the capture. Each observation records
its own QPC interval, region, allocation, protection, bytes and SHA-256.

The first observation precedes release. At each of two checkpoints
the target emits an event and waits for a numbered reply. The collector
checks liveness and reads the method before replying. The target records
resumption and continues. The last observation follows the final work
marker. Before stopping the session the collector sends the child the
SHA-256 of the compact UTF-8 `code_window` object in receipt field order,
without a trailing newline. The child emits that value into the main
recording. The digest covers the challenge, identities, preparation
details and four reads. It detects a report-only substitution even if
the caller refreshes the file hashes.

Replay orders the reads against both sets of markers. A sample must be
strictly inside a work interval. The result identifies the observations
that bound it. Stored addresses never drive a live read during replay.
The two traces share a producer and the digest is unsigned. Consistency
cannot exclude a brief code change or remap between observations. The
reader leaves runtime mapping, CPU execution and collector authentication
unverified.

#### Signed managed collector launches

In [supervised mode](TRACE_IMPORT.md#verify-a-signed-managed-collector-launch)
the trusted [Python parent](../tools/managed_sample_supervision.py)
keeps the approved image open and checks the running collector's file
identity. Before session start the collector reports its child's process
and thread IDs, two handle values and a fresh 16-byte ticket through
a private pipe. The parent [duplicates the handles](https://learn.microsoft.com/en-us/windows/win32/api/handleapi/nf-handleapi-duplicatehandle)
from the collector with limited query and synchronization access. It
checks the target image path, thread owner, IDs, creation times and
liveness. Only then does it return the ticket and the independently
chosen challenge. The target emits the challenge on its own main thread
before the workload. Both decoders check the marker.

After collector exit the supervisor observes both target exits through
the same handles, including exit status and creation times. It compares
the collector's report to those observations and replays the held trace
bytes before signing. Replay checks the observed lifetimes, QPC ordering,
marker and challenge again. A file hash alone cannot certify a launch.

The v3 envelope has exactly four fields, `schema`, `body`, `public_key`
and `signature`. The [Ed25519 signature](https://cryptography.io/en/latest/hazmat/primitives/asymmetric/ed25519/)
covers the ASCII domain `kn.managed_supervision.v1`, one zero byte and
the compact ASCII JSON body in stored field order with a final LF.
The body contains the three policy values, the independent target record
and the complete v1 or v2 run including the recording hashes. Verification
requires an external pin for the raw public key and the approved collector
hash. A supervised marker also prevents treating an extracted inner run
as an ordinary unsigned recording.

The verified facts have separate result fields for the signature, launch
and target lifetime. The supervisor cannot attest to all runtime modules
or the integrity of the host. `collector_authenticated`, `runtime_attested`
and `execution_observed` stay false. The verified level stays
`unqualified` even with matching samples.

#### Sampled JIT versions

In [version mode](TRACE_IMPORT.md#compare-sampled-jit-versions), one
continuous EventPipe session records the owned thread and all JIT loads.
The [collector](../tools/ManagedSamples/VersionWindow.cs) opens a separate
JIT session before preparation and before each of four work intervals.
It stops and drains each session while the child waits for a reply.
Only these live sessions supply addresses. The collector reads up to
eight bodies of `ComputeVersion`, each at most 1,024 bytes, through the
original child handle. Each stop includes all previously seen bodies.
The regular sample and single-body modes still use `ComputeSample`.

The version archive starts with `KJV1`. Each of the five NetTrace streams
has a little-endian 32-bit byte length and a 4 MiB limit. The reader
requires all five and an exact end of file. The target commits to the
observation record in the main stream. This includes each session hash,
its load records, counts, all reads and the owner identifiers. The v4
supervisor envelope uses the v3 field layout with the domain
`kn.managed_supervision.v2`, a zero byte and the encoded body. Its inner
run uses `kn.managed_version_run.v1` with a v3 controller. The signed
mode, main stream and version archive must all agree before publication
of the receipt and again during replay.

The [second reader](../tools/managed_sample_versions.py) reconciles both
sets of TraceEvent declarations with the raw records. It checks target
identity, method, module, runtime instance, token, ReJIT ID, flags and
address range across sessions. Worker threads may report loads in a
different order. Each pair of timestamps must fall in the same session
window. The preparation records must also fall within the preparation
call. A new load does not retire a previous body.

Only a leaf on the target thread strictly inside a work interval can
receive a method offset. Its body must already have a read at the start
and an identical read at the end. A change confined to the queried
region size suppresses that pair and is reported separately. A change
to other mapping fields or bytes, overlapping ranges, unresolved loads
or reported loss suppresses all associations. Contradictions between
decoders or a missing required input prevent verification.

The two sample ordinals in a successful comparison refer to different
byte sequences at disjoint ranges. Both load timestamps for the second
body must fall strictly between those samples. This records a change in
sampled ranges. It cannot exclude transient changes, identify the exact
switch instant, prove a same-address remap or establish CPU execution.

#### Collectible module generations

The [address reuse comparison](TRACE_IMPORT.md#check-address-reuse-after-module-unload)
indexes four successive loads by their place in a sequence of handshakes.
The [target](../tools/ManagedSamples/ReuseTarget.cs) creates a collectible
assembly load context for each, using only a fixed assembly embedded in
the approved executable. It alternates the methods `First` and `Second`.
The [collector](../tools/ManagedSamples/ReuseWindow.cs) holds the same
child and thread handles throughout. One EventPipe session spans all
four lifetimes. Each generation also has a load session and a second
session covering work and retirement.

Six checkpoints per generation bound preparation, work and retirement.
The first short session supplies the address of the method just prepared.
The collector verifies the method handle and token from the child, then
reads the code and queries its memory region before and after work.
Only then can the child request unload. [Assembly unload is cooperative](https://learn.microsoft.com/en-us/dotnet/standard/assembly/unloadability).
The child returns from the call frame holding the delegate and performs
3 to 12 collections with finalizer waits. A surviving long weak reference
prevents a successful release. After release the collector queries the
former range without reading its bytes. The
[memory state](https://learn.microsoft.com/en-us/windows/win32/api/winnt/ns-winnt-memory_basic_information)
must be free or reserved across the whole body before the next load.
The report distinguishes these states.

The v5 signed envelope uses the v3 field layout with the domain
`kn.managed_supervision.v3`, one zero byte and the encoded body. It
contains a `kn.managed_reuse_run.v1` run with a v4 controller. The
`KJR1` archive contains eight original streams in generation order,
each preceded by a little-endian 32-bit length and limited to 4 MiB.
The main marker commits to the target and session identities, embedded
assembly digest, individual trace hashes, loader records and observations.

The [reader](../tools/managed_sample_reuse.py) compares TraceEvent and raw
records for the assembly load, module load, domain link, JIT load, module
unload and assembly unload. The [loader events](https://learn.microsoft.com/en-us/dotnet/framework/performance/loader-etw-events)
must agree in both sessions for their phase, including payload hashes.
Each pair of timestamps must be inside the corresponding checkpoints.
The two unload events must share a writer thread distinct from the
workload thread. This establishes an enclosing module lifetime. It does not
require a separate method unload event. An unrelated dynamic helper
unloaded before preparation can previously have used the same address.
An overlapping lifetime with unresolved identity prevents association.

Only samples strictly within the current work interval and method range
can receive an offset. Loss, conflicting reads or incomplete evidence of
release suppress all associations. The witness prefers two identical
leaf addresses when available. A match remains an unqualified thread
sample comparison. Neither uninterrupted mapping identity nor execution
of particular instruction bytes is established.

#### Dynamic method lifetimes

[Individual method tracking](TRACE_IMPORT.md#check-individual-dynamic-method-unloads)
keeps a delegate alive in the same dynamic module through four compile,
work and retirement cycles. The [workload](../tools/ManagedSamples/UnloadTarget.cs)
uses [compiled expressions](https://learn.microsoft.com/en-us/dotnet/api/system.linq.expressions.expression-1.compile?view=net-10.0).
[DynamicMethod.MethodHandle](https://learn.microsoft.com/en-us/dotnet/api/system.reflection.emit.dynamicmethod.methodhandle?view=net-10.0)
is unsupported. Each expression name carries the collector challenge
and an index. Before the first read, the [collector](../tools/ManagedSamples/UnloadWindow.cs)
checks the arithmetic result and the runtime's JIT start and verbose
load for that name, thread, method ID, module ID and CLR instance.

The collector reads only the observed body of its waiting child before
and after each work interval. It then requests release. The child
returns from the frame holding the delegate and waits for collection,
checking a long weak reference to its method. A later query records
the state of the former range without reading its contents. A committed
page is compatible with a method unload. The event and the page query
answer separate questions.

The signed v6 envelope uses `kn.managed_supervision.v4`, one zero byte
and the encoded body. It contains `kn.managed_unload_run.v1` with a v5
controller. `KNE5` carries the continuous trace, the `KJU1` archive
and the controller. The archive has eight length-prefixed NetTrace
streams in entry and retirement order, with the same size limits as
the [collectible module archive](#collectible-module-generations).

The [reader](../tools/managed_sample_unload.py) checks the module link
of the retained delegate and compares the typed events against the raw
payloads. In the [runtime manifest](https://github.com/dotnet/runtime/blob/v10.0.16/src/coreclr/vm/ClrEtwAll.man),
145 records JIT start, 143 records verbose method load and 144 records
verbose method unload. Both streams must place each event strictly
inside the matching checkpoints. The load and unload payload digests
must agree. Both unload records must identify the same writer, distinct
from the workload thread. Each physical writer's clock must follow its
own sequence, even when events from other writers interleave.

An overlapping helper retirement can be set aside only if both
recordings corroborate it within an earlier retirement interval, with
distinct method and module IDs. An unresolved overlap, a missing
unload, loss, a reversed writer clock or a read discrepancy suppresses
all associations. For a pair the reader requires reuse of the same
numeric identity and address, different observed bytes in the overlap,
and a sample in that overlap from each work interval. A witness points
to the two samples and the intervening unload and reload. These are
thread samples. The observations cannot establish continuous mapping
identity, exact sample-time bytes or actual CPU execution.

#### Arithmetic observations in two processes

The [signed arithmetic comparison](TRACE_IMPORT.md#cross-check-arithmetic-thread-samples-with-etw)
runs six calculations in a supervised child. It derives a run GUID
from the first 16 bytes of SHA-256 over the supervisor challenge and
the collector challenge, concatenated as 64 and 16 lowercase hexadecimal
characters. The GUID uses Windows byte order. Each method name includes
that GUID and the one-based serial. A sibling remains live in the same
dynamic module throughout the run.

The [child](../tools/ManagedSamples/ArithmeticTarget.cs) uses the
[private ETW session](../tools/HuntClrWorkload.cs). The collector uses
one continuous EventPipe session and two short sessions per method.
Its read address comes from the short session's named CLR load.
It reads the child before releasing it to calculate and after the child
reports completion. The child reads its own code immediately around the
calculation. The collector hashes the closed ETL before committing its
observations to the continuous NetTrace. The supervisor checks the four
files, process and thread lifetimes and both decoders before signing.

The signed v7 receipt uses the domain `kn.managed_supervision.v5` followed
by one zero byte and the encoded body. A `kn.managed_arithmetic_run.v1`
contains a v6 controller. `KNE6` transfers the main trace, the `KJA1`
archive of twelve length-prefixed sessions and the controller. The private
ETL is a separate file capped at 8 MiB. Its digest and the twelve session
hashes are part of the code window commitment.

The [reader](../tools/managed_sample_arithmetic.py) checks all JIT starts
before all loads within the same preparation checkpoints. It compares the
method identity, address, length, flags, retirement writer, read order,
digests and region fields. Thread offsets use the strict inner calculation
interval and the matching method range. Contradictory identities prevent
replay. Missing unloads, losses or observer disagreement suppress offsets.
The nested ETL report retains its separate CPU coverage and source pins.

Arithmetic mode supports up to 16,384 samples and 32 sequence points per
NetTrace. The [NetTrace sequence point rules](https://github.com/microsoft/perfview/blob/main/src/TraceEvent/EventPipe/NetTraceFormat_v5.md)
bound each interval's event times and stack references. The decoder
resets stack IDs at each boundary and records the interval on each sample.
It carries forward each writer's sequence bound to avoid counting a
reported gap again at the next event. Restarts, counter wraps and stale
stack references are rejected. Both processes rely on the same host and
runtime. The comparison cannot establish exact sample-time code or
independent CPU execution.

### Matching two arithmetic recordings

[Optional v8 replay](TRACE_IMPORT.md#compare-a-signed-arithmetic-run-with-a-merged-etl)
keeps the v7 capture and its signature domain. The reader holds a separate
ETL of up to 512 MiB with a distinct SHA-256. Both files pass through the
same native reader and Windows XML decoder. The [comparison](../tools/managed_sample_profile.py)
uses the run derived from the supervisor and collector challenges.

Each of six generations contributes a JIT start, load, unload, calculation
and two code observations. The comparison keys these events by generation
and role. Actor IDs, marker fields including embedded QPC values, code
digests, mapping fields and decoded CLR properties must agree. File
ordinals belong to their respective ETLs. Session headers can timestamp
the same event differently. Replay reports how many differ and the
largest absolute difference in QPC ticks.

Both ETLs must use the signed frequency. Within a generation every JIT
start across the ETLs and EventPipe sessions precedes every load in the
signed preparation interval. Each ETL orders the reads around the same
calculation. Both final code markers precede the signed completion
checkpoint. Unloads fall inside the signed retirement interval. The
reader checks ordering directly without estimating a clock offset.

The merged ETL must place the process and thread starts after launch and
before the supervisor observed both live handles. The thread and process
must end in that order after recording stopped and before the collector
observed exit. Another boundary for either ID inside this interval makes
the association ambiguous. The [CPU window check](TRACE_IMPORT.md#find-cpu-samples-around-arithmetic-address-reuse)
also checks the scheduler and native page replay. The comparison preserves
both sets of sample locations even when the offsets differ. The merged
producer remains unauthenticated. A match leaves execution, runtime
integrity and sample-time bytes unverified.

### V8 code records in saved profiles

The offline trace query accepts the Windows V8 text profiler and its x64
binary code log. The original sample PC, logger time and physical record
number remain available even when a JS function cannot be assigned. The
reader tracks range replacement, relocation, deletion and deoptimization.
An optional, independently pinned low-level log supplies the bytes attached
to a matching code-creation record. Matching requires an ordered comparison
of the two files and a compatible function label. The target process creation
time and the original PC capture timestamp remain unknown.
[Saved V8 CPU profiles](TRACE_IMPORT.md#saved-v8-cpu-profiles)

### Game object generations and base subobjects

A game can publish its object registry in the main image using the fixed
x64 slot layout. The build-specific manifest identifies one slot and
expected container per participating root. Its generator checks the slot
fields in the exact private PDB and verifies the outer class, base type,
offset, extent and vftable symbol for each declared subobject.

KMON brackets its existing object and slot reads with two observations of
the publication. Each observation checks the sequence on both sides of
the payload read. A stable, active member can support a structural
comparison for the reported generation. When an address is reused during
a read, the resulting rows retain both publications and the collector's
measurement interval. KMON defers the comparison and any dependent code
checks. Reported membership depends on the cooperative writer. Older
manifests retain their structural rules and identify lifetime as undeclared.
[Game registry layout and event fields](KMON_DETECTION_VERIFICATION.md#game-object-lifetime)

## Pending I/O observation graphs

The native pending-IRP reader retains every admitted request, including requests
with no registered completion. It validates the supplied thread's PID, TID and
creation time, its list window, the packet header and repeated packet/stack
reads. The same reader is compiled into the standalone ASan fixture. Optional
PDB-resolved `Cancel`, `PendingReturned`, `IoStatus.Status`, device and file fields
remain null when unavailable; offsets and pointer targets are not guessed.

KMON emits `io.request_observation` with a private `kn.irp_observation.v1` report
in `irp_observation_json`. These kernel observations enter the ordinary ring/log
independently of process-watch filters; routine snapshots are suppressed from
live console printing. Each report
retains one request, up to 64 inspected stack locations, and a graph of its
observed thread-list membership, stack locations and pointer references. Graph
IDs are local to the enclosing event. A valid address shape does not validate a
device/file object, and equal addresses do not join request lifetimes across
observations. The source defaults to 32 threads/64 requests per bounded turn,
with hard limits of 128 threads/256 requests and 4,096 list visits.

The state is `RequestObserved`, the outcome is `UnknownOutcome`, and the
transition list stays empty. Neither an empty stack nor disappearance proves
completion. A set cancel flag or successful status also does not prove the
final result; the [Windows IRP contract](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/ns-wdm-_irp)
does not allow the cancel flag alone to establish cancelled completion.
Collector tick boundaries describe a non-atomic scan interval, not dispatch or
completion latency. Enumeration coverage remains scoped to supplied ETHREADs.
The [bound capture and offline replay](#pending-irp-schema-and-runtime-binding)
preserve the original read evidence. IRP allocation references, cross-observation
joins to kernel dispatch and completion, frozen wait graphs and attribution
of a deadlock remain open.

### Directory I/O request lifetimes

The Windows directory notification provider retains one opened directory,
a unique manual-reset event, a notification buffer and an `OVERLAPPED`
record for each request. It assigns the request a generation within a
fresh provider run and records the issuing process and thread creation
times. Requests for the same directory remain distinct. The shared wait
records its ordered generation list and the native index Windows selected.
The collector retrieves one result for the selected request.
[Windows directory change notifications](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-readdirectorychangesw)

| Evidence in the journal | State that replay can support |
| --- | --- |
| Directory admitted and request prepared | `RequestObserved` |
| Windows accepted the overlapped request | `SubmissionObserved` |
| Nonblocking result returned `ERROR_IO_INCOMPLETE` | `PendingObserved` |
| Cancellation attempted on the retained handle and operation | `CancellationAttempted` |
| Signaled private event and a successful, aborted or enumeration-required result for that operation | `CompletionObserved` |
| Final result agreed with the earlier witnesses, the final event wait succeeded and both handles closed | `RetiredWithKnownOutcome` |

Replay retains every original query, timeout and cancellation result by
line number. A zero-byte successful result leaves change details unavailable.
`ERROR_NOTIFY_ENUM_DIR` records that Windows requires a directory enumeration.
A failed query can leave `UnknownOutcome` even after both handles close.
An inconsistent byte count or an event observed as unsignaled after its
selection produces `IdentityConflict`. A hash binds the bytes used for
replay. Kernel dispatch, an IRP allocation generation and correspondence
with a KMON snapshot still require another source.
[Windows overlapped results](https://learn.microsoft.com/en-us/windows/win32/api/ioapiset/nf-ioapiset-getoverlappedresult)

[Capture and replay a request](COMMAND_REFERENCE.md#trace-an-io-request-through-completion)

#### Claims about a directory request

`kn.io_lifetime_claim_policy.v1` checks one generation from one original
plan. The receipt pins the entire journal. The issuer identifies the
run and the process and thread IDs with their creation times. A proposal
must match the receipt, issuer, one-based generation and policy. The
reader validates the file and proposal before it compares the committed
line count to the budget. An over-budget plan returns no observations,
decisions or proposal checks.

Within budget, replay stops joining evidence at the first missing
sequence. Each entry in `sources` records the one-based line number,
zero-based byte offset, length and SHA-256 including the original line
ending and any initial BOM. The fact ID is the SHA-256 of the compact
ASCII JSON array `["kn.io_lifetime_fact.v1", receipt_sha256, fact]`
with sorted keys and the fact's own `id` omitted. The generation in
each fact keeps even two requests on the same directory distinct.
The checker reproduces these facts from the journal. Every decisive
claim requires all its witness groups and excludes unrelated IDs.

| Claim | Decisive observations |
| --- | --- |
| `request_admitted` | The recorded admission stage was ready or the provider declined the directory. |
| `submission_accepted` | The submission call succeeded or failed after admission and issue. |
| `pending_at_initial_probe` | The first query returned incomplete, or a signaled event accompanied a known terminal result. |
| `cancellation_accepted` | The cancellation call for that request succeeded or failed. An absent call leaves this unknown. |
| `final_io_succeeded`, `final_io_aborted` | The private event was signaled and the final query confirmed success, abort or a required enumeration. Enumeration refutes both claims. A probe alone cannot establish either final claim. |
| `both_closes_succeeded` | The collector attempted both closes. An error on either refutes this claim. |
| `selected_on_last_wait` | The last recorded wait containing this generation selected it. A successful wait-all selects every member. Another wait-any winner or a timeout refutes selection on that call. |
| `pending_at_post_wait_probe` | A qualified wait-all return and the subsequent per-request probe establish the probe result. The state at the return can differ. |
| `packet_dequeued_during_monitor` | A matched completion packet and confirmed final result establish the phase. A drain packet refutes the monitor claim. |

Wait claims apply to event waits. The packet claim applies to a
[completion-port journal](#completion-port-request-lifetimes). In that
mode both final claims also require agreement between the matched packet
and the final result. A cancellation argument mismatch leaves the
cancellation claim open. Conflicting operation identities prevent
combining observations for the affected generation. Shared wait
disputes, failed waits and failed event witness checks withhold the
selection verdict. A later signal cannot identify what woke a thread
or establish that cancellation caused the outcome.

Complete coverage requires the entire plan, a known result and both
closes for every request, with no disputed or failed wait. A port
capture must also pass its port and packet checks. Partial coverage
preserves individually established facts. The checker takes no new
observations and makes no kernel IRP association.
[Run a request investigation](COMMAND_REFERENCE.md#check-claims-about-a-saved-directory-request)

#### Checking a local choice against a directory journal

The [proposal tool](COMMAND_REFERENCE.md#review-a-local-model-proposal-for-a-directory-request)
runs the directory claim policy before preparing the question. It takes
facts for one generation from the qualified prefix. For a wait-any
selection it shows the request's index in the last relevant array. That
index can change as requests retire. For a wait-all probe it shows the
wait qualification and the separate probe return. For a final result
it shows the I/O and event returns. A port question also requires packet
agreement. Only the monitor claim needs the dequeue phase.

The prompt uses fixed questions and rules, booleans, integers, closed
categories and null for missing values. It omits names, paths, handles,
the notification buffer, issuer, clocks, evidence IDs and policy verdict.
The two proposals cite one fact per required group. When a verdict is
open, they cite only available observations for that question. These
citations cannot establish a missing result.

The review hash covers `kn.io_claim_request.v1` as compact ASCII JSON
in writer order with one final LF. It binds the user, journal, port
option, generation, claim, budget, prompt, both proposals, broker,
worker and model. File identity, opened path digest, size and SHA-256
bind each input. A separate `run` reconstructs the request and checks
approval before using the [same broker as wait proposals](#checking-a-local-choice-against-a-wait-journal).
The worker selects A, B or C. Only A and B trigger a fresh parse of
the retained bytes with the original proposal checker. A matching
claim on partial evidence yields `incomplete`. A suggested restoration
requires its own review. The model cannot start it.

#### Completion-port request lifetimes

The directory provider can associate each retained overlapped directory
handle with one private I/O completion port before issuing the request.
Each handle receives its own completion key. The provider retains a separate
`OVERLAPPED` allocation per request through the run, including when several
handles watch the same directory. The issuing thread is the port's only
consumer. It records the start, timeout and return tick of each
`GetQueuedCompletionStatus` call on the `GetTickCount64` clock.
[Windows completion port associations](https://learn.microsoft.com/en-us/windows/win32/api/ioapiset/nf-ioapiset-createiocompletionport)

| Original dequeue observations | Evidence available during replay |
| --- | --- |
| Success with the registered key and submitted operation pointer | Packet for that outstanding request, with the returned byte count |
| Failure with the registered key and submitted operation pointer | Failed I/O packet with its Win32 error and returned byte count |
| Failure with a null operation pointer | No packet was removed. The wait error is preserved. The indeterminate key and byte count remain empty. |
| Returned identifiers disagree with the collector's selected generation | Original packet fields, candidate generations and a conflict |

Replay checks the opened port, the port returned by association, the
associated directory handle and the actual submission arguments. It compares
each matched packet with the separate `GetOverlappedResult` call on the
original handle and operation. One-based journal lines identify the original
calls, the cancellation arguments and the final handle release. A missing
sequence ends the range in which replay can join new observations.
Successful results, cancellation and enumeration-required errors can
corroborate a packet. A result still pending after dequeue is conflicting
evidence. Other result-query errors leave the packet uncorroborated.
[Windows dequeue return values](https://learn.microsoft.com/en-us/windows/win32/api/ioapiset/nf-ioapiset-getqueuedcompletionstatus)

When the monitor stops with outstanding requests, the collector requests
cancellation for all of them. A second, shared one-second budget covers
packet draining. Final result and event checks in this mode use zero wait.
If the event cannot establish quiescence, the one-shot collector keeps the
handles and storage until process exit. Kernel IRP identity, packet enqueue
time and continuous off-CPU time require additional sources.
[Capture and replay commands](COMMAND_REFERENCE.md#follow-requests-through-an-io-completion-port)

#### Directory wait conditions and request edges

The [graph reader](../tools/io_wait_graph.py) uses only the continuous
prefix of one pinned directory journal. IDs include the journal digest,
run and schema. The issuer node carries both process and thread creation
times. Each planned request has a separate generation. The scoped digest
of the volume and file ID permits comparison within that journal. Source
records locate complete lines by byte offset, length
and SHA-256 including the original line ending. JSON pointers select
values within a line. Records beyond a sequence gap cannot qualify an
edge. A torn final line leaves the report partial.

For event waits, one condition retains the ordered members, timeout,
native return and the number required. Each `waits_for` edge runs from
the issuer to a private manual-reset event. Its `requires_completion`
edge identifies the single request associated with the event. That
condition may already be satisfied at entry. The graph requires
consistent submission, event comparisons, result and release for every
member. One disputed member withholds the entire set of edges for that
call. Older journals without the event witness keep their native results
and report the missing comparison. When original status blocks are
present, both must agree with the Win32 observations. If a second
thread collected terminal packets, the keys, operation addresses, status
and information must also agree.

For a completion-port dequeue, `waits_for` targets the queue. The
outstanding requests are candidates. Only a packet joined to one
generation and corroborated by its independent handle result supports
`returns_completion_for`. A packetless timeout leaves no such edge.
The port must remain distinct from all directory handles until close.
A separate terminal packet observer in an event journal does not change
what the issuer waited on.

Each edge describes the recorded call bracket. Equal millisecond ticks
retain their original line order. Event calls also carry QPC bounds.
These bounds describe an API call and cannot establish continuous
blocking, the kernel IRP generation or the thread that caused a wake.
A cancellation attempt and the terminal I/O outcome have separate
records. When an older journal omits the cancellation arguments,
`arguments_match` is null. The graph is limited to eight requests, 128 lines and 512 KiB
of output. [Replay examples](COMMAND_REFERENCE.md#replay-directory-wait-conditions-as-a-graph)

#### Directory notification timing

Replay with `--timing` follows the private manual-reset event that the
collector creates for each accepted request. The collector initializes the
event clear and retains it until the operation ends. A direct event check,
selection in a shared wait or a successful final wait can establish an upper
bound on the signal time. A prior clear check or a wait-any timeout establishes
a lower bound. Both bounds cite physical journal lines. A failed wait and a
cancellation attempt supply no signal observation.
[Overlapped I/O events](https://learn.microsoft.com/en-us/windows/win32/api/minwinbase/ns-minwinbase-overlapped)

For an accepted submission with recorded start and return ticks `S0` and
`S1`, the initial lower bound `L` is `S0`. A later clear observation advances
`L` to the start of its call. The first positive observation sets the upper
bound `U` to the tick recorded after the check. The elapsed time from Windows
accepting the submission to its event signaling lies between
`max(0, L - S1)` and `U - S0` on the recorded clock. The report leaves the
upper bound null when the qualified prefix ends before a signal witness.
The clock has system-timer resolution, typically 10–16 ms. Distinct events
can share a tick. [GetTickCount64](https://learn.microsoft.com/en-us/windows/win32/api/sysinfoapi/nf-sysinfoapi-gettickcount64)

One thread writes the journal. If it sees one event signaled before it
submits another request or checks that the other event is still clear,
those two lines establish precedence even at equal clock ticks. Overlapping
windows can leave several candidates for the latest signal. A successful
wait-any call reports one selected generation. If a wait-any call times out
after an earlier private probe saw a member signaled, or selects a higher index than that member,
replay records the conflicting lines and excludes the disputed call from
every member's timing bounds. The native return stays in the report.
[Windows shared wait semantics](https://learn.microsoft.com/en-us/windows/win32/api/synchapi/nf-synchapi-waitformultipleobjects)

The monitor accounts for each shared wait call once, with its full roster,
from the monitor marker through the last qualified record. The remaining
elapsed ticks include time spent reading results, issuing cancellation,
closing handles and scheduling the observer. The journal supplies no device
service time or worker scheduling breakdown. Terminal I/O status comes
from the retained result for each generation.
[Replay a timing report](COMMAND_REFERENCE.md#measure-directory-notification-timing)

#### Waiting for all directory request events

On current main, `--io-lifecycle --wait-all` passes the private manual-reset
event for each outstanding directory notification to one
`WaitForMultipleObjects` call with `bWaitAll=TRUE`. The journal records the
ordered request generations, flag, call interval, timeout and native return.
Each submission has its own event, including two submissions watching the same
directory. A success anywhere in the documented return range witnesses the
whole set signaled. The return gives no index for the last event to signal.
[Windows multiple-object waits](https://learn.microsoft.com/en-us/windows/win32/api/synchapi/nf-synchapi-waitformultipleobjects)

The collector never resets these events. At a timeout, replay can exclude
members already observed signaled before the call. If one candidate remains,
the wait start supplies a lower bound on that event's signal time. With
several candidates, the timeout supplies only a constraint on the set.
A timeout after every member was observed signaled leaves the set in dispute.
The raw return and conflicting lines remain available.

After the wait, the issuer calls `GetOverlappedResult` without blocking and
checks each event before sending any cancellation. These checks run in order.
A change can arrive between the wait return and an individual check. Replay
keeps each check's own interval, byte count and errors alongside the final
I/O result. A missing record ends the qualified prefix. A later failed query
cannot erase an earlier signal or terminal result when checking for conflicts.
[Windows overlapped I/O results](https://learn.microsoft.com/en-us/windows/win32/api/ioapiset/nf-ioapiset-getoverlappedresult)

#### Thread state evidence during directory I/O

The paired capture starts the pinned directory notification collector
and reads its flushed plan. The controller checks the loaded image and
creation time using the original process handle. It then opens the
issuing thread, checks its owner PID, TID and creation time, and retains
that handle through sampling. The original plan line's digest binds the
two observations to this provider run.

On native Windows x64 the sampler queries `SystemProcessInformation` and
extracts the matching process and thread row. Each sample retains the
original little-endian bytes for the process header counts, process and
client IDs, thread state and wait reason. Replay checks the offsets, row
extent and decoded fields. The capture also retains the returned byte
counts, NTSTATUS for each attempt and liveness results on both sides.
The rest of the system process buffer stays in the sampler.
[Windows process and thread information](https://learn.microsoft.com/en-us/windows/win32/api/winternl/nf-winternl-ntquerysysteminformation)

The journal identifies the issuing thread's wait call and its ordered set of
completion events. Wait-any records the selected index on success. Wait-all
records the group return and the per-request checks before cancellation. Each event belongs
to a request generation in the same run, even when multiple requests
watch the same directory. A sampled state of Waiting corroborates the
thread's state during that call. The state row supplies a wait reason
code. Identifying which object blocked the thread requires further
evidence. A disputed native selection remains visible with its original
lines and an empty qualified selection.

Both sources use `GetTickCount64`. A state query must fall strictly
inside the recorded call with the thread still live before and after the
query. A timestamp shared with a call boundary leaves the sample
ambiguous. A gap in the journal ends the eligible prefix. A thread exit
that precedes a later record from the same issuer invalidates the join.
Samples establish individual observations. Continuous off-CPU time and a
kernel IRP identity remain open. [Capture and replay](COMMAND_REFERENCE.md#observe-the-issuing-thread-during-an-io-wait)

#### Issuing thread observations during completion-port dequeues

On current main, the directory collector can wait on its private completion
port while a separate process observes the issuing thread. The observer
verifies the pinned collector image, the original plan line and both process
and thread creation times. On the retained thread handle it calls
`GetThreadIOPendingFlag` before and after each scheduler query. Each flag
observation keeps its clock interval and the four bytes Windows returned,
or the Win32 error. If only limited thread query access is available, the
scheduler observations remain usable. [Windows thread I/O pending flag](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-getthreadiopendingflag)

Replay lists the request generations outstanding at each
`GetQueuedCompletionStatus` call. The port, completion key and `OVERLAPPED`
identify the returned request. A separate `GetOverlappedResult` call on the
same directory handle corroborates the outcome. A failed dequeue with a
null operation pointer returned no packet.
A failed call with a matching operation pointer can identify a cancelled I/O.
The report cites admission, association, submission, pending probe, dequeue,
cancellation and result lines where available. Each original line in the
accepted prefix has a byte offset, length and SHA-256. [Windows dequeue results](https://learn.microsoft.com/en-us/windows/win32/api/ioapiset/nf-ioapiset-getqueuedcompletionstatus)

A thread-state observation and both I/O flag queries must lie strictly
inside the same dequeue to qualify as a pair. An observation touching a
boundary stays visible with its own interval. `waiting_then_returned_generation`
identifies the packet returned after an observed Waiting state.
`waiting_with_pending_samples` lists the Waiting samples for which Windows
also reported pending I/O at both endpoints. With several requests in flight,
the flag applies to the thread. The kernel wait object, IRP identity, request
that caused a wake and continuous wait duration remain unknown.
[Capture and replay](COMMAND_REFERENCE.md#observe-the-issuing-thread-during-a-completion-port-dequeue)

#### Completion events in directory waits

On current main, `--io-lifecycle --event-witness` identifies which of the
collector's own directory requests satisfied a Windows wait. Each submission has
a fresh unnamed manual-reset event. The issuer records the original directory
handle, `OVERLAPPED` address and event through the final result and release.
Before each wait it duplicates every submitted `hEvent` with synchronize access
and compares each duplicate with every actual wait input. Replay checks both
the Boolean result and Win32 status for every pair. An invalid handle at an
off-diagonal position leaves the comparison unresolved.
[Windows handle comparison](https://learn.microsoft.com/en-us/windows/win32/api/handleapi/nf-handleapi-compareobjecthandles)

The issuer reads the events before starting a worker and again after joining it.
The worker checks the same events without resetting them and retains the first
and last clear observations, the first positive observation and the first failure.
Each observation and the native wait have performance-counter brackets. A
successful wait bounds a transition for a member that the worker saw clear
strictly inside the brackets. In wait-any, a selected request was the only
signaled member at return if every other event was still clear afterward.
In wait-all, an individual last signal requires an interior clear observation
after every other member had already been observed signaled. A timeout preserves
the member observations and subsequent cancellation outcomes.
[Windows wait return semantics](https://learn.microsoft.com/en-us/windows/win32/api/synchapi/nf-synchapi-waitformultipleobjects)

The paired study can place an independently sampled Waiting state within the
same call. The scheduler sample and the event probes have separate intervals.
An absent comparison, a missing result or contradictory handle or signal
evidence withholds the attribution. The kernel dispatcher object, signaling
thread and IRP remain unknown. [Capture and replay](COMMAND_REFERENCE.md#identify-the-request-events-in-a-directory-wait)

#### NTFS rename notifications and the waiting request

`--io-lifecycle --change-witness` issues `ReadDirectoryChangesExW` with
extended information. The request retains its buffer and event through the
final overlapped result. Replay reads the returned byte count, follows the
entry offsets and retains each action, file and parent ID, UTF-16 name and
source extent. A failed result retains its Win32 error. A zero-byte
completion or an invalid entry leaves the entire change list unresolved.
[Windows extended directory notifications](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-readdirectorychangesexw) · [Extended record layout](https://learn.microsoft.com/en-us/windows/win32/api/winnt/ns-winnt-file_notify_extended_information)

In the controlled experiment, the launcher holds the new file exclusively.
The collector inherits query-only handles to that file and the launcher's
thread. It reads the thread generation, file identity and normalized name
before subscription and again at shutdown. The launcher also reads the
parent and file identities and retains the actual non-replacing rename call.
Both processes keep their handles open across the operation.
[Windows file identity](https://learn.microsoft.com/en-us/windows/win32/api/winbase/ns-winbase-file_id_info) · [Rename arguments](https://learn.microsoft.com/en-us/windows/win32/api/winbase/ns-winbase-file_rename_info)

The native observer acknowledges a full sweep of clear events after the
issuer starts timing its wait. The launcher requires that acknowledgement
and two consecutive Waiting samples before issuing the rename. Replay checks
the original timed probes. It requires both requests to have been pending, a Waiting
sample inside the native call, a clear observation on the selected event
before the rename, and that event alone signaled at return. The same
request must return the old and new names for the held file and parent.
This identifies the namespace change and the waited user-mode event in the
experiment. The kernel signaling thread and IRP generation remain unknown.
[Command and report](COMMAND_REFERENCE.md#identify-an-ntfs-rename-in-a-waiting-request)

The optional kernel trace surrounds the workload with two synchronous file
opens on the modifying thread. The first name contains the session UUID and
the last contains a digest that binds the completed application capture,
the watched directory's handle names and the first open's clock sample. The
reader compares the path bytes from each FileIo Create with names read from
the live handle and checks its QPC against the corresponding open call.
Within that run it looks for the collector thread's directory requests,
their file-object lifetimes and terminal packets, and a Waiting-to-Ready
interval inside the actual event wait. The comparison retains the raw
record ordinals, digests and clock bounds. A kernel thread executing at
completion and ReadyThread is reported as scheduler context. The kernel
file provider supplies a separate observation of the namespace operation.
Its rename path can identify the file even when the trace contains no
notification for the waiting thread.
[Trace capture and replay](COMMAND_REFERENCE.md#capture-a-kernel-trace-of-an-ntfs-rename)

The basic notification collector preserves the actual `ReadDirectoryChangesW`
buffer and measures each submission with the performance counter. For each
provider, replay counts records on the issuing thread inside each original
call. It also checks whether the same single record stays inside the call
for every clock offset allowed by the two file-open markers. A competing
record that could enter the interval prevents a clock-only assignment.
The classic comparison checks both directory lifetimes and the held path.
When the clock leaves an alternative, the two original calls can also
be distinguished by their terminal results. This requires one successful
notification on the held path and an explicitly canceled request with a
canceled kernel completion on the other path.

The manifest comparison starts at the original DirNotify record from the
same submission. It checks the IRP, file object, issuing thread and request
parameters against the classic record, then follows the manifest provider
to its OperationEnd. Each request keeps its own packet result and the
status of the classic file-open check. This lets replay report a measured
completion when the classic trace contains a record with an unknown
layout. The dispatcher object and the code that signaled it require
separate evidence. [Directory request replay](TRACE_IMPORT.md#directory-requests-in-a-saved-trace)

The driver I/O capture also times the extended API and binds both watched
directory identities to the closing marker. An offline pass groups notification
dispatches and returns by IRP and match ID. A second pass over the same
pinned ETL checks the issuing context against the original stack and adjacent
CPU switches. Replay requires different IRPs for the two pending requests.
It retains each packet's completion records alongside the application's own
success or cancellation result. [Measured driver dispatches](VALIDATION.md#driver-dispatch-for-controlled-directory-notifications)

The two-directory terminal capture preserves the status and information
Windows wrote into each original `OVERLAPPED`. The same journal identifies
the directory handle, operation, event and final result before release.
An optional private completion port records a second source. A receiver
thread removes each kernel-issued packet and captures its association
key, operation context and I/O status block. Replay pairs by both key and
operation, checks the status and information, and binds each result to
its timed driver submission through the original journal line digests.
The ETW file-provider terminal has its own evidence check.
[Terminal validation](VALIDATION.md#terminal-results-for-controlled-directory-notifications)

The optional retained-event capture keeps four handles in the rename process.
Two are read-only copies of the actual wait inputs. The other two come from
the issuer's event observer. Windows identifies one matching alias per input.
Native queries verify the Event type, manual-reset class and signal state.
Wait-any and individual Win32 waits independently check those states. Holding
the references across issuer exit preserves their identities through cancellation
and handle closure. Replay joins the selected slot to its admission, wait and
result, and to the issuer's switch-out, ready and switch-in records. The first
clear sample must fit within the blocked interval at every permitted marker offset.
The scheduler records identify the thread transition. Determining which routine
signaled the event still requires evidence of the signal call.
[Retained-event capture](COMMAND_REFERENCE.md#identify-the-event-selected-by-a-directory-wait)

The combined ReadyThread capture follows that particular wait into the sampled
call stack. It retains the CPU switches and thread boundaries used to identify
the readying context. The driver's completion records locate the wake before,
inside or after the selected completion call, with a separate result for a
clock tie. A same-host image-ID merge can supply function names after the
original marker, wait, stack and both notification packet histories agree.
The signal call's object argument requires its own observation.
[Combined wait and stack replay](COMMAND_REFERENCE.md#trace-the-thread-that-readied-the-directory-issuer)

### Cooperative kernel I/O request lifetimes

The pending-I/O fixture can record the CREATE and READ requests that its owner
admits on an opted-in Filter Manager connection. The provider assigns a fresh
capture UUID per connection, a request generation at upper admission and an
instance number at attachment. A lower READ inherits the upper generation
only after the callback data, file object, referenced requestor, owner and
topology checks succeed. No process, file, IRP or callback address appears
in the records. Two requests can share every file parameter and still have
different lifetimes.

| Recorded event | Evidence available at that point |
| --- | --- |
| `dispatch_observed` | The cooperative instance admitted this pre-operation callback. |
| `pre_pending` or `post_pending` | The fixture retained a worker reference and queued this operation. |
| `cancel_observed` | Filter Manager reported the held operation's cancellation flag set. |
| `pre_wait_entered` and `pre_wait_returned` | On v2 a queued lower READ records the bounds of the worker wait, its effective status and the subsequent decision state. |
| `pre_forward_selected` or `pre_complete_selected` | The fixture selected its pre-operation disposition. A local completion records its NTSTATUS. |
| `post_observed` | A normal post callback supplied the operation status. A successful READ can also supply a validated byte count. |
| `draining` | Filter Manager requested completion-context cleanup during detach. The recorder skips the copied I/O status. |
| `post_resume_selected` or `retired` | The worker selected resumption, or the fixture retired its logical reference. |
| `context_unavailable` | Admission was recorded and context allocation failed. Later outcome evidence is unavailable at this layer. |

The optional v1 and v2 connection contexts are both 16 bytes. A 40-byte read request returns
a 648-byte page with the capture epoch, QPC frequency, cursor, available range,
loss flags and up to eight events. Each connection retains the latest 128
events across control release and re-ARM. Up to 16 rings can exist, counting
allocation and disconnect in progress. Disconnect releases the nonpaged
ring and its referenced creator process. The ordinary v7 control and status ABI
remains available. A trace query copies its snapshot under the publication
lock and writes to the caller after releasing it. The post-unregister trace
ledger counts ring allocations and frees and trace message entries and exits.
[Filter Manager message buffers](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/fltkernel/nc-fltkernel-pflt_message_notify)
and [post-operation draining](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/fltkernel/nc-fltkernel-pflt_post_operation_callback).

Offline replay pins the original pages by SHA-256, ends the assessment at
the first reply's high-water mark and cites the byte offset of each event.
The report counts later rows received in the original pages. Overwritten
intervals remain visible, including loss between page reads.
Sequence and generation determine order and membership. QPC measures
per-layer pending and dispatch-to-observed-outcome intervals when their
endpoints survive and the clock is ordered. An upper outcome requires a
consistent upper disposition or normal post and retirement of the observed
layers. A draining upper callback can leave its outcome unknown even when
the lower layer has a result. Host and boot provenance, IRP allocation
history, user completion and joins to other providers require independent
evidence. [Capture and replay the fixture](COMMAND_REFERENCE.md#capture-a-cooperative-kernel-io-trace)

[Replay across successive files](COMMAND_REFERENCE.md#replay-successive-kernel-io-traces)
compares up to 16 separately pinned streams from one connection. The first
page of each file fixes its assessment cut. Cuts must advance, and no new
cut may precede the previous file's last reply high-water mark. The capture
UUID and QPC frequency must match. Loss flags accumulate. Every copy of a
sequence must agree byte for byte, even in later rows that cannot contribute
to the file's assessment.

Replay orders the eligible events by sequence and records each contributing
file and offset. Gaps between them remain explicit ranges. The combined
history can recover events overwritten in the last file while retaining the
original gaps and decisions for each file. Any generation that participates
in an inversion of upper admissions loses its result and timing, including
when several earlier admissions exceed a later generation. A transition
from pending requires a pending layer at a cut with unknown outcome, an
upper status observed strictly after that cut and retirement of every
observed layer in a consistent history.

The replay CLI compares the file identities of its input and redirected
output streams. It checks again on the opened input handle and holds that
handle while emitting the report. Help and usage also check their operands
before writing. [Replay validation](VALIDATION.md#preserving-kernel-io-pages-during-replay)

### Binding pending reads to caller replies

The owned trace runner arms one two-READ batch for a single child. The
controller launches the worker interpreter directly and checks the PID
it announces against the child process handle before arming. This matters
on Windows when the virtual environment's launcher has another PID.
The controller submits slot 0, waits for the lower pending operation and
reads the first pages before submitting slot 1. The second cut requires
both pending operations and four live contexts. This keeps the reads
overlapping and gives each slot a distinct admission interval.

The private `kn.pending_io_callers.v1` record contains the three page
hashes in order, the child PID and worker TIDs, two original READ replies
and the cancellation acknowledgement when present. The five values in
`trace_caller_clock` are the controller's `perf_counter_ns` samples before
and after each submission and pending snapshot, then before final capture.
Each worker must start inside its submission interval and finish between
the second snapshot and final capture. A reply can arrive before the
cancel acknowledgement. The comparison keeps these host samples separate
from raw kernel QPC ticks.

[Caller replay](COMMAND_REFERENCE.md#compare-pending-read-results-with-the-caller)
accepts one independently pinned record and exactly three streams.
Caller records v1 and v2 have an 8,192-byte limit. The v3 worker record
allows 32,768 bytes. The streams must share the connection, agree on overlapping bytes
and have no gaps, loss flags or rows past a cut. Four consecutive events
at each admission show upper dispatch and forwarding, then lower dispatch
and pending. The two generations share a topology, an instance per layer
and a 4,096-byte READ length. The first pair retires before the second
pair enters the same connection. Normal upper status follows the lower
outcome. In the detach batch both upper contexts retire before either
lower READ resumes.

Only after that check does replay compare caller and layer results. It
recognizes success and fixture status `0xc0000120` paired with Win32
error 995. A cancellation request alone cannot establish cancellation.
The report retains the worker's buffer check independently of byte count.
These links describe one controlled run. Hashes bind the supplied files
to the caller record. They cannot attest to the issuing machine or connect
an unrelated IRP sample, thread lifetime or trace.

### Timing pending reads

The [optional timing capture](COMMAND_REFERENCE.md#measure-time-inside-pending-reads)
records the worker's native thread ID, QPC frequency, submission result
and counter samples around `ReadFile`. On pending return it also records
a zero-time probe of that slot's manual-reset completion event and the
interval around the blocking form of `GetOverlappedResult`. The worker
saves each API error before reading another clock. A missing clock sample
does not prevent the worker from collecting a pending result. Reset and
probe failures make the event state unavailable.

The controller records its frequency and brackets each page stream and
the resume call. Each send also has a counter sample. Replay first checks
the existing generation, file, worker and reply bindings. Timing uses only
the two requests for this batch. Their QPC readings must be ordered across
both requests. The two observed pending stages must precede their respective
snapshots and survive through the second. The worker call must contain the
dispatch and observed outcomes. A later reference release can follow the
caller's return.

For the same host and connection, replay checks that worker, controller and
provider frequencies agree. It tests one common offset between the host's
monotonic nanoseconds and the raw counter. An enclosing interval gives a
lower and upper bound on that offset. For a counter reading Q and a
nanosecond sample N, the bound in integer units is
`Q * 1000000000 - N * frequency`. Each converted sample has one nanosecond
of rounding allowance. The controller and both workers must admit a common
offset. No absolute timestamp conversion or cross-machine join follows
from this check.

For each qualified request, elapsed intervals use half-open endpoints.
Intersecting each API phase with the lower pre-pending interval partitions
the hold without counting the event probe twice. Subtracting the overlap
of both holds from their summed lengths yields elapsed time with at least
one outstanding hold. A worker-specific clock conflict withholds that
request's timing and the pair. Conflicting shared evidence withholds both.
The raw observations, caller result and per-layer comparison remain
available. These measurements describe API and provider intervals. They
cannot distinguish scheduling delay from disk service or identify a cause
of cancellation.

### Explaining pending reads

The [optional diagnosis](COMMAND_REFERENCE.md#explain-a-pending-read)
starts with the same three complete, pinned page streams and caller
record as a caller comparison. Only the two admissions for this batch
participate. Each condition points to a record in the report. An event
leads back to its original pages through `trace_origins`. An index into the
reply array follows the verified slot binding, even when the replies
arrived in reverse order.

A cancellation at the lower instance requires a local completion choice,
the cancellation status at both layers and a caller abort with zero bytes.
The separate forwarding explanation requires a lower forward, 4,096
successful bytes at both layers and a matching fixture buffer at the
caller. An upper drain leaves the upper status and transfer unknown.
The drain explanation uses event order. A single failed condition
contradicts a candidate. Otherwise a missing condition leaves it unresolved.

For a timed pair, replay intersects the [shared clock offset](#timing-pending-reads)
with two constraints from the controller. The child starts cancellation
after the second snapshot and returns from the call before the controller
samples the start of resume. Neither the lower cancellation sample nor
the caller's READ result constrains that action's placement. Each endpoint
gets the same one-nanosecond conversion allowance. Replay rounds possible
QPC endpoints outward to whole ticks and clips them to the two controller
marks. Equality and overlap leave the order open.

The first lower cancellation sample tests whether the targeted call
had already started. Later samples stay visible. The time of recording
can differ from the time the I/O first became cancellable or was cancelled.
A READ can finish before the cancel reply arrives. In the detach batch
there is no targeted call. Both upper retirements must precede or tie
the start of resume. A schedule conflict withholds the new time comparisons
for the pair and preserves the underlying observations and API intervals.
A lower choice after resume is compatible with several wake reasons.

### Lower read wait results

With [wire v2](COMMAND_REFERENCE.md#inspect-the-lower-read-wait) through v4, the
fixture worker samples QPC immediately before and after `WaitPre`, after
the optional test delay. The operation retains scalar trace data. No ring reference
crosses the wait. Under the existing decision lock the worker looks up
the owner and publishes the samples together with the disposition. A
cancellation observed by polling is recorded just before this pair.
A query can split these events across pages, but its high-water mark
cannot fall inside the group. Replay checks every such mark across files.

The [event layout](../shared/KnLiveDbgIoTrace.h) remains 72 bytes.
For kinds 12 and 13, `Qpc` is publication time and the `Bytes` slot holds
the original QPC sample. The entry has zero status and flags. The return
carries the effective NTSTATUS. The low two flag bits encode the highest
wake state at decision time. Values 0 through 3 mean none, resume,
release or process exit, and teardown or stop. Bits 2 through 5 record
a polled cancellation, missing MDL, fixture stop and instance stop.
Replay keeps these fields separate from READ status and transferred bytes.

A deadline expiry (0x102) can still lead to forwarding. The worker
selects local cancellation for a failing status, a wake state of 2 or 3,
a missing MDL or either stop flag. The single worker processes queued
waits in order. A later request can enter after resume and find the event
already set. A higher wake state can supersede an earlier one between
return and decision. The samples cannot identify the original signaler
or separate individual poll iterations. [Validation](VALIDATION.md#lower-read-wait-replay)
uses controlled records for these cases.

### First notification on a lower READ

[Wire v4](../shared/KnLiveDbgIoTrace.h) captures two QPC samples around
the first call to set the lower READ's notification event. The [worker](../minifilter_fixture_driver/PendingIo.cpp)
can already have returned from `WaitPre` when that call runs. A second
READ can still be in the queue. Each operation stores the initial
call site and its samples under the fixture lock. Later calls still
set the event and may raise the decision's wake level. The pre wait
on this path has no second phase that resets the event.

The worker publishes kinds 15 and 16 just before the optional poll
witness, the two wait samples and the decision, all under one lock.
The `Bytes` slots hold the sampled times. The entry flags identify
the resume command, owner release, watcher retirement, target exit,
fixture stop or instance stop, in that order from 1 to 6. Both
statuses and the return flags are zero. A pending snapshot alone
cannot reveal whether the first call has happened.

Replay checks publication boundaries, per-instance and fixture stop
states, call ordering and wake levels. In a controlled pair a single
resume visits both active requests in list order under one lock.
A conflicting control clock leaves the local provider events intact.
The scheduler comparison uses the issuing thread's recorded episode.
Its Ready time can precede a notification, even when the final decision
recorded a resume. The interval cannot identify why that thread woke.
[Timing fields](COMMAND_REFERENCE.md#inspect-the-first-read-notification)
and [controls](VALIDATION.md#first-notification-replay).

### Queue residence for paired reads

The [READ graph](../tools/pending_read_graph.py) uses the capture epoch,
three original page hashes and caller hash as its scope. Node and edge
IDs are local to this scope. An event sequence leads to all supplying
file indices and offsets. Caller pointers start at the pinned caller
record. A request generation connects to the two observed filter instances.
An upper edge ends at its post observation or draining mark. A lower
hold ends at the disposition. A thread edge also needs a retained
generation, a compatible clock and a qualified sample during the shared
hold. The `requires_completion` interval covers the overlap between the
lower hold and the caller's `GetOverlappedResult` bracket with waiting enabled.

The [fixture](../minifilter_fixture_driver/PendingIo.cpp) adds work to
the tail and records `pre_pending` under the same lock. A single worker
removes work from the head. On wire v3 it publishes `pre_dequeued`
(kind 14) while still holding that lock, after updating the worker count
and before the test delay. The marker applies only to a queued lower
READ. Its QPC is the publication time. Flags, status and byte count are
zero. It adds one 72-byte event to the existing ring. A query can see
the removal while the READ is still pending.

The two marks measure queue residence to the precision of their QPC
samples. Replay checks FIFO order across requests, allows only one
active worker and checks that removal precedes wait entry. A locally
cancelled READ must retire before the next removal. A forwarded READ
can finish in a later post callback. Incomplete cuts keep their own
queue states. Gaps or loss suppress derived queue times.

For the second READ, the time until the first disposition and the
remaining time until removal are distinct. The latter can include work
to finish the first request. The time from removal to wait entry can
include the test delay. For v2, only the first disposition and second
wait entry bound removal. For v1, the upper bound is the second
disposition. The graph uses the same lower and upper endpoint on v3 and v4.

The graph follows the second issuer through its READ and the queue to the
first READ and its wait condition. It retains the chain only over the
positive intersection of all four edge intervals. Every interval includes
its first tick and excludes its last. An API bracket can contain multiple
scheduler states. The graph establishes neither continuous sleep nor a
deadlock verdict. Filter instance identities cannot identify a physical
device or the kernel address of a wait object.

With a matching scheduler recording, the [comparison](../tools/scheduler_pending_reads.py)
bounds the overlap with Waiting and Ready. For a fixed clock translation,
later removal can only increase the overlap. The extrema therefore use
the earliest and latest possible removals. Even with a recorded removal,
clock uncertainty can leave a range. For simultaneous Waiting,
intersect the two scheduler intervals before applying their single shared
clock translation. Compute the second issuer's off-CPU time directly
over the contiguous interval from switch-out to dispatch. Waiting and
Ready can each peak at a different translation. Adding those maxima can
exceed the entire queue interval. The bounds concern only the selected
episodes.
[Commands](COMMAND_REFERENCE.md#inspect-the-read-queue) and
[controls](VALIDATION.md#paired-read-queue-graphs).

### Worker observations during pending reads

The optional [worker capture](COMMAND_REFERENCE.md#observe-workers-during-pending-reads)
binds each issuer before the controller arms the two reads. Each idle
worker reports its PID, TID and process and thread creation FILETIMEs.
The controller checks the process time against the retained child process
and the thread time, owner and ID against a separate thread handle. It
keeps that handle through the two batches. The caller record contains the
binding results. No reusable handle value is needed for replay.

After each snapshot the controller queries each worker in slot order.
The [thread sampler](../tools/io_wait_sampler.py) checks liveness on both
sides, reads the thread I/O pending flag around the scheduler query and
keeps only the selected native fields and their positions. The native
buffer has a 32 MiB limit per sampler and at most five calls per query.
The [offline reader](../tools/io_wait_study.py) rechecks the projected
x64 record bounds, original field bytes, identities, retry sizes, tick
order and flags. A terminated issuer cannot return as the same generation.

The QPC interval encloses the entire observation, including the flag
reads. A controller mark in nanoseconds follows each pending snapshot
and precedes its two queries. This gives another upper bound on the
common clock offset. The controller sends cancellation only after the
second pair of queries. Clock conflicts withhold worker links and the
affected ordering checks. The original caller and layer comparisons
remain available.

Replay distinguishes a sample inside the issuer's own lower hold from
one strictly inside the intersection of both holds. It tests whether the
whole sample fits in a single API phase. A tied or crossed phase boundary
cannot identify that phase. The idle second worker at the first cut and
both workers after the final cut are controls. Their states never supply
evidence of a pending READ. The two workers are sampled sequentially.
Even if both queries fall inside the common hold, waiting at the same
instant and time spent off CPU require further evidence.

### Completion events for pending reads

The [issuer](../tools/run-pending-io-race-e2e.py) creates a manual-reset
event for each of two slots. In event mode it keeps a query-only duplicate
of each in its own process. At every observation it compares the event
field of that slot's OVERLAPPED with both duplicates. Only the matching
slot can compare equal. The process queries the event's basic information
without consuming a signal. No handle values enter the capture.

The issuing thread samples after reset and after the final ReadFile or
GetOverlappedResult call. Between these samples the command thread
checks both slots after the two worker observations and before the
controller requests cancellation or upper detach. The queries are
sequential. Each has its own QPC bracket. The controller also brackets
the round trip. Replay checks those intervals and the outer caller clock.
The change can occur as early as the start of the held query or as late
as the end of the final query.

Each event has a local random key. The second batch uses the same two
objects with a new reset and round number. The scheduler comparison
requires the ordered keys to agree across both batches. The keys make
the samples addressable within this capture. They provide no bridge
between launches. The graph's `uses_completion_event` edge is limited
to the lower hold. The API result, lower worker's resume notification
and issuer's completion event answer separate questions. A ReadyThread
observation inside the change bounds does not identify the kernel action
that released a wait.
[Commands](COMMAND_REFERENCE.md#check-read-completion-events) and
[validation](VALIDATION.md#read-completion-event-checks).

### Pipe READ controls

The [local pipe control](COMMAND_REFERENCE.md#check-cancellation-on-a-windows-pipe)
keeps the same two workers, file handle and completion events through two
rounds. It verifies the client PID on the pipe and the command digest of
the launched interpreter. It binds each worker by PID, TID, creation time
and retained handle. The controller observes a pending submission before
issuing the next READ. The worker records its result-call bracket and
queues a marker for the command thread, which writes the acknowledgement.
The bracket includes that handoff. Only a scheduler record can place the
worker off CPU for a measured interval.

The [replay](../tools/pipe_read_control.py) checks the cancellation reply,
byte counts, returned pattern, event identities and thread I/O flags at
four cuts. It checks the control and worker clocks against one shared
offset across both rounds. The surviving event must still be clear after
the cancelled reply and before any pipe write. A pending flag describes
the thread. The fixture limits each worker to a single outstanding READ.

The optional scheduler join uses the [same launch checks](#scheduler-evidence-for-pending-reads)
as the filter fixture. The two samples bracketing cancellation must match
one episode of the same surviving worker to establish continuous Waiting.
A Ready observation alone cannot resolve continuity. This control exposes
no filter queue, IRP identity, cause of wakeup or deadlock determination.
[Validation](VALIDATION.md#pipe-read-cancellation-controls).

### Independent pipe event waits

The [optional observer](COMMAND_REFERENCE.md#observe-both-pipe-completion-events)
lives for one round. It uses the actual OVERLAPPED events and checks
them against the issuer's query-only references before each wait.
It accepts only the two manual-reset events. It never resets or signals
them. No handle value leaves the process.

1. While both reads are pending, a zero-time wait for either event must
   time out. The observer acknowledges the probe and begins a bounded
   wait for either event. The expected index is the cancelled slot.
2. With the surviving read still pending, a zero-time wait for both
   must time out. After the second acknowledgement the controller
   writes the data. The wait for both must then succeed.
3. The issuing process joins the observer before reusing the events.
   The controller checks termination on the same thread handle it
   opened before cancellation. Each blocking call has a four-second
   timeout.

The controller checks the thread's owning process, TID and creation
time and samples the retained thread before each action. The native
sample and its QPC interval determine whether Waiting was observed
inside the call. A scheduling delay can place the call after the
acknowledgement or even after the action. A successful wait still
confirms the event state in this case.

The [replay](../tools/pipe_event_waits.py) intersects the observation
bounds. The latest start of a clear observation gives the lower bound.
The earliest end of a set observation gives the upper bound. Wait-all
can localize the second change because the first event remains set
through the write. The recorder checks both slots at each step and
retains the original Win32 outcomes.

For the cancelled issuer, use its sample while both reads were pending.
For the surviving issuer, use the sample after cancellation. For each
matched switch sequence, subtract both endpoints of the action and
event intervals from the Ready time range under the same allowed clock
offsets. A match establishes timing for that sampled episode. It cannot
identify a particular IRP as the cause of a wake.
[Local measurements](VALIDATION.md#independent-pipe-event-waits)

### Concurrent pipe waits

With [`--pipe-observer`](COMMAND_REFERENCE.md#compare-the-pipe-observer-and-reader-waits)
the replay checks each observer against the same process boundaries,
logger, clock and original ETL as both issuers. When a TID recurs, the
two rounds reuse one set of pages and select their thread lifetimes
separately. Exactly one adjacent start and end pair must fit inside
the process. Across the whole offset range, with a tick of uncertainty
at each end, the start must lie between the first command and the first
event query. The end must lie between the last event query and the
controller's check of the retained thread handle.

For each verified event wait, the native Waiting sample must agree with
the switch-out reason and lie strictly before Ready, after switch-out.
The observer's call must enclose the entire sequence through dispatch.
Missing pages, time conflicts or an unconfirmed generation withhold
the affected matches. Optional SDK checks share the existing batch
budget with the issuers.

The first comparison intersects three Waiting intervals. For wait-all,
the cancelled event is already set, so the second comparison intersects
the observer's wait with the survivor's post-cancellation sample.
The survivor can have entered a new wait. Both comparisons remove one
tick at each edge and exclude time spent Ready. The observer calls
are disjoint, so the two intersections cannot count the same time
twice. The [report](VALIDATION.md#replaying-concurrent-pipe-waits)
does not establish a wake cause, IRP identity or deadlock.

### Clock bounds for the pipe control

The [collector](../tools/capture-pipe-read-scheduler.py) starts a QPC
system logger in a new directory and registers a unique activity provider.
It brackets eight start events before launch and eight matching stop
events after child exit with calls to QueryPerformanceCounter. Each pair
has its own activity ID. The controller unregisters the provider and
stops its logger even if the control fails. Capture requires a clean
stop, written buffers, no reported event or file buffer loss and a
final query confirming that the logger is absent.

The [clock comparison](../tools/pipe_scheduler_clock.py) binds the session
digest to the report even when it cannot identify the launch. It checks
the control and ETL digests and requires the same issuer generations as
the [original comparison](#pipe-read-controls). Only then does it read
the writer's activity records from that ETL. The entire selection must
fit one page of 128 markers. All 16 provider records must match their
identities, logger and order on the correct sides of the child lifetime.

For an ETL tick `t` and a write bracket `[a, b]`, the permitted offset in
QPC ticks is `[a - t - 1, b - t + 1]`. The comparison intersects every
range with the process and worker lifetime bounds. It keeps the original
bounds, marker bounds and source record numbers for review. A missing
marker or empty intersection leaves the wait counts unknown. An episode
must still cover the sample and fit inside the result call for every
remaining offset. [Capture and replay](COMMAND_REFERENCE.md#record-the-pipe-control-and-scheduler-together)

### Paired pipe measurements

The [cost controller](../tools/measure-pipe-scheduler-cost.py) saves a
plan before the first launch. The low bit of its random study ID selects
the first arm. The order reverses after each pair. The baseline always
uses the [pipe control](#pipe-read-controls). The candidate adds scheduler
collection or repeats the baseline in a control study. The plan records
the reader and interpreter hashes, a digest of the collection scripts,
a study-specific boot digest, Windows build, Python version and QPC
frequency. This checks consistency within the study. The files alone
cannot authenticate the host or exclude unrelated background work.

Each arm starts a fresh controller process and job. The parent checks
the process generation and brackets the measurement. Architecture
discovery runs before accounting because it can start a helper. The
job must start with only the controller and return to one active member
after the issuer exits. Both arms must have the same total process count,
allowing for a console host. The [comparison](../tools/pipe_scheduler_cost.py)
checks the original control in every arm and replays each recorded
ETL against its clock markers. A clock match qualifies the trace even
if a thread was Ready during a sample. Requiring six Waiting observations
would select runs by their scheduling outcome.

| Measure | Interval or scope |
| --- | --- |
| `capture_ticks` | Directory creation through local recording and verification, including logger setup, shutdown and ETL hashing when enabled |
| `issuer_ticks` | Before starting the child through confirmed retirement |
| `outside_issuer_ticks` | Capture time before and after the child bracket |
| `reads_ticks` | Sum over the two rounds from first command through the surviving reply, counting overlap once |
| `cancel_0_ticks`, `cancel_1_ticks` | Cancellation command through receipt of both the acknowledgement and the cancelled READ result |
| `write_0_ticks`, `write_1_ticks` | Start of the write through receipt of the surviving READ result, indexed by the cancelled slot |
| `cpu_100ns` and I/O | Job counter differences across the acquisition, including children |
| `peak_job_bytes` | Job lifetime peak, including preparation inside the job |
| `etl_bytes` | Original ETL file size, zero for an arm with tracing off |

These figures exclude subsequent scheduler replay. Job counters do not
account for every system-wide tracing cost. The READ spans include
controller communication and sampling. Only the two disjoint capture
components add up to the whole capture. A failed attempt stops acquisition.
Unrun slots stay in the denominator. Repeated controller or issuer
generations, command hashes, control digests, log owners or ETLs
disqualify all affected pairs. Each eligible pair contributes one signed
difference per metric to the overall and order-specific medians.
[Usage](COMMAND_REFERENCE.md#measure-pipe-scheduler-collection-cost)

### Scheduler evidence for pending reads

The [fixture controller](../tools/run-pending-io-trace-e2e.py) can add
a random 128-bit value to the issuer command line. The child hashes its
actual UTF-16LE command line. The controller compares that digest and
the echoed value with what it sent. The new private file retains the
digest, PID, worker IDs, process creation time, QPC brackets around
launch and exit, and both caller record digests. It omits the command
text. The source ETL can still contain that text.

[Offline replay](../tools/scheduler_pending_reads.py) opens the eight
fixed siblings under the same file protections as the launch record.
It rechecks the original bytes of the common page history, worker
generations and both caller clocks. A single feasible conversion between
the controller's nanosecond clock and application QPC must cover both
batches. This conversion is separate from the ETL clock comparison.

The scheduler reader selects the two workers recorded at launch. For
each, the [lifetime check](../tools/mutex_scheduler_evidence.py) requires
a unique matching process start, its corresponding end and an adjacent
thread start and end covering the observed work. Both views must agree
on the process history and logger. Intersect the ranges of application
QPC minus ETL QPC allowed by these boundaries, with one tick of slack
at each end. The sampled Waiting state never narrows that range.

When [the controller also records the scheduler](COMMAND_REFERENCE.md#record-the-scheduler-with-pending-reads),
it starts one session after filter load, writes eight activity markers
before the issuer starts and eight after it exits, then stops the
session before normal fixture unload. The [recorder](../tools/capture-pipe-read-scheduler.py)
shares the pipe control's writer and cleanup checks. The session
receipt identifies this launch by digest, covering both batches.
Recovery uses a distinct owner schema. Session status alone cannot
certify the later fixture teardown.

The [clock reader](../tools/pipe_scheduler_clock.py) first requires the
same ETL digest and complete coverage of the writer thread. Each
matching activity must come from the recorded provider and writer on
the issuer's logger, in order on the expected side of the launch.
Each write brackets one ETL timestamp with two application QPC samples.
The common offset must satisfy all 16 brackets and both lifetimes.
Queue, notification, return and completion-event comparisons use that
same range. Missing markers leave the scheduler comparison incomplete.
The application observations remain available.

For every offset in the intersection, a middle query must lie strictly
between switch-out and ReadyThread. The reason must agree and the whole
off-CPU episode through dispatch must fit the same recorded call. Each
episode points back to the original records. For a fixed application
interval and a translated ETL interval, the extreme overlap durations
occur at the offset endpoints or when the two starts or two ends align.
The reader checks those positions with integer ticks. It intersects both
held call intervals and both Waiting intervals before translating once
for the simultaneous duration. Adding either worker's duration would
double count shared time.

These bounds describe the recorded half-open intervals for the selected
episodes. They do not include a guess about other episodes, time spent
waiting for a particular object or what caused dispatch.

### Pending READ teardown evidence

The [fixture](../tools/run-pending-io-trace-e2e.py) checks that both
final registry values are absent under its newly created service key
before loading the driver in scheduler mode. It saves the original 528-byte
pending status and 48-byte trace ledger after unregister, when available.
The [shared status checks](../tools/pending_io_status.py) require retired
contexts, an empty queue, no active queries, stopped workers and balanced
instance lifetimes. A live query can count itself. Its counters cannot
stand in for the final status.

After child, filter and service cleanup, the controller publishes the
result once and records its digest. The [run verifier](../tools/pending_read_final.py)
follows the pinned session and launch back to both batches. The drained
batch contains all four requests. Count its events once for the operation
totals. Count each page in all six snapshots for trace callbacks, including
repeated prefixes. Two discovery calls, an idle check, two access checks,
a foreign epoch and a downgrade attempt for each earlier wire version
also enter the trace handler.

The [run comparison](COMMAND_REFERENCE.md#verify-a-pending-read-run-after-teardown)
retains available scheduling evidence when a final check fails. It reports
the cleanup error count and omits exception text. These are observations
from the trusted controller. The recorded fixture hash identifies the
input file and does not attest to the loaded image. A closed ledger
cannot establish when a particular request completed or what woke a thread.

### Pending READ page receipts

The [fixture message callback](../minifilter_fixture_driver/PendingIo.cpp)
uses the value returned by the existing [atomic increment](https://learn.microsoft.com/en-us/windows/win32/api/winnt/nf-winnt-interlockedincrement64)
of `PageStarted` as a one-based ordinal. Concurrent callbacks write separate
slots in a zero-initialized [ledger](../shared/KnLiveDbgIoTrace.h).
The ordinal describes admission order. Callbacks may finish in any order.
After 128 requests the counters continue and no earlier slot is reused.
The serialized controller needs at most 96 saved pages and nine probes.

Each 88-byte slot holds the decision, NTSTATUS, reply length, any rejected
supported wire version and a 72-byte page header. The callback selects
the page under the existing lock. It copies the header from the local
page only after the [reply copy](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/fltkernel/nc-fltkernel-pflt_message_notify)
succeeds. Faults and denials leave that field zero. The slot omits event
payloads, caller buffers and pointers.

After unregister the fixture attempts to publish `PendingIoPageFinalAudit`
beside the trace counters whenever a trace was allocated or a page was
requested. The little-endian KNPA v1 record is 11,296 bytes including a
32-byte header with the format, capacity and two final counts. The port
wire format stays the same. The [optional controller check](COMMAND_REFERENCE.md#verify-individual-page-requests-after-unload)
requires a fresh registry value and saves the raw bytes. On replay the
[verifier](../tools/pending_page_audit.py) derives the expected sequence
from the six validated streams and the peer epoch. It checks every slot,
the unused tail and the counts against the original 48-byte ledger.
Matching headers cannot establish event payload integrity on their own.
The original pinned streams remain necessary.

### ReadyThread stacks for pending reads

The [stack comparison](../tools/scheduler_read_stacks.py) starts with
the two launch-bound READ batches. It queries only the ReadyThread
ordinals from qualified issuer episodes. A missing episode stays in the
batch with its gap. Neither a later wait on the same TID nor a nearby
timestamp supplies a substitute. The original ETL and reader leases
cover all four possible lookups.

The [ReadyThread reader](../tools/scheduler_ready_reader.py) compares
the trace identity, coverage, selected event, thread lifetime boundaries,
switch-out and dispatch with the scheduling pass. The inline stack must
have a unique trigger and payload on the same logger, processor and event
tick. The StackWalk record can arrive later. Its position, hash, frame
width and offsets remain available in the private page. A record used
for a stack cannot also identify an issuer boundary, a selected scheduling
event or a source CPU switch on another matched page.

An unavailable reader or ambiguous stack leaves that lookup partial.
A contradictory record identity fails the measurement. The page describes
the recorded CPU context, which can include a DPC. It does not establish
a waking thread, waited object, causal IRP or critical path.
[Commands](COMMAND_REFERENCE.md#check-readythread-stacks-for-pending-reads)
and [validation](VALIDATION.md#pending-read-stack-checks).

### Return order for two pending reads

The [return analysis](../tools/scheduler_read_resumption.py) follows the
reply bound to each slot. The endpoint is the last QPC mark around
`GetOverlappedResult`, or around `ReadFile` when that call returned the
result directly. Delivery order of the two replies cannot select the
later slot. A tie at the capture resolution leaves that slot unknown.

Use the last observed status on the same layer for both requests. On
the normal path this is the upper post. On the detach path it is the
lower observation. An upper draining record carries no result. Each
event points to the file index and byte offset in the original page
streams. A lower decision to complete can itself carry a status. A
decision to forward requires a separate result observation.

The analysis answers two questions about the interval between the API
end marks.

* Which stages of the later READ occupied that interval? Clip its
  lower hold, the transition from decision to lower status, the observed
  transition to upper status when available, and the remainder at the
  first return. Classify the time within each stage by overlap with
  the sampled scheduler episode.
* Why do the two end marks differ numerically? Subtract the earlier
  worker's values from the later worker's. The difference in status
  timestamps plus the difference in elapsed time after those timestamps
  equals the return gap. A negative contribution offsets a positive one.

For each possible ETL translation, the reader divides each interval into
Waiting, Ready and time outside the selected episode. The latter may
contain other waits. These three durations vary linearly between offsets
where an interval edge and a scheduler mark coincide. A component's lead
over its strongest competitor can also turn at a crossing of two other
components. Check both adjacent integer offsets at each such crossing.
This bounds the work independently of the clock uncertainty. The two
workers always share the same offset. Adding independently maximized
components would discard that constraint.

A strictly positive minimum lead establishes a unique largest component
across the entire range. A negative maximum rules it out. Otherwise the
ranking remains unresolved. Neither timing order nor a matching status
identifies the event that woke a thread.

### Windows thread termination waits

Windows Wait Chain Traversal can report a blocked thread followed by a
`WctThreadWaitType` object and a second thread. The replayer emits a
`waits_for_thread_termination` edge when the middle object has
`WctStatusOwned` and both distinct threads belong to the requested process
generation. Each thread's creation time and live handle checks bracket the
same query. The edge cites all three raw nodes and both handle witnesses.
The target thread object becomes signaled on termination.
[Windows wait chain traversal](https://learn.microsoft.com/en-us/windows/win32/debug/wait-chain-traversal)
and [thread termination](https://learn.microsoft.com/en-us/windows/win32/procthread/terminating-a-thread).

A traversal can contain both a mutex owner and a target thread. Replay
keeps their dependency types in the directed cycle signature. Two roots
must agree on the member generations, direction and type of every
dependency before a measured overlap can corroborate the cycle. The
diagnosis identifies a reported termination wait separately from lock
contention. Alternative wait objects, timeout, cancellation, the target's
eventual exit and the wait call's final result require other evidence.
A finite wait can expire after Windows reports a cycle.
[Capture and replay a wait chain](COMMAND_REFERENCE.md#capture-a-windows-wait-chain)

### Windows synchronous message waits

The WCT replayer recognizes a blocked sender, an owned `WctSendMessageType`
object and a distinct receiver in the same process. It requires a successful
traversal and live handle checks around the query for both thread generations.
The edge cites those checks and the three node positions. A mixed cycle can
include a message receiver in one direction and a mutex owner in the other.
Both root traversals must agree on each dependency's type and direction for
corroboration. [Windows wait chain traversal](https://learn.microsoft.com/en-us/windows/win32/debug/wait-chain-traversal)

This observation identifies the receiving thread during traversal. The window,
message identifier, handler execution and outcome require separate evidence.
For example, a receiver can call `ReplyMessage` and continue processing after
the sender has returned. A timeout can also end the sender's wait.
[InSendMessageEx](https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-insendmessageex) and [SendMessageTimeoutW](https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-sendmessagetimeoutw)

### Wait dependencies between two selected processes

A two-process WCT series can follow a local chain to the selected thread
in a second process. Both process generations and the threads on the path
must have live handle witnesses before and after the traversal. Each step
cites its raw nodes and distinguishes a lock owner, an awaited thread and
a synchronous message receiver. A critical section can occur inside the
local prefix. A mutex, thread wait or synchronous message can cross the
process boundary. The first foreign thread ends that traversal.
[GetThreadWaitChain](https://learn.microsoft.com/en-us/windows/win32/api/wct/nf-wct-getthreadwaitchain)

Two paths support a potential cycle when both start at the selected roots,
reach the other blocked root in the same round and have overlapping call
intervals on the collector's clock. Separate rounds retain their directions.
Consecutive matching rounds with the requested elapsed pause support a
repeated observation. The capture leaves the instant Windows observed each
wait, the lifetime of a mutex between calls and the eventual wait result
unknown. [Capture and replay two processes](COMMAND_REFERENCE.md#trace-a-wait-between-two-processes)

### Retained handles for named mutex waits

An operator who knows a mutex's Win32 name can observe a program that
does not record its waits. Before the first WCT query, the controller
opens each selected mutex with `SYNCHRONIZE` and reads the native name
from its own handle. It holds the handle across all rounds. After the
last query it reopens the requested name, compares both handles with
`CompareObjectHandles` and closes them. The observer can therefore keep
the object alive after the application closes its last handle. Application
creation and destruction times remain unknown. [OpenMutexW](https://learn.microsoft.com/en-us/windows/win32/api/synchapi/nf-synchapi-openmutexw) · [CompareObjectHandles](https://learn.microsoft.com/en-us/windows/win32/api/handleapi/nf-handleapi-compareobjecthandles)

The private `kn.retained_mutex_waits.v1` receipt preserves the original
root queries and their node indices. For each mutex node, the controller
keeps name bytes only when they exactly match a selected handle's native
UTF-16 name. It discards empty names and those occupying the last usable
character of the WCT buffer, where truncation is ambiguous. It records the
node index even when the name is unavailable. [WCT node layout](https://learn.microsoft.com/en-us/windows/win32/api/wct/ns-wct-waitchain_node_info)

Replay requires a boot ID, collector process generation, QPC frequency
and a query bracket inside the handle's recorded interval. The reopened
handle must compare equal. Each sighting identifies one waiter's thread
generation and cites its original WCT nodes. An owner requires a separate
thread-generation check in the same view or at the selected peer.
Aliases can share a sighting. The receipt hash and selection slot identify
the observation within this capture. The name may refer to a new object
in a later capture. Time between queries, application wait results and
continuous ownership remain open. [Capture and replay](COMMAND_REFERENCE.md#observe-a-wait-on-an-existing-named-mutex)

### Mutex owner observations around WCT

`--sample-mutex-owners` takes Windows Process Snapshotting (PSS) handle
snapshots of the collector itself before and after each WCT round. The
collector retains only the selected entries. A named selection opens a
second handle with `SYNCHRONIZE | MUTEX_MODIFY_STATE` and compares it
with the original retained handle. An inherited selection duplicates
an explicitly supplied, inheritable handle within the collector, with
the same access, and compares the two handles. The snapshot reader uses
the mutex type and type-specific flags before reading the owner IDs or
abandonment flag. Holding a mutex handle extends its lifetime. The
collector never acquires it. [PSS handle fields](https://learn.microsoft.com/en-us/windows/win32/api/processsnapshot/ns-processsnapshot-pss_handle_entry) · [PSS capture flags](https://learn.microsoft.com/en-us/windows/win32/api/processsnapshot/ne-processsnapshot-pss_capture_flags)

Each sample starts with a discovery snapshot. The controller opens
limited-query process and thread handles for the reported owners, then
checks their generations and liveness around a second snapshot. Replay
checks the original handle signals against the snapshot's millisecond
bracket and orders the snapshots and WCT queries by performance counter.
Missing type data, a partial handle walk, a failed close or an owner
whose generation could not be bound remains visible in the report.
An inherited slot identifies the selected local object during this
receipt. The parent application's provenance requires separate evidence.

Two different qualified states for the same slot establish at least one
change. Its outer interval starts at the beginning of the earlier
sample and ends at the end of the later sample. Intermediate owners,
the exact change time and uninterrupted ownership remain unknown.
A retained name can connect a WCT sighting to the PSS samples around
it. Even if two objects have the same owner, an unnamed WCT node
provides no object identity for that comparison. [Command and output](COMMAND_REFERENCE.md#sample-mutex-owners-around-a-wait-query)

### Selected event and semaphore waits

The restricted `collect` launch admits only a passive plan with a positive
observation budget and explicit consent. It checks every inherited handle's
flags, granted access and object type before duplicating any selection.
An inheritance flag alone cannot prove which parent supplied a handle.
Run the child with an explicit list in a trusted launcher.

The restricted journal uses `kn.wait_objects.v2`. The plan binds the
preflight interval, observer actions and possible side effects to the
collector generation and ordered selection. At most 16 duplicates, 120
pair comparisons and eight self snapshots are requested. Each walk stops
after 4096 calls. Windows may inspect unselected handles while constructing
the snapshot. The budget limits selected slot observations. The maximum
requested sleep totals 35 seconds. Snapshot time and output backpressure
can extend elapsed time.

Replay checks the version, scope, planned charge, sequence positions,
access masks and final attempt counts. A failed snapshot costs one attempt
per selected slot. The assessment, slot report and evaluated claims carry
the recorded cost and close results. A gap prevents confirmation of totals.
An investigation declined for its line budget reports only the plan.
The digest pins journal bytes. Consent in the plan records the launcher's
request and supplies no independent proof of the operator's identity.
The unrestricted commands keep the original `kn.wait_objects.v1` format.

The [lab wait](COMMAND_REFERENCE.md#approve-one-lab-wait) uses
`kn.wait_objects.v3` for one bounded wait in the child process. It accepts
only inherited, unnamed events and semaphores with exactly query-state and
synchronization access. Preflight checks the whole selection before binding.
The child holds its duplicates through cleanup. An incomplete initial
snapshot or any unresolved or equal pair leads directly to `wait_skipped`.

With a qualified selection the child sends a fresh challenge and one
potential effect per slot. The parent owns separate local pipes for
approval and journal delivery. The child checks the pending reply against
the challenge for up to five seconds. Only a matching approval followed by
successful writes of the decision and intent can reach the wait. The
approval interval and wait timeout are separate. A slow journal reader
can extend elapsed time. An inherited handle, a pipe and an echoed
challenge provide no independent proof of parent identity or ownership.

The reader checks the offer against the initial types and reset modes.
It binds the decision to the challenge and verifies the allowed sequence
and final observation charges. A skip costs one observation per selected slot.
An attempted wait adds the second snapshot even on timeout. A lost pipe
after intent can hide a real effect. Replay reports the return as
unobserved until the matching return record is available. Restoration
uses a complete copy of the same journal and performs no live operation.

The [local lab launcher](COMMAND_REFERENCE.md#recover-a-local-lab-wait-operation)
binds an operation ID to the Windows token user SID digest, the directory
volume and file identity digest, and the directory encryption flag.
The prepared record fixes the trusted executable by opened path digest,
file identity, size and SHA-256. It also fixes the ordered initial states,
one wait, its bounds and the parent's follow-up checks. Preparation
creates no child. Only a separate invocation with the exact request
digest can reserve the operation.

* Each operation uses up to six new `.knlab` files of at most 192 KiB
  each. Each record includes the preceding file's digest, wall time in
  Unix nanoseconds and a monotonic clock reading. Compare monotonic
  readings only within the dispatch process, starting at `admitted`.
  The writer flushes, reopens and checks each record before proceeding.
  Exclusive creation of the admission file selects one caller. A torn
  reservation still occupies its name.
* The launcher holds the approved image and records the parent and child
  PID and creation time. A kill-on-close job covers both. The worker timer
  allows the requested wait plus 15 seconds. The `dispatched` checkpoint
  records the four native lines through the matching offer **before**
  sending approval. It cannot establish delivery, consent or a wait return.
* `engine_returned` carries approval write length or error, worker exit
  code and the original available journal, including the pinned prefix.
  `effect_checked` records the parent's separate zero-timeout waits on
  its own objects and both sets of handle close results. Probes stop on
  timeout or failure, after two successes for events or after the
  semaphore maximum plus one attempt. They can consume remaining state.
  Only a complete matching native result, matching probes and successful
  cleanup establish verification.

Recovery reads a contiguous chain under the same account and private
directory, checks each digest and recomputes the result. The directory
and checkpoint ACLs grant access to the owner and SYSTEM. The launcher
checks the directory's existing encryption setting and requires each
record to match it. A trusted external head digest can detect changes
since that observation. The store cannot prevent deletion, replacement
or rollback by a privileged writer. [Validation scope](VALIDATION.md#local-lab-wait-recovery)

The collector holds one local handle per selected slot. Named opens request
query access for sampling and additionally request synchronization access for
a wait. An inherited selector duplicates the explicit child handle with its
existing access. Windows Process Snapshotting reads the collector's own handle
table. The journal retains only rows for the selected handles, with the PSS
type, access, capture time, and type-specific event or semaphore state.
A missing row, incomplete walk or insufficient access leaves a coverage gap.
[PSS handle entries](https://learn.microsoft.com/en-us/windows/win32/api/processsnapshot/ns-processsnapshot-pss_handle_entry)

The compiled capability inventory lists passive sampling and an active wait
separately. The active contract includes the effect on semaphores and
auto-reset events. Availability for a particular object is established by
the capture's own admission and PSS records.
[Compiled support matrix](SUPPORT_MATRIX.md)

Pairwise handle comparisons identify aliases even for unnamed objects.
Aliases are permitted in passive samples. An active wait requires a complete
typed observation of the entire requested array and distinct retained objects.
Replay checks that handle equality is transitive and that observations of the
same object agree on its type, reset mode or maximum count. Access rights
belong to each handle. Current counts and signal states can change between
entries in the same snapshot.
[Windows handle comparison](https://learn.microsoft.com/en-us/windows/win32/api/handleapi/nf-handleapi-compareobjecthandles)

The collector flushes its intended wait operands before entering the native
call. The return record supplies the actual call interval on the performance
counter, the raw result and any Win32 error. A successful wait-any identifies
one slot. A successful wait-all covers the full array. Replay links these
calls to their issuing thread and records the documented effect for each
satisfied object. An interrupted journal ending at the intent leaves the
outcome unknown. A semaphore has no owning thread.
[Windows semaphore objects](https://learn.microsoft.com/en-us/windows/win32/sync/semaphore-objects)

A difference between adjacent samples bounds a change between the start of
the earlier sample and the end of the later one. Several releases and waits
can occur between two equal counts. Identifying which external thread acted,
or how long it was blocked, requires independent evidence.
[Collect and replay selected objects](COMMAND_REFERENCE.md#observe-events-and-semaphore-counts)

A slot report identifies each record in the verified prefix by its original
byte range, SHA-256 and a JSON Pointer within that record. Record hashes
include the line ending and any initial byte order mark. The journal digest
also covers bytes after a gap. Each handle comparison involving the slot
points to the pair's entry in the original handles record. A successful
native return can establish selection even when conflicting type information
leaves the effect unknown.
[Verify a slot report](COMMAND_REFERENCE.md#verify-one-slot-in-a-saved-wait)

### Claims about a recorded event or semaphore

`kn.wait_object_claim_policy.v1` evaluates one slot of one pinned journal.
Replay checks the issuing process and thread generations, the handle
roster, comparison results, call operands and the return record. It uses
only the contiguous prefix of complete lines. A later record cannot fill
an earlier gap. A partial journal can still prove a claim about a recorded
snapshot or return.

Every fact names its slot and cites one-based `evidence_lines` in the
[slot report](COMMAND_REFERENCE.md#verify-one-slot-in-a-saved-wait). The
investigation preserves that report's `sources` table, including byte
offsets, lengths, hashes and JSON pointers. The evidence ID hashes the
ASCII JSON array `["kn.wait_object_fact.v1", receipt_sha256, fact]` with
SHA-256. Use the field order in the report, omit the fact's `id`, omit
optional whitespace and include one final LF. The journal digest binds
all bytes, including any incomplete final record.

| Claim | Rule and required citations |
|---|---|
| `first_snapshot_ready` | The first snapshot shows a signaled event or positive semaphore count. An observed reset event or zero count refutes readiness. |
| `ready_at_every_planned_snapshot` | Cite every scheduled snapshot, including both before and after for an active wait. One observed nonready state refutes the claim. |
| `change_between_adjacent_snapshots` | Cite both observations of the first adjacent pair with different signal states or counts. Equal samples leave intervening changes unknown. |
| `lab_wait_approved` | For v3, cite the initial observation, matching offer and decision. A recorded refusal, expiration or error refutes approval. A missing decision leaves it unknown. |
| `wait_satisfied` | A successful native return supports this claim. A timeout refutes it. |
| `slot_selected_by_wait` | A successful wait-all selects every slot. A successful wait-any selects the returned index and rules out the others. |
| `wait_consumed_signal_or_permit` | Cite the initial snapshot and return. Successful selection resets an auto-reset event or consumes one semaphore permit. A manual-reset event or an unselected slot refutes consumption. |
| `slot_matches_wait_only_transition` | Cite both snapshots and the return. The call must be strictly bracketed by the samples on the performance counter. Compare the final state with the prediction for this slot. |

Only an active wait has the last four claims. A timeout settles the
group outcome and leaves slot selection and effects unknown. A skipped,
failed or unrecorded call settles none of the four. Conflicting object
properties or alias comparisons withhold state and effect verdicts for
the disputed slots. The recorded native return can still prove selection.

The prediction leaves an unselected slot unchanged. For a selected slot,
it starts from a ready state and applies only the documented wait effect.
A selected slot that was initially unready must have changed before
the wait could succeed. A matching prediction allows other actions
between snapshots. No verdict establishes continuous readiness, an
exclusive cause or the identity of an external actor.
[Verify a proposal](COMMAND_REFERENCE.md#verify-event-and-semaphore-claims)

### Cooperative mutex lifetimes

A cooperative acquisition retains two newly created local mutexes until
both participants and the WCT collector exit. Run ID `R` selects the names
`Local\KnLiveDbg-Mutex-R-0` and `Local\KnLiveDbg-Mutex-R-1`. Each actor
compares its inherited handle with a fresh open of each name. The coordinator
retains the UTF-16 object names returned for its own handles. Witnessed WCT
records the node position and the original UTF-16 bytes of each matching
session-qualified name. Replay compares the bytes from the two sources.
A different mutex with the same owner leaves a gap in object attribution.
[CompareObjectHandles](https://learn.microsoft.com/en-us/windows/win32/api/handleapi/nf-handleapi-compareobjecthandles)

`kn.mutex_lifetimes.v1` binds the original WCT SHA-256 to the captured
boot, run ID, QPC frequency, collector process generation and pinned image.
Each participant's original JSON lines identify its process and thread
generations, the handle comparisons, its initial acquisition of its own
slot, and each finite, non-alertable single-object wait on the peer slot.
The protocol numbers attempts consecutively, up to eight per participant.
Each invocation supplies one begin and one native return. Each successful
or abandoned acquisition requires a corresponding release of the acquired
object. The owner records release of its original mutex or a last marker
while still owning it. The two original streams can be captured elsewhere
under this contract and supplied independently to `compare`. Their hashes
bind the bytes. Collector and application authenticity depend on their
provenance. [Recorder](../tools/mutex_wait_capture.py) · [Journal validation](../tools/mutex_wait_evidence.py)

Only a direct WCT mutex dependency with the selected owner and matching
retained name qualifies. The complete query bracket must lie inside the
same recorded wait call and peer ownership period. Two such sightings
bound an interior from the end of the first query plus one QPC tick to
the start of the last query minus one tick. Intersecting the two actors'
interiors yields a lower bound for the period when both application calls
were outstanding. Each reported interval carries the original wait and
ownership lines and the first and last WCT name witnesses. A new wait call
starts a new interval. After a release, another thread may acquire the
same object and later abandon it. The wait return records the disposition.
Identifying the last owner requires its own evidence. If the journal ends
during a retry, a completed earlier attempt can still qualify through the
last recorded ownership marker. Scheduler ready transitions and continuous
kernel blocking require scheduler evidence. [Command and replay](COMMAND_REFERENCE.md#measure-overlapping-mutex-waits-and-their-outcomes)

### Time-bounded mutex graphs

The [graph reader](../tools/mutex_wait_graph.py) rebuilds a graph for
two cooperating threads and two retained mutexes. The original stream
hashes, run, boot and clock identify its scope. Each thread carries its
process and thread generation. Both retained names must match their
slots in the recording's run and Windows session, even when only one
mutex has a waiter. Each evidence ID resolves to a source digest, byte
range and record digest. JSON pointers select values inside that record.
Actor line offsets refer to decoded stdout, including the line ending.

An `owned_by` edge starts after acquisition and ends before the recorded
release begins or at a conservative bound from the last ownership marker.
A successful wait creates a separate ownership period for the peer's
mutex. An abandoned acquisition alone leaves the previous owner unknown.
Each `waits_for` edge uses one closed call with repeated WCT observations
inside the owner's interval. The reader clips both relations to the
retained handle lifetime and allows one tick at each clock boundary.

The reader splits the timeline at every edge boundary. Within each
half-open interval it follows alternating wait and ownership edges from
the first thread. Returning to that thread through four distinct nodes
identifies a potential cycle. Its duration bounds the time the calls
were outstanding together. Only ordered call markers can establish
that one call returned before the other began. A gap between samples
alone leaves this unresolved. An incomplete tail can preserve a prior
closed attempt. Neither the presence nor the absence of a cycle settles
deadlock. [Replay and serial control](COMMAND_REFERENCE.md#replay-mutex-ownership-and-wait-cycles)

### Shared and recursive lock intervals

The [lock recorder](../tools/lock_wait_capture.py) creates a private
SRW lock and unnamed mutex. The parent verifies the child process
generation and a fresh run ID before publishing the journal. The child
records the Windows boot, counter frequency and initialized lock
instances. It retains a handle for each participating thread and checks
the thread ID and creation time against the participant's own reading.
The raw records are local evidence. Their hashes identify the bytes
and do not authenticate the producer.

Each attempt begins with a nonblocking Windows call. A successful
shared acquisition can coexist with other readers. Another successful
mutex acquisition by its current owner increases the recursion depth.
A denied try precedes each blocking call. During contention the
coordinator checks the target thread's state and handle liveness.
Only observed Waiting samples authorize the planned releases. The
coordinator joins the threads, checks their termination and attempts
both locks without blocking. An abandoned mutex fails the final probe.
The parent bounds child execution to 35 seconds.

The [reader](../tools/lock_wait_graph.py) rebuilds ownership from
successful calls. It splits each `owned_by` interval at depth changes
and cites the preceding acquisition and release history. A
`waits_for` edge needs a denied try and at least two Waiting samples
inside one call with the same incompatible owners. A different owner
set or a non-waiting sample breaks the sequence. The supported interval
starts one tick after the first sample ends and stops one tick before
the last sample begins. Edges include the timeout and cancellation
semantics. The event order in the file is dispatch order. QPC readings
bound each call independently.

Each traversal follows a wait edge to one of its incompatible owners.
A closed path with a positive intersection yields a
`potential_wait_cycle`. Two paths may share the same waiting writer.
The requested workload is checked after path construction. A wrong
workload label cannot create or erase a path. Each evidence ID resolves
to a line, byte range and SHA-256 in `source_records`. Missing teardown
evidence withholds the edges. Graphs and journals are each limited to
512 KiB. The scope is one run with up to three threads. Samples cannot
establish uninterrupted kernel blocking or decide deadlock.
[Capture and replay](COMMAND_REFERENCE.md#measure-shared-and-recursive-lock-waits)

### Fixed worker queue waits

The [recorder](../tools/queue_wait_capture.py) owns a FIFO, a manual
reset event and one or two Windows worker threads. A condition protects
the FIFO and its transition log. Each client waits for the same event.
The controller submits one completion job. It can remove that job while
pending and signal cancellation. Otherwise a worker takes the job
and signals the event. The recorder checks the initial and final event
state, empty queue, returned jobs, worker termination and handle close.
The parent checks the child generation and enforces a 35 second limit.

The [reader](../tools/queue_wait_graph.py) verifies the initial job
order, per-worker calls, observed occupancy and pending count against
each transition. It checks the controller identity separately. The
journal's run, boot, process, worker generations, request and object
instances scope the graph. Each evidence ID resolves to original line
bytes, offset and hash. A digest alone cannot authenticate a producer.

| Edge | Supported interval |
| --- | --- |
| `scheduled_on` | The request was pending between submission and the start of dequeue or cancellation. |
| `requires_completion` | The event depended on the request until the signal began or the controller began cancelling it. |
| `blocked_by_policy` | All eligible workers held jobs while the request was pending. Each worker edge ends at the first release or earlier removal. |
| `waits_for` | The client was observed Waiting in consecutive rounds inside its call. Bounds use the first observation's end and the last observation's start. |

Each interval drops one tick at either boundary. The fixed roster
creates a joint condition. A `potential_wait_cycle` requires every slot
to depend on the same pending request over a common positive interval.
Two such clients produce one candidate. An independent job breaks
this condition even when every slot is busy. The control label is
checked separately. Missing teardown withholds all edges. The reader
limits the journal to 96 records and 512 KiB, with 8 KiB per record.

This [measurement](COMMAND_REFERENCE.md#measure-worker-queue-waits)
covers one cooperative application queue. It does not observe a system
thread pool, KMON dispatch or continuous kernel blocking.

### Caller delay and worker exposure

The [two-pause experiment](COMMAND_REFERENCE.md#compare-two-caller-delays-at-a-worker-join)
tests whether arriving at the join later reduces the visible cost of
changing the worker timer. Each block registers four fresh processes.
The seed, iteration count and worker order are fixed within a block.
The next block in the pair reverses both orderings. The following two
blocks swap the association between caller and worker order. Inspect
both order breakdowns for drift.

[The comparison](../tools/etl_handoff_contrast.py) checks slot order,
workload identity, activity, source and measured intervals before
subtracting signed changes. The lower endpoint is the lower short
change minus the upper long change. The upper endpoint uses the other
two limits. Each arm uses its own QPC frequency. Medians of the lower
and upper endpoints bound the sample median. These bounds describe
measurement uncertainty. They do not estimate sampling error.

For the exposure verdict, orient the subtraction toward increasing
worker delay. Measured caller pauses, arrival times and worker timer
calls must follow their registered ordering. Support requires a
positive short-pause exposure change and a positive lower bound on
its reduction. A definite reversal at the long pause leaves this
interpretation unresolved. Equal worker settings form a control.
The reported intervals always retain the candidate-minus-baseline
direction.

Missing arms or failed requested marker correspondence leave the
block unmeasured. A missing timer observation alone can leave the
activity comparison intact. Every metric retains its own denominator.
The exact worker exit instant and outside load remain unobserved.

### Changes along the worker join path

[Critical path replay](COMMAND_REFERENCE.md#compare-changes-along-the-critical-path-of-a-worker-join)
accounts for the time from activity Start to Stop once. The four
[join phases](TRACE_IMPORT.md#critical-path-at-a-joined-worker) cover
arrival, exposed worker time, return from the join and the final marker.
If the plan includes timer probes, the three
[timer phases](TRACE_IMPORT.md#timer-signal-on-the-callers-join-path)
replace the exposed worker interval. The caller pause is already part
of arrival time. Adding off-CPU time would count some intervals twice.

The [comparison](../tools/etl_handoff_path.py) preserves each slot's
clock. It bounds timer set, timer signal and worker exit in that order.
Intervals ending before arrival contribute zero worker time. Between
successive boundaries each duration is linear in the unknown times.
For a maximum or minimum, equal times can move together until they
reach arrival or a range endpoint. This leaves at most seven candidate
timestamps and 84 ordered triples per arm. The calculation uses exact
fractions of a nanosecond and optimizes independently across recordings.
Each arm uses one consistent assignment for all terms in a comparison.

`path_sources` lists the original observation slots and their signed
coefficients. `elapsed_change_ns` must reproduce the pair or caller
block change. `path_change_ns` keeps each phase's signed range.
For `phase_leads`, take the tested phase minus its rival and reverse
the sign for a decrease in elapsed time. A strictly positive lower
bound against every rival supports a unique leader. A rival that
always ties or beats a phase rules that phase out. The other comparisons
stay unresolved. These tests cannot guarantee that an unresolved
phase can lead all rivals at once. An unchanged total has no leader.

`max_offset_ns` bounds the sum of changes opposing the net movement.
At zero net change it counts decreases, which equal increases.
Maximizing this sum is equivalent to choosing the largest opposing
sum among all subsets of phases. `offset_witness` records one timing
assignment attaining it, in each slot's QPC ticks. Use
`path_phase_order` to read its durations. The witness describes a
feasible endpoint assignment. Exact signal times remain unknown.

Missing recordings, an unconfirmed requested marker comparison or
an unavailable requested timer path leave the affected pairs and
blocks in the denominator. Timing evidence can survive a missing
scheduler observation. Check the status of each requested analysis
and the overall report. Equal worker settings measure variation.

### Resume order after simultaneous Waiting

The [resume comparison](../tools/scheduler_resume.py) starts
with a guarded Waiting/Waiting window and the two episodes that
produced it. It checks the thread lifetime, original Waiting
span, ReadyThread record and CPU table correspondence for each
actor in the same ETL. A later event must agree in record order
and QPC and be more than two ticks from the other event.
Compare Ready times and switch-in times separately. Either
ambiguous order leaves the hypothesis unresolved.

When switch-in order is clear, the remaining interval starts
one tick after the first switch-in and stops one tick before
the last, excluding that upper bound. Only the later thread
contributes Waiting, transition and Ready time there. The
other thread can block again. Several pairs can therefore
refer to the same final episode. Their intervals share an end.
The longest interval covers their union. Groups must be disjoint
before their times can be added. Do not add this union to the
shared delay total, which can include a subsequent wait.

The [CPU schedule](../tools/scheduler_wake_cpu.py) covers the
final actor from Ready through dispatch. Clip the schedule
to the remaining Ready interval, then split each slice at
interrupt boundaries. DPC or ISR time replaces the underlying
scheduled context for those ticks. Retain the original CPU
slice, thread lifetime references and interrupt fragment for
replay. Missing context coverage leaves the timing comparison
intact. A later resumption says nothing on its own about a
joint completion requirement or a critical path.

### Network activity in a saved trace

[TransferRecords](../tools/TransferRecords/TransferRecords.cpp)
projects process boundaries and classic version 2 TCP and UDP send
and receive events in original record order. For a transfer the
[decoder](../tools/TransferRecords/TransferFields.h) reads the
process ID and byte count. It leaves addresses, ports, connection
identifiers and contents out of the projection. A process key is
represented by the first matching process record within the same
logger and PID.

[Page validation](../tools/etl_transfer_records.py) checks the
source digest, traversal totals, clock, buffer counts, loss markers
and original ordinals across pages. [Process grouping](../tools/etl_network_activity.py)
requires the event to fall strictly between two adjacent, compatible
process marks in both ordinal and time order. A rundown mark bounds
observation. The period before the first mark and the period after
the last mark remain unassigned.

For a scheduler comparison the process marks must also agree with
the native lifetime query. Each transfer links to at most one
half-open phase window and one available delay part. The link
retains both actor indexes when two threads share a process. The
elapsed-time table stays unchanged because a send or receive
timestamp carries no measured wait duration.
[Validation and limits](VALIDATION.md#network-activity-in-a-saved-trace)

### Shared off-CPU time

[The elapsed-time calculation](../tools/scheduler_delay.py) splits
each guarded phase window at changes to disk requests, hard faults,
interrupts or either dispatch schedule. It closes intervals before
opening others at the same QPC. Each part has one pair of observations
and retains the indexes into the contributing sections. The phase
index also selects the two process and thread bindings. The joint
table counts elapsed time once. Either actor's totals cover the same
time, so adding them would double the duration.

The reader compares the native switch and thread boundary counts
with every contributing dispatch batch. Disk and fault queries must
agree on the trace header, clock, buffers, record count and loss
markers. Each actor's disk and fault comparison uses its own
issuer generation. While Ready, an exclusive interrupt fragment
takes precedence over the underlying scheduled context on the
eventual dispatch CPU. Both references survive. A paired memory
sample can refer to a part only when both observations fall inside
it. The [saved trace check](VALIDATION.md#shared-off-cpu-time)
covers the accounting and its limits.

### CPU activity between ReadyThread and dispatch

[Issuer paths](../tools/scheduler_wake_path.py) extend the shared
window comparison to the entire Ready interval of each selected
issuer episode. The [CPU comparison](../tools/scheduler_wake_cpu.py)
uses the disk completion processor, ReadyThread processor and
switch-in processor separately. It reuses original CPU switch pairs
and SDK slices when a full chain exists. A single additional query
covers remaining ranges. Repeated source totals, switches, thread
boundaries and slice identities must agree across queries.

For a completion during Waiting, the hypothesis is that it and
ReadyThread fall inside one observed DPC. The original PerfInfo
record identifies the parent. An intervening ISR can separate two
exclusive fragments of that DPC. A timestamp on an interrupt cut
leaves the event association unresolved. A later completion or
a different observed interrupt counters the hypothesis.

From ReadyThread up to switch-in, the report cuts the schedule
at each change of CPU slice, dispatch interrupt or source DPC
fragment. It assigns each tick on the dispatch processor once.
Exclusive DPC and ISR activity takes precedence over the recorded
scheduled thread. The source DPC can continue on another processor
even after dispatch. The report clips its exclusive time to the
issuer's Ready interval and retains its original end separately.
Overlapping Ready intervals of the two issuers contribute once to
wall time. The comparison establishes neither processor eligibility
nor a causal critical path.

### Disk completion and resumption

[Wake comparison](../tools/scheduler_io_wake.py) groups each disk
fragment by issuer and original off-CPU episode. One request can
span several episodes. Several requests can share one episode.
Each request and episode pair retains its guarded fragments, enclosing
file ends and, when available, the read comparisons from those
fragments. A point selects only the pairs active at that tick.

Both QPC and source record order must place the request start before
switch-out and completion strictly inside Waiting to support that
ordering. Other strict placements supply counterexamples. A tie or
a conflict leaves the order unresolved. The full episode splits at
completion only if a single observed request qualifies and no other
candidate completion could be inside Waiting. Otherwise the report
retains the full Waiting duration. Ready ends at dispatch. Per-issuer
totals count a complete episode once. The guarded disk total covers
only the union of selected fragments and can be much smaller.

The [ReadyThread check](../tools/scheduler_ready_reader.py) compares
the pinned source and clock, target lifetime, switches and Ready
record with the independent scheduler pass. It retains the original
inline stack only as a qualified match for a unique trigger and
payload. A missing stack leaves the time comparison available.
Even a unique stack cannot identify the waited object, a causal
request or the critical path.

### File lifetimes in shared waits

[Lifetime comparison](../tools/scheduler_file_lifetimes.py) starts
with the enclosing file operations for the selected thread generations.
A single [name query](../tools/etl_file_names.py) contains each
file start and each disk completion. The reader checks the original
record fields and equality relationships separately for each earlier
page before comparing operands across the two issuers. Numeric labels
are local to each query. The order of each name sighting must agree
in both original record number and QPC to place it relative to the
file operation. A tie or reversal leaves its position uncertain.

The file key and the file object are separate operands. The disk
completion is common to the name query and the hard fault comparison.
When its object value agrees with one of the other operands, the
second comparison can establish whether the fault value and file key
agree. Two inequalities leave that relation unknown. Equal values
do not identify a persistent file.

Each distinct file start also selects a native lifetime query.
[Validation](../tools/scheduler_lifetime_reader.py) checks the source
digest, logger and timing information, the coverage of all three
passes and the transfer and completion records. It locates the
operation between adjacent closes for that object, then checks the
open and any cleanup in that interval. An observed open requires a
successful create completion before the file operation and a confirmed
operation end before the close. Cleanup can precede, overlap or follow
the operation. Records from a different open cannot fill a missing
endpoint. A repeated object value can span multiple opens.

Each disk fragment contributes once to each active issuer's coverage.
For periods with active requests on both sides, one common confirmed
open supports the shared-open hypothesis. Separate opens count as
contrary evidence only if every active request has complete file
context and all its operations are bracketed. Other periods remain
unresolved. Even a confirmed common open leaves the waited object
and the wakeup path unknown. A missing name scan still permits the
independent lifetime queries. Their open records retain their
original ETL ordinals.

[Command](COMMAND_REFERENCE.md#compare-file-lifetimes-in-shared-waits)
· [Validation](VALIDATION.md#file-lifetimes-in-shared-waits)

### File operations and faults in shared scheduler windows

[File evidence](../tools/scheduler_file_reader.py) reuses the
[disk selection](#disk-requests-across-shared-scheduler-windows)
for each contributing thread generation. For a nonempty selection,
a separate SDK query must return the same disk rows, operations and
times. The enclosing reads, writes and flushes must agree with the
source hash, count, clock and PID/TID filter. A file row can enclose
several disk requests. Multiple enclosing file rows stay visible.
An SDK row or endpoint already assigned to another file operation
cannot be assigned again.

Native selectors retrieve both endpoints of both operations.
[Endpoint checks](../tools/etl_file_operations.py) require a strict
nesting order by ordinal, compatible timestamps inside the thread
bracket, the same issuer and logger, and consistent packet histories
within each layer. Transfer sizes, flags, offsets and completion
status must agree with the file table. The equality labels for
packets and file objects have meaning within one query only.
Repeated original records must retain their source fields and
the presence of reported values even when local labels change.

[Window accounting](../tools/scheduler_files.py) counts active disk
requests with file context for each actor and fragment. Each tick
goes to one of three categories according to whether all, some or
none of the actor's active requests have enclosing records. Query
ranges may include time between windows. Only the guarded fragments
contribute to elapsed time.

For a selected hard fault and disk read that overlap on the same
actor, the operation reader retrieves the fault and all relevant
endpoints together. Each [field comparison](../tools/etl_fault_io.py)
uses the complete operations. The disk side checks containment in the
fault, reported file object values and positive transfer size. The
file side checks containment, reported object values, synchronous
paging flags, successful completion and equality of the returned
range with the fault read. These are separate tests. Disk and file
rows can give different answers. Intervals for a pair use the
original times. Totals use the guarded disk and fault intersections.

Each actor gets one verdict per layer per intersection. Multiple
positive candidates remain ambiguous. Missing comparison fields
can leave a single apparent match unresolved. The report retains
supporting and contrary spans, unknowns and the next observation
needed. No comparison establishes persistent file identity or a
causal wait.

Each SDK query allows 128 requests, 128 file rows and 128 links.
Native pages contain up to 128 selected ordinals each. A report
admits up to 4,096 read combinations and limits fragment links
and fault references to 65,536 each.
[Command](COMMAND_REFERENCE.md#check-file-operations-and-hard-faults-in-shared-windows)

### Disk requests across shared scheduler windows

The [disk reader](../tools/scheduler_disk_reader.py) takes the source
hash, size, log header, raw clock, record and buffer counts, buffer
comparison and loss markers from both scheduler traversals. Each
[issuer](#process-generations-in-scheduler-windows) must have a recorded
thread and process generation. For each contributing thread bracket
the SDK query spans its first to last shared window, including gaps.
The filter bounds come from the scheduler. They do not identify
activity markers in the trace.

The same [disk checks](../tools/etl_disk_waits.py) used for activity
waits compare native DiskIo events and TraceProcessor histories with
the SDK Activity table. Each SDK selection must contain the native
endpoints for that TID and agree on any packet history shared between
queries. A packet's first ordinal identifies the history within the
file. Successive uses need separate pairs. A pair needs the same
operation, issuer, logger and pointer width, positive duration and
containment in the selected lifetime by QPC and ordinal. Both times
must match a unique table row. The disk and transfer size are checked
at completion. No table row or event can be assigned twice.

The [accounting](../tools/scheduler_disk.py) intersects half-open
intervals from initiation through the tick before completion with
the guarded windows. A fragment ends whenever the active request set
or phase changes. The elapsed union counts simultaneous requests once.
Each issuer also has a union for each state and operation. Different
operations may overlap. A thread that is Ready during a request
provides counterevidence to continuous blocking. The phase of the
other actor can change within a single request.

With hard faults enabled, each comparison links one disk fragment
and one fault fragment in the same window. Only matching actors and
thread generations contribute to concurrent ticks. No common file,
byte range or causal link follows from the timing. The original
response field is retained separately from elapsed ticks.

Native disk pages are cached once per report, up to 64 pages of
128 records. SDK selections allow up to 2,048 events and 2,048
activity rows each. The report limits disk fragment references and
disk to fault intersections to 65,536 each. A missing issuer bracket,
ambiguous packet history, missing completion in scope or exhausted
query budget leaves disk totals null. A missing optional fault
comparison leaves its own counts null.
[Command](COMMAND_REFERENCE.md#compare-disk-requests-with-shared-wait-windows)

### Concurrent requests on the same disk

The optional [comparison](../tools/scheduler_disk_peers.py) starts with
the [selected requests](#disk-requests-across-shared-scheduler-windows).
The [disk adapter](../tools/TraceProcessorDisk/TraceProcessorDisk.cs)
makes one additional query from the first guarded window start to
the last guarded stop with no PID or TID filter. It returns the complete
DiskIo event sequence and the SDK activity rows intersecting that range.
The same 2,048 event and 2,048 row limits apply to this query. The last
initiation of a packet can lack a completion only if it starts at or
after the exclusive stop. Its disk event ordinal remains visible.

Every event must agree with the cached native pages. The query checks
the same ETL bytes, frequency, time origin, record order, logger and
pointer width. It reconciles each filtered packet history and table row
with the broader view. Each successive use needs an ordered initiation
and completion with matching operation and reported issuer. The pair
must match one SDK row in the range by packet history and both signed
relative timestamps. The disk number comes from the completion. A
request outside the selection has no inferred process identity.

The comparison splits each selected fragment at changes in the requests
on the selected disks. Completions are exclusive. Only requests on
the same recorded disk number count as peers. Each tick contributes
to one of four classes across all active disk groups.

| Class | Observation |
| --- | --- |
| `no_observed_peer` | Each selected disk has one observed request. |
| `selected_only` | At least one disk has multiple selected requests. No selected disk has an outside request. |
| `outside_only` | At least one selected disk has an outside request. Each selected disk has one selected request. |
| `both` | Both kinds of overlap occur, possibly on different selected disks. |

The sum must equal the original disk union. The sweep admits at most
65,536 request references before adjacent equal groups are combined.
A missing completion in scope, ambiguous history or exhausted limit
withholds the comparison. A measured empty union has zero peer parts
and no peak. Peak concurrency counts requests in flight on one selected
disk. The trace cannot establish physical device identity, queue depth,
service time or a causal wait dependency.
[Command](COMMAND_REFERENCE.md#compare-concurrent-requests-on-the-same-disk)

### Disk service and queue comparison

The [service query](../tools/scheduler_disk_service.py) uses the
[peer histories](#concurrent-requests-on-the-same-disk) and the same
leased adapter. It starts at the first disk event and ends at the last
completion. A request may have begun before either thread blocked. A
completion after both resumed can change the completion counts. The
[adapter](../tools/TraceProcessorDisk/TraceProcessorDisk.cs) projects
the [SDK activity fields](https://learn.microsoft.com/en-us/dotnet/api/microsoft.windows.eventtracing.disk.idiskactivity?view=trace-processor-dotnet-1.0)
in table order alongside the complete history. Both queries must agree
on the source, clock, packet events and row identities in their common
range. Each endpoint must match its native record. The 2,048 event and
2,048 activity limits apply. An unmatched initiation must follow the
last completion in record order and QPC.

For each recorded disk number, endpoints must have increasing QPC in
record order. A tie or inversion withholds the comparison. At initiation
the count excludes the new request. At completion it excludes the
finishing request. Each overlapping pair contributes once to each
request's four counters. The first word of `before_after`, for example,
means the other request began earlier. The second means it finished
later. All six counts must match before the hypothesis uses that row.

`issue_queue_ticks` classifies each original guarded disk fragment by
the counts **at initiation** of the selected requests active in that
fragment. Each tick belongs to one class. The initial queues were all
empty, all nonempty, mixed or unconfirmed. An initially busy queue can
be empty by the time a guarded fragment begins. For contemporaneous
overlap use `scheduler_disk_peers`.

The numerical comparison checks SDK I/O duration against the two
timestamps. For service duration it tests the smaller of the reported
response ticks and the gap since the previous completion on that disk.
With no preceding completion it uses the response alone. The comparison
uses integer QPC scaling and accepts a difference under one nanosecond.
This is a testable estimate. A disagreement remains visible. No duration
is clipped to the observed I/O interval or assigned to a wait.

The report retains missing durations, explicit zero and the SDK
[partial flag](https://learn.microsoft.com/en-us/dotnet/api/microsoft.windows.eventtracing.traceduration.ispartial?view=trace-processor-dotnet-1.0)
separately. A partial I/O or service duration on a contributing request
keeps the comparison partial even when the numbers agree. Missing
service data, a service value above the I/O duration, a conflicting
queue count or unconfirmed elapsed duration also leaves a gap.
A partial Storport zero cannot establish zero device work. Hardware
queue delay and device service time remain unknown.
[Command](COMMAND_REFERENCE.md#compare-disk-service-estimates-and-queue-counts)

### Process generations in scheduler windows

[Process evidence](../tools/scheduler_processes.py) uses only the
pinned trace that supplied the [phase windows](COMMAND_REFERENCE.md#separate-simultaneous-waiting-and-ready-phases).
It checks each distinct contributing episode against the actor's
original thread ordinals and switch times. The full observed thread
must lie strictly inside two adjacent records of the selected PID,
in both event order and QPC time. The opening record is Start (1) or
DCStart (3). The closing record is End (2) or DCEnd (4). A defunct
record (39) between them interrupts the pair. The PID and TID histories
must agree on the logger, advance in time and alternate openings and
closings, skipping defunct markers for the alternation check.

Both process records must have the same version and carry a nonzero
key whose first record for that PID is the opening ordinal. The native
reader exposes that ordinal as `key_record`. A reused key previously
seen for the PID leaves the new bracket unresolved. Within this ETL,
the two original process ordinals identify a generation. Rundown
bounds the observed interval and does not date a launch or exit.
The recorded bracket makes no claim about a different trace or VM.

With [dispatch activity](#scheduled-contexts-during-ready-time), each
distinct scheduled PID/TID in a non-idle, resolved part needs one extra
native query. The first switch page contains the full bounded lifetime
table, including omitted and unsupported counts. Only this table, the
reader receipt and any gaps are retained from that query. The ordered
native Thread history for the numeric TID must match all corresponding
SDK event rows by PID, TID, opcode, logger and QPC. The two matched
rows must enclose the complete CPU residency before clipping to Ready.

`phase_links` maps each window to the two thread bindings.
`dispatch_links` relates each scheduled owner to the Ready actor on
that side. Both use indexes into `bindings`, which refer to
`generations` and the original actor or peer query. Simultaneous
different brackets with the same PID, disagreeing original records
or conflicting SDK rows invalidate the comparison. Gaps, missing
brackets and exhausted peer budgets leave unresolved intervals.
Each actor's four categories must sum to its Ready ticks. The shared
phase total counts each window once, including uncertain transitions.
These checks preserve the separate launch checks for cooperative
captures. [Example](COMMAND_REFERENCE.md#check-process-generations-in-scheduler-windows)

### Scheduled contexts during Ready time

The [dispatch comparison](COMMAND_REFERENCE.md#measure-cpu-activity-during-ready-time)
uses the subsequent switch-in processor for each side of a shared
[phase window](#overlapping-scheduler-phases) where that side is
Ready. A window can count for either or both actors. Each distinct
episode requests the full interval from ReadyThread to dispatch.
The [CPU adapter](../tools/TraceProcessorReadyTest/DispatchSlices.cs)
selects adjacent CSwitch events on that processor and independently
selects rows from `ICpuSchedulingDataSource.CpuTimeSlices`.

Each batch covers up to 128 ranges with a limit of 768 switch
pairs, 768 CPU slices and 1,536 selected lifetime rows. The reader
accepts 64-bit classic Thread v3 lifetime records and processor-indexed
CSwitch v2 through v5. It keeps the raw switch ordinal, its position
on the CPU and its sequence among switches and thread boundaries.
The SDK table has a separate row order. All queries share a pinned
ETL, one logger, a QPC rate, table sizes and the verified adapter.
Loss, incomplete coverage, inconsistent rows or a query cutoff
withhold the comparison.

The [reader](../tools/scheduler_dispatch_reader.py) requires contiguous
pairs ending exactly at the selected target's switch-in. It joins a
CPU slice by processor and both raw timestamps and checks both TIDs.
For a nonidle context, adjacent thread boundaries must bracket the
whole slice, agree with the thread and process IDs and match any
explicit creation and exit times. Missing owner evidence leaves
those ticks unresolved. A conflicting lifetime prevents a match.
PID equality compares recorded values across the bracketed threads.
It cannot establish a shared process generation by itself.

The [measurement](../tools/scheduler_dispatch.py) clips each pair
to the actor's actual Ready portion of the window. It reports elapsed
wall time once and residency separately for each actor. Where
[interrupt data](#interrupts-during-paired-scheduler-waits) is
available, DPC, ISR and remaining ticks partition each residency
category. The result has at most 65,536 parts and 131,072 interrupt
intersections. Idle residency can include interrupt processing.
Ticks outside recorded fragments can include unobserved activity.
Which processors the thread could use and where it stood in the
dispatch queue require additional evidence.
[Independent comparison](VALIDATION.md#scheduled-contexts-during-ready-time)

### Interrupts during paired scheduler waits

The [interrupt comparison](COMMAND_REFERENCE.md#measure-interrupts-during-scheduler-waits)
starts with [phase windows](#overlapping-scheduler-phases) confirmed by
the native scheduler reader and the CPU adapter. Each dispatch has its
own processor index from the switch-in record. The processor that
recorded ReadyThread can differ. The report keeps the ReadyThread
flag and the exclusive fragment at that event on its own CPU as two
observations, even when the event falls outside the shared window.

The CPU adapter reads the complete interrupt activity table and the
original classic PerfInfo events on the same pinned ETL. It admits
64-bit v2 events with processor indexes, the same logger as the
scheduler, and the observed payload sizes for opcodes 50, 67, 68 and
69. It counts threaded DPCs separately. It rejects opcode 95 and
unrecognized layouts of the selected families. It records the start
counter from the payload and the stop counter from the header. Both
DPC and ISR rows must be present. Each page projects up to 2,048
records and 2,048 table rows with at most 4,096 exclusive fragments.
The page cursor applies to two independently ordered lists.

The [reader](../tools/scheduler_interrupt_reader.py) sorts the
endpoints by CPU, closes an interval before opening its neighbor at
a shared boundary and assigns elapsed time to the innermost active
interval. Crossing intervals are invalid. It joins a parent by CPU,
kind and both QPC coordinates. The SDK nanoseconds must identify
a unique tick within a strict one-nanosecond tolerance. Every
exclusive fragment must match the reconstruction. Mismatched
counts, loss, changed page identity, an incomplete table or a
missing match withhold all interrupt totals.

The [measurement](../tools/scheduler_interrupts.py) splits each
phase where a fragment on either later dispatch CPU starts or
stops. All intervals are half open. The report limits the result
to 65,536 spans and retains the source queries. It partitions wall
time by one CPU, a shared CPU, or two distinct CPUs. Each actor's
Waiting, Ready and transition times are subdivided into observed
DPC, ISR and remaining ticks on that actor's subsequent CPU.
Actor times can overlap. Only the wall-time union is additive
across the disjoint spans.

Each Ready comparison identifies supporting spans, remaining ticks
per window and missing processor eligibility and queue observations.
Fault intersections refer to the same phase and carry their exact
overlap. A memory bracket must fit entirely within a single span.
No busy interval establishes that the thread could run on a
particular CPU at the time or would otherwise have run sooner.
[Independent reconstruction](VALIDATION.md#interrupts-during-scheduler-waits)

### Memory observations around hard faults

The [comparison](COMMAND_REFERENCE.md#compare-system-memory-before-and-after-hard-faults)
uses two queries on the same held ETL and memory adapter. Both
projections must agree on the source, QPC rate and reference. Each
selected fault must match a thread lifetime and a unique SDK row.
Memory records and faults must share the scheduler logger. Missing
or conflicting sources leave the comparison unavailable.

For each selected fault, including those outside shared phases, find
the last memory observation ending strictly before its start and the
first beginning strictly after its completion. Compare the distance
from the farther edge of each observation to the corresponding fault
boundary using integer QPC arithmetic. Equality with the distance limit
qualifies. A sample touching either fault boundary stays in
`boundary_samples`. An entire observation strictly inside the fault
goes in `interior_samples`. Neither can replace a missing neighbor.

Group faults with the same accepted pair of samples. The difference
in each byte count is the last value minus the first. Inspect every
observation from the first through the last, including boundary samples.
A value equal to the threshold counts on the high side. The hypothesis
lists groups with all observations below the threshold, none below,
and mixed observations separately. Check the largest gap in ticks and
the number of distinct observations before interpreting repeated low
values. No interpolation or continuous pressure estimate is made.

Only [guarded fault fragments](#hard-faults-during-paired-scheduler-waits)
contribute to the time totals. Each fragment contributes once. A
missing pair for any active fault makes the fragment unresolved.
Different classes among simultaneous faults count as mixed. These
ticks describe fault time grouped by the surrounding samples. They
cannot establish how long memory was low or why either thread waited.

### Hard faults during paired scheduler waits

The [hard-fault comparison](COMMAND_REFERENCE.md#measure-hard-faults-during-scheduler-waits)
pages the same ETL with the pinned native reader. It selects
[hard faults by payload thread ID](https://learn.microsoft.com/en-us/windows/win32/etw/pagefault-hardfault)
and asks for an independent scheduler partition of each selected
fault with `--schedule-of`. The source digest, byte count, QPC rate,
logger, buffer accounting, record ordinals and fault fields must agree
across pages and queries. Match both adjacent thread lifetime records
and their PID/TID to the scheduler selection. A reused numeric thread
ID cannot carry an overlap across a lifetime boundary.

Each contributing episode must appear inside that fault's schedule
with matching switch-out, ReadyThread and switch-in events. The
schedule must cover the fault without a gap and reconcile the clipped
durations on both sides of the ready event. Retain the fault page and
schedule receipts, lifetime evidence and interval indices for replay.

For a recorded fault from *a* through *b*, use the guarded half-open
interval `[a + 1, b - 1)` in QPC ticks. Split when the active fault set
or the [scheduler phase](#overlapping-scheduler-phases) changes. Each
fragment records its phase window, all active fault indices and the
side or sides involved. The left-only, right-only and simultaneous
durations sum to the union. Subtracting the union from the measured
phase windows gives the time outside those fault interiors. It does
not establish the absence of other faults.

With the memory adapter, compare the selected events against
`IHardFaultDataSource.Faults`. Match PID/TID, offset, read size,
completion timestamp and I/O duration, retaining the SDK row number.
The SDK duration is in 100 ns units. Require less than one such unit
of difference and a unique match for every row. A system memory
sample can be linked only if its full observation bracket lies inside
one fragment. Missing point samples leave fault evidence independently
available. The report never interpolates memory values.

The SDK table is limited to 32,768 rows. The native reader allows
up to 256 schedule queries and the comparison stops at 65,536
fragment-to-fault references. Incomplete source coverage or unresolved
matches withhold the fault totals and explanations.

### Pool allocation age and byte-time

The [pool age query](COMMAND_REFERENCE.md#compare-pool-allocations-at-a-fixed-age)
replays the same pinned ETL and ordered work as the group diagnosis.
It requires a qualified process and thread generation, loss-free
intervals, a common trace clock and enough time in both the steady
and followup phases. The input group index selects a tag and raw
pool type in that activity only.

The [reader](../tools/TraceProcessorPool/PoolAgeRound.cs) measures
age from each allocation's birth. For a requested age of H nanoseconds,
a recorded free at elapsed time t contributes its size times
`min(t, H)` byte-nanoseconds. It survives the cutoff only if t exceeds H.
A free observed after the followup marker still settles this comparison.
With no recorded free, the last observation marker supplies the
elapsed time. A shorter observation puts the allocation in
`age_censored` and leaves the rest of its lifetime unknown.

The reader records four cells per birth round. Each retains count,
bytes, byte-nanoseconds and the earliest matching interval with its
multiplicity. It uses integer products and decimal strings for sums
that can exceed 64 bits. State grows with the bounded group and
round counts. It does not retain an additional list of intervals.

The [comparison](../tools/pool_lifetime_age.py) checks the counts,
bytes and examples against the original release phases. Its lower
bound counts survivors with observed support. The upper bound adds
all unresolved allocations. For byte-time, the two bounds differ by
the unobserved part of those intervals through H. Both exclude warmup
from steady totals. Each steady round supplies support, counterevidence
or a gap for the hypothesis of a survivor in every round. Observing a
survivor cannot establish ownership, reachability or a leak.

### Memory observations during scheduler waits

The [memory query](COMMAND_REFERENCE.md#check-system-memory-during-scheduler-waits)
checks system-wide observations against the same saved ETL, QPC clock
and logger as the [scheduler windows](#overlapping-scheduler-phases).
The locked pool adapter reads the
[TraceProcessor memory utilization table](https://learn.microsoft.com/en-us/dotnet/api/microsoft.windows.eventtracing.memorytracesourceextensions.usememoryutilizationdata?view=trace-processor-dotnet-1.0)
and the raw Kernel-Memory event 1 v1 and classic page fault opcode 112
v3 streams. It keeps the original event counters, the SDK time reference,
page counts, byte values, loss counters and loaded module list. Ordinals
for the filtered memory records and the SDK rows start at one. The
reader limits each list to 512 entries and the ETL to 512 MiB.

An SDK row may have only a relative time. Match it to a strictly ordered
raw QPC and require a unique conversion within one nanosecond. When the
SDK retains the counter, require equality too. Verify the 64-bit layouts,
eight standby priorities and 4 KiB page conversion by comparing zeroed,
free, standby, modified, modified-no-write, bad and committed bytes.
The available byte count sums zeroed, free and standby pages. The
[Windows memory counter definitions](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-getnumaavailablememorynode)
explain the distinction between available memory and free pages.

With one provider, each matching row contributes one observation. When
both are present, require adjacent records from different providers
within one millisecond and identical values for all 26 page counts.
This conservative pairing rule prevents counting the same reported
values twice. An unmatched pair withholds the summary. Both timestamps
must fall in the same half-open phase window. Retain a null window
reference for other observations. The per-window and overall summaries
describe only the samples inside a window. They never fill gaps or
translate a count of low observations into elapsed time.

The native phase report survives missing or inconsistent memory data.
If the memory query fails, the number of unsampled windows is unknown.
If the query succeeds and all samples fall outside the windows, the
number is known and the byte summary remains null. No result establishes
sustained memory pressure or a causal link to the selected threads.

### Overlapping scheduler phases

The [phase query](COMMAND_REFERENCE.md#separate-simultaneous-waiting-and-ready-phases)
retains each qualified switch-out, ReadyThread and switch-in triple from
the [same native reader](#simultaneous-scheduler-waits). Each episode cites
its enclosing thread records and the page cursor of the switch-in. A
Waiting interval too short to survive trimming has a null `waiting_span`.
The Ready period that follows can still be measurable.

For two episodes with switch-out times *a* and *x* and switch-in times
*c* and *z*, intersect their interiors as
`[max(a, x) + 1, min(c, z) - 1)` in raw QPC ticks. For each ready event
at *b*, cut the intersection at *b − 1* and *b + 1*. A window ending
by the first cut is Waiting on that side. A window starting at the
second cut or later is Ready. If either side is in transition, count
the window once in `boundary_uncertain`. The four state combinations
plus that bucket sum to the guarded overlap. Conversion to nanoseconds
uses the source frequency and retains exact fractions.

A single pass over the ordered episode lists advances the side that
ends first, or both on a tie. Truncated native pages, missing qualified
episodes on either side or different loggers withhold the totals. A
valid pair of disjoint lists gives zero observed overlap. Repeated or
unordered native records within a thread invalidate the measurement.

Optional Microsoft TraceProcessor queries use the same ETL digest and
length. The target TID, CPU and ready timestamp select a unique ready
row with matching flags. The activity row must agree on target PID/TID,
previous switch-out, dispatch time and dispatch CPU. Reusing one SDK
row for different native events invalidates the comparison across batches.
An unmatched episode cannot enter a phase window. If both sides retain
matches, a partial result still describes their measured subset. The
native `waiting_overlaps` and application comparison keep their original
scope. Neither proves that one selected thread woke the other.

### Simultaneous scheduler waits

The original ETL provides the Waiting-to-Ready interval for each selected
thread. The native `--etl-switches --thread-id T --wait-process P` selector
adds process and thread lifetime records to the existing two-pass switch
reader. It compares process keys within the file and emits the source
record number of the matching key. For starting processes it hashes the
original UTF-16 command bytes up to the terminator. [Windows process event fields](https://learn.microsoft.com/en-us/windows/win32/etw/process-v2-typegroup1)

The overlap reader requires a switch-out reporting Waiting, exactly one
supported dispatchable ReadyThread event for the payload TID, and a later
switch-in in the same thread generation and logger. It removes one QPC
tick at each end before intersecting the two threads' intervals. Time on
the ready queue, deferred or ambiguous ready sequences, and gaps in the
trace do not contribute. Each result retains both sets of original record
numbers. Completed paging, loss accounting, CPU continuity and raw QPC
scope are checked before computing overlaps. [Windows CSwitch fields](https://learn.microsoft.com/en-us/windows/win32/etw/cswitch) · [Windows ReadyThread fields](https://learn.microsoft.com/en-us/windows/win32/etw/readythread)

Joining a mutex journal requires an original sequential system-logger ETL
and two independently witnessed launches. The coordinator hashes the actual
Windows command it passes to each process, including the run nonce. Each
actor independently hashes its own `GetCommandLineW` result. The same hash
must appear on a unique ETL process start, followed by the matching process
end. A unique thread start and end must cover that actor's recorded calls.
The launch, initial acquisition, final actor marker and observed retirement
bound the possible offset between the two QPC timelines. Only the interior
common to every admissible offset is reported. The result identifies a
named mutex in a scheduler span only when the corresponding WCT query lies
wholly inside that span for every offset. A permanent deadlock requires
further evidence. [Capture and replay](COMMAND_REFERENCE.md#measure-simultaneous-scheduler-waits)

### Evidence-checked wait investigations

The offline WCT replayer evaluates seven claims about the requested primary
process and thread generations under `kn.wait_claim_policy.v2`. The v1 policy
retains its six claims and original cycle interpretation for archived proposals.
The replayer checks the SHA-256 of the original
file and counts its recorded root views before evaluating the graph. One
single-root receipt costs one view. Each recorded paired round costs two,
including a root whose query was never issued. The coverage ledger retains the
number of issued queries. If the view budget cannot cover the input, the plan
stops before graph evaluation and returns no target, facts or verdicts.

Each derived fact carries pointers into the pinned original. Its evidence ID is
the SHA-256 of the ASCII JSON encoding of `["kn.wait_fact.v1", receipt_sha256, fact]`
with sorted object keys, no extra whitespace and ASCII escapes. Here `fact` is
the diagnosis fact before adding its ID. Replay resolves its pointers before
admitting it. The target pointer identifies the requested generation. The
qualified observations and their handle witnesses determine which claims it supports.

A typed proposal names the policy version, capture digest and target. Every
cited ID must belong to the decisive evidence for the proposed verdict, and at
least one ID must satisfy each required group. Refuting persistence needs two
groups, the observed reference cycle and the matching member or process exit.
A different cycle contributes counterevidence while leaving the persistence
question open. An observed cycle can refute a claim of cycle-free contention
throughout the recording. A single open wait establishes only an observation
within its traversal. The report preserves both sides when evidence is incomplete.
The checker takes its operations from the built-in policy and emits the hash of
the exact submitted proposal bytes. [Command and proposal example](COMMAND_REFERENCE.md#check-a-proposed-wait-claim)

### Claims about one recorded mutex

`kn.mutex_claim_policy.v1` uses the same fact digest and citation rules as
[wait investigations](#evidence-checked-wait-investigations). Each fact
includes the zero-based selection and a pointer to its original roster
entry. A named owner selection links to the retained object through its
`name_slot`. An inherited selection has no such link. A matching thread ID
or an owner shared by two mutexes cannot supply it.

The checker first replays the entire capture within the view budget. It
keeps only qualified sightings of the requested primary thread generation
on the selected mutex. Round, query and sample indices in these facts
start at zero. Each claim uses the following witnesses.

| Claim | Evidence required |
|---|---|
| `primary_wait_on_selected_mutex_observed` | One [qualified sighting](COMMAND_REFERENCE.md#observe-a-wait-on-an-existing-named-mutex) of the primary waiter |
| `primary_wait_owner_identified` | A sighting with a generation-bound WCT owner |
| `primary_wait_in_consecutive_rounds` | A sighting in each round of the first qualifying adjacent pair |
| `generation_bound_owner_sampled` | One PSS sample with a bound owner |
| `abandoned_mutex_reported` | One qualified PSS report of abandonment |
| `selected_mutex_state_change_observed` | One [change record](#mutex-owner-observations-around-wct) citing both ordered observations |
| `same_owner_at_all_recorded_pss_samples` | All samples must identify the same process and thread generations. A report of no owner or abandonment refutes agreement. Otherwise the first bound sample and one different bound owner refute it. |
| `first_primary_wait_owner_matches_both_samples` | The first qualifying sighting in recorded query and node order and the same round's two PSS samples must all identify owners. Both samples must agree with the WCT owner. Any disagreement in that triple refutes the claim. |

The first three claims apply to retained names. The remaining five require
an owner capture. For the three-way comparison the earlier sample must
end strictly before the query starts and the later sample must start
strictly after the query ends. A missing owner or a tied boundary leaves
the claim inconclusive even if a later triple agrees. A missing sample
also prevents a positive all-samples verdict. Decisive counterevidence
still counts.

The report lists unmet prerequisites. It cannot establish continuous
waiting, continuous ownership, direct transfer, the exact time of a
change or deadlock. It does not combine captures or start another
observation. [Review one selection](COMMAND_REFERENCE.md#check-a-selected-mutex-in-a-saved-wait-capture)

### Checking a local choice against a wait chain

The [WCT proposal tool](COMMAND_REFERENCE.md#review-a-local-model-proposal-for-a-wait-chain)
uses the [saved capture reader](#evidence-checked-wait-investigations)
for both review and verification. It accepts single, paired, two-process,
retained mutex and owner captures. The reader enforces 64 KiB for a plain
single view, 1 MiB for an owner capture and 512 KiB otherwise. The view
budget counts recorded root views, including failed and unissued queries.

The default same-process policy includes message waits. Explicit v1
replays the earlier six claims. Two-process recordings use the peer path
policy. A mutex slot selects the [mutex policy](#claims-about-one-recorded-mutex)
for the exact roster entry. Even two aliases of the same mutex need
separate approval and citations.

The model sees a fixed question and only selected observations.

* Traversal questions use counts of relevant paths, cycles, corroborated
  groups or exits. A single cycle cannot establish persistence. Refuting
  persistence requires both the reference cycle and a qualified exit.
* Mutex wait questions use sightings, counts with a bound owner or the
  distinct rounds in which sightings occurred. State comparisons use
  ordered pairs of successive qualified samples. An unavailable sample
  stays unknown in the all-samples question.
* Numbers assigned within one question stand for owner generations.
  Equality requires matching process and thread IDs and creation times.
  The first-wait question uses only that sighting and its own two
  samples. A strict-order flag replaces the actual clock readings.

The prompt excludes names, raw identities, paths, clock values, citations
and policy verdicts. The review digest covers `kn.wct_claim_request.v1`
as compact ASCII JSON in writer order with one final LF. It binds the
current user, capture, requested generation, policy, selection, budget,
model inputs, prompt and both proposals. Files are bound by identity,
opened path digest, size and content hash.

The [local broker](#checking-a-local-choice-against-a-wait-journal)
receives the question after the operator approves the reconstructed
request. A and B choose support and refutation with the same fixed
citations. C abstains. The checker replays the pinned bytes for A and B
and requires one observation from every decisive group. With no decisive
groups, the proposals cite only available relevant facts and neither
verdict can pass. Verification concerns the stated observation. Missing
queries, continuity, causation and deadlock remain separate questions.

## Opened file objects in saved ETLs

For one original FileIo transfer or flush, the offline reader holds the ETL
through three passes. The first locates the operation, the second searches
for uses of its file-object value, and the third checks the Create and I/O
completion packets. Only records from the same logger and pointer width can
establish the interval. Each retained event has an original ordinal, QPC and
payload digest. The page keeps the spelling supplied at Create separate from
any later path or scheduler wait claim. [Saved trace evidence](TRACE_IMPORT.md#opened-file-objects-in-a-saved-trace)

The directory selector accepts a DirNotify or DirEnum start. A verified
OpEnd triggers a fourth pass over the same pinned ETL. That pass locates the
issuer TID's switch-out, ReadyThread and switch-in around completion. It
also checks which thread Windows scheduled on the CPU that logged OpEnd.
The reader qualifies the issuing thread's lifetime and the completion CPU's
scheduled thread independently. A missing opening boundary can leave the
former unresolved even when the CPU switches and elapsed times are known.
[Directory packet and scheduler evidence](TRACE_IMPORT.md#directory-requests-in-a-saved-trace)

## Recorded code at a thread wake

The saved scheduler reader can locate the inline StackWalk for an individual
ReadyThread. It follows the original trigger QPC across a second traversal of
the same pinned file and checks the logger, CPU, clock, event ordering and
reported source IDs. It counts other events at the trigger time on every CPU
of that logger. For a unique stack, each frame can cite the original loader
boundaries, image-relative offset and matching PDB identity. DPC context
keeps the scheduler's readying thread unknown. The wait object and the I/O
packet that signaled it require separate evidence. [Trace format and qualification](TRACE_IMPORT.md#recorded-stack-at-a-readythread-event)

## CPU samples from saved ETLs

The standalone `--etl-profile` route opens a pinned ETL through the Windows
`OpenTraceW` and `ProcessTrace` event-record interface. It requests raw
timestamps and decodes the version-2 PerfInfo sample layout using the pointer
width in the event. An ETL digest and callback ordinal locate each sample
among all returned records. Payload thread ID, header process/thread IDs,
clock, loss counters and buffer-count discrepancies remain separately visible.
The report preserves unknown address space, code version and recording
conditions for later qualification. [Trace inputs](TRACE_IMPORT.md)

With `--thread-evidence` the same scan also decodes classic version-3 thread
start, end and rundown events. TID and original callback order identify the
nearest records on each side of a sample. The raw source row and clock are
available on each side. A reported PID agreement requires compatible
timestamps, consistent thread transitions and an intact bounded index.
Rundown records describe membership at collection time. The association
stays local to the pinned ETL.

[`--sample-schedule`](TRACE_IMPORT.md#check-the-scheduled-thread-at-a-cpu-sample)
selects a sample page and builds the thread index in the first pass. A
second pass checks the same sample fields, file header, buffer and record
counts, switch totals and thread boundary counts. The reader rechecks
the file identity and digest after each pass. It tracks every reported
CPU and the nonidle TIDs on the selected page. Samples waiting for their
next switch share a list per CPU. A separate per-CPU entry retains the
first contradictory sample strictly inside a run, including outside the
page. Those structures are allocated before replay and bounded by 65,536
CPUs and 128 selected rows.

The last switch-in at the sample and the first following switch-out must
describe the same thread. The [scheduler checks](TRACE_IMPORT.md#reconstruct-scheduler-intervals)
also run on transitions after the selected page. A measured interval needs
enclosing thread records, matching logger and CPU fields, strict record
and QPC order, and complete coverage. The query preserves source ordinals
and keeps the execution level unqualified.

[`--sample-migration`](TRACE_IMPORT.md#check-whether-a-sampled-thread-changed-cpus)
keeps one previous departure and the first conflicting sample per selected
TID during the second scan. A switch-out closes the run for every waiting
sample before the thread's next gap starts. A self-switch supplies no
earlier departure. Only a qualified run with an earlier switch-out inside
its thread bracket can supply off-CPU ticks. The reader compares the
record and QPC order of process-bound image and CLR loads with those two
edges. The offline reader checks the visible switch ordinals and clocks
across the whole v10, v11 or v12 page, including samples outside the output limit.
Only replay against the ETL can check omitted events.

[`--clr-history`](TRACE_IMPORT.md#inspect-clr-lifetimes-at-the-same-start-address)
searches the bounded CLR index by PID and method start. Within the recorded
process generation, each explicit unload closes its own interval even if
the next load has the same identifiers. The v11 page retains up to six
distinct CLR endpoints per sample. The offline reader checks the resulting
QPC order against the visible sample, process and thread records before
adding image clocks to the mapping check. It compares all reported closed
intervals against every attributed IP in that process, including earlier
rows and records outside the output limit. The query keeps runtime code
identity unverified.

[`--clr-pair`](TRACE_IMPORT.md#compare-two-cpu-samples-across-clr-lifetimes)
selects two sample ordinals on the first pass. The scheduling pass
still sees intervening samples and switches. Both rows refer to the
same CLR event table. The process start record and both lifetime
endpoints distinguish a repeated address from a repeated observation
of the same load. Both IPs must lie in the shared half-open range for
a reuse claim. The v12 reader checks that each gap has space for the
omitted samples, cited transitions and conflict records. It recomputes
the comparison before returning either row. Only replay against the
pinned ETL can check records omitted from the saved page.

The [arithmetic window checker](TRACE_IMPORT.md#find-cpu-samples-around-arithmetic-address-reuse)
uses a run-specific name and a fixed 72-byte ETW payload. It requires
six ordered JIT, load, computation, marker and unload sequences in one
ETL. The marker PID and TID must agree with its header, JIT start and load.
The unload must agree on process, method identity and range. One explicit
process lifetime and one thread lifetime must enclose the respective
events before CPU candidates can be selected.

In [code observation mode](TRACE_IMPORT.md#compare-code-at-a-reused-arithmetic-address)
the same provider emits a 168-byte event on each side of the calculation.
Only a [local runtime callback](../tools/ClrHistoryWorkload/ArithmeticCode.cs)
for the named method can supply a read address. The workload keeps the
delegate alive, checks the memory region before and after each read and
records SHA-256 digests. The [reader](../tools/etl_clr_window_code.py)
checks each declaration against the named CLR load in that ETL. It
requires compatible event ordinals and QPC times from load through unload.
Two agreeing observations leave changes between the reads unresolved.

The Windows XML reader indexes the switches by CPU and then by the
named TID. For each reused start it checks both sampled addresses in
the common range and compares the previous departure, arrival and
next departure against the native page. Native replay checks the
page bytes and the offline query checks both rows. The readers share
Windows ETW file traversal. The result preserves the original source
hash, reader identities, selected ordinals, per-window counts and gaps.
The workload starts only an in-process session. A separate approved
recording is required for CPU evidence.

The [saved sample reader](TRACE_IMPORT.md#read-process-and-image-records-for-a-saved-sample)
checks each cited process start/end pair against both thread endpoints,
the sample and the source counters. CLR and image checks use the same
process generation. An image must agree at both endpoints on PID, range,
layout, name, preferred base, PE fields and signature metadata. Record
numbers are unique across the sample, thread, process, image, CLR and
switch evidence used for the lookup. Repeated references must agree.
The reader checks for conflicting thread boundaries and overlapping
claimed image ranges before it slices the page. A report retains only
cited records, so the native reader still owns the full-file lookup.

`--image-evidence` extends the thread report with classic Image v2/v3 load,
unload and rundown records. The index groups each payload PID and image base
by original event ordinal. A paired thread PID narrows the search to recorded
ranges for that process number. A reported RVA requires one consistent pair
of enclosing image records. The page retains references to contrary records,
including overlapping ranges. Each referenced image carries its original
file name and PE metadata. [ETL image evidence](TRACE_IMPORT.md#locate-image-records-for-a-sampled-ip)

With `--process-evidence` the same scan indexes Process v2–v4 lifetimes and
v2–v5 defunct records by payload PID and callback ordinal. A real start and
end must enclose the qualified thread records in both ordinal and raw clock
order. The start ordinal identifies an instance within the pinned file.
Rundown and defunct records retain their distinct meanings. Combined process
and image evidence checks the loader boundaries for that instance, including
logger ID and clock order. Address-space identity and retained executable
bytes still require another source.
[ETL process evidence](TRACE_IMPORT.md#match-a-sample-to-a-recorded-process-generation)

With `--reference-image` the reader opens a second digest-pinned local file.
The existing PE identity parser consumes its read handle. A sample with a
process-bound image RVA can compare the loader's identifying fields against
that PE and hash a bounded range in a declared executable section. Reports
retain contradictory field values, the reference digest, and the distinction
between sampled addresses and bytes observed on disk. Runtime page contents
and the sample's code version require capture-time evidence.
[Reference file comparison](TRACE_IMPORT.md#compare-a-recorded-image-with-a-pinned-pe)

In build-evidence mode the ETL reader indexes the merger's v2 ImageID and
native RSDS records separately from the original loader records. It locates
each marker by event clock tick, logger, payload PID and image base, retaining
original ordinals on each boundary. Both endpoints must agree before a
sample can be compared to the explicit reference's CodeView identity. The
reference reader checks the declared debug directory and file bounds through
the same lease used for its SHA-256. [Merge-time build comparison](TRACE_IMPORT.md#compare-merge-time-build-identifiers)

`--etl-switches` uses the same pinned input and raw ETW callbacks to page
through Thread/CSwitch v2–v4 and the 28-byte, 64-bit-header v5 form. The event header and scheduler payload
retain their own IDs. An original record ordinal locates the switch across
all events in the file and a switch ordinal drives paging. The decoder retains
the v2 wait-mode byte, v3/v4 flags and the complete original v5 payload. The report exposes
the incoming wait-time value as recorded.
[Saved context switches](TRACE_IMPORT.md#saved-windows-context-switches)

The normalized trace query can consume a saved native CPU profile page.
It retains the report's byte hash, the reported ETL digest and the original
record and sample ordinals. Native page continuation and normalized query
continuation each operate within their own source. The native reader can
also reproduce a full page from a pinned ETL and compare its exact UTF-8
output with the report hash. [Profile import and replay](TRACE_IMPORT.md#query-and-reproduce-a-saved-etl-profile-page)

Both ETL readers can bind a replayed page to an ES256 capture statement.
The operator supplies an authorized role and public key. The verifier
checks the signature and both the length and SHA-256 of the original ETL.
A matching controller statement carries issuer-scoped session identity and
reported settings. A separate archive-witness role covers custody of the
file. [Signed capture statements](TRACE_IMPORT.md#verify-a-signed-capture-statement)

The sample and switch readers share a bounded capture-settings index.
EventTrace group-mask snapshots, PerfInfo sampling-interval records and loss
indications stay in callback order under the ETL digest. A row's file logger,
ordinal and tick delimit candidate witnesses. The sampling interval also
requires a complete timer collection bracket. Separate source settings in a
merged file can share a logger ID. Original session identity and capture
privilege require independent evidence. [Recorded capture settings](TRACE_IMPORT.md#read-recorded-capture-settings)

In interval mode a second pass indexes one preceding switch per CPU and
thread transitions for the TIDs on the page. It follows those TIDs across
CPUs and uses Thread v3 lifetime events to delimit numeric ID reuse.
Thread/ReadyThread v2 can divide an off-CPU span at a recorded ready point.
The report carries the original source ordinals and qualifies durations
against the whole file's clock, continuity and loss evidence. A TID filter
selects the page while replay still examines all switches.
[Interval evidence and limits](TRACE_IMPORT.md#reconstruct-scheduler-intervals)

## Isolated Intel PT replay

The [optional reader](../tools/intel-pt/Main.cpp) binds the approved
manifest to the raw stream before starting a decoder. It uses
`ParseExecutionTrace` for the embedded context and [checks the interval](../tools/intel-pt/Segment.h)
against the capture clock, epoch, loss and code versions. It holds the
inputs and its own executable open through report generation.

With a [controller statement](TRACE_IMPORT.md#signed-intel-pt-controller-statement),
the parent checks a separate read lease and the operator's public point
and session before it evaluates gaps or starts a child. The
[shared signature verifier](../user/EtlCaptureStatement.cpp) requires
the PT-specific protected header and the controller role. It compares
every signed identity with the exact inputs, including the embedded
context bytes. Failed authentication ends the request. Neither worker
receives the statement or key. The parent rechecks all leased file
digests before emitting the receipt. A valid signature leaves every
decoder and evidence requirement in force.

For an [ordered series](TRACE_IMPORT.md#ordered-intel-pt-series), the
controller verifies the pinned index, each manifest and stream, the
digest of their concatenation and any required signatures before the
first decoding pass. It holds every input open through publication.
The [series checks](../tools/intel-pt/Series.h) consider loss intervals
and competing code versions from all members, including those with
incomplete paths. They can suppress a path. They never supply missing
bytes to another segment.

Each segment starts with fresh decoder state. The parent records
disagreements at each boundary separately from the two paths. A
matching boundary establishes neither the execution between segments
nor the completeness of the operator's selection. Each member
signature covers only its own recording.

The optional [signed inventory](TRACE_IMPORT.md#signed-intel-pt-series-inventory)
binds the index to the controller's ordered log. The parent checks a
separately pinned signature with the same key and session as every
member. It matches the statement files by digest and position before
starting workers. All leases include the inventory through publication.
The parent computes missing ranges from successive signed slot numbers
in a single pass. Even a large jump in the counter costs one range.
Missing slots and an interrupted stop each force a partial report,
independently of the decoders and sample counters.

[RunParserWorker](../user/ParserWorkerProcess.cpp) starts the pinned
program in a separate AppContainer for each decoding pass. Each child
receives a read-only handle, reads the selected range, verifies its
digest and reads a bounded binary frame with the selected code and
context on standard input. In packed mode the handle allows access to
the entire recording. Use separate files when each worker must have
access to only one stream. Neither child receives a code file path or the other
decoder's output. The controller rejects a failed sandbox, timeout or
invalid reply. There is no fallback to the controller for raw decoding.

The [libipt pass](../tools/intel-pt/Flow.cpp) checks the packet sequence
from byte zero through STOP and decodes instructions with a callback
limited to the retained bytes and expected address space. For a candidate
path, the [second pass](../tools/intel-pt/CrossCheck.cpp) reads the packet
bytes separately. It uses Zydis to distinguish relative branches,
register or memory targets and near returns. Both passes consume TNT
bits and TIP packets in their original order. Reaching the disable IP
while outcomes remain does not end the walk.

For [resumed recordings](TRACE_IMPORT.md#code-versions-across-intel-pt-disable-and-enable),
the controller selects one immutable version per snapshot pair.
An 8,192-byte input frame reserves 416 bytes for metadata and sends
each selected version once. The libipt image callback changes its
active byte range only at an enable event. The event's IP, TSC and
order must agree with the supplied samples and packet pass. The second
reader parses each disable and enable in the original stream, resets
its compressed IP base to the full enable address and starts a fresh
return stack. Each reader must consume the exact branch decisions for
one interval before entering another.

The controller checks both replies against the original recording.
At the reported offsets, it compares the fixed bytes of both TSC
packets, the full resume IP and the disable marker. It validates the
step and branch counts and selected bytes separately per interval.
An invalid reply aborts publication. Disagreement with a valid second
reply withholds all paths. No instruction or memory access is inferred
during the disabled interval.

For [indirect targets](TRACE_IMPORT.md#intel-pt-branch-targets), the first
pass takes the successor from libipt's decoded execution sequence. The
second reconstructs the address from the raw packet. Its starting IP
comes from the initial FUP. Full and sign-extended packets replace that
address. Updates replace the low 16, 32 or 48 bits of the most recent
IP packet, including for the closing FUP. Ordinary control flow does
not update this base. [Intel IP reconstruction](https://github.com/intel/libipt/blob/v2.2.1/libipt/src/pt_last_ip.c)

The second pass tracks the last 64 return addresses in each enabled interval.
Near calls push their fall-through IP, except for direct calls to the
following instruction. A compressed near return needs a taken TNT bit
and pops one address. An explicit return uses its TIP. No stack state
survives a replay. [Intel branch handling](https://github.com/intel/libipt/blob/v2.2.1/libipt/src/pt_block_decoder.c)
and [stack capacity](https://github.com/intel/libipt/blob/v2.2.1/libipt/internal/include/pt_retstack.h)
define the comparison.

The parent checks both frames against the selected bytes, allowed lengths,
fall-through addresses, packet counts and targets. Each TIP range must
fit between the header and trailer and follow the previous TIP without
overlap. The intervening TNT decisions must fit the available bytes and
packet count. The parent requires byte-for-byte agreement before it
publishes any steps. The limits are 8,192 packets,
4,096 instructions and 15 seconds per child. [Input and trust limits](TRACE_IMPORT.md#single-segment-intel-pt-input)
apply even when both decoders agree.

## Imported execution samples

`--offline !kmon trace` imports the versioned normalized format described in
[the trace contract](TRACE_IMPORT.md). It returns before live driver/symbol
initialization and reads a bounded local file through `ReferenceArtifact`.
The lease denies ordinary writes/deletes; the exact input SHA-256 and page limit
bind continuation cursors. Source/boot/VM/VTL/clock, process/thread generation,
address-space root/epoch, retained code hashes and explicit loss intervals remain
separate fields. Missing context does not borrow the current host's identity.

`qualified_reported_level` describes internally consistent producer metadata:
X0 references, X1 saved context or X2 CPU samples. It is not authenticated
execution. `execution_observed`, independent execution verification, control-flow,
write and actor claims remain false. Conflicting retained code versions or
context mismatches stay unqualified. Hash agreement verifies supplied bytes,
not their original acquisition or runtime mapping. Pagination completion does
not mean continuous or loss-free execution coverage. Raw PT/TTD/ETW decoders,
actual live collection and VMI providers remain unsupported by this adapter.

## Comparison coverage

`ObservationCoverage::Complete()` requires a bounded, valid union of compared
intervals equal to both the declared requested byte count and the comparison
counter. Duplicate visits cannot substitute for unvisited bytes. Truncated range
lists, failure/skip intervals, event loss and incomplete traversal prevent a
complete result. `CompleteFor(requestedRanges)` additionally requires equality
with the exact requested address union; the image verifier uses that check before
promoting an unchanged page to `OwnedVerified`. Neither result proves execution,
collector authenticity or whole-system coverage.

Range accumulation coalesces overlaps and out-of-order intervals within the
existing 256-range limit, rejecting overflow without altering retained ranges.
The v1 evidence format preserves original counters and ranges. Replay reports
`original_comparison_coverage` with the recomputed unique byte count and states
that the exact requested address denominator is unavailable in that format.
It does not rewrite historical counters or claim to replay image verification.
Discovery, temporal, semantic, persistence and trust coverage still need separate
ledgers and proof requirements; unique byte accounting alone does not finish W05.

## Bounded observation sources

`IObservationSource` admits at most 4096 bytes per primitive read. Requests bind
to a source ID, address descriptor, byte budget, cancellation token and explicit
residency-change policy. Results retain contiguous sparse spans, timing in the
collector steady-clock domain, consistency scope and possible side effects.
Missing capture, read failure, skipped work, conflicting bytes, policy denial,
identity change, unsupported requests and budget deferral remain distinct.
Only complete reads can enter the existing byte-vector parser adapter. Gaps are
never filled with zeroes. Cancellation is checked before and after a synchronous
read; it does not interrupt an IOCTL already in progress.

`NativeObservationSource` binds a kernel or qualified process virtual-memory reader to a collector
process creation time and device-open epoch, checks the paging descriptor around
each read, and preserves short reads. This detects connection replacement; it is
not a kernel-object lifetime proof, a boot/VM identity or an atomic snapshot.
The caller still owns the device and serializes its lifecycle with scan work.
Its optional versioned read transport retains raw NTSTATUS and transferred bytes;
qualified older drivers explicitly retain the unavailable raw-status contract.
Pending-IRP parsing uses bounded chunks up to its existing
128 KiB total limit and retains its repeated-read comparison. The kernel virtual
branches of execution-reference parsing use the same interface. Physical-page
and user-process fallbacks retain their existing collectors.

`ProcessObservationSource` now supplies the handle-based branch of the user
image comparison reader. It owns a non-inheritable duplicate of the supplied
process handle, preserves its access rights, and matches the expected PID and
creation time before and after each `ReadProcessMemory` call. Closing the
caller's handle cannot redirect a retained source to a reused handle value.
Its source identity includes the collector and target process generations and
the declared user address shape. It does not qualify target object layouts,
WOW64/JIT semantics, address-space mapping epochs or boot/VM identity.

During an image sweep, the controller records the original open and links the
source's duplicate to that acquisition. When the open identifies a different
process generation, the sweep skips the duplicate. Reference verification
checks the queued generation before querying an expected PEB. Ordinary
user-page capture checks it before querying a region. Diagnostics that carry
an observation use its boot ID, PID and creation time for deduplication and
retain those three fields on the event with `identity_source=supplied_observation`.
Object addresses and session assertions require separate evidence. A PID-only diagnostic records its
limited-query open when looking up the current generation.
[Observer handle records](TIMELINE_COMMAND_USAGE.md#inspect-process-handle-ownership)

This source admits user ranges only, requires explicit residency consent, and
discards every failed or short copy. A failed later chunk also discards the
earlier assembled bytes. Original Win32 read status is retained; the common
read JSON exposes `native_status` as an integer or null when unavailable.
Creation-time matching is not proof that a process remains alive:
[`GetProcessTimes` exit time is undefined for a live process](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-getprocesstimes).
The owned handle identifies the object; reads still may fail after exit or
mapping/protection changes, and cancellation cannot interrupt the synchronous
Win32 call. The existing PID/EPROCESS/creation-qualified native fallback remains
separate. These branches do not yet publish a unified per-read receipt or native
verification recipe. Other user-process readers retain their previous paths.

`BundleObservationSource` owns an immutable copy of a validated v1 bundle and
binds its ID to the canonical payload hash, including identity and captured bytes.
Replay uses this source with the existing code-target parser. Conflicting valid
bytes remain conflicts regardless of read order; failed and skipped spans never
override captured bytes. The hash establishes content identity, not acquisition
authenticity. New timing fields measure replay access, not original capture time.

Native virtual reads can change residency, as described by
[MmCopyMemory](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-mmcopymemory).
Migrated collectors explicitly opt in to preserve their prior behavior. This
does not implement the separate driver-enforced observe/collect policy. The
qualified dump adapter is described later in this file. DbgEng, broader
user-process/translation migration, operation-wide deadlines and target-object
lifetime qualification remain open work. The evidence harness exercises the same
target parser on owned current-process memory and stored bytes, alongside sparse,
conflict, budget, cancellation, source-change and multi-chunk failure controls;
that test does not validate a live kernel target.

`tools/validate-process-source.ps1 -Sanitize` exercises the actual Win32 adapter
against owned pages and handles: caller-handle closure, missing access,
identity mismatch, denied collection, cancellation, sparse/protected pages,
discarded partial reads and handle cleanup. Its independent JSON oracle checks
status/identity/side-effect fields without treating test assertions as malware
samples or as evidence of actual LA57, HVCI or protected-process support.

This describes main at the [documented source revision](README.md), including
changes after v0.0.36. For operator syntax use
[the command guide](COMMAND_REFERENCE.md); for measured behavior use
[validation status](VALIDATION.md).

## Components

| Component | Responsibility |
| --- | --- |
| `driver/Driver.cpp`, `shared/KnLiveDbgIoctl.h` | Administrators/SYSTEM device, exclusive controller, memory/page-table/CPU primitives, process operations, live callbacks and experimental I/O trace |
| `user/DeviceClient.*`, `DriverService.*` | ABI-checked IOCTL client and owned SCM lifecycle |
| `user/main.cpp`, `CommandRegistry.*`, `CommandInput.h`, `CompletionHints.h` | Local dispatch, syntax validation, help, completion, self-tests, execution-origin policy |
| `user/SymbolEngine.*`, `NativeDisassembler.*`, `DbgEngBackend.*` | Brokered symbol/type metadata, Zydis disassembly, optional DbgEng commands |
| `user/*Scanner.*`, `UserModeHunter.*` | Bounded native collectors and cross-view interpretation |
| `KernelMonitor.*`, `KernelMonitorHunting.cpp`, `ProcessLayoutMonitor.*` | Continuous discovery, queues, capture, image traversal and evidence |
| `KmonHunting.h`, `ObservationModel.h`, `ExecutableRegionCatalog.h`, `ExecutableImageVerifier.h` | Observation contracts, bounded case/region indexes, reference-byte verification |
| `EvidenceBundle.*`, `EvidenceInvestigation.*`, `AnalystSnapshot.*` | Durable reference read sets, bounded offline queries/replay and saved analyst views |
| `ThreatIntelSubscriber.*`, `Timeline*`, `Snapshot*` | Events, persistence, baselines and comparison |
| `McpServer.*`, `RemoteServer.*`, `RemoteClient.cpp` | Separate typed-tool and human-console transports |
| `AiProvider.*`, `AiModelCatalog.*` | Provider execution, model resolution and advisory plans |
| `probe_driver/`, `minifilter_fixture_driver/`, `hunt_test_target/`, `kmon_test_target/`, `bind_fixture_controller/`, `byovd_fixture_driver/` | Owned positive/negative controls with separate contracts |

All `user/` filenames in the table are relative to that directory. Build and
packaging behavior is documented in [BUILD_AND_RELEASE.md](BUILD_AND_RELEASE.md).

## IOCTL and memory contracts

The main ABI is **17**, defined in [KnLiveDbgIoctl.h](https://github.com/kernullist/kn-live-dbg/blob/v0.0.36/shared/KnLiveDbgIoctl.h).
Requests carry sizes; variable payloads use their header offset rather than
assuming a fixed trailing-array size. User-mode code validates responses and
preserves short reads as incomplete data. Write-like calls require the
per-handle write mode and their acknowledgment fields. New handles on current
main start with writes disabled. The version reply advertises
`KNDBG_VERSION_FLAG_DEFAULT_WRITE_DENIED`; the updated client rejects older
drivers without that flag even when their structure ABI is still 17. Keep the
EXE and SYS together. Explicit `write on` retains the lab mutation workflow.
The shared ACK value is a protocol check, not authentication against an
administrator who already owns the controller session.

Write-mode transitions validate the returned request and then read session status
to confirm the requested gate and controller identity. MCP does not dispatch jobs
after an unconfirmed transition, and leaving MCP requests write-off instead of
automatically arming the REPL. A failed remote-console write-off stops that engine
without publishing a false write-off status. Failure can leave the actual gate
unknown; the error says so. These controls do not split observation from event
collection, constrain every user-mode/DbgEng action, or provide protected remote
transport.

On current `main`, `wmain` resolves an explicit `--mode` before the generic CLI,
worker, controller and transport entry points. A reserved selector anywhere
else in the argument vector ends the request. The selected path has a closed
operation list and returns directly. It has no dispatcher for command text,
driver startup, MCP or remote sessions. The `collect` path accepts
[approved passive samples](COMMAND_REFERENCE.md#collect-approved-event-and-semaphore-samples).
Only `lab` can dispatch a [confirmed wait](COMMAND_REFERENCE.md#approve-one-lab-wait).
Neither starts a trace or registers a callback. The boundary covers one
process invocation. Principal scopes on an existing controller, kernel-side
collection rights, protected transport and durable operation recovery remain
P14 work.

Inside an existing controller, `mcp on --observe` fixes the listener's scope
for its lifetime. Catalog discovery, queue admission and engine dispatch use
the same allowlist. Retained timeline queries and status are available on
authenticated loopback connections. Requests for collection, export and
mutation are refused before operation allocation. The scope applies to all
clients of that listener. Queue admission, retained-event traversal and result
publication draw from the same listener lifetime. Operation lookup stays on
the control path when a quota is exhausted. [MCP observation quotas](MCP_SERVER_DESIGN.md#observe-listener-budget)

An optional private observe journal records admission and dispatch before the
engine runs, and the engine return before the client receives a terminal
receipt. Reopening the store restores metadata for lookup by operation ID.
[Private operation recovery](MCP_SERVER_DESIGN.md#private-operation-recovery)

An observe listener can bind up to 16 bearer fingerprints to individual
retained source labels. Each grant has its own protocol session. Evidence
readers share the listener budget and receive projected rows. A separate
permission allows lookup of the principal's live or recovered receipts.
The local audit retains correlation IDs for evidence-only calls. A TI grant can further
restrict queries to an event header process identified by boot ID, PID and
creation time. Each tool call in that scope requires an expiring handle.
Other producers and target roles still need authenticated identity evidence.
[Process-lifetime observation](MCP_SERVER_DESIGN.md#process-lifetime-observation)

Offline trace queries take their input from an inherited disk handle. The
reader checks the granted read, attribute and synchronization rights and asks
the I/O manager whether the device is remote before querying the filesystem.
It requires a fixed local volume and skips files marked offline, reparse or
recall-on-access. It reopens the same file object with no-recall and an
independent file pointer. The lease excludes writers and delete access. The
reader repeats the checks before reading and hashing the bounded contents.
It requests the opened name on a volume GUID path. Windows assigns these
paths to local volumes. [Windows handle name contract](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-getfinalpathnamebyhandlew)

Restricted launches separate diagnostics from reports. A rejected command
can include a path in any argument. The parser neither opens those paths
nor writes the rejection to a disk handle. It permits local console and
pipe diagnostics. This also applies to malformed normalized trace and V8
requests. Valid requests can write a report to the default stream of a
resident file on a fixed local volume. When standard input is a file,
the volume and file IDs must establish that the output is separate.

Offline AI replies add a check for an empty file with one link and a zero
offset. The broker repeats the check after a worker returns. Package
operations also verify that the destination is outside the private root.
These checks apply to the handles supplied by the caller. They do not
control forwarding by another process or provide exclusive output access.
[Output validation](VALIDATION.md#restricted-launch-and-inference-output)

Observation adds a single explicitly consented read of the caller's own
control range through a query/read handle. Its code path cannot open the
native device. The capability response distinguishes a policy exclusion from
a failed native connection and records which probe actions were attempted.
See the [launch syntax and input requirements](COMMAND_REFERENCE.md#restricted-one-shot-launches).

Virtual and physical reads use `MmCopyMemory`. Page-table translation supports
four/five-level walks and effective permissions across parent entries.
Process-context operations resolve the DTB and identity rather than interpreting
a user VA in the controller's address space. MDL fallback is opt-in and limited
by system-address/residency checks; ordinary scanner read failures stay gaps.
Translation metadata includes walked entry addresses and paging level.

Native writes capture the intended process context for preflight, mutation, and
verification. Small recognized ranges can produce exact-byte restore commands;
short or failed backup reads must not produce a misleading partial restore.
The complete mutation implementation remains in the dispatcher and driver, not
in a documentation recipe.

`dump-kernel` streams physical runs into a complete-dump layout; non-strict
unreadable pages may be zero-filled and are reported. `dump-live` uses the OS
live-dump path, while its selected-process form uses the process page tables.
Neither represents an atomic, fully paused machine snapshot.

## Engine, symbols, and transports

The main engine owns DeviceClient and serializes symbol metadata generations.
Approved local image/PDB artifacts are parsed by restricted DIA workers; parent
queries use verified bounded metadata. Missing fields or symbols must remain
unsupported/partial; a guessed layout is not a stable Windows ABI.

MCP and remote listeners own transport work and enqueue engine jobs. They have
separate FIFOs and cannot listen simultaneously. Console output capture belongs
to the engine thread. A wait ending before dispatch can remove a queued job;
after dispatch it may leave an unknown outcome while execution continues.
Neither timeout nor socket closure implies rollback.

See [MCP design](MCP_SERVER_DESIGN.md) and [remote design](REMOTE_OPERATOR_SESSION.md)
for bounds, authentication, stop behavior, and audit contracts. Normal shutdown
stops collectors before closing their device and services. Failed I/O-trace
disarm keeps the controller available for retry and can delay driver unload.

## Scanner evidence

Collectors cross-check modules, objects, callbacks, process/VAD/PTE views,
CPU state, and user-mode observations. Read failure, missing layout, exhausted
budget, or an incomplete inventory cannot prove absence. The snapshot/diff path
requires comparable same-boot identities and preserves domain coverage.

CI/HVCI state comes from validated `SystemCodeIntegrityInformation` responses.
The `kn-live-dbg.vbs.v2` output uses null for unknown values, separates CI
debugger mode from HVCI enabled/audit/strict/IUM flags, and qualifies Microsoft
hypervisor feature leaves with `Hv#1` and the reported leaf range. It does not
infer enforcement history from a current flag. Recapture older unloaded-driver
snapshot baselines after the v0.0.36 identity-format change.

### Boot evidence for snapshot comparisons

A locally collected snapshot records the 16 bytes of the Windows boot GUID
in lowercase hexadecimal. An unavailable or zero GUID yields `boot-unknown`.
The in-memory baseline and current capture belong to the running collector
session. A conflict between two known GUIDs withholds same-boot transitions.

The saved JSON writer places an optional `local_boot_receipt` member first in
the object. The protected statement contains a format identifier and the
SHA-256 of the exact JSON text with that member removed. The hash uses
UTF-16LE code units without a BOM. Whitespace, the reported GUID, record
contents and coverage are all included. The original file can be renamed or
copied intact. If a reformatted or edited copy fails verification, use the
original file for the same-boot comparison.

The reader inspects the Windows CNG protection descriptor before decryption.
It requires both the local user and the local machine, checks the effective
descriptor again after decryption, and compares the protected statement with
the loaded text. Two receipts verified by the reader can identify a shared
past boot even when the current boot has changed. This relies on the local
collector and the Windows protection keys. Code running with the same
credentials can issue receipts. The snapshot records themselves are plaintext
JSON. Host compromise, VM cloning and continuous object lifetime require
separate evidence. [Windows protection descriptors](https://learn.microsoft.com/en-us/windows/win32/seccng/protection-descriptors)

#### Timeline reconciliation

The timeline store stamps each row with its acquisition path. The generic
ingest path resets this stamp when a caller resubmits a row. A saved
snapshot carries the boot source established by its reader. A record's
own boot or process-instance fields survive under `record.` if they collide
with fields reserved for the timeline. The unverified document boot label
is available as `reported_boot_id`.

Reconciliation compares local kernel ring events and locally bound ETW
headers with a snapshot from the same verified boot. Its source counters
cover the selected rows before the finding limit. Snapshot, diff and
controller rows remain queryable. ETW header PID and creation time can
identify a process generation when the structured snapshot process list
has one consistent creation time. A known exit must also admit the event
timestamp. Conflicting generations or exit times produce a conflict.
Missing creation evidence remains unassessed. Endpoint labels support searches
within the retained rows. A matching basename, an inferred thread image
or a count of events cannot establish continuous lifetime, simultaneous
residency or a target process generation.

The recent TI reader samples records, subscriber generation and sequence
bounds from the same ring snapshot. The first read establishes a baseline.
After that, assigned sequences that have fallen before the retained range
are counted once, including when the subscriber clears its ring. Limited
reads leave the unprocessed suffix available. An explicit rescan can copy
the newest records without advancing the recent cursor. Status and
reconciliation expose the cumulative counts since timeline clear. A
generation change or a cursor ahead of the source breaks continuity.
The subscriber keeps a fixed window of 256 removal receipts by sequence.
Each receipt retains the removal cause and, when available, the original
header's generation, logger and processor encoding and value. The ring
lock covers removal, receipt replacement and page sampling. A reader
accounts for the intersection with its own missing interval and counts
the rest as outside the receipt history. KMON takes the generation and
starting cursor from one subscriber snapshot and applies its shutdown fence
before grouping receipts. Timeline retains the latest gap alongside its
cumulative missing-sequence count.
The kernel callback ring, ETW session loss and in-memory timeline eviction
have independent counters. [TI ring coverage](TIMELINE_COMMAND_USAGE.md#check-coverage-of-recent-ti-reads)

The opt-in ETW canary measures producer rejections on a pinned writer,
compares start and stop loss counters for its private file session, and
reopens the reserved recording to verify individual marker deliveries.
The run and provider GUIDs, writer identity, marker ordinal and retained
file digest bind the observations to the canary. Its results have no
cross-provider coverage. [ETW canary](TRACE_IMPORT.md#measure-delivery-from-an-owned-etw-provider)

[Writer code checks](TRACE_IMPORT.md#check-the-writer-context-against-the-executable)
use a fixed x64 context capture site inside the main image. The controller
holds a read lease on the executable from digest comparison through ETL
replay. It locates a file-backed window at the captured RVA and rechecks
the site after the run. Each writer observation compares the mapped bytes
on both sides of the context capture. The reader also checks the containing
[page region](https://learn.microsoft.com/en-us/windows/win32/api/memoryapi/nf-memoryapi-virtualquery)
on both sides of each read. The marker binds the two intervals to a writer
lifetime, image base, PC, executable digest and observed bytes. The
controller and writer share an address space. The result is local X1
evidence and leaves the execution grade unverified.

[Saved writer replay](TRACE_IMPORT.md#replay-a-saved-writer-context)
holds all three source files through output. It reuses the raw Windows
ETL callbacks and the PE section reader. Recorded PCs only select file
offsets. The command never opens the recorded process or maps the
reference image for execution. It reconstructs a successful v3 report from
the saved controller inputs, a fixed write schedule, the file header and
callback records. It compares the complete native line before returning
any observations. Only delivered markers contribute to the replay count.
The controller's thread exit observation and live page checks depend on
the independently retained report digest.

[Parent observation](TRACE_IMPORT.md#observe-the-writer-from-its-parent)
adds a second process to the private canary. The child holds the start
mutex and sends a 40-byte frame on its dedicated stderr pipe. The frame
contains `KNW1`, the child PID, worker TID, a reserved zero, the 64-bit
value of the child's limited thread handle and the 16-byte session GUID.
The parent checks the pinned running image and duplicates the handle from
its own child with query and synchronization rights. Both handles must
still be live. The parent records QPC before returning that session GUID
on stdin. The child allows ten seconds for the response. An incorrect
reply or a closed input cancels the writer and proceeds to session cleanup.

The child performs its own start check after this exchange. The parent
keeps the original process handle and its copy of the thread handle through
termination. It records creation times again, exit times and exit codes.
The resulting `kn.etl_canary_writer_witness.v1` links the observation
to three file hashes. A reader that requires this witness also checks
that the parent's QPC readings enclose the child's release and exit
observations. A match describes agreement between retained records.
Independent observer authentication still requires a trusted source.

[Signed observer launch](TRACE_IMPORT.md#verify-a-signed-observer-launch)
adds a supervisor outside the observer and writer. It holds the approved
interpreter, observer package, writer and ancestor directories. It
compares the running interpreter's file identity, PID and creation time
with the launch inputs and receipt. The observer and writer never receive
the signing key. After exit, the supervisor reopens the ETL and both JSON
files, verifies their hashes and holds the files through publication of
`observer.jws`.

The protected header selects `kn.etl_canary_supervision.v1+jws` and
[ES256](https://datatracker.ietf.org/doc/html/rfc7518#section-3.4).
The only accepted role is `canary_supervisor`. The reader requires a
separately supplied public point, challenge and interpreter and package
digests. It verifies the signature, file identities, observer creation
and exit, zero exit status and enclosing QPC interval before handing
the ETL to Windows. It returns observations only after the original
native replay and final input checks pass.

Authentication covers the supervisor's statement about that launch.
The observer's runtime, the collector and the sampled address space
remain outside the signature's scope. Other ETL statement roles retain
their own checks.

For [independent writer lifetimes](TRACE_IMPORT.md#verify-the-etw-writer-lifetime-at-the-supervisor)
the supervisor receives one 48-byte frame on the observer's private
error pipe. It carries the session, PID, TID and two handle values
local to that observer. The supervisor [duplicates the handles](https://learn.microsoft.com/en-us/windows/win32/api/handleapi/nf-handleapi-duplicatehandle)
with limited query and synchronize rights. It checks the thread owner,
[process image](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-queryfullprocessimagenamew)
and file ID, creation times and both unsignaled states. Only then does
it return this session's 16 bytes. The observer releases the writer
through the existing gate. The supervisor never opens an object by ID.

After observer exit, the supervisor checks both signaled states,
[process times](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-getprocesstimes),
[thread times](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-getthreadtimes)
and exit codes through the retained handles. It checks the sealed
reports and reruns the four-input reader with the approved executable.
The v2 statement binds these independent readings to the launch and
digests. The v4 reader requires the supervisor's ready tick between
the observer's ready tick and writer release. The final observation
must follow the observer's end tick and fall within the supervisor's
interval. Equal clock ticks are allowed at the boundaries.

This verifies the lifetime of the observed writer under a trusted
supervisor and host. The same Windows kernel supplies all handle
queries. A claim about a different target, continuous runtime integrity
or CPU execution requires other evidence.

The worker checks every requested CPU against its inherited affinity before
the first pin. This keeps the first pin from deciding which later requests
are eligible. Within a group the worker uses
[`SetThreadAffinityMask`](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-setthreadaffinitymask).
It skips denied requests and retains their positions in the report.

[Placement verification](TRACE_IMPORT.md#verify-etw-marker-placement) adds
process and thread creation times and the starting performance counter to
each marker. After the worker exits and the private session stops, the reader
checks the raw ETL timestamp against the two counter readings around that
write. It compares CPU numbers only with a stable, dense single-group map.
The controller, buffer callbacks and file header must agree on buffer
processing and losses.

The [writer lifetime check](TRACE_IMPORT.md#check-the-writer-lifetime)
uses a second handle to the same thread object. The controller holds a
mutex across thread creation and its first query. The worker can issue
markers only after the controller releases the mutex and both observations
agree on the process and thread. The controller joins the worker before
checking termination through its retained handle. It never reopens a thread
by numeric ID. A failed exit query preserves delivery results and prevents
an overall match. This comparison takes place within one process and
leaves target execution unverified.

A recent TI page can carry the owned controller's loss counters for the
subscriber generation read with that page. A later generation can still
have older rows in its ring. The first sequence for the generation marks
that boundary. The timeline keeps the latest counters and the last sample
that reported any loss until clear. Reconciliation applies them to
missing-event findings when the query includes TI. [TI session loss](TIMELINE_COMMAND_USAGE.md#read-ti-session-loss)

The subscriber checks the ETW header's provider and encoding before counting
TI delivery, resolving a process or recording an event. Trace metadata and
other providers contribute only to the excluded-callback counters. A classic
ETW loss notification carries its own unit and subscription generation into
sensor health and TI-scoped reconciliation. [Windows event headers](https://learn.microsoft.com/en-us/windows/win32/api/evntcons/ns-evntcons-event_header)

Each admitted TI event can retain its original ETW descriptor ID, provider,
processor field and logger ID together with the receiving subscription
generation. The legacy timestamp cursor distinguishes different headers at
the same timestamp. Importing a timeline row preserves the reported header
with supplied provenance. Process-lifetime matching still requires a separate
observation of that process generation. [Header validation](VALIDATION.md#retained-ti-event-headers)

`!hunt` combines memory, process, driver, policy and event evidence. Name/path
matches remain distinct from exact hashes and observed effects.
Exact-only public filenames such as `HwAudKiller.exe` are not suffix-normalized.
A `GentlemenCollection` path alone is only supporting context. The source's
GentleKiller target list is a recorded snapshot of
274 unique lower-case image names exposed by public Table 2 HTML, not a newly refreshed threat feed.
TI classification qualifies sensitive cross-process tasks before correlating
them. [Hunt fixture documentation](HUNT_TEST_TARGET.md) describes the controls.

## KMON collection and verification

KMON joins TI and kernel live events with rotating native scans. In full-process
layout mode, discovery is not limited to watch names; watched targets receive
priority shares without eliminating background work. Capture and analysis have
bounded queues, identity checks, explicit loss accounting, and shutdown drain.

Watched reference metadata has its own rotation between deep scans. Each visit
qualifies the retained process handle against the current watch conditions;
implicit child watches require the stored creation time. This avoids inheriting
a stale watch when a PID is reused. Reference verification rotates with event
ingestion under the shared analysis budget, retaining its pressure preference. IAT walks
yield between descriptors/thunks so a long walk can service waiting work.

TI and live-event collection limit each source read to available analysis queue
space. Full queues retain the upstream cursor; actual source overwrite remains
loss. Shutdown joins the collectors, freezes source tails, and drains through
those boundaries within the event-processing budget. A TI generation change
cannot satisfy the frozen tail. Unprocessed source spans remain visible in
`shutdown_events_unanalyzed`. See the [verification contracts](KMON_DETECTION_VERIFICATION.md)
for budgets, counters and limits; a drained queue does not mean complete image
or callback coverage.

Image work keeps cursors by process creation, base and validated file identity.
Dedicated continuation uses bounded page/time budgets, balances watched and
background targets and first/repeated sweeps, and reserves background turns for
general rotation, large-image progress and short remaining work. Completion
means traversal; failed or excluded bytes still prevent full verification.

Byte comparison validates the PE/reference identity and supported relocations.
Secondary image views require an independently supported relocation basis.
Excluded loader/dynamic ranges remain unverified even when their bytes happen
to match. Stored captures and compared-address accounting are separate from
the number of emitted findings.

Typed callback slots and execution references are revalidated around reads.
Candidate layouts, static branches, matching bytes, shared PFNs and temporal
relationships do not establish current execution or the actor that wrote memory.
Cases and executable-region catalogs are finite current-state indexes. Case
queries apply PID and role predicates to the same endpoint before limiting
output, preserve both endpoints of matching relations, and count all matching
cases in the retained fresh scope. Continuations bind the index epoch/revision,
query time, filter and page size; mutation or expiry rejects a stale cursor
instead of silently changing page membership. This is a query-scope contract,
not a claim that collection was complete. JSONL and snapshots do not yet make
every evicted relationship reconstructible; the
[retained investigation path](FEATURE_PLAN.md#retained-investigation-path) separates
immutable evidence from the recent view.
Process keys use boot identity, PID and nonzero creation time (the kernel uses
the boot-scoped PID-zero key). Optional EPROCESS/session assertions constrain
that key; their compatibility is not transitive. Hunting and executable-region
reducers keep known constraints separately from the latest raw observation, so
an unknown refresh cannot bridge conflicting known assertions. These constraints
remain bounded by the indexes' retention, not by the lifetime of the whole boot.

Hunting also records up to 2,048 receipts with the observation time supplied to the index, arrival time,
arrival sequence and current-view disposition. Delayed/conflicting receipts do
not rewind the current view. This in-memory history reports eviction and is not
itself a durable store; emitted receipt JSON remains subject to log collection loss.

### Executable region mapping generations

For each retained process instance and exact virtual range, KMON remembers the
last sample that supplied a PFN, allocation base or backing object. A sample
that omits a field leaves the current raw value unknown. If a later sample
contradicts a retained value, the catalog retires that generation and starts
the next one with the new sample. A PFN of zero is valid when its presence
flag is set. A containing range can supply context about its own range. Its
fields do not participate in the narrower range's comparison. Physical-page
links still require a PFN and matching full-page bytes in both current samples.

On a split, `coverage.region` names the previous generation and gives the
value, source, observation tick and FILETIME of each conflicting prior field.
The same source also publishes when it gains or loses one of these fields.
Previously emitted address links keep their generation numbers. For a delayed
reference at or before a retained split at that address, the destination stays
unlinked or the source generation stays unknown. This also applies when a
freshly sampled containing range wins the current lookup. A fresh verification
can link to the current observation.
Eviction bounds this history, and starting a new catalog restarts its generation
numbers. Matching numbers from different runs require separate evidence of
identity. A PFN change alone leaves the cause of the change and the lifetime
of the Windows allocation unresolved.
[KMON event fields](KMON_DETECTION_VERIFICATION.md#관측과-판정)

Each KMON start issues a catalog scope. Live region events and scoped hunt
references carry `mapping_catalog_scope`, `mapping_range_base` and
`mapping_range_size` alongside the generation. A queued priority capture
labels the generation supplied by its capture request. A confirmed address
link records the catalog for both endpoints. A slot generation of zero means
that the source range was unknown.

A verified reference to a comparable 4 KiB page can also carry a detached
`.knmapping` receipt. The verification worker retains the catalog observation
at assignment time. It checks its process, address contract, capture, source,
ticks, PFN assertion and page hash against the admitted reference and the
captured page. Successful reads that overlap this page must agree on every
shared byte. The writer binds the assignment to the SHA-256 of the entire
published `.kncase` using Windows protection for the collecting user and
machine. Each run has an independent 8 MiB mapping receipt budget.
`coverage.evidence_bundle.mapping_receipt` reports the publication outcome.

Offline `!kmon relate /mapping-generations` compares the recorded assignments
when both receipts verify. Equality requires the same catalog, collection,
source connection, boot, process assertions, explicit address contract and
exact page range. Distinct scopes yield `different_catalogs` even when the
numbers match. Conflicting process, page or known PFN claims for one catalog
key affect every member of that key in the selected inputs, across result
pages. Missing receipts leave the comparison unestablished. These results
describe two observed assignments. The interval between them can include an
unobserved unmap and reuse. [Offline query example](TIMELINE_COMMAND_USAGE.md#compare-executable-page-generations)

Adding `/page-content` compares the two verified 4 KiB `target_page` spans for
the same range, including pairs assigned different generations. Each decision
identifies the left and right originals. Its `page_content` gives a JSON
Pointer into each original and lists every maximal run of differing bytes as
an offset from `range_base` and a length. Equal spans give an empty list. If
either assignment fails verification or the ranges cannot be matched,
`page_content` is null and `mapping_comparison` retains the reason. The
comparison uses the bytes already loaded into the store. The gap limit
applies to the temporal edge, and switching the content option requires a
new query cursor. [Page comparison example](TIMELINE_COMMAND_USAGE.md#compare-the-recorded-page-bytes)

When the verifier queries a user-mode page with `VirtualQueryEx`, it retains
the process ID and creation time from the open handle, the queried address,
the returned region and state, and the `GetTickCount64` interval around the
call. A free region has no defined allocation base. A reserved or committed
region can supply one. The capture writer binds this observation to the exact
bytes of both the original case and its published mapping receipt in a
`.knallocation` file. Its independent 8 MiB session budget and the
`coverage.evidence_bundle` event's `allocation_receipt` field track publication.
[Windows memory region fields](https://learn.microsoft.com/en-us/windows/win32/api/winnt/ns-winnt-memory_basic_information)

The verifier assigns the page bytes using the original reference. An unknown
reference base stays unknown. A later committed `VirtualQueryEx` supplies a
separate base for that exact page and its own call interval. The catalog keeps
the read's source, bytes and timestamp. If the query disagrees with a known
base from an earlier reference or query, the catalog closes the generation
after saving the read. A subsequent read can start a new generation at the
same address with the same bytes. `MEM_FREE` and `MEM_RESERVE` close overlapping
executable observations across the returned region. A reserved page can still
belong to the same Windows reservation.

A query that arrives late leaves a generation first seen after its end tick
active. If a retained generation already has observations on both sides of
the query, the catalog closes the intersecting range through its latest page
read or committed base query. This cutoff survives eviction of the record
while the process history is retained. Samples on the boundary tick stay
unresolved. A partial overlap ends the wider record's claim about its whole
extent. Independently sampled
disjoint pages remain usable. The catalog keeps recent interruption ranges
per retained process instance. When their count exceeds its retained record
count, it combines the two oldest ranges and uses the newer cutoff to withhold
late input. The original receipts retain the precise Windows ranges and times.

Offline `/allocation-bases` loads these observations with `/mapping-generations`.
The reader checks both file hashes, Windows protection, process identity, the
capture interval and coverage of the full observed page. The reference's own
allocation base can differ from the later query. Both values remain available
with their respective sources. The `kn.allocation_read_assignment.v3` policy
checks reference bases bound by the original and mapping receipt even if the
optional allocation receipt is missing. A committed query can constrain the
catalog key when one comparable read was verified before the call began and
another read's capture started after the call ended.
The query still reports its own base outside that interval. Equal bases can
recur after release. [Allocation query example](TIMELINE_COMMAND_USAGE.md#compare-observed-allocation-bases)

For each pair of verified assignments to the same 4 KiB page, `mapping_history`
evaluates all selected originals under `kn.intervening_allocation.v1`. The result
records this policy ID and the allocation query cursor binds it. A bound allocation receipt qualifies when its
`VirtualQueryEx` interval falls strictly between the two complete capture windows
and its returned region covers the page. The collector, collection, boot,
source epoch, process identity assertions and explicit address contract must agree.
Each citation gives the original ID, receipt hash and statement pointer, native
state, call interval and covered bytes. A middle query on a neighboring page can
cover the compared page. The endpoint reads need verified mapping receipts even
when their own allocation receipts are unavailable.

A capture ID identifies one read session within a collector. Verified hop originals
from that session can report different pages. Conflicting capture bounds or target
assertions flag every verified member of the capture before pagination. Such members
and conflicting catalog assignments cannot support an intervening observation.
The query sorts citations by begin tick, end tick and original ID. Overlapping calls
can document the same interruption. Their individual order and the number of releases
remain unresolved. [Inspect the intermediate originals](TIMELINE_COMMAND_USAGE.md#find-mapping-observations-between-two-page-reads)

### Image loads and backing file objects

The kernel ring records the backing `FileObject` from `IMAGE_INFO_EX` when the load callback receives valid extended information. The timeline graph ties one observed mapping to that file object for the duration of the callback. The two node IDs use the SHA-256 of the exact UTF-8 event row, excluding the line terminator. A repeated path, virtual address or object value therefore carries no claim across loads. The edge records the callback sequence, Windows system FILETIME, PID, virtual image size and partial/system flags. Its JSON pointers locate the three mapping fields in the original. [Windows load-image information](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/ns-ntddk-_image_info_ex)

An explicit `!timeline live on /image-files` asks the existing controller to retain the callback’s referenced file object. The ring holds at most 32 references. One drain at a time can detach up to 32 for a synchronous `FileIdInformation` query at PASSIVE_LEVEL outside the callback and ring lock. Ring overwrite, reference eviction, clear, restart and final controller close each release their references. Explicit stop permits draining the remaining records. A completed file cleanup skips the query. A filesystem error or short reply retains the original status, byte count and FILETIMEs. [Windows image load object](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/ns-ntddk-_image_info_ex) · [File-object metadata query](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtlqueryinformationfile)

A successful full reply preserves the volume serial and raw 128-bit ID from that object. A usable ID and ordered timestamps give a `volume-file` node containing both the identity and the original row digest. This scopes repeat observations of a reused file ID to their own events. Missing measurements leave the original file-object edge available where the callback supplied one. Capability negotiation adds a separate drain layout and preserves the ABI 17 legacy drain. Capture with default options writes the existing event fields.

With `!timeline live on /reference <file>`, the client hashes the selected file before starting and holds the same read handle for the capture. Each comparison drain resolves the controller's handle in the requesting process with `UserMode`, file-object type and read-data and read-attribute access. The callback records the original file object's opaque stream identity. At drain time the driver checks that identity against the still-referenced source and compares it to the reference file object's identity. The added response fields carry the result and its time interval. Completed cleanup, a missing identity, a changed source or an evicted reference leaves the comparison unresolved. The numeric file ID query has its own result. [Windows file stream identity](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/ns-wdm-_section_object_pointers) · [Handle access checks](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-obreferenceobjectbyhandle)

The protected original binds the comparison to the event and to the digest, length and read interval of the reference. Offline replay can check an independently retained copy. A matching copy reproduces the historical result, including a measured difference. A confirmed match adds an event-scoped edge to the compared stream. Memory contents and mapping continuity require separate observations. [Capture and replay a comparison](TIMELINE_COMMAND_USAGE.md#verify-an-image-load-against-its-original)

With `/retain <private-store>`, the client reads the comparison handle again and verifies its length and hash. It applies the initialized store's ACL and EFS policy before writing a temporary file. Flushing that file and renaming it publishes `<sha256>.knstreamref` at the store root. An existing file is reusable after its protection, length and bytes are verified. The retained object must be distinct from the source. The client holds the verified blob and policy open during capture. An EFS-encrypted source requires an EFS policy at the destination. [Windows file handle reopening](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-reopenfile) · [Windows file encryption](https://learn.microsoft.com/en-us/windows/win32/fileio/file-encryption)

Each original records the policy name, the digest of the policy that binds the principal and directory identity, and the FILETIME when the saved blob was verified. Offline `/retained` requires that time to fall between the reference read and the load. It checks the store policy, single-link file protection, size and digest. A valid retained reference can survive a lost or invalid stream comparison. A damaged retention record can still leave a measured comparison reproducible using `/reference`. A process interrupted before publication can leave a private pending file. A retry verifies the final digest-named file or publishes it anew. [Reference retention procedure](TIMELINE_COMMAND_USAGE.md#retain-the-compared-file-during-capture)

The single-event image archive preserves that row, its capture receipt, the origin policy and the retained reference. A second, domain-specific local statement binds their exact bytes, the minimum storage protection, and the digest and line number of the JSONL checked during packing. The reader pins the current private root and verifies the package without extracting files. After relocation the current policy can have a different directory fingerprint. The capture receipt still governs the image edge, and the source export's membership is a historical observation by the packer. Both statements use the issuing account and machine. [Portable replay procedure](TIMELINE_COMMAND_USAGE.md#archive-one-image-load-for-replay)

Receipt issuance requires a matching retained kernel-ring row and digest. The offline reader checks the local user-and-machine protection, finds the uniquely ordered event ID in the saved JSONL, hashes that row and derives the edge again. Its report gives the SHA-256 of both input files and the physical line in the supplied archive. The receipt authenticates that row within the local account's trust boundary. Other archive rows, the subsequent lifetime of the section and later KMON page backing each require their own evidence. [Timeline replay procedure](TIMELINE_COMMAND_USAGE.md#verify-an-image-load-against-its-original)

### Publisher provenance of an archived image-load reference

The publisher assessment runs the independently pinned native reader on one private image-load archive. After that reader verifies the store, event receipt and package seal, the assessment rehashes the held package and the complete reference member. It records both measured digests, the original event and receipt hashes, the JSONL line, and the capture and current store policy digests. No extraction or live collector is needed. [Archive and publisher assessment](TIMELINE_COMMAND_USAGE.md#compare-the-archived-reference-with-a-publisher-release)

The offline TUF verifier uses a separately provisioned root digest, the exact retained metadata and an explicit UTC instant. Its role receipts, target descriptor and any delegation or history checks accompany the comparison. Matching the target length and every declared SHA-256 or SHA-512 digest establishes `R-approved` for that reference. A signed difference or an unresolved authority leaves the verified reference at `R-retained`. The report copies the native compared-stream edge only when the target matches and the original observation established `same_stream`. Approval of a deployment, a hotpatch or memory contents needs its own policy and evidence. [Publisher verification](BENCHMARK_CORPUS.md#verify-a-file-against-a-publishers-release)

The optional deployment assessment authenticates a second TUF target against the deployment authority's configured root. It uses the same held archive and measured reference. The target selected by the signed delegation search supplies both the file descriptor and its `custom.kn_image_deployment` rule. The rule binds the approved publisher root and target path to a group, policy ID, epoch and half-open FILETIME interval. The operator supplies the expected group. The verifier checks the original event tick against that interval and the earliest expiry of each authority's consulted roles. An expired descriptor yields an unresolved result for matches and differences. A resolved decision requires the selected deployment rule to satisfy the requested epoch. The output keeps the release assessment and identifies the authority behind each decision. Host enrollment, policy publication time and observed deployment require separate records. [Event-time deployment assessment](TIMELINE_COMMAND_USAGE.md#check-the-deployment-rule-at-the-recorded-load-time)

An archived image can also be assessed against a Windows signer. After native replay authenticates the members, the Windows verifier streams the PE into a new, exclusive delete-on-close file in the archive's private store. It binds the file's ACL and encryption to the authenticated current store marker and checks the complete reference digest. WinTrust uses that same handle for the primary embedded signature or the SHA-256 member of an explicitly pinned catalog. The report identifies the verified leaf certificate and the replay host's revocation policy. The original same-stream evidence is required to attach this result to the image load. The whole-file hash remains a retention measurement. [Windows signer assessment](TIMELINE_COMMAND_USAGE.md#verify-the-windows-signer-of-an-archived-image)

### Process creation image file identity

After `--verify-process-image` publishes the image recipe, it still holds the selected process and the reference file used to compute the recipe. It reopens the held file by handle with execute, synchronize and attribute access, verifies that both handles report the same volume serial and 128-bit file ID, and asks Windows whether the file supplied the process creation image. An exact zero from `ProcessImageFileMapping` supports `mapped_from`. A failed reopen or comparison preserves the step and raw Windows status where available. The comparison adds no target-memory read. [ReOpenFile](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-reopenfile) · [FILE_ID_INFO](https://learn.microsoft.com/en-us/windows/win32/api/winbase/ns-winbase-file_id_info) · [Native process image comparison](https://github.com/m417z/ntdoc/blob/main/descriptions/processinfoclass.md#processimagefilemapping-44)

The locally protected statement binds the process ID and creation time, boot ID when available, original file ID, reference digest, recipe digest and observation times. Replay checks it against the pinned report and the reproduced recipe. The file node includes the recipe digest because Windows can reuse file IDs. The edge identifies the executable used to create that process even when the requested page belongs to another module. A DLL mapping, a particular kernel callback and the backing of a later page each require independent evidence. Local protection applies within the issuing Windows account and machine. Collector authentication remains unestablished. [Replay the comparison](COMMAND_REFERENCE.md#identify-the-file-used-to-create-the-process)

The optional KMON comparison relates one archived allocation query to a process creation image. The mapping receipt binds the exact original bundle, including the collector's local boot ID. The allocation receipt binds those same bytes and the mapping receipt's digest to a process ID and creation time measured on the query handle. The image side supplies a separately reproduced recipe and its protected, successful creation-file comparison. Both sources must verify under the issuing user and machine. A shared boot and process generation supports one edge between the two observations. A missing boot, an unverified source or a different generation leaves the edge empty. Each source retains its own observation time. Page backing and continuity between the captures require separate evidence. [Compare the KMON query](COMMAND_REFERENCE.md#identify-the-process-behind-a-kmon-allocation-query)

#### Private KMON comparison archives

A `.knqueryarchive` preserves one native image/KMON comparison after both acquisition trees disappear. Seven fixed positions contain the original comparison stdout, image acquisition report, published recipe, complete reference PE, KMON case, mapping receipt and allocation receipt. Each present position records its byte count and SHA-256. An absent member leaves that input unavailable even if a receipt is found later. In the default mode the native reader checks the recipe and receipts and must reproduce the original stdout byte for byte. The archive records the executable digest of the packing reader. The external comparison and archive digests anchor subsequent replay.

Publication uses the private store's owner ACL and EFS policy, a flushed pending file and an exclusive-handle rename. An encrypted original requires an encrypted destination. Replay enforces the archive's encryption requirement. Fixed local filenames stage the evidence in a temporary private directory. The installed reader runs from its own directory. The comparison, acquisition report and recipe have a 4 MiB limit each. The retained PE is limited to 64 MiB, the KMON case to 2 MiB, each receipt to 12 KiB and the installed reader to 256 MiB.

Recovery checks the caller-pinned pending bytes, each complete member and any supplied suffix against the retained layout. It runs the native comparison before appending or publishing. A short header can be reconstructed from all cited originals. A complete pending file can be verified and published without any standalone inputs. The recovery receipt reports the retained and appended byte counts. [Archive and replay procedure](COMMAND_REFERENCE.md#archive-and-replay-a-kmon-process-comparison)

Each replay workspace binds its directory name, filesystem identity and comparison digest in a private ownership marker before writing any evidence. Normal completion removes the verified copies. After a forced stop, `discard-replay` takes one explicitly selected workspace and a separately pinned archive. It reproduces the comparison, checks workspace ownership, and acquires every remaining copy exclusively. The files must have one link, the expected access controls, and bytes equal to the archived member or its prefix. Extra entries and named directory streams stop cleanup before any copy is removed. Deletion uses the verified handles. [Windows directory data streams](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-findfirststreamw)

#### KMON input read receipts

The optional `/kmon-query-inputs` comparison retains a physical read observation for each of the three KMON inputs. The bounded UTF-8 reader records the size from the file handle, the transfer count from that read and the Win32 error at the operation that failed. It hashes the physical bytes before text decoding or semantic validation. A rejected path, a failure to open and a size check that prevented reading each carry their own status. Inputs following an unverified dependency keep `not_attempted`. These observations belong to this replay of the evidence files. [Windows file size](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-getfilesizeex) · [Windows file reads](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-readfile)

The private archive uses its v2 header for comparisons with input receipts. Zero length with the SHA-256 of the empty stream represents a retained empty file. Zero length with an all-zero digest represents an absent member. A size-rejected file can be stored with its measured length and a separately supplied SHA-256, up to 8 MiB for a bundle or 64 KiB for a receipt. Replay repeats the native size check on those bytes and retains the independent digest in its response. The v1 format still applies to the original comparison command. [Inspect input reads](COMMAND_REFERENCE.md#check-which-kmon-input-files-the-reader-could-read)

The optional v3 header binds one historical read failure to a role. The low flag bit records the EFS requirement and the remaining bits encode 1 for the bundle, 2 for mapping or 3 for allocation. This member must be absent and its original receipt must report zero bytes transferred with no digest. During replay the reader observes the omitted file as missing. The verifier uses the original failure receipt at that position in the fresh native output and compares the complete byte sequence to the pinned original stdout. The result identifies both receipts, the other two matching roles and the fresh stdout digest. The historical error and any measured size come from the pinned capture. The same role is required for packing, recovery, replay and stopped-workspace cleanup. [Preserve a historical KMON read failure](COMMAND_REFERENCE.md#preserve-a-historical-kmon-read-failure)

### Local current-view ordering

`kn.local_entity_order.v1` admits an independent process or reference path even
when its observation tick precedes another path's latest tick. The arrival
watermark controls the 30-second freshness window; it is not a global minimum
event time. All ticks admitted by this live reducer must use one collector's
monotonic millisecond clock. Target boot IDs namespace identities, and producer
names describe sources; neither supplies a conversion for foreign clocks.

The reducer keeps up to 16,384 ordering guards separately from its 512 current
references and 2,048 receipts. A pointer path is identified by process generation,
slot and role; a slotless chain uses its root and role. Page guards constrain
conflicting observed mapping-generation labels. They do not establish OS mapping
lifetime. Guards retain known optional identity assertions, survive current-row
eviction and retirement, and expire only when their protected ticks are outside
the arrival freshness window. A late retirement cannot remove a newer reference.
Creation FILETIME is a generation key, not an ordinal clock: a newly observed
generation may have a smaller creation-time value. An observed transition retires
the previously retained generations; a delayed old generation cannot revive them.
A different generation cannot replace a later observation with an earlier event
tick. These constraints remain bounded by retained guards, not the whole boot.

When the guard table is full, a new key receives `current_capacity`; existing
keys can refresh. An observation or retirement that cannot retain its own guard
establishes a reported conservative tick floor. A denied observation withdraws
that process's current rows; a denied generation transition still retires its
known prior generations. This pressure fallback can defer independent observations
at or below the floor. `!kmon cases /json` reports retained/expired states, capacity, deferrals,
arrival watermark and that floor under `ordering`. Saved analyst snapshots retain
and validate these limits as coverage evidence. Legacy snapshots without this
block remain readable with a different coverage scope.

Same-tick changes use arrival order for the bounded display and do not establish
temporal precedence. Within a priority class, current rows are evicted by arrival
sequence; page candidates still cannot evict execution references. Foreign-clock
adapters, per-CPU loss watermarks, source restart correspondence and complete
temporal coverage remain separate requirements. No receipt or bundle format,
driver ABI, execution claim or cross-collector join authority changes here.

### Coverage of retained hunt workloads

P09 and P16 use the [workload replay command](BENCHMARK_CORPUS.md#recheck-game-clr-and-defender-studies)
to check an ordered list of final study digests. Each workload reader
reopens the matching registration and its original inputs. The combined
report binds each accepted row to the plan, registered reader image,
settings and digest of the freshly encoded replay. An individual CLR
study carries the plan in its manifest. For paired studies the original
plan identifies the reader that observed the target. Only CLR and
graphics replay require the operator to supply executable readers again.

[Paired CLR entries](BENCHMARK_CORPUS.md#recheck-paired-clr-studies-in-a-workload-list)
use the default paired replay and bind its digest to the roster row.
The reader checks each session against the registered launch order.
It reconciles control and scheduled request states, deadline misses,
scan gap exclusions, worker clock coverage and same-serial differences.
The roster rejects reuse of any session, private trace or native hunt,
including an observed arm submitted again as an individual CLR study.

Each pair contributes one reader slot. A missed request on the
baseline excludes the pair from comparisons while preserving the
eligible reader time on the observed side. The summary reports
published, eligible and matched process observations separately.
A failure to verify the original study leaves the roster row without
measurements. A replayed study with no eligible pair retains the
registered counts and per-arm outcomes.

[Paired CLR checkpoints](BENCHMARK_CORPUS.md#replay-a-clr-checkpoint-after-interruption)
use a new external receipt log for the duration of one capture.
The first snapshot binds the plan before any worker starts. After a
ready response, the controller checks the image and creation time.
It records that worker's generation before sending the first arithmetic
request. The next snapshot follows worker exit, trace closure and
publication of the arm record. Each snapshot contains the ordered
digests of all sealed arms so far. The controller publishes a new
snapshot file without replacement, writes one receipt to the new log
and flushes it to disk before continuing.

The selected receipt supplies the index and digest. Replay checks
the index against the number of sealed arms and the presence of a
ready worker in the next registered slot. Only sealed arms enter trace
decoding, request counts with observed outcomes and reader cost totals.
An open worker record attests to the controller's observation at
that point. It cannot establish a completed request or a reader exit.
The remaining slots retain their registered identities and no measured
values. Even the last checkpoint lacks final publication status.
A batch rejects a checkpoint and a second accepted entry for the same
plan. Earlier paired captures remain readable through their final ticket.

With [native publication recovery](BENCHMARK_CORPUS.md#recover-a-native-clr-publication),
the controller passes the worker-ready checkpoint digest to the
reader of that observation. Once it verifies the live reader image,
the controller records the PID, creation time and prelaunch clocks
outside the study. The native reader publishes its source, a descriptor
binding the checkpoint and receipt to its process generation, then
an external notice with the descriptor digest before sending stdout.
The controller checks both external records, the descriptor and the
exact receipt bytes before sealing an observed arm.

After interruption the independent digest selects just that publication.
Replay checks the native source against the ready worker, plan, boot
and clocks of the sealed prefix. A separately pinned reader start can
also confirm the publisher generation and bound the start of sampling.
The report keeps the open observation separate from the checkpoint.
Final-study and batch readers still require sealed evidence for costs
and comparisons. These files rely on independent retention. The notice
and checkpoint log provide no guarantee of authenticity or survival
after power loss.

[Per-arm progress](BENCHMARK_CORPUS.md#recover-clr-replies-and-reader-exit-costs)
uses a separate plan schema. Before launching a worker, the controller
binds the presence of progress logging, worker timestamps and native
witnesses to the plan digest. The plan selects the existing timed or
untimed arm format. Earlier plans cannot accept progress evidence.

The controller appends a verified arithmetic reply and its request
interval to a private file. After the last scan notice and paced
requests, it waits for the reader, samples the original handle and
records the exit before reading the bounded receipt from stdout.
Each append is flushed before an external receipt commits to the
line count and cumulative digest for this worker-ready checkpoint.
A baseline permits up to 256 replies. An observation adds one exit
record between the scheduled requests and the final control.

Replay reads exactly the selected prefix, with a limit of 2,048
bytes per line. It checks request order, arithmetic, worker clock
bounds when available, reader identity and timing against the sealed
prefix. A combined replay checks the first scan before scheduled
work, matching publisher and exit status, and the sampling and
publication clocks against the recorded lifetime when available.
Costs in this view are separate from the sealed study. Durable
writes can perturb pacing, so the capture ticket, checkpoint, final
report and batch settings identify instrumented runs.

The [progress recording comparison](BENCHMARK_CORPUS.md#measure-clr-progress-recording-costs)
pins the assignment in a separate plan. Each four-pair block assigns
progress to the middle two pairs. Reader order still alternates.
The controller brackets the same branches in every arm and waits
for the reader before draining stdout in both settings. A control
therefore includes the cost of the clock readings and branch.
Only enabled runs write progress files.

Replay reconstructs each enabled ledger from the worker-ready
checkpoint, replies and terminal record. It checks the exact original
bytes and digest. Each recording bracket must fit between the
corresponding response or reader exit observation and the next
controller action. The worker close bounds the last control and
precedes the next run. Matched summaries compare like roles and
request serials across the two settings, retaining misses and
separating eligible samples. Reader costs use the number of matched
runs with each counter available. A checkpoint cannot add an
unsealed measurement to these series.

The optional [reader cost report](BENCHMARK_CORPUS.md#measure-reader-costs-and-scan-spacing)
reopens each pinned observed arm. It checks the process generation,
terminal counters and elapsed QPC interval against the individual
replay where that replay exposes them. Costs belong to the reader
even when its hunt failed to publish or the comparison lost its
baseline. The report rejects a reused reader process generation.
Individual CLR v1 studies provide only the controller interval.

[CLR v2 capture](BENCHMARK_CORPUS.md#compare-a-private-clr-workload-with-image-path-hunt-rounds)
uses the same process handle to check the reader image, record the live
generation and read terminal counters after receiving the receipt.
Replay requires the same generation at both observations, a PID distinct
from the arithmetic worker and an exit code consistent with the receipt.
The controller samples QPC immediately before launch and on return from
the wait. Every available native QPC boundary must fit between those
samples. The initial and final arithmetic requests must surround the
reader on both clocks. A valid exit can supply cost measurements even
when CLR declaration coverage is incomplete.

[Paired CLR runs](BENCHMARK_CORPUS.md#compare-clr-requests-with-and-without-the-reader)
use the same compiled worker and private CLR provider in both arms.
The baseline starts no reader and has no native scan artifacts. Replay
verifies both traces against their registered session identifiers, boot,
worker generations, arithmetic responses and QPC frequency. It checks
the order of the runs on both controller clocks and rejects reused
generations or evidence. The observed arm also passes the individual
CLR reader checks.

Each run uses a fixed schedule relative to its own start. The controller
targets the center of each slot. A late request does not shift subsequent
deadlines. The observed request must fit between the two neighboring
scan brackets. Missing or late evidence leaves the entire pair unmatched.
The report keeps the original request count, control outcomes, per-arm
measurements and paired differences for the qualified runs.

The [dispatch timing replay](BENCHMARK_CORPUS.md#inspect-overlapping-clr-waits)
uses the verified QPC values before converting any duration to
nanoseconds. Each arm has its own timeline. For each scheduled start,
the controller can still be waiting on a request several serials
earlier. The report intersects the wait with all earlier round trips.
Time after the last preceding response remains separate. The elapsed
total merges touching and overlapping half-open waits. A dispatch at
the next target ends its own wait before the next one starts.

A cutoff strictly inside a request can be compared with a verified
JIT-start and method-load pair. A difference of one tick or less from
either event leaves the phase uncertain. Without a verified pair the
phase is unconfirmed. Equality with a controller start or response
retains all tied serials and leaves the phase empty. These checks do
not change which runs qualify for latency comparisons.

[Worker timing](BENCHMARK_CORPUS.md#measure-clr-worker-intervals)
selects the v2 paired format before the first arm. The worker reads
QPC after reading each command and after adding the result to the
running sum, before formatting the reply. It reports its frequency
on startup. The controller checks that frequency and each reply's
serial, sum and timestamps before saving the arm. Both controls
use the same protocol. Replay binds the plan, study and arms to one
format and checks the saved worker clock against the controller and
trace frequency. Legacy pairs contain no worker samples.

Worker timestamps must be ordered inside their controller request.
A matched declaration more than one tick outside the worker interval
invalidates the input. A gap of at most one tick at a nested boundary
leaves that ordering uncertain and excludes the pair. A trace coverage
failure can still leave the worker round trip measurable. Only a
confirmed declaration supplies the two intervals on either side of the
JIT-start and method-load events. When a deadline falls inside a
request, replay uses the worker readings for the open serial, which
may precede the serial that missed the deadline.

Each accepted native publication supplies its scan start and the
timestamp before the closing process check. Subtracting the end
of one scan from the next start measures the time between two
scan windows on the native awake clock. A missing boundary breaks
the sequence. The longest interval requires matching target identity
at both scans. The report leaves the time before the first and after
the last scan outside this metric.
[Measured limits](VALIDATION.md#reader-costs-and-scan-gaps-on-2026-12-21)

The shared file reader distinguishes a capture read made before the
digest exists from a replay read with a registered digest. A supplied
null is invalid. The timedemo reader checks membership and hashes using
the original filenames. It assigns the stream roles in memory and
requires one naming convention throughout the study.
[Compatibility and rejection tests](VALIDATION.md#timedemo-log-compatibility-on-2026-12-21)

A study can retain a native publication even when its observation falls
outside the registered window. An eligible observation can also have an
unusable baseline. The report therefore counts published and eligible
observations separately from matched cost pairs. A zero-length or absent
denominator yields no rate. A rotation without a qualifying scan in every
map interval can retain a publication and still have no eligible time.
Submission and display counts use the number of registered pairs or map
windows. CLR requests have their own clock controls. Requests in an
observed run share one process observation.

The ordered digest covers workload kinds and study hashes. A missing
slot can be restored with the same identity. Rerunning with fewer slots
changes that digest. Anyone comparing two reports must check this identity
against the intended list. [Workload replay checks](VALIDATION.md#workload-coverage-on-2026-12-21)

### Durable hunt evidence

`EvidenceBundle` provides the durable boundary:
one private `.kncase` file contains a receipt, acquisition domain, original
coverage, capture interval, and up to 128 sparse read spans of at most 4 KiB each.
The canonical `kmon.bundle.v1` envelope hashes the payload and each raw span;
imports reject inconsistent metadata, damaged bytes and unknown fields. A failed
or skipped span remains an explicit hole. Publication reuses the create-new,
flush and handle-rename path, preserving existing files and excluding pending
files from readers. Confirmed KMON references enter a separate 64-item queue
consumed fairly with raw pages by the existing capture writer. The writer admits
up to 128 MiB of bundles per session, reports rejected/failed publications and
drains admitted work at normal shutdown. A private `.knledger` records closure
and publication accounting; a missing ledger leaves closure unknown.
`evidence` queries bounded file inventories before limiting matching results.
An explicit `inventory` export creates a new immutable membership snapshot of
v1 publications. It streams at most 1,048,576 directory entries and 8 GiB of
source reads within a 120-second cooperative deadline. Each 128-member chunk
records bounded basenames, validated content digests, byte lengths and invalid
members. Content-addressed `.knchunk` files precede atomic publication of
`manifest.knindex`; incomplete builds have no readable final manifest. Chunk
and manifest hashes detect damage, not a malicious collector. Source directory
identity is bound using its volume/file ID, and final reparse points are rejected.
Directory enumeration is non-atomic. The ordinary create-new command requires
a fresh output directory after interruption.

The direct offline `inventory /resume` mode binds a sorted catalog of source
names, volume/file IDs, creation, change and write times, attributes and sizes
to the source and output directories. The writer pins non-reparse ancestors
and holds a no-share handle to the zero-length `writer.knindex` file. An empty output
can start at offset zero, including after an interrupted first marker write.
An existing partial inventory must have its matching `build.knindex` marker.
Each `window-<offset>.knindex` binds the previous record, the canonical v1
chunk and the SHA-256 witnesses of the original bounded reads. An existing
orphan chunk qualifies only when the reconstructed bytes match. A retry
checks the committed prefix and reads new source payloads from the next offset.

By default, before publishing or accepting the final v1 manifest, the builder reads all
members again, reconstructs every row and byte witness, and repeats the
catalog comparison. The catalog requires readable member identity and
generation metadata. Unreadable or malformed payloads remain explicit invalid
rows. Files whose contents exceed the legacy reader limits contribute their
metadata and an invalid row. The terminal pass shares the invocation's 8 GiB
read budget and 120-second deadline. The sorted member names have a combined
limit of 16,777,216 UTF-16 code units. These observations describe a stopped
source. They provide neither an atomic filesystem snapshot nor collector
authentication.

With `/verify-entries N`, each invocation verifies at most N additional
originals (1–1,048,576). Each new read pins the member and checks its generation
against the initial catalog before and after reconstructing the v1 row. The
builder signs progress after each complete 128-row chunk and at a shorter
entry or byte boundary. A partially verified chunk keeps the ordered raw-byte
witnesses needed to finish its aggregate hash. A later process checks the
highest `verify-<count>.knindex` signature against the exact executable digest,
construction chain, count and witness prefix. It obtains the P-256 verification
key by name from the current user's Microsoft Software Key Storage Provider.
The first signature creates one non-exportable, signing-only key named
`KnLiveDbg.InventoryVerification.v1` in that profile. Other software running
as the same user can use the key. The completed v1 manifest retains its original
format, and publication still requires a fresh comparison of the full source
catalog. Catalog enumeration and construction-chain validation must fit in
each invocation. [Windows CNG key storage](https://learn.microsoft.com/en-us/windows/win32/api/ncrypt/nf-ncrypt-ncryptcreatepersistedkey)

With `/inventory`, a query verifies the manifest and consumes at most 4,096
members and 64 MiB of source bytes per window. Metadata reads are separately
bounded by a 2 MiB manifest and 256 KiB chunks. Each source file is reopened and
matched against its recorded content and length. A single-entry parse cache
reuses only exactly equal decoded input after the read, never a pathname alone.
Missing or changed members remain gaps; new files do not alter membership.
`next_cursor` pages results in the same window; only after those results drain
does `next_inventory_cursor` advance the inventory. Cursors bind the snapshot,
query/filter and budgets; a result cursor also binds current-window validity.
Counts and deduplication on this paged route apply to the current window.
When one window covers the entire snapshot, its publication closure check
compares the ledger's write count with the number of distinct bundles.
The legacy query without `/inventory` retains its original bounded-directory
contract.

The direct offline `evidence /inventory <index> /closure` route reconciles the
entire v1 snapshot in one read-only invocation. It pins the source and index
paths and the manifest, returns the canonical v1 snapshot digest, verifies
each chunk against its declared digest and
rejects repeated member names across chunks. Each member recorded as valid
must still have its indexed directory-entry spelling, length and content
digest. The reader holds a file handle that denies writes and deletion during that comparison.
It counts invalid-at-build rows and missing, changed or unreadable originals
separately. Names added after publication fall outside this snapshot.
The spelling check uses the long filename returned in `cFileName`, including
when a lookup accepts a short alias. [Windows directory entry names](https://learn.microsoft.com/en-us/windows/win32/api/minwinbase/ns-minwinbase-win32_find_dataw)

Case identity is the validated payload digest. A repeated canonical ledger
counts as a physical duplicate. Distinct valid ledgers for the same collection
make its reported totals ambiguous, so every variant in that collection is
excluded from `unambiguous_ledger_totals`. For the other ledgers the reader
compares both writes and canonical UTF-8 bundle bytes with the unique
publications. A UTF-8 BOM on a copy contributes to the read budget only.
Admission, failure and drop totals are exact decimal strings even when their
sum exceeds 64 bits. The report tracks unattributed bundles separately from
named collections missing a ledger.

Only a full traversal yields an assessment. The byte budget counts actual
source payload reads, and the cooperative deadline includes the final
per-collection reconciliation. The reader retains names, digest sets and
collection counts in memory. The result describes the committed membership
at the individual read times. Publisher authentication and the identity of
each historical publication require evidence beyond the ledger's counts and
byte total. Each retry rechecks the originals. The [case inventory archive](#case-inventory-archives)
uses this same check on each input and on its newly indexed copy.

The `--offline !kmon` entry point runs these file commands before elevation,
driver service or symbol initialization.
`replay` and `why` reconstruct supported static transfers using the original byte
reader, report missing/conflicting spans and verify stored page digests. They do
not reopen a target process, authenticate the collector, redo image normalization
without its reference inputs, or turn static observations into execution claims.
See [coverage](KMON_DETECTION_COVERAGE.md), [verification](KMON_DETECTION_VERIFICATION.md),
[analyst surfaces](KMON_ANALYST_SURFACES.md), and
[process layouts](KMON_PROCESS_LAYOUTS.md).

## PDB identity boundary

`SymbolEngine` obtains the expected GUID/age from the local image's bounded RSDS
record and checks its size against the module inventory. The restricted worker
opens DIA over approved read-only PDB handles and compares the opened global
scope's GUID/age. A missing property is unavailable, not a zero-valued match.
The parent compares image/PDB/provider content hashes and rechecks the held file
objects before accepting either a layout package or a symbol index. Rejected
artifacts do not trigger an in-process provider fallback.

GUID/age matching prevents ordinary wrong-build and replaced-cache confusion;
it is not a content hash, an approved distribution signature or collector
authentication. Full loaded-image identity binding and approved distribution
remain separate work.
`tools/validate-pdb-identity.ps1 -Sanitize` compiles two owned PE/PDB pairs and
checks the actual DIA provider against matching, wrong-age, wrong-PDB and cache
replacement controls without loading a driver or target image.

### Local type schema packages

`--schema create <image> <pdb> <exact-type> <new-output>` exports one AMD64 UDT
as private `kn.type_schema.v1` JSON, normally a `.knschema` file. The operation
runs before controller construction and uses only the supplied local artifacts
and the packaged DIA DLL. It performs no symbol download or live memory read.
`--schema inspect <package>` checks and reconstructs the package without DIA.
Live metadata caching and its serialization lock remain separate from package inspection.

The package records PE/PDB/provider SHA-256, PE machine and image size, canonical
PDB GUID (32 hexadecimal digits) and age, provider file version, root size and
explicit field path arrays. Offsets are bytes from the root; storage sizes are
bytes, while bit positions and widths are bits. Symbol tags and base-type codes
use the DIA contract. Ordinary members have zero bit width. Embedded UDT fields
can expand to eight path components; pointer values and array storage are leaves.
Base classes, unsupported field types and depth limits remain explicit gaps.
Unavailable member properties create a gap on their containing path. Bounds
cover each field's root and embedded parent; unions may intentionally overlap.

`DiaTypeLayout` supplies the schema worker's member decoder. It requires `S_OK` for
offset/size properties and uses `LocIsBitField` to distinguish units. Previously,
`SUCCEEDED(get_bitPosition(...))` treated an unavailable `S_FALSE` property as a
bitfield at bit zero. Actual compiler-generated PDB controls reproduce that case
and compare the corrected offsets, storage and bit widths with C++ layout.

Generation holds read-only, no-write/no-delete leases on local fixed-drive regular
files, rejects final reparse points and device/stream paths, and rechecks identities
and content after parsing. Limits are 512 MiB PE, 1 GiB PDB, 64 MiB provider, 8,192
direct DIA data members, 4,096 package fields/gaps, 16 MiB root/type extent and
2 MiB serialized output. Hashing and recursive traversal check cooperative
30-second budgets; an individual synchronous I/O or DIA call is not interruptible.
The existing create-new, flush-and-rename writer preserves output collisions.
Inspection accepts only canonical versioned JSON with its payload SHA-256 and
valid path/extent/expansion relationships; a self-consistent hash is not approval.

These are layout packages, not runtime object validation or authenticated symbol
distribution. `runtime_invariants_checked=false` and `trusted_distribution=false`
remain fixed. `parser_isolated` is producer-reported provenance: new CLI exports
record true, direct-library and legacy exports retain false. Inspecting a package
does not authenticate this field or retroactively run its parser in isolation.
Attaching package hashes to typed observations, supported-build fixture
attestations and isolation of other untrusted parsers remain open. Files and
renamed JSON packages are excluded by the sensitive-content gate.

### Schema parser process boundary

The public schema creation command now starts the same executable in an internal
worker mode. The artifact broker opens and hashes the image, PDB and adjacent
installed DIA provider before starting it. The parent also uses the existing
bounded PE decoder's identity-only path to obtain the expected machine, image
size and RSDS GUID/age, stopping before managed-image and relocation tables;
it does not load DIA or parse PDB types. The worker checks its token, private
desktop and job limits before parsing. Parent-side success requires a zero child
exit, strict bounded UTF-8/canonical package parsing, exact requested type and
equality with the parent's image/PDB/provider hashes and PE identity. The parent
rechecks all three original file objects before returning a usable package. Only
the parent publishes the package; timeout,
crash, output overflow or setup failure cannot publish partial child output.
There is no in-process fallback. Existing schema inspection remains a bounded
JSON operation in the command process. Live layout APIs reuse this boundary as
described below; symbol lookup and type enumeration use the bounded index worker.

The broker passes three read-only file handles. The runner reopens each file
object with an independent cursor and includes only those copies in the child
handle list. Inside the worker, readers duplicate those approved handles with
read-only, non-inheritable access; they do not require a second pathname access
check under the reduced token. The parent retains the original leases that deny
writers and deletion. PE decoding uses the approved image handle; DIA receives a bounded
read-only `IStream` over the approved PDB handle, followed by a GUID/age check on
the DIA global scope. It uses neither `loadDataForExe` nor a symbol-search path.
Stream clones have independent cursors and serialize access to their shared
handle. Hashing, PE reads and stream reads use explicit byte offsets, so other
duplicates changing the shared file object's implicit cursor cannot change the
selected bytes. A private completion event also supports overlapped input handles;
the read waits for completion before releasing its operation state. Its event
suppresses [completion-port notification](https://learn.microsoft.com/en-us/windows/win32/api/ioapiset/nf-ioapiset-getqueuedcompletionstatus)
so a caller-owned port cannot receive the reader's temporary operation pointer. This remains
synchronous I/O with cooperative outer budgets, not a hard cancellation deadline.
Existing parent-facing APIs reopen by default and preserve the caller's cursor.
Overflowing seeks, writes and truncation fail. This follows the
[DIA stream input contract](https://learn.microsoft.com/en-us/visualstudio/debugger/debug-interface-access/idiadatasource-loaddatafromistream)
and Windows [explicit handle inheritance](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-updateprocthreadattribute)
and [explicit-offset read semantics](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-readfile).

Windows loads the approved provider DLL by pathname from a code-only runtime
under `%LOCALAPPDATA%\KnLiveDbgParserRuntime-v1`. The parent copies the trusted
executable, approved DIA provider and, when present, its adjacent ASan runtime
into a content-addressed directory. Its protected ACL grants the owner and SYSTEM
full access and All Application Packages read/execute access. Every use checks
the exact file list, owner/ACL, content hashes and non-reparse pathname pins.
Unexpected DLLs, changed bytes and writable package grants make setup unavailable.
Image/PDB inputs remain handle-only; their original ACLs are unchanged.
The parent retains source and copy leases plus ancestor pins until child cleanup;
the child verifies that the loader pathname still identifies its inherited provider.
Completed code copies persist for reuse. Interrupted copies are recovered only
after the creating process is proven dead, using checked handles and the exact
known code filenames. The executable and DLL remain trusted runtime inputs;
hashes do not attest provider authenticity or approved distribution.
The public command and `kn.type_schema.v1` format remain compatible. Old packages
can still be inspected, but their producer-reported identities are not converted
into a fresh broker verification by inspection.

The child receives a filtered primary token and a unique zero-capability
AppContainer identity: administrator SID is deny-only,
privileges other than traverse are removed, integrity is low and the inherited
no-write-up policy is checked. Its restricting SID list retains the current user,
standard read-access groups and logon SID needed by the window station. A new
private low-integrity desktop grants access to that AppContainer SID and is
released with the request. These
choices follow the Windows [restricted token contract](https://learn.microsoft.com/en-us/windows/win32/api/securitybaseapi/nf-securitybaseapi-createrestrictedtoken)
and [mandatory integrity model](https://learn.microsoft.com/en-us/windows/win32/secauthz/mandatory-integrity-control).
The parent supplies only OS-derived SystemRoot/WINDIR and the profile's
LOCALAPPDATA. Windows adds profile-local TEMP/TMP during AppContainer creation,
as described in the [AppContainer launch contract](https://learn.microsoft.com/en-us/windows/win32/secauthz/implementing-an-appcontainer).
The child inherits up to three approved read-only artifact handles, an output
pipe and standard input. Parser requests use a NUL input handle. The standalone
model worker takes up to 8,192 bytes through an anonymous input pipe. Its caller
pins the worker SHA-256, and its code cache admits only that executable. The
parent closes the pipe after delivering the prompt. Controller handles, token
handles and credential environment variables stay in the parent. [Local model worker](AI_ASSISTED_WORKFLOWS.md#run-a-local-model)

Before resuming the suspended child, the parent verifies its actual token,
AppContainer SID, empty capability set and assignment to the exact job. It also
requires running BFE and Windows Firewall services and checks that the SID has no
[loopback exemption](https://learn.microsoft.com/en-us/windows/win32/api/networkisolation/nf-networkisolation-networkisolationgetappcontainerconfig).
These checks only read policy; they create no firewall rules or exemptions.
Setup fails closed. The parser has no network capability and cannot use the
parent's artifact acquisition path.

A private owner/SYSTEM receipt under `%LOCALAPPDATA%\KnLiveDbgParserProfiles-v1`
is flushed and published before native profile creation. Its name includes the
parent PID, process creation time and a random nonce. The profile and receipt are
removed before the child resumes. On a later launch, recovery checks the receipt's
owner, ACL, format and contents and requires authoritative owner exit or PID reuse;
it preserves live or uncertain owners. Corrupt published receipts fail closed.
Interrupted unpublished receipts are discarded without assuming a native profile
exists. Profile failures retain the native HRESULT separately from Win32 errors.

Windows 10 or later is required for atomic job assignment through
[PROC_THREAD_ATTRIBUTE_JOB_LIST](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-updateprocthreadattribute).
The job allows one process, limits committed memory to 512 MiB and kills its
worker when the final parent job handle closes. A suspended child is resumed
only after these checks and profile cleanup. Parent supervision caps stdout and
stderr together at 2 MiB by default (symbol indexes explicitly allow 32 MiB),
checks cancellation and enforces a 60-second elapsed
budget once process creation returns. Failed cleanup is explicit; synchronous
OS process creation/termination is not a hard real-time deadline. A large PDB
can fail the memory budget even if it passes the input-file size limit. Existing
host job or desktop restrictions can make setup unavailable.

This boundary contains selected parser faults and resource use. It uses an
ordinary AppContainer, not LPAC or an exhaustive filesystem allowlist: ordinary
AppContainer access to shared system resources still applies. Its trust assumptions
include Windows policy enforcement and the parent/runtime owner; it is not a
defense against a hostile host administrator. The dated validation includes owned
IPv4/IPv6 TCP/UDP loopback delivery controls, not an external-network or every-policy
matrix. Runtime object/anchor binding, approved distribution, authenticated parser
attestation and isolation of all untrusted parsers remain open.
Parent artifact hashing has a cooperative 30-second limit per hash; the child
timeout is not a hard deadline for the whole broker operation or synchronous I/O.

### Live type layout broker

`SymbolEngine::GetTypeLayout`, `GetTypeLayoutById`, `GetTypeFields` and `FindField`
now consume broker-accepted schemas. A type request discovers module metadata
without registering its image in DbgHelp. The resolver reads the local image's
bounded RSDS record and uses only the PDB basename, GUID and age to find artifacts.
It checks the module-reported image size; this is not a comparison with bytes read
from the loaded target image. PDB type parsing runs in the restricted worker and
cannot fall back to parent DbgHelp or DIA when unavailable.

Exact type spelling takes priority. Live compatibility lookup can ignore case
and leading underscores only when the bounded UDT search finds a unique match;
the parent checks that the returned canonical type belongs to that alias. Offline
`--schema create` retains exact spelling. `FindField` similarly prefers exact
member spelling, rejects ambiguous case-folded matches and checks the cumulative
offset against the root and each embedded extent. Pointers, arrays and depth-limit
leaves are not traversed. Field descriptions retain ordinary base/pointer/array
names, while bit width and storage size remain distinct.

The cache retains at most 32 roots, 8 MiB of encoded packages and 32,768 layout
nodes. IDs are process-unique opaque references, distinct from the native IDs
displayed by the index-based type-enumeration path. Reset, symbol/module-state
changes, eviction or replacement invalidate IDs; an old ID cannot resolve to a
new node. Nested nodes carry offsets relative to their own object. Schema hashes
are retained on layouts and fields, and unavailable coverage is explicit, including
an unknown count when the package contains only a gap reason. `dt` prints the
schema hash and `runtime_invariants=unchecked`, and shows incomplete field coverage.
These facts do not qualify a runtime object, authorize a distribution or establish
an allocation lifetime. Cached results represent the accepted artifact generation,
not continuous revalidation of disk files or loaded target memory.

The artifact resolver accepts local roots, `cache*<local-root>`,
`srv*<local-root>`, and `srv*[<local-cache>*]https://<server>`. It probes flat
files and SymStore GUID/hex-age paths. Local path spelling is checked before any
filesystem probe; UNC, device, drive-relative, stream, reserved-name and Win32
trailing-dot/space aliases are rejected. Cache ancestors are pinned and reparse
directories are rejected. The SymStore index follows Microsoft's
[symbol reader implementation](https://github.com/microsoft/perfview/blob/main/src/TraceEvent/Symbols/SymbolReader.cs).

Downloads happen in the parent, through direct HTTPS with normal certificate
validation, no proxy, cookies or implicit Windows authentication. URL userinfo is
rejected and at most three HTTPS redirects are allowed. Transfers are capped at
1 GiB with five-second I/O timeouts and a cooperative 60-second acquisition budget.
The downloaded temporary file's original identity is checked, then its read-only
lease stays held through parser validation and create-new cache copying. The
destination is exclusive until flush/close; a copy failure marks that open object
for deletion. A collision preserves the existing file. Temporary cleanup checks
file identity and cannot remove a substituted file. A process/power interruption
or an I/O failure can leave an incomplete cache entry, which must pass a later broker verification;
it is never treated as a valid layout merely because it exists.

Compressed/pointer stores, authenticated servers, proxy configuration, recursive
SymSrv cache chains and automatic replacement of invalid entries are unsupported
by this resolver. The child receives no search path or download request and runs
inside the zero-capability AppContainer boundary above. The pending-IRP consumer
now applies the bounded runtime binding below. Other typed consumers, approved
build/layout validation records and full parser isolation remain open P05 work.

### Pending IRP schema and runtime binding

The live scanner retains the complete parent-accepted `_ETHREAD`, `_IRP` and
`_IO_STACK_LOCATION` schema packages. All three must share the image/PDB/provider
hashes, PDB GUID/age, machine, image size and provider version, and come from the
same reported module base. Required field paths must have one unambiguous,
non-bitfield storage location within their validated embedded/root bounds.
Missing or ambiguous optional cancel/status/device/file fields remain unknown.

Unavailable/cancelled native sources fail before symbol acquisition. Before
reading objects, a fresh read-only image lease must match the schema's
image hash and PE/PDB identity. The actual observation source then supplies the
loaded PE headers and RSDS identity before and after the object scan. The same
source contract and native connection epoch govern the reads. Existing IRP
type/packet/stack/owner checks, reciprocal list checks, repeated packet reads and
thread PID/TID/create-time rechecks still apply. Enabled completion references
must be in the source descriptor's kernel address range.

`qualified_observation` describes these recorded policy invariants only. It does
not establish an approved Windows build, whole-image integrity, process creation
identity, execution or an allocation lifetime. A final image/source/reference
failure preserves decoded candidates and original reads but prevents their
registration as observed completion targets. An initial identity failure stops
object decoding. Equal repeated reads cannot exclude ABA replacement.

One `kn.irp_capture.v2` artifact preserves the three canonical schemas, reference
identity metadata, supplied thread inventory/cursor, results and ordered parser
reads with their original statuses and bytes. It also records the initial source
contract, boot-tick interval, final cancellation/source-contract checks and the
number of captured reference bytes. A bounded image snapshot comes from the same
approved image handle. The PDB file and source-initialization activity are not
retained. The read operation admits at most
256 KiB, 2,048 source calls and 4,096 receipts over five seconds. Input inventory
is capped at 16,384 threads; the existing per-scan object/walk limits still apply.
Encoded capture size is capped at 16 MiB. Incomplete capture/operation state
cannot qualify a result. The boot-tick report interval and the recorder's steady
clock are identified separately.

KMON request events reference the capture SHA-256. The queue and its writer
share four slots and a 240 MiB byte bound through the
[IRP priority partitions](#irp-retention-priority). Each capture is at most
16 MiB and each image at most 64 MiB. This bounds queued and writing artifacts;
the producer's current capture is separate. Partitioned session allowances
limit newly published capture/reference files to 320 MiB, excluding metadata.
New `.knirp` files require an already initialized private evidence store in the
configured log directory. The existing store policy determines ACL-only or EFS
protection; there is no automatic initialization or encryption downgrade. The
writer checks the actual new file handle before writing bytes, flushes and
renames without replacement, and records publication success/failure separately
from queue admission. An `irp-reference-<sha256>.knblob` in the same checked root
is created without replacement or reused only after hash, size and privacy
checks under a read-only lease. Reference failure does not erase the original
capture; its publication event records the gap. A `.knirpledger` records final
queue counts, bytes, pending reservations and reference creation/reuse/failures.
It includes unavailable pre-encoding captures and per-class retention counters;
these failures require a final ledger even when no raw capture was queued.
A missing private policy causes a publication failure,
not a silently successful capture. These formats and pending files are excluded
from source publication even when a JSON artifact is renamed.

`KnLiveDbg.exe --offline !kmon replay-irp <capture.knirp> /json` uses the same
schema resolver, image-identity checks and IRP reader against the saved ordered
calls. Every address, length, accepted/rejected result and final canonical
capture must agree, including counters, graph, optional fields and pagination.
The importer explicitly allows up to 16 MiB; existing generic read importers
retain their 2 MiB default. Incomplete traces, forged summaries, unknown policies
and unused or reordered calls cannot produce a matched replay.

The fixed sibling reference name comes from the validated schema hash, never an
imported pathname. For a bare v2 capture, missing reference bytes allow a reported
metadata replay but cannot reproduce `qualified_observation`. A present
conflicting image rejects replay. Exact image/hash/PE/RSDS validation enables the bounded qualification;
it authenticates neither the collector nor the declared external final state.
The command does not open a live source, download symbols or reparse a PDB.
Legacy v1 files remain intact and report their missing source/final-state inputs
instead of inventing them. Request observation v1 and the native IOCTL ABI are
unchanged.

The writer commits each published capture or claim publication and any successfully
retained reference to the typed journal. `irp_journal_captures_*` and
`irp_journal_ledger_*` distinguish membership from file publication; a published
file can remain uncommitted. The ledger's own `journal_membership:false` is a
prepublication statement: membership comes from the external verified journal.
IRP publication installs the private-root admission check on journal/index
outputs before their first byte, and checks earlier pinned files when joining
an existing image journal. Store inventory, exact-byte deduplication and explicit
uncommitted GC cover these root files without upgrading their replay or source
authenticity claims. Unknown tails and failure ledgers remain protected.

Approved build/schema change handling, real native-driver lifecycle evidence
and cross-session retention priorities remain open.
Journal integration controls are recorded in
[validation](VALIDATION.md#irp-journal-and-retention-checkpoint-2026-11-07).
Owned DIA/offset/read-byte and replay controls are recorded in
[validation](VALIDATION.md#pending-irp-offline-replay-checkpoint-2026-11-07).

#### IRP retention priority

`kn.irp_retention_partition.v1` separates `first_observed_state`,
`observation_gap` and `repeat_or_empty`. They have respectively two, one and
one queue/writer slots, with round-robin service across nonempty queues.
Each class has an independent 80 MiB memory bound, enough for one maximum
capture plus reference. A ticket holds both slot and bytes until its last
owner releases it, including the writer's in-flight work. Classes cannot borrow
each other's allowance. The earlier combined 128 MiB bound is replaced by this
240 MiB bound so a maximum-size repeat cannot consume the first/gap reserves.

New capture files have separate 64/32/32 MiB session budgets; references have
64 MiB per class. Thus the maximum newly published raw data is 320 MiB per
session. Already retained references cost zero after exact hash, size and
privacy checks. Newly published bytes remain charged if a later check or
journal commit fails. These limits do not reserve physical disk space or
cover journal/index/event metadata, the producer's current artifact, or prior
sessions. Missing encoded artifacts contribute to the unavailable denominator
without competing for raw-file slots or bytes.

Priority signatures come from the same captured result. They bind the exact
source contract, image base, all three canonical schema packages, thread
PID/TID/address/create-time, IRP address and typed packet/stack fields. Unknown
optional fields remain distinct from zero/false. Scan times, operation IDs,
cursor position and aggregate counts do not change the signature. Coverage
gaps remain a separate flag. A signature identifies recorded state only:
it does not prove object lifetime, exclude address reuse, or classify risk or
maliciousness. First priority is not a high-risk verdict.

An unseen state receives first priority. An identical pending state uses the
repeat/gap class; it cannot occupy another first slot. The state becomes saved
only after the capture and required reference belong to a committed journal
batch. Failed publication remains eligible for first priority after its pending
tickets drain. Up to 8,192 keys are tracked per recording session, with at most
256 keys per capture. New keys denied at that bound are counted, never silently
classified as repeats. Unkeyed states retain first priority; saved keys do not
cross sessions.

The final `kn.irp_retention.v1` report records attempts, admissions, resource/key
denials, unavailable/invalid input, finished/complete/abandoned work, current and
peak reservations, and physical file-byte charges by class. Publication events
identify their selected class. Final ledgers retain these denominators even
after raw-file budgets are exhausted. Actual writer quota, reference-retry and
concurrent admission checks are recorded in
[validation](VALIDATION.md#irp-retention-priority-checkpoint-2026-11-07).

#### IRP claim policies

`kn.claim_registry.v1` supplies code-owned deterministic requirements for seven
IRP claims under `kn.irp_claim_policy.v1`. The adapter consumes the bound
collector's original result or a canonically matched ordered-read replay.
Imported booleans alone are not inputs to the evaluator. The four outcomes are
`supported`, `contradicted`, `unfulfilled` and `not_applicable`.

| Claim | Supported scope or missing evidence |
| --- | --- |
| Thread-list membership observed | Captured reciprocal path and thread checks; no referenced allocation lifetime |
| Packet owner matches thread observed | Typed `IRP.Tail.Overlay.Thread` equals the observed thread after the reader's checks |
| Completion registration observed | Typed stack role, enabled control bits and a nonzero kernel target; disabled bits or a null target contradict this scoped registration |
| Request completion observed | Unfulfilled without provider-bound request generation and a completion event/outcome |
| Request cancellation observed | Unfulfilled without request generation and a cancel completion event/outcome; `Cancel` and `IoStatus` samples do not satisfy them |
| Completion execution observed | Unfulfilled without request generation, an execution event and code-version binding |
| Device-driver ownership observed | Unfulfilled without typed owner fields and referenced device/driver lifetimes; a pointer alone is insufficient |

Every claim first requires original recorded reads, one stable declared source
scope, exact schema/image binding and the reader's request invariants. Missing
reference bytes or a failed final source/image check prevents both positive and
negative qualification. Only within this qualified scope may the absence of an
enabled completion reference, or an explicitly null device pointer, make the
corresponding execution/ownership claim `not_applicable`. This says there is no
applicable subject in that observation; it says nothing about earlier execution.
Missing optional fields remain `unfulfilled` instead of becoming null pointers.

Each result carries capture SHA-256 plus JSON pointers for supporting and
contradicting facts, the unfulfilled requirements and a bounded next-observation
suggestion. The evaluator rejects duplicate/unknown facts, missing evidence
references and mixed-capture evidence. Suggestions identify their required
collection mode and unresolved requirement; they do not authorize or execute
an operation. A supported recorded-state claim never implies execution, a
writer, maliciousness, host cleanliness, request lifetime or deadlock.

`kn.irp_claim_report.v1` separates seven ledgers. Discovery preserves the supplied
thread denominator, limits, cursor and unverified candidates. Address coverage
uses unions of recorded parser-call ranges: requested bytes equal accepted
bytes plus failed-only bytes. Repeated reads increase traffic without increasing
that union. Unvisited addresses outside recorded calls remain unknown; no
compared image bytes are claimed. Temporal coverage names the scan clock and
interval without claiming continuous or atomic observation. Semantic,
persistence, replay and trust ledgers distinguish layout checks, in-memory
encoding, verified files, unchecked journal membership, current-policy analysis
and unauthenticated collector declarations.

Reports emit at most 128 claims and 128 Ki UTF-16 code units. They retain the
exact possible/emitted/omitted denominator when the output bound is reached.
`report_complete` refers only to this claim projection, separately from discovery
coverage. A partial inventory can still support an admitted request's local
claim. An empty or failed inventory never yields a whole-host clean claim.

KMON retains `io.claim_assessment` and `io.request_observation` as kernel
observations independently of process-watch filters; normal live printing is
suppressed while the ring and log retain them. Unavailable assessments emit
`coverage.irp_claims`. Capture-time reports remain derived event metadata outside
the raw capture reservation. `replay-irp` output adds `claim_assessment` only after
canonical replay; invalid captures expose no partial claim result. These offline
reports use `current_policy_on_replayed_observations`; original report reproduction
is a separate outcome described below.
Capture v1/v2 bytes, request observation v1 and the native ABI remain unchanged.

#### Original IRP claim publication

After preserving the fixed sibling reference, the KMON writer recomputes the
capture from its retained ordered reads and evaluates its Capture-mode report.
It writes one canonical `kn.irp_claim_publication.v1` root with `payload.capture`
containing the unchanged v2 capture and `payload.recorded_claim` containing the
frozen report. `publication_sha256` hashes the exact UTF-8 payload, without a
circular self-reference. The whole publication shares the existing 16 MiB file
limit and remaining per-class capture budget. It adds no queued report memory
and performs no new target read, symbol lookup or PDB parse.

If original inputs, report generation or the added byte budget are unavailable,
the writer retains the bare capture and records `original_claim_failure`.
`coverage.irp_capture` distinguishes `original_claim_persistence`, physical file
hash, original capture hash, publication hash and report hash. Its existing
`capture_sha256` continues to identify the raw observation used by request/claim
events; `physical_capture_sha256` identifies the saved file. Final `.knirpledger`
fields `claims_written` and `claims_unavailable` count publication outcomes,
separately from journal membership. Durable byte accounting uses the whole saved
file. Journal v4 binds this physical hash in the filename, transaction ID and
member; a transaction still contains at most the publication and one reference.

Default `replay-irp` first requires the recorded registry/policy, reconstructs
the complete raw capture and regenerates the Capture-mode report. Only exact
report equality gives `original_claim_replay.status: reproduced`. A missing
reference that was used by the original report fails this reproduction. Unknown
policies, changed reports or missing inputs expose no successful summary, current
claim or request result. `/current` explicitly skips original claim reproduction
and reports `not_requested`; it still requires canonical raw replay and reports
unqualified current claims when the reference is missing. Legacy bare captures
report `not_recorded` and retain their prior replay behavior.

In replay JSON, `capture_sha256` is the physical file hash and
`original_capture_sha256` is the embedded raw hash. Claim evidence pointers are
relative to that original capture, not the publication envelope. The separate
`original_claim_replay` includes publication/report hashes and recorded policy
identity. It does not change the frozen report's prepublication persistence or
replay statements. Reproduction neither authenticates the collector nor checks
collection membership. Current `claim_assessment` remains a Replay-mode report;
it is not compared directly to the intentionally different Capture-mode report.

Other scanner adapters, cross-capture qualified joins, request lifecycle providers and native build/
lifetime validation remain open. The bounded IRP policy and publication-routing
controls are recorded in
[validation](VALIDATION.md#original-irp-claim-checkpoint-2026-11-17).

### Live symbol and type index broker

Startup preloading, `ResolveSymbol`, `FindNearestSymbol`, `EnumerateSymbols` and
`EnumerateTypes` now use an internal restricted worker. `Initialize` and module
discovery do not invoke DbgHelp or DIA. A worker enumerates image-relative
functions, data, labels, public aliases and thunks, plus class/struct/union, enum
and typedef name/size metadata. Typedef size lookup can follow at most eight
metadata aliases; an unavailable size remains explicitly unknown.
Type discovery uses the [DIA symbol table](https://learn.microsoft.com/en-us/visualstudio/debugger/debug-interface-access/idiasession-getenumtables)
so nested/local names omitted by global-scope enumeration remain available.
Lexical locals, register locations and absolute constants are outside this
index. Address enumeration follows the [DIA address-order contract](https://learn.microsoft.com/en-us/visualstudio/debugger/debug-interface-access/idiaenumsymbolsbyaddr);
public enumeration preserves decorated aliases. Private function/data names
retain their source scope, while public names use undecoration. Raw linkage
names remain lookup keys; control characters are escaped in display names.

The private `KNSYMIDX` version 1 frame has a 256-byte header containing three
artifact SHA-256 values, RSDS GUID/age, image size, machine and row counts. All
numbers are little-endian and strings are length-prefixed UTF-8. The parent
requires canonical sorted unique rows, strict string round trips, known tags,
explicit size availability, in-image RVAs/extents and exact frame consumption.
It checks artifact identity against its own leases and computes the index digest.
A matching digest identifies metadata; it does not attest provider semantics.
The frame is capped at 32 MiB and 200,000 rows per symbol/type table. Traversal
also has a cooperative 30-second budget and 64 MiB of accounted row data.
Type discovery visits at most 3.2 million provider symbols across its symbol table.
Bounds cause failure rather than silently publishing a truncated index.

The parent retains at most 16 module indexes and 128 MiB of accounted vector/
string capacity, excluding allocator overhead and temporary construction. Name
orders support binary search; address order supports nearest-preceding lookup.
Repeated address queries do not reopen a PDB or start another worker. Different
addresses for one undecorated name are ambiguous; exact linkage names can select
an overload. Unqualified lookup uses previously indexed modules, preserving the
rule that a missing bare field filter cannot download every deferred PDB.
The nearest preceding symbol does not prove that an address lies in its function.

Initialization, symbol-path changes and module refresh invalidate metadata and
failed acquisitions. Failure results are retained for that generation so scanner
hot loops do not repeatedly launch a failing parser. At most 512 successful or
failed module identities are admitted per generation. Enumeration shares a
cooperative 60-second acquisition/query budget, caps returned rows at 200,000
and accounted result data at 32 MiB, and reports unavailable modules and limits.
The CLI and MCP symbol search expose incomplete coverage. Type enumeration's
provider IDs are descriptive metadata, not the opaque IDs used for layout lookup.
Cached metadata represents the accepted disk-artifact generation, not continuous
revalidation or proof about a loaded target's bytes, object invariants or lifetime.
`.knsymidx` files and renamed frames are rejected by the publication scanner.

## Capture scheduling and latency

The capture worker preserves its bounded first/continuation queues and the
four-page kernel quantum. It now chooses between queue classes using oldest
queue wait and urgency thresholds of 250 ms for first capture and 1,000 ms for
continuations. A more overdue continuation can borrow an earlier turn. While
both queues are pending, first captures get at most eight consecutive dispatches
and continuations at most one. These are dispatch bounds; a kernel dispatch can
retain its existing four-page quantum. FIFO order within each queue remains.
The thresholds are initial scheduling policy, not measured SLOs or hard
deadlines, and should be evaluated against the intended workload.

Each continuation updates its queue-admission time while retaining the original
request time. `coverage.pipeline` carries `capture_scheduling_json`, a JSON
string with schema `kn.capture_scheduling.v1`. It reports pending counts,
capacity saturation, oldest queue wait and oldest request age separately.
Saturation refers only to the first/continuation request queues, not the writer
queue or the coverage of the whole pipeline.
Dispatched first/continuation queue waits, first-attempt age, and page-service
duration have sample counts, exact maxima and log2-bucket P50/P95/P99 upper
bounds. Service includes identity/protection checks and capture admission;
it is not just the memory-copy API duration. Failed attempts remain in the
normal service sample population. Acquisition uses `GetTickCount64` and does
not subtract unrelated event wall-clock timestamps.

Dispatches and attempts started during shutdown have separate counters and do
not enter normal latency distributions. Invalid clock order is reported instead
of underflowing an age. Immediate pages within the kernel quantum are service
attempts but are not extra queue dispatches. The worker still cannot preempt a
synchronous kernel/file call, and no real six/thirteen-control or environment
latency target has been validated by the synthetic scheduler tests.

`--self-test capture-scheduler` runs the actual capture worker against owned
user memory, including guard/no-access pages, and an explicitly absent device.
It verifies queue/service accounting, shutdown separation and preservation of
the kernel quantum without loading a driver. The core ASan harness additionally
checks percentile bounds, concurrency, fixed cohorts and sustained churn.
Shared analysis turns, image and layout scheduling are described below. Deadline
propagation through other scanners and native calls remains separate work.

## Shared analysis scheduling

At safe scanner boundaries, the analysis thread rotates through nine stages:
execution references, layout candidates, live events, TI events, I/O trace,
pipeline events, captured regions, watched references and image continuations.
The persistent cursor advances before invoking each stage, including a stage
that throws or exceeds its allowance. A boundary has a shared 250 ms cooperative
budget and dispatches each stage at most once. An allowance is at most 100 ms
and never exceeds the remaining turn budget or the stage's requested slice.
Existing smaller layout, ingestion and image budgets still apply. A later
boundary resumes the cursor; sustained reference/event pressure no longer
vetoes image continuation. Stage returns never renew successful target freshness.

Readiness snapshots use queue counts, due clocks and cheap live-binding checks.
Actual stages still qualify their sources, process instances and mapping/content
fences. Image count means resident work, including work waiting for preparation
or its own cooldown; I/O trace and watched-reference counts describe active
service opportunities. They are not a count of verified or eligible targets.
Snapshots are not atomic across queues. New work for an already visited stage
waits for another boundary. Pipeline events and captured regions have separate
turns. Ingestion pops only the next item being processed, so exhausted budgets
leave remaining items in their original queue.

Native calls, individual event handlers, module inventory, watched-reference
visits, I/O trace batches and mandatory final fences cannot be preempted by this
policy. They can overrun their allowance and the shared budget. Image setup
shares the original comparison clock and retains minimum first-page progress
even after slow preparation; otherwise consistently slow setup could prevent
all image progress. Bulk discovery scanners outside these boundaries and
explicit shutdown drains remain outside this analysis-turn budget. Discovery
has its own resumable group policy described below.

`coverage.pipeline.analysis_scheduling_json` carries private
`kn.analysis_scheduling.v1` diagnostics. It separates pending/dependency state,
first-observed continuous backlog age, dispatch/return/fault counts, budget
deferrals, actual overruns, active-stage time and service/dispatch-gap histograms.
Pending/dependency fields reflect the last scheduler readiness observation,
which can precede the active callback's queue changes.
Turn service includes the last callback even when it exhausts the stage list;
exhausted-turn counts mean the budget was reached at a later selection check.
Budget deferrals count ready unvisited stages at that check. Percentiles are
log2 bucket upper bounds. Invalid clock order halts the turn without wrapped
durations. These are runtime stage diagnostics, not a durable timing journal,
per-item acquisition times, native API latency or whole-source unobserved bounds.

### Producer progress during consumer delays

The [page backlog reader](../tools/analyze-page-backlog.py) follows two
intervals in a mixed pressure recording. Both use the collector clock.

- A [fill](#diagnostic-backlog) can be the first publication during a
  notice wait. If the waiter sees that publication on waking, the
  interval starts at the reading just before the notification call
  and ends at the wake reading under the wait mutex. Neither reading
  measures when the scheduler made the thread runnable.
- After a [removal](#from-queue-removal-to-record-entry), a subsequent
  insertion under the same lock proves that the consumer released it.
  For each positive lower bound, the interval begins with that first
  intervening insertion and ends with the consumer's first reading
  after unlocking. The witness insertion is excluded from the count
  of further progress.

#### Fill deadlines

The reader follows every observed crossing of depth 256. From a
locked entry with *p* removals, the crossing must be admission
*p* + 256 in the owned single-insertion workload. Its predecessor
depth is 255. A fill can win the first publication while a later
writer or file hint wins the predicate on return. `service` records
the actual decision to take a local turn (`fill`), use a claim
(`notice`) or leave without service (`none`). A turn can dispatch
other work.

`fill_deadline_phase` uses the steady deadline of the matched
notice wait. The worker still selects turns with its scheduler
clock. Microsecond offsets alone cannot decide eligibility.

| Phase | What the reader observed |
| --- | --- |
| `other` | No first publication for this fill. This includes a competing post, a wait for a file due time and a crossing seen outside a wait. |
| `relock_only` | The consumer first saw the post on regaining the state mutex. The wake preceded or tied the notification reading. |
| `deadline_tick` | At least one of the six readings tied the deadline. |
| `insertion`, `post`, `notify`, `wake`, `return`, `seen` | First reading strictly past the deadline, in that order. Return includes regaining the state mutex. Seen is the decision that observed the fill. |
| `before_deadline` | All six readings preceded the deadline. |

Only the last three rows of the table have an observed post at wake.
Signed offsets retain the individual timestamps relative to the deadline,
including ties. The reader never estimates a wake interval from a post
seen only during relock.

#### Producer and cycle evidence

The worker enqueues one traversal result per request. Each event
sequence identifies a FIFO position. The writer supplies all other
admissions. Count insertions strictly inside each interval and intersect
writer waits with it, clipping both ends. A page can overlap several
intervals. Overlap is already part of elapsed time.

For the [sampled mode](#cycle-samples-during-a-late-wake), retain each
adjacent successful pair wholly inside the interval. Count progress
between the **end** of the first query and the **start** of the second.
Exclude both boundaries. A failed query breaks the pair. Even equal
cycle readings with intervening insertions establish only what the
counters and queue recorded. The reader reports `no_sampler` separately
from `unmeasured`, which includes an unavailable handle or too few
successful readings.

Older inputs can support either interval independently. Fill analysis
requires locked admissions and wait handoffs. The lower bound requires
locked admissions and pop handoffs. Each arm reports the number of
eligible recordings. A zero count with no eligible recordings gives
no information about delays.

### Consumer state samples during a late wake

On current main the owned `pressure-state` workload keeps the
[cycle observer](#cycle-samples-during-a-late-wake) and adds a state
query followed by a [dispatch counter read](#context-switches-during-a-queue-wait).
The observer waits 5 ms after the last query. The interval between
samples includes query and scheduling time. The mixed run alone
carries the private `kn.consumer_states.v2` profile. The live monitor
has no such observer.

The [probe](../user/KmonOwnedThreadState.h) takes its identity from the
consumer before the observer starts. It accepts no external target.
It resolves [NtQuerySystemInformation](https://learn.microsoft.com/en-us/windows/win32/api/winternl/nf-winternl-ntquerysysteminformation)
at runtime. The Windows process information layout can change. A
system-wide snapshot exists briefly in a single 4 MiB scratch buffer.
The probe checks record extents, thread counts and the process and
thread identifiers of the selected entry. It clears the returned bytes
before finishing the query and the full buffer on a failed call or
invalid return length. It never retries with a larger buffer. It saves
only the numeric state or error and the [observation times](#time-inside-a-state-observation).
The consumer joins the observer before it can exit.

Replay checks the sequence against the cycle readings and final close.
A failed state attempt carries a null state. A missing cycle handle means
no attempts. A cycle read failure on an open handle still permits a state
query. The report groups [states](https://learn.microsoft.com/en-us/dotnet/api/system.diagnostics.threadstate)
1, 2, 3 and 5 as ready, running, standby and waiting. It preserves other
successful values, including zero. An error never counts as waiting.

A late wake covers the interval from the deadline to gate exit.
Both ends of a query must fall strictly inside it. The report lists
one-based query numbers touching or spanning a boundary separately.
For interior queries it records offsets from the deadline and compares
the entire bracket with the first notification observed at gate exit.
Ties and straddles count as overlap. Without an observed notification,
including a post seen only after reacquiring the lock, the relation is
unknown. The report keeps waits with no successful interior query in
the denominator. A sample cannot date a transition, establish how long
the thread remained ready or waiting, or identify what caused a delay.
See the [paired comparison](BENCHMARK_CORPUS.md#compare-cycle-and-state-sampling).

### Cycle samples during a late wake

In the owned `pressure-cycles` test, one observer thread queries the
mixed consumer's [cycle count](https://learn.microsoft.com/en-us/windows/win32/api/realtimeapiset/nf-realtimeapiset-querythreadcycletime).
The consumer duplicates its own thread handle with limited query access.
The observer reads through that handle, records the start and end of
each query on the collector clock, then waits 5 ms before trying again.
It keeps up to 8,192 readings. Scheduling can stretch the gaps. The
consumer stops and joins the observer before closing the handle, even
if the trial unwinds. A close error fails the fixture.

The private `kn.consumer_cycles.v1` profile covers the writer start
through the final drain. If the handle could not be obtained, the
profile records the error and no queries. A failed query retains its
error and has a null count. The [reader](../tools/analyze-analysis-load.py)
checks the order, separation and bounds of the queries, a nondecreasing
counter across successful reads and the capacity flag.

The reader measures these intervals separately.

- For each attempted wait that woke late, use the deadline through
  the wake, excluding the time spent reacquiring the state lock.
  Intersect that interval with each writer wait and keep positive
  overlaps. A request that expired before blocking has no wake sample.
- For each nonempty extra drain, use the recording time of the last
  removal. Check the smaller interval from state copy to filter
  completion separately. The [dispatch count](#dispatch-observations-around-the-last-record)
  covers a wider bracket. A switch can fall outside both intervals.

Both queries in a pair must fall strictly inside the interval.
The queries must be consecutive and successful. Endpoints tied at
microsecond precision are excluded. An increase gives a bracket
from the start of the first query to the end of the second. The
reported offsets are relative to the interval, with the writer
overlap using its own origin. `first_sample` starts at one.

| Observation | Evidence |
| --- | --- |
| `increase` | At least one qualifying pair had a higher second count. |
| `unchanged` | At least one pair qualified and all qualifying counts were equal. |
| `unmeasured` | No pair qualified. A failed read breaks the sequence. |

Equal readings cannot prove the thread was blocked. The cycle count
does not identify an exact switch time or a wait cause. Keep it in
cycles. Use the collector clock for elapsed time. The live worker
and the ordinary pressure test have no cycle observer. See the
[comparison on one build](VALIDATION.md#consumer-cycle-observations-on-2026-12-17).

### Context switches during a queue wait

In the mixed `pressure-state` fixture the [consumer](../user/KmonImageReadSelfTest.cpp)
owns one [dispatch profile](../user/KmonOwnedDispatch.h). The existing
[last-record reader](#dispatch-observations-around-the-last-record)
and the observer use the same cumulative [context switch count](https://learn.microsoft.com/en-us/windows/win32/api/winnt/ns-winnt-performance_data).
The observer attempts a [counter read](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-readthreadprofilingdata)
after each state query, including a failed query. Each reader tries
once. If another read is in progress, the caller records `ERROR_BUSY`
with a null count and proceeds immediately. The consumer joins the
observer before [disabling the profile](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-disablethreadprofiling),
including when the fixture unwinds after an error.

The private mixed recording carries `kn.consumer_dispatch.v1`. If the
profile opened, the backlog reader requires one counter attempt per
state attempt, after that query and before the 5 ms wait or close.
It checks that successful reads from the two readers do not overlap
or contradict the shared counter. Point readings at the same tick
cannot order the two readers. A profile that failed to open records
no attempts and keeps its error in `last_record_dispatch`. Older state
recordings omit the new profile.

In the coverage summary, the [backlog reader](BENCHMARK_CORPUS.md#inspect-context-switches-during-waits)
compares three kinds of intervals.

- For a fill notification the gate must have observed that post.
  The interval runs from notification to gate wake.
- For the request selected by the shutdown comparison, start at the
  first notification observed at wake, or at wait entry if there was
  none. End at wake. A post first seen during relock cannot move the
  start. An admission offset can fall before or after this interval.
- For a late consumer wait, intersect each part of the delay with
  the page writer's actual wait for space.

State samples for diagnostic budget overruns and the longest queue
lock intervals also carry pairs. The same wait can appear in multiple
groups. Keep their totals separate.
Both state and counter calls must fit strictly inside the interval.
Only consecutive successful observations form a pair. A failure or
a boundary breaks the chain. Each delta counts switches between the
two counter readings. It does not locate a switch, establish the
thread's state between samples or measure time off CPU.

### Dispatch observations around the last record

On current main, only the mixed pressure self-test asks Windows
to [profile its own consumer thread](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-enablethreadprofiling).
The test samples the cumulative [context switch count](https://learn.microsoft.com/en-us/windows/win32/api/winnt/ns-winnt-performance_data)
before and after recording each event in an extra turn. It retains
only the last pair from a nonempty call. The consumer cannot know
which removal will be last until the budget or queue check. It
samples after releasing the queue lock.

The two [counter reads](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-readthreadprofilingdata)
enclose both CPU time reads and the recording call. A switch can
occur in the measurement code itself. The difference cannot locate
a switch in any one stage or give a duration off CPU. The reader
rejects a decreasing counter, an out-of-order removal or a reading
outside its clock bounds. A failed read contributes no switch count.

An unavailable profile leaves the eligible population visible. The
test [disables profiling](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-disablethreadprofiling)
on the same thread. A close failure fails the test and triggers a
cleanup retry. The live monitor uses no profiling handle or observer.
See the [paired measurements](VALIDATION.md#dispatch-around-the-last-record-on-2026-12-17).

### Diagnostic queue depth after extra work

The analysis worker may service events once in an extra turn. The
[backlog reader](BENCHMARK_CORPUS.md#check-queue-depth-after-extra-work)
uses the number of earlier drains at idle entry to locate that call.
It compares the queued events at selection with the final readiness
sample in the same turn. A due status report does not occupy a slot.
The samples can enclose other work and new arrivals.

For a single consumer, admissions between samples equal the final
depth plus removals minus the initial depth. The depth recorded under
lock just before the last removal, less one, gives the starting
depth for counting subsequent admissions. With no removals, that
last interval is undefined. A crossing from 384 to 383 confirms
space at that instant. The queue may fill again before a waiting
writer can run.

On current main the event allowance remains at most 25 ms in this
rotation. The [50 ms experiment](VALIDATION.md#diagnostic-time-during-idle-windows-on-2026-12-17)
missed the registered limits more often. The replay tools retain
support for that experiment.

### Page writer pressure

On current main, the page writer signals the analysis worker when
it first has to wait for space in the diagnostic queue. The writer
takes a snapshot under the queue lock at or above 384 of 512 entries.
It records the start of the wait and releases the queue and timing
locks before posting the notice. It then asks the same queue to wait
for a depth below 384 or a global stop. The writer rechecks both
conditions under the queue lock before sleeping and on each wake.

Each removal from 384 to 383 updates the diagnostic cursor. For a
registered writer, the live consumer may defer the space notification
until it has removed a few more events. It keeps the timestamp of the
first pending crossing even if another producer refills the queue.
It signals on a removal leaving 256 or fewer entries, at the first
check at least 1,000 µs after that crossing, or on leaving the drain,
whichever comes first. It reads the clock after releasing the queue
lock and again at record entry and completion. Time between removal
and unlock can consume the entire allowance. The entry and completion
checks also include any intervening test probes. A single call or
time off CPU can still take longer than 1,000 µs. There is no queue
lock across recording and no additional timer.

The consumer flushes an outstanding notification before status
accounting and also on stack unwinding. Ordinary queue pops, bulk
drains and shutdown drains signal immediately. An insertion can wake
a reader on the same condition variable. A signal alone never authorizes
a writer to resume. If a producer refills the queue before the writer
regains the lock, the writer keeps waiting.
If space opened before registration, the writer records the cursor
immediately. Neither case needs a periodic timer.

In frozen pressure recordings, [compare waits through the first removal
and through resume](BENCHMARK_CORPUS.md#compare-writer-waits-by-removal-count).
The 32nd removal in that analysis is a reference point for a
[notification experiment](VALIDATION.md#writer-waits-and-removal-counts-on-2026-12-17).
The current consumer still uses depth, elapsed time and drain exit.

Stop sets the flag and takes the queue lock to wake registered writers.
This also covers partial worker startup. Stop takes precedence when
the writer sees both conditions. A stopped writer records no relief
and proceeds to the usual insertion attempt. The queue can reject it.
The worker still has one extra analysis turn per idle window.

Each removal from 384 to 383 increments the crossing counter. A new
writer notice replaces the previous pending one and carries the
counter from its own snapshot. The analysis worker releases the idle
lock before checking the diagnostic queue. It can act on the notice
only while the depth is still at least 384 and the counter is unchanged.
This prevents a later refill from reviving a wait that already ended.
The worker checks any file notices independently.

All three sources share the [same extra turn](#analysis-work-during-idle-waits).
A writer can interrupt a wait for the next image sweep, even when the
sweep falls outside this interval. Before the sweep tick the worker takes
only the writer bit. It leaves the file bits and their first notification
time intact. A stale writer check leaves the turn available. A current
check can spend the turn, so the file bits may survive until a later
interval. At or after the sweep tick the worker takes all pending bits
together. The scheduler checks image eligibility on each selection.
Stop checks, stage order and remaining budgets still apply.

A current writer notice uses `page_writer_ready` as the reason for a
turn, including when a file is also ready. The scheduler can select
another stage first or run out of time before a removal.

The idle report adds `page_pressure`. Its counts cover writer signals,
pending signals replaced by newer ones, signals taken for a check and
turns requested by a writer notice alone. A check can find stale work.
The [owned replay](COMMAND_REFERENCE.md#check-page-writer-wakeups)
matches a wait to its first crossing and to the turn that removed the
entry. The writer can resume later.

### Accounting for analysis waits

The [idle policy](#analysis-work-during-idle-waits) keeps one original
end tick for the whole interval. Before a condition wait the worker
samples the steady clock and the scheduler tick. The duration to the
next due tick or the end tick sets an absolute steady deadline at
that sample. A delay getting to the wait spends the same allowance.
The worker skips an expired request. It rechecks stop, eligibility
and the original end on every pass, including a timeout. Eligibility
and stage allowances still use scheduler ticks. The diagnostic callback
[measures its own consumption](#first-diagnostic-budget-check) on the steady clock.

The private `analysis_idle_json.blocking_waits` summary in
`coverage.pipeline` counts requests when the consumer regains the
mutex or skips an expired request. A wait still in progress has no
outcome yet. A live snapshot can therefore differ from the final one.

- `for_notice` waits for a new hint. If the next image sweep falls at
  or beyond the end tick, a waiting writer, a [queue filling to half
  capacity](#diagnostic-backlog) or stop can still wake this wait.
  `for_due` waits with file work pending. `for_end` covers the remaining
  interval after an extra turn or when extra work is disabled.
- `kn.analysis_waits.v4` counts the outcome under the state lock.
  Unless stop wins, a writer pending on return from `for_due` counts
  toward `writer_interrupts`. A writer pending on return from
  `for_notice` contributes to `notices`. A new crossing that satisfies the notice wait on its
  own contributes to `fill_wakes`. An eligible file or writer takes
  precedence when the consumer checks both predicates. Together with
  `timeouts`, `stops` and `expired_at_entry`, these counts cover every
  finished request. Stop can also occur
  outside a wait call.
- `blocked_us` measures entry to return, including mutex reacquisition.
  It omits skipped calls. `return_lag_us` measures the part beyond
  the steady deadline, with zero for early returns. For a skipped call
  the entry sample is the return. Histograms report bucket upper bounds
  and the observed maximum.

#### Time past an analysis deadline

The private `coverage.pipeline` event carries `analysis_wait_lag_json`
(`kn.analysis_wait_lag.v1`) alongside `analysis_idle_json`. Both use the
same snapshot. For each of `notice`, `due` and `end`, the collector reports
`requests`, `late_returns`, `total_lag_us` and `max_lag_us` as unsigned
decimal strings. Each request contributes
`max(0, return_us - deadline_us)` in the collector's steady clock.
A return exactly on the deadline contributes zero.

| Component | Portion strictly past the deadline |
| --- | --- |
| `skipped_lag_us` | Entry was already at or beyond the deadline. The request returned without blocking. |
| `no_post_lag_us` | Through the wake reading when the predicate saw no post, including stop-only waits. |
| `before_notify_lag_us` | Up to the first notification seen by the predicate at wake. |
| `after_notify_lag_us` | From that notification to the wake reading. A notification before the deadline starts contributing at the deadline. |
| `relock_lag_us` | From the later of wake and deadline through return with the state lock held. |

The five components sum to the total. A post first observed after the
state lock is reacquired cannot split the earlier wait. The collector
uses existing clock readings and keeps fixed-size counters. It never
needs scheduler sampling to compute them.

[Pressure replay](BENCHMARK_CORPUS.md#match-late-analysis-waits-to-writer-delays) also measures
the intersection with each actual writer wait. A skipped request has no
such interval. Several pages can spend time queued behind one wait,
so summing page residence would count the same delay repeatedly.
A state query inside an intersection describes one observation. The
elapsed interval alone cannot identify what ran or why the lock became
available when it did.

#### Queue depth during a late wake

The private page backlog reader follows each attempted wait whose gate
opened strictly after its deadline. It records the window and request
numbers, the preceding regular turn and three queue depths in
`late_wake_queues`. A skipped request or a delay confined to reacquiring
the state lock contributes no row.

The consumer cannot remove an event between entry and wake. For a stop-only
wait after an extra turn, replay includes that turn’s removals. It counts
admissions strictly before each boundary for the minimum depth and includes
those on the boundary for the maximum. The last known queue depth bounds
the result from below. The next removal’s pre-pop depth bounds it from
above. A tie at the deadline or wake can leave the order of admission and
the clock reading unresolved.

Replay splits the wait at the deadline, the admission that reaches 384 and
the first notification the gate actually observed. Offsets use the deadline
as zero. A queue already at 384 on entry can stay above the threshold
without a new crossing. The threshold describes queue occupancy. The
writer’s actual wait has its own start and end.

Each phase retains writer overlaps and, when sampled, the state queries
wholly inside it. A query that touches a cut remains a boundary query.
Only consecutive successful state and counter observations in the same
phase can produce a switch delta. Missing clock profiles yield no queue
measurement. Missing state profiles leave the depths intact. Each arm
reconciles time past the deadline and writer overlap with the
[wait accounting](#time-past-an-analysis-deadline) above, excluding
skipped requests and time spent reacquiring the lock.

#### Notice publication and return

The single consumer registers eligible sources under the state lock
before it releases that lock. A writer can interrupt either a notice
or a due wait. A file can interrupt only a notice wait with a sweep
due inside the window. A [new fill](#diagnostic-backlog) must match
the registered removal count. No publisher can extend the deadline.

The first eligible publisher holds the state lock and takes the wait
lock to store the source and notify the consumer. This preserves a
post even if it precedes entry into the condition variable. Later
publishers update the pending work under the state lock. They leave
the first publication intact. The consumer releases the wait lock
before reacquiring the state lock. It then checks all current sources,
including posts that arrived during that transition. A writer may
therefore win after the condition wait timed out. The original
one-turn limit, claim check and file eligibility time still apply.

In the [owned mixed trial](COMMAND_REFERENCE.md#inspect-analysis-waits),
`kn.wait_handoff.v1` records the publication under the state lock,
the sample immediately before notification under the wait lock,
the return from the predicate wait under that lock and the return
to the state lock. These are steady clock readings. They include
scheduling delays and cannot establish the instant the thread became
runnable or the duration of lock contention. The first post can
differ from the predicate that wins at return. See the [paired results](VALIDATION.md#notice-publication-and-return-on-2026-12-17).

#### Stop-only waits

After an extra turn or a failed ordinary boundary, only stop can
interrupt the remaining wait. File and writer hints stay pending.
Stop and session reset take the state lock followed by the wait lock
to write the stop flag. Either lock protects a read. A stop between
locks survives the transition. A stop after timeout prevents another
offer even when the completed end request counts as a timeout.

For each attempted `for_end` request, `end_wait_us` covers entry
through return under the wait lock. `end_relock_us` covers releasing
that lock and regaining the shared state lock. Both can include time
when the worker was off CPU. The second interval alone cannot prove
mutex contention. The two durations sum to that request's `blocked_us`.
Only the [owned recordings](COMMAND_REFERENCE.md#inspect-analysis-waits)
expose individual endpoints. Live summaries retain separate histograms.
An expired request contributes to neither histogram.

Only the [owned load test](COMMAND_REFERENCE.md#inspect-analysis-waits)
records each decision and return. It reserves 32 entries per interval
and fails on overflow. No live trace allocation or callback occurs
under the mutex. The replay checks each deadline in its own clock,
the order of checks and turns, and the final histograms. Publication
precedes the notification under the file lock. A completed transfer
whose publication strictly follows the last possible claim proves a
pending bit at the next wait. Overlapping observations leave room for
either order.

### Requesting file content during a diagnostic drain

A recorded image comparison can encounter a pending metadata ticket.
When the path, image base, process identity and known session fields
match, the analysis worker remembers the ticket number. Metadata-only
lookups and comparisons without a recording route do not set this
request. Rediscovering the image cannot duplicate the ticket.

A diagnostic drain already consumes completed metadata before removing
events. When it applies a successful result for the requested ticket
and current work episode, the same analysis worker may submit the
file content request there. The following conditions apply.

- The sweep is due, the content retry delay has elapsed and no content
  request belongs to that image.
- The content pool is open and has no queued, running or ready entry.
  A busy pool keeps its ordinary admission order. The analysis worker
  is the sole producer and the queue still checks admission under lock.
- The routine recording lane has space and the diagnostic callback
  has time left at the check. Checking capacity does not reserve space.
  Submission itself can overrun the remaining time.
- Shutdown and final drains cannot initiate this work. Replacing an
  image or stopping the monitor clears the pending request.

The drain neither consumes the file lease nor advances the image turn.
The next comparison still checks the file, ticket, episode and target.
It can also request content through the ordinary path after a deferral.
The [existing content pool](#asynchronous-image-reference-content-preparation)
retains its limits, expiry and cancellation semantics. A ready lease
can exclude file writers earlier, until the comparison or cleanup.

The private `coverage.pipeline` field `image_content_handoff_json`
counts successful, requested metadata completions applied in normal
diagnostic drains. Each `candidates` entry has one outcome.

| Counter | Meaning |
| --- | --- |
| `queued` | Content request admitted, with no target read implied |
| `busy` | Existing ticket, occupied pool or closing pool |
| `no_slot` | Routine recording lane full at the check |
| `not_due` | Sweep or retry time has yet to arrive |
| `no_budget` | No diagnostic time left before submission |
| `refused`, `faults` | No ticket returned, or an exception in the optional step |

The [controlled comparison](COMMAND_REFERENCE.md#compare-content-submission-times)
checks each request against the poll and diagnostic preparation
timestamps. Older timer and signal recordings do not carry these counters.

### File notifications under mixed load

The [idle-load self-test](COMMAND_REFERENCE.md#compare-notifications-under-load)
uses the production wait and analysis rotation with two file queues,
two ingestion queues, diagnostic events and a concurrent writer.
Each ordinary turn polls for a new batch and may admit one. Even an
empty turn then enters a 200 ms window by default. The
[shorter window trial](#idle-window-length-during-writing) uses
100 ms for its candidate. The fixture sets the image
sweep tick to 50 ms after the start of that window. In the pressure
condition the worker can wake earlier for a waiting writer. It can
observe file readiness during the extra poll. Image selection still
requires both a ready batch and a sweep tick already reached. No
extra poll can admit a new batch.
Only the next ordinary poll can observe overall completion.

Both conditions submit metadata at admission, queue content after
taking the metadata and check recording capacity when content is
ready. The timer condition disconnects the notices. The signal
condition includes both queues, including notifications left over
from the bootstrap image. Rechecking these can yield stale claims.

The private `idle_windows` array gives the number of turns before
each wait. A non-null `deadline_ms` assigns the immediately following
turn to that wait. A claim can leave no time for a callback. The
[reader](../tools/analyze-analysis-load.py) reconstructs the stage
order, remaining allowance, checks against the queue deliveries and
final counts. The scheduler clock sets the turn and stage allowances.
The publication clock measures polling, file transfer, first reads,
queue removals and the time spent inside each diagnostic drain.

`end_to_ordinary_poll_us` includes the wait and any extra work through
the next ordinary poll. `ordinary_poll_gap_us` also includes the
preceding ordinary turn. `read_to_ordinary_poll_us` starts at the first
read of the scheduled image. `shutdown_pops` counts events taken by the
final drain. Empty polls and deferred reads remain in the recording.

### Deferred file requests

A diagnostic callback can take the metadata and run out of time before
requesting the file. The result has left the queue, so checking the
queue alone loses that opportunity. When this happens the analysis
worker remembers the image key, ticket and work episode for the
**existing, unclaimed metadata notification**. It keeps at most the
last such request. Other images retain their usual scheduling order.

Checking a writer notice before the image sweep is due leaves this
request alone. The next claim that includes metadata consumes the
saved opportunity, even if the checks fail. The worker looks up the
key again. The ticket must still identify the last successful preparation
of the same episode. The image must be loaded and due, the retry delay
must have elapsed, and there must be no replacement work or existing
content request. The content pool must be idle and the routine lane
must have space. Normal submission retires the matching ticket. Stop
clears it after joining the worker. Session reset starts empty.

A match can make the current check eligible for the one extra turn.
The claim itself cannot issue a file request, reserve capacity, choose
an image or authorize a read. The real scheduler still checks its
deadline, binding and stage rotation. The [pressure fixture](COMMAND_REFERENCE.md#inspect-analysis-waits)
uses a separate poll for its one outstanding image. It can request
content on that poll even if another stage then spends the allowance.
A late check leaves work for an ordinary turn.

### Registered pressure runs

The [pressure series](BENCHMARK_CORPUS.md#register-mixed-load-limits)
binds the executable, acquisition tools, number of attempts, workload,
timeout and four limits to one plan. The controller claims the series
once. It compares the executable hash before and after each successful
launch, saves stdout separately and publishes a per-slot outcome.
A snapshot holds one entry per planned slot. A missing outcome stays
missing, even if a raw file exists. A malformed plan, ledger or snapshot
stops the corresponding command.

The evaluator checks both supplied hashes and replays each recorded
slot against its raw digest and the [reader](../tools/analyze-analysis-load.py)
for the registered version. Plans v1 through v8 expect recordings
v4 through v11 respectively. A version mismatch leaves that slot unobserved.
A failed process, missing file, invalid replay or repeated observation
leaves that slot unobserved. Only the first valid copy of identical JSON
counts, irrespective of object order, spacing or a UTF-8 byte order mark.
Counts always retain the planned denominator.

- Poll gaps run from one ordinary poll start to the next, including
  the final poll. An intervening extra poll never splits a gap.
- Each of three scheduled images starts its interval at the return of
  page 128, 256 or 384 and ends at its first read. The initial image
  has no such page and stays outside this count.
- Writer waits start at the first wait and end when the writer resumes.
  A run without a wait contributes no duration. Its slot appears in
  `empty_slots` for this measure.
- Each run contributes one shutdown count, including a measured zero.

A sample above its limit marks the whole slot in `exceeded_slots`.
The verdict remains `exceeded` if another slot is missing. With no
excess the result is `inconclusive` until every slot is observed and
every measure has at least one sample across the series. Percentiles
use nearest ranks over individual samples.

The content groups use the publication time of the file result. The
extra turn starts at the extra poll and ends at the last turn check.
Condition intervals start at wait entry and exclude expired requests.
A [stop-only wait](#stop-only-waits) ends at wake, before the return
to shared state. For comparability with older receipts, the notice and
due groups still extend through state lock reacquisition even when
[separate readings](#notice-publication-and-return) are available.
Equal boundary timestamps stay separate. All other
times fall in `other`. These intervals locate publication relative to
consumer activity. They cannot tell how long either thread had the CPU.

### Paired pressure accounting

The [paired series](BENCHMARK_CORPUS.md#compare-two-idle-load-builds)
uses the four [single-build measures](#registered-pressure-runs) and
adds the sum of all writer waits in each run and the time from each
page's read start to successful file close. The latter includes time
in the page queue. It ends before the writer's diagnostic report for
that page. A successful close alone cannot establish crash durability.

Within a mixed trial, the writer snapshots the removal count under
the diagnostic queue lock. The next removal in the ledger is the
first one after the snapshot. Depth can still be at least 384 at that
point. Split the interval to that first removal at the consumer's
condition entries, deadlines and returns. Count time outside these
calls separately. A return after the deadline describes overlap only.
It cannot identify a wake source or CPU scheduling delay.

Measure three more intervals from the first removal to the first
crossing, between the first and last crossings, and from the last
crossing to resumption. All parts must add up to each run's total
waiting time. If two consecutive pages waited, the second counts
toward `adjacent_waits`. Its duration is already in the total. Only
intact pairs contribute signed differences. Exceedances still count
for individually observed slots.

#### Ordinary poll gaps and wake times

The [backlog reader](BENCHMARK_CORPUS.md#compare-queue-depths-with-state-samples)
measures one gap from each ordinary poll start to the next. It
includes the final poll that discovers completion. An extra poll
belongs to its current window and never starts a new gap. Bootstrap
polls before writer startup are outside this population.

`poll_phases_us` divides the interval into the ordinary poll and
turn, time to enter the idle window, idle control, waits, any extra
poll and turn, and time from window return to the next poll. A wait
ends at the recorded return with the state lock held. The gate
reading separates time in the predicate wait from time reacquiring
the state lock. It records when the consumer observed the predicate
result under the wait lock. It cannot establish the instant the
scheduler made that thread runnable.

Time before the wait deadline is split at the gate reading if it
came early. After the deadline the reader uses the same
lag accounting as for a writer wait. A post seen only
during relock cannot explain the earlier gate result. A request that
expired at entry adds no blocking time. Its surrounding work remains
in idle control. If an older recording lacks the gate clock, its
attempt stays in `unmeasured_wait`.

The poll gap limit and each request deadline are independent.
`past_poll_limit` starts at the registered poll limit and ends at the
next ordinary poll. A gap exactly at the limit has no excess. Each
piece reports its phase and offset in the gap. Where admission clocks
are available, `poll_progress` uses that piece alone for producer
insertions, writer overlap and any [consumer samples](#context-switches-during-a-queue-wait).
A failed or missing sample cannot establish that the thread stayed
in one state. The sum of all pieces is the gap's excess. The arm
summary reconciles gap counts, ranks, total, maximum and exceeded
slots with the paired report.

Where state queries were recorded, `observer_phases_us` accounts
for time inside the cycle, state and any dispatch queries, the gaps
between those calls, the time between attempts and time before
the first or after the last attempt. No attempts means the entire
interval is unobserved. An older or disabled dispatch profile adds
no dispatch fields. Each bracket is clipped to the measured piece,
including failed queries. A straddling query can account for time
without supplying an interior state or a counter delta.

#### Time inside a state observation

The mixed `pressure-state`, `pressure-early-state` and `pressure-held-state` trials write
`kn.consumer_states.v2`. The [sampled comparison with timing](BENCHMARK_CORPUS.md#measure-state-queries-and-sampling-waits)
requires this profile in both arms. Every state observation still
uses the original outer brackets for inclusion in an interval.

- Within those brackets, `state_call` records four times. The first
  two surround the system query. The next two surround clearing
  the temporary buffer. Response handling between the query and
  clearing includes validation and any decoding. Time before the
  call and after clearing is separate. A missing provider or buffer
  gives a null call. A failed system query still has four clocks.
- After any dispatch counter read, `sampler_wait` records entry and
  return with the observer mutex held, plus the stop predicate.
  A timeout precedes the next attempt. Split it at 5 ms from entry.
  Keep time from return to the next cycle read separate. The final
  predicate wake follows the final drain and can be shorter than
  5 ms. Only attempt 8,192 skips the wait. Record time through
  observer close separately in both cases.

`observer_timing_us` reports the distributions for one run. For
an interval with state observations, `observer_detail_us` subdivides
`state_query`, `between_attempts` and `after_last` from
`observer_phases_us`. These durations count towards the same total.
A query overlapping a boundary contributes its intersection even
when it cannot supply a state. All brackets include scheduling time.
The v1 profile supplies only the outer brackets. Readers omit the
detail and timing distributions on those recordings.

The backlog reader also checks state and switch observations in
`post_unlock_progress`. A new insertion under the same mutex proves
the earlier removal has released it. Start at the first such
insertion before the consumer's unlock reading and stop at that
reading. This measures a lower bound on the time after release.
The original removal time is too early to make that guarantee.

#### Registering a pressure comparison

The [repeat reader](BENCHMARK_CORPUS.md#register-a-pressure-comparison)
can bind the development and evaluation populations before acquisition.
Each evaluation plan already fixes its executable roles, commands,
six limits, slot count and ABBA order. The reader checks that the
plans agree apart from campaign IDs. All IDs must be distinct,
including those in development.

Registration checks for start markers, slot files and snapshots
before and after [development replay](#checking-for-reused-pressure-recordings).
The roster records both reader digests, the sorted evaluation plan
digests, the sorted pairs of development plan and snapshot digests
and the planned evaluation run count. The digest covers the encoded
roster object, including the trailing newline. No local path enters it.

At replay the reader reconstructs that roster from the supplied
groups. A different role, an omitted group or a changed development
snapshot invalidates the check. Evaluation snapshots are produced
after registration and each needs its own trusted digest. Missing
slots in a submitted snapshot remain in the planned population.

The checks do not lock the directories or attest to wall time.
Keep acquisition separate from registration and retain the digest
independently. The reader cannot detect series omitted before
registration or replacement of the trusted digest itself.

### Which events outlast a writer wait

The [shutdown reader](BENCHMARK_CORPUS.md#compare-writer-waits-and-shutdown-work)
runs the registered repeat checks first. It reopens the pinned snapshots
and verifies each observed receipt against its digest before examining
the mixed run. Its own digest travels in the report alongside the two
existing reader digests. The original roster covers the repeat and
backlog readers. Keep the shutdown reader digest separately if the
diagnostic procedure itself must be reproducible.

The reader compares two strict limits per run. A missing or rejected
slot keeps its original outcome outside all four groups. A run below
both limits can still exceed any of the other four. For a writer wait,
the [timeline](#when-a-writer-wait-exceeds-its-limit) divides the
interval up to the first pop by consumer step and the remainder by
relief and resume checkpoints. Summing only the part of each interval
past the cumulative limit counts each excess microsecond once, even
when later waits span more pages.

To locate the last active queue sample, take the later of the locked
reading before idle and the reading at the last event callback return.
An extra turn can move the latter past idle entry. The completion poll
and the two joins supply the remaining [queue observations](#which-events-remain-at-shutdown).
If a reading records `p` pops and depth `d`, the first `p + d`
admissions have occurred. With `N` normal pops by the writer join,
`max(0, p + d - N)` of those admissions remain in the shutdown drain.
Apply the same calculation at the last writer resume, which can occur
on either side of the active sample. A missing wait has no resume.

When admission timing is available, match the remaining FIFO entries
to producer order. Include traversal results, artifacts and manifests.
A page receipt can remain after its result was consumed. Compare the
close time of each represented page with the sample, keeping ties
separate. For a limit of `L`, locate entry `L + 1` in that final suffix.
Its offsets from the sample, deadline and wake describe recorded clock
order. An offset of zero cannot resolve order on that tick. Missing
admission timing leaves sources and offsets unknown. The completion
poll bounds the observation here. It supplies no exact stop time.

#### Observing the notification and wait lock

The [owned wake fixture](BENCHMARK_CORPUS.md#locate-a-delay-after-notification)
uses the same 200 ms window, one possible extra turn and preparation
delivery readings as `pressure-short-writing-notify`. Only the mixed
trial enables the additional clocks. The command has its own
receipt schema. The reader checks the mode and the placement of
the added fields, then replays the shared data through the v11
analysis checks. It validates the new readings against that trace.

The consumer arms the observation under the state lock. It releases
that lock before requesting the wait lock, reads the post predicate
on acquisition, and records the wake before releasing the wait lock.
The publisher records the first matching post and brackets
`notify_one` while holding the wait lock. No additional thread,
condition or wake is introduced. No probe clock is read in the live
path. A request already expired at entry has no gate reading.

| First post under the wait lock | Interpretation |
| --- | --- |
| Present when the consumer acquired it | The notification returned before acquisition. Separate the interval from notification return to acquisition. |
| Absent at acquisition and present at wake | The call to notify fits between acquisition and wake. The remaining interval includes releasing the lock and the consumer regaining it. |
| First seen on state relock | The notification followed the wake. The final predicate can still see the post. |

These orderings hold even when ticks tie. `notify_call` measures
the bracket around the call. `before_gate_acquired` appears only
for an already posted predicate. `after_notify_return` starts at
the later of notification return and consumer acquisition. These
durations measure elapsed time. They cannot establish time asleep,
ready to run or executing. The reader checks both writer overlap
sums against the [writer timeline](#when-a-writer-wait-exceeds-its-limit).

After the last turn, no further normal pops occur in this fixture.
Locate entries 128 and 257 in the [final FIFO suffix](#which-events-outlast-a-writer-wait).
An entry strictly after that turn marks when the queue reached the
corresponding depth. Earlier entries can predate other removals.
Signed offsets keep deadline and wake separate. A positive
`before_deadline_us` means the entry preceded the deadline.
An `end` request already spent the extra turn. A positive interval
does not establish that the consumer could have drained the queue.

The capture and writer stop flags each have their own pair of
clock readings before the corresponding join. Each bracket bounds
how many final entries had arrived by that store. Count insertions
strictly before the first reading for the lower bound and through
the second reading for the upper bound. Tighten both with the
neighboring locked queue samples. A tied timestamp alone cannot
determine which operation occurred first.

#### Consumer observations after the wait lock is released

Two [development modes](BENCHMARK_CORPUS.md#compare-wakeups-with-consumer-samples)
extend the owned wake fixture. Both keep the same workload and
record the first publisher's clock immediately after it releases
the wait lock. The publisher still holds the state lock. A consumer
holding only the wait lock reads the predicate. It copies the full
post after reacquiring the state lock. Each active request has a
`gate_released_us` field. It is null exactly when there is no post.

The actual unlock lies between notification return and the new
reading. The consumer can acquire the lock or wake **before** that
reading. Keep the signed difference `wake_minus_release_us` and
the full bracket `notify_unlock_us`. For a post observed at wake,
clip `unlock_bracket` at the earlier of the new reading and the
consumer's first evidence of release. This evidence is acquisition
for a post already present at entry and wake otherwise.
`before_gate_acquired` covers any remainder up to acquisition
in the first case. `released_to_wake` covers the rest of the
interval through wake. A post seen only on relock contributes
nothing to these sums.

The reader selects two kinds of `resume_window` for comparison.

| Basis | Start, capped at the wake clock | End |
| --- | --- | --- |
| `post_release` | Post-unlock reading for a predicate absent on entry and present at wake | Wake under the wait lock |
| `end_deadline` | Later of deadline and lock acquisition for a stop-only wait | Wake under the wait lock |

Each window retains its duration and both writer overlaps. The
offsets of `writer_excess_intervals` start at the window's left
edge. Only positive intersections with the portion past the
cumulative writer limit appear. In the sampled mode the reader
also computes `consumer_progress` independently inside each
intersection. Sample numbers are one-based within the recording.
Offsets on readings start at the left edge of the interval being
examined. The narrower observations are a subset of the full
window and must not be added to it.

The sampled mode reuses the mixed trial's owned consumer observer.
It attempts a cycle reading, a state query and, when enabled, a
context switch reading before waiting 5 ms. It stops after the
final drain or at 8,192 attempts. A state snapshot counts only
when the whole query lies strictly inside the selected interval.
Boundary queries remain separate. Counter changes need consecutive
successful readings wholly inside that same interval. Neither a
missing pair nor an unchanged pair establishes the first dispatch
time. A ready snapshot cannot establish continuous readiness.

#### Pacing reads after a diagnostic drain

The [owned comparison](BENCHMARK_CORPUS.md#compare-page-pacing)
keeps a 192-page queue in both mixed runs. It varies whether the
reader can start another page before the consumer has processed
enough events. The production capture loop passes no pacing object.
Both comparison modes keep normal thread priority, a 200 ms idle
window, one possible extra turn, the 128-event fill trigger and
the existing 384-event writer threshold.

For the 1,024 successful page reads in this fixture, each page
produces two diagnostic events. Two request results, four image
jobs, four bundles and four manifests add another 22. The consumer
publishes its cumulative removal count after each nonempty event
stage returns, excluding the final drain. All removals count,
including those for other jobs.

| Before reading page N, numbered from one | Paced reader |
| --- | --- |
| 1 through 192 | Fill the queue under the usual space check |
| 193 | Require at least 194 removals |
| 194 through 1,024 | Require at least `2 × (N − 96)` removals |

In particular the last read requires 1,856 removals. At most
`2,070 − 1,856 = 214` events can remain for shutdown, including
events still to arrive. This bound depends on the fixed population.
It does not bound peak depth during initial fill, guarantee a
deadline or apply to an arbitrary collection.

Both arms record the two removal counts and clock readings around
each permit after the initial fill. Only the paced arm waits.
The capture thread holds no queue or capture lock during this
check. A condition variable releases the pacing mutex during
the wait and rechecks the required count or closure on wake.
The fixture closes the gate before joining the worker on both
normal and exceptional paths. Shutdown cannot grant a missing
permit. Existing queue space checks and writer notices stay active.

The [reader](../tools/analyze-page-pacing.py) verifies the private
recording against the existing mixed 192-page workload. It
reconstructs every release from a completed nonempty batch,
checks the release time against its stage and containing turn,
and bounds each permit between the previous enqueue and next read.
Counts must correspond to published releases. Tied clock readings
admit either order, subject to monotonic counts and the shared
mutex. A permit that never waited must show the same count at
both readings.

#### Using recent flush times to limit reads

The [flush comparison](BENCHMARK_CORPUS.md#compare-flush-feedback)
keeps the drain requirement in both modes. Only the mixed workload's
writer publishes feedback. It does so after closing each page file
and releasing the capture lock, before hashing the page. A thread-local
pointer associates the writer with this run. The wrapper restores the
previous pointer on return or exception. The owner joins both threads
before reading the final counts.

Under the permit mutex, the writer publishes one close count and a
new limit. Let S be the sum of elapsed flush times in microseconds
for the last 32 pages. The limit is 112 pages before the first full
window or if S is zero. Otherwise it is `floor(32,000,000 / S)`,
clamped to 16 through 112. The estimate gives flushes one second
of the two-second page budget at the recent mean rate. It cannot
predict a stall or bound the time spent on other work.

For page N after the first 192 pages, the fixed reader checks only
the drain count. The adaptive reader also requires N to be at most
the published close count plus the latest limit. A waiting reader
checks both conditions again on wake. A tighter limit delays new
reads and leaves outstanding pages intact. A failed store, reversed
or overlapping interval, or excess update invalidates the run and
wakes the reader. The ordinary collector never attaches a writer
to this gate.

Both modes record every update and the close counts at entry and
grant. Replay recomputes each limit, brackets the update between
file close and hash start and checks both counts against published
updates. A check that succeeds immediately cannot change either
count under the mutex. The [development results](VALIDATION.md#flush-feedback-on-2026-12-20)
separate late pages in the initial fill from those subject to permits.

#### Starting the writer with fewer pages

The [initial fill comparison](BENCHMARK_CORPUS.md#compare-initial-fills)
starts the writer after the reader has filled the mixed page queue
and reported a wait for space. One mode uses 192 slots, the other
128. This changes the physical threshold and the first page that
requires permission. Both readers apply the same drain and flush
conditions thereafter. The separate pages-only control keeps 384 slots.

| Mixed queue | First page needing permission | Required removals | Minimum published closes at the 112-page limit | Permit records |
| ---: | ---: | ---: | ---: | ---: |
| 192 | 193 | 194 | 81 | 832 |
| 128 | 129 | 66 | 17 | 896 |

The smaller batch can complete the full first wave of 128 writes.
The first ordinary poll observing at least that many completions
admits the short request while the long request still has unread
pages. Both runs retain the same 200 ms window, 128-event fill
trigger and last-read requirement of 1,856 removals.

After the first permit, the most recently granted page can be at
most 112 pages ahead of the published close count at grant time.
That leaves space under either physical threshold. This argument
uses one producer, successful sequential writes and the owned
fixture's fixed event population. It does not justify a queue size
for production.

Replay checks the observed peak, progress on both sides of the
short submission, the writer start between the last initial enqueue
and the next read, and one permit per remaining page. The workload
reader accepts the new depths for this comparison only through an
explicit argument from the pacing reader. Ordinary campaign modes
retain their original limits.

#### Page and wait peaks in pipeline status

On current main the private `coverage.pipeline` event retains the
timestamps for each maximum. Both reports use `collector_steady_us`.
The writer and analysis snapshots are taken separately. The two
maxima may refer to different parts of a collection.

- `page_delay_peak_json` (`kn.page_delay_peak.v1`) shares a snapshot
  and collection ID with `page_publication_json`. In each of
  `normal` and `shutdown`, `page_attempts` counts writer calls and
  `eligible_reads` counts the read-start-to-close samples. Either
  capture or writer shutdown puts the attempt in the latter group.
  `slowest_read` selects the first largest duration, including zero,
  among complete, published pages with an ordered live read. It is
  null for an empty sample set. `page_attempt` is one-based across
  both groups and includes failed and retained pages.
- `analysis_wait_peak_json` (`kn.analysis_wait_peak.v1`) uses the
  same analysis state as `analysis_idle_json` and
  `analysis_wait_lag_json`. `worst_late_return` selects the first
  largest positive return lag or null if none. `wait_ordinal` counts
  all requests from one. Expiration at entry assigns the entire
  lag to the skipped wait. Otherwise the wake sample follows the
  predicate wait under its lock. Return follows reacquisition of
  the analysis state lock. A matching post seen only during relock
  can affect `wake` but leaves `post_at_wake` and `notify_us` null.
  Only the portions after the deadline count toward the lag.

For the selected page, `queue_wait_us` runs from the queue timestamp
through dispatch. The timestamp precedes insertion. `own_flush_us`
belongs to that page. The writer retains the last 512 nonempty
flush intervals from earlier attempts across both groups, including
failed publications and pages with no live read. It sums only
positive intersections with the selected queue interval. If the
last discarded interval ended after the queue timestamp, the
history is `evicted`. Invalid timing or overlapping writer calls
mark coverage `invalid` for subsequent selections until reset.
Both cases leave `earlier_flushes` and `earlier_flush_us` null.
Otherwise history is `complete`, including a measured zero.

The writer updates these fields with the existing counters under
one lock. The status copy omits the interval history. Both peaks
reset with their respective counters and use existing timestamps.
[Replay](BENCHMARK_CORPUS.md#check-pipeline-delays) compares each
final status with the owned recording. Overlap measures wall time
and cannot identify disk service time or CPU scheduling.

#### Checking a shorter flush window before reading

In the [owned comparison](BENCHMARK_CORPUS.md#compare-flush-windows)
on current main, both readers fill 128 slots before the writer
starts. For read number `n` from 129 through 1,024 the reader
needs at least `2 × (n − 96)` diagnostic removals and enough
completed page closes to keep its lead within the current limit.

Both writers maintain two sums over the same ring of completed
flush durations. After a successful close, the writer subtracts
the outgoing eight-sample duration before overwriting the
32-sample slot. For each width `w`, the limit is 112 until the
window is full or when its sum is zero. Otherwise it is
`floor(1,000,000 × w / sum_us)`, clamped to 16–112 pages.

- `mean32` uses the 32-sample limit and records the eight-sample
  limit for comparison.
- `dual` takes the smaller of the two limits. A burst can reduce
  the lead after eight closes. A few fast flushes cannot cancel
  a lower limit from the longer window.

The reader checks both the removals and the latest published
limit under the same lock on every wake. If either is insufficient,
it waits. A failed publication or cancellation ends the wait
without granting another read. A change after a grant applies to
future reads. The writer never withdraws a page already admitted.
Both modes retain the [page and wait peaks](#page-and-wait-peaks-in-pipeline-status).
The rules depend on the fixed event stream in this workload.
The collector's operating policy is unchanged.

#### From a wait return to the next analysis poll

On current main, `analysis_resume_json` (`kn.analysis_resume.v1`)
joins the private `coverage.pipeline` snapshot with the existing
idle, wait-lag and peak reports. The sole consumer retains one
pending return. It accounts for it once, at the first of three
boundaries under the idle state lock.

- A poll starts when the worker reaches its next ordinary analysis
  call or invokes the extra analysis call in an idle window. The
  timestamp precedes acquisition of the state lock. The first call
  to record the poll wins unless another boundary has already
  resolved the return. This records entry, even if no stage runs.
- Committing to another wait increments `wait_again`. Several waits
  before one poll cannot all claim the same poll.
- Stop closes an outstanding return without a poll. A wait that
  returns after stop also counts in `stopped_before_poll`.

`posted_at_wake` requires a first post visible under the predicate
lock at wake. A post observed only during relock stays in
`no_post_at_wake`, along with waits for the end of the window.
A skipped wait belongs to `expired_at_entry`. A poll time before
the return increments `poll_timing_errors` and supplies no duration.
Across the three groups these outcomes plus any pending return
account for all requests. Stop and repeated observations cannot
consume a return twice. Session reset clears the counters and pending
state after the threads join.

The maximum return-to-poll time is null without a timed poll.
`worst_late_poll` keeps the first largest positive difference
between poll entry and the **wait deadline** in each group. The
stored times use `collector_steady_us`. The return-to-poll interval
can include readiness checks. It is distinct from time past the
deadline and from time spent dispatching work. The [replay](BENCHMARK_CORPUS.md#check-analysis-progress-after-waits)
uses poll order to resolve equal clock readings.

#### Limiting the page queue before the first permit

The [queue depth comparison](BENCHMARK_CORPUS.md#compare-page-queue-depths)
uses the [dual flush rule](#checking-a-shorter-flush-window-before-reading)
at both depths. The mixed workload keeps the same physical queue
limit throughout each run. The writer starts after the producer
fills 128 or 16 slots and reports an actual wait for space.
Sixteen is the lower bound on the lead computed from flush times.

For every read after the initial fill, the producer checks physical
space before requesting a permit. Read number `n` requires at least
`2 × max(0, n − 96)` diagnostic removals and enough published closes
to satisfy the current flush limit. Up to page 96 the event rule
requires no removals. Page 97 requires two. This allows the writer
and producer to advance to 128 completed pages even when the initial
fill is much smaller. The ordinary poll still requires at least 128
completed pages and an unfinished long request for short submission.

The reader verifies the first permit against writer launch. At
permit index `i` starting from zero, at least `i` closes must already
have been published. The producer has queued the initial fill plus
`i` pages and observed at least one free slot. The single writer
can hold one removed page that it has yet to close. All other
removed pages must have closed. Equal timestamps do not waive
this count.

The [results](VALIDATION.md#page-queue-depths-on-2026-12-20)
cover both startup and later reads. Only this driver-free fixture
uses these depths. The production capture loop retains its existing
queue policy.


#### Verifying diagnostic queue depth and writer waits

The [queue reader](BENCHMARK_CORPUS.md#replay-queue-depth-and-writer-waits)
reconstructs each mixed run from the admission and removal records.
If `i` events have entered and `j` have left, depth is `i - j` and
the next operation has zero-based position `i + j`. For an insertion
at depth `d`, that position is `2i - d`. For a removal it is `2j + d`.
A locked observation after `j` removals belongs at position
`2j + d` between those operations. The reader checks both neighboring
times, the consumer lock acquisition where recorded, and the number
of crossings. A shared microsecond reading cannot break ties.

The owned fixture contributes two events per page and 22 others.
By admission `k`, at least `max(0, ceil((k - 22) / 2))` pages
must have started. The reader checks that page's start, the permit
where required and the completed removal count. With an initial
fill of `f` pages, startup depth is at most `2f + 22`. Later paced
reads require two removals per page beyond the 96-page lead.
Depth is then at most 214, even for fills below the lead. For
unpaced reads the later bound is the physical capacity of 512.

The writer checks for pressure at depth 384. A bound below 384
excludes a wait. A higher bound leaves the outcome open. Even
an observed crossing cannot establish that the writer waited.
The reader counts actual writer observations and checks the
two locked cursors against the queue. It records the first
removal, first drop below 384, last such drop before resumption,
and the writer's return to the queue. A refill can separate the
two crossings. Time spent inside the wait call can be shorter
than the interval between the writer's two observations.

The [fixed and balanced plans](#balancing-both-ceilings-across-block-positions)
retain their original evaluator, series, failed attempts, request
coverage and verdict. A development replay checks one complete
exclusion index and its original inputs separately. Neither reader
fills missing wait samples from another run or supplies evidence
for live queues with different producers.

#### Balancing both ceilings across block positions

The [counterbalanced comparison](BENCHMARK_CORPUS.md#balance-both-read-ceilings-across-positions)
assigns A to 112 pages and B to 32. The first series alternates
ABBA and BAAB. The second starts with BAAB and alternates the
other way. Each series contains two, four, six or eight blocks,
so both ceilings occupy each position equally often within each
series. The schedule is deterministic. An alternating schedule
can still align with time trends or carryover between runs.

A separate plan format binds both order lists, the position
pairing rule, build, original evaluator, poll reader, balanced
controller, development indexes and six mixed limits. Registration
requires an explicit count of excluded originals. The controller
rechecks the indexes before claiming the plan, before sealing
and during evaluation. The earlier fixed-order reader and its
pinned sources stay available for their original plans.

Each complete set of eight slots supports two views.

- Adjacent pairs compare slots 1 and 2, 3 and 4, 5 and 6,
  and 7 and 8.
- Position pairs compare slots 1 and 5, 2 and 6, 3 and 7,
  and 4 and 8. A pair never crosses a series or eight-slot
  boundary.

Both views subtract 112 from 32 and use opposite endpoints for
request bounds. They reuse the same observations. A missing slot
breaks its own pair in each view. Later slots keep their assigned
positions. Per-position summaries retain the unobserved slots,
request coverage, unmeasured metrics and [ordinary poll intervals](#replaying-registered-poll-intervals).
The [registered verdict rules](#registering-fixed-read-ceilings)
apply to both arms of each series. A position summary alone
cannot qualify an experiment.

In these driver-free runs the first 128 pages can start before
the first permit. Each page contributes two diagnostic events
and the other jobs contribute 22 in total. For the first `p`
pages the queue can therefore contain at most `2p + 22` events.
For `p > 128`, starting page `p` requires at least `2(p - 96)`
removals. The upper bound is 278 events through startup and 214
after the first grant. Both are below the writer threshold of
384. Neither fixed ceiling can supply a blocked-writer sample in
this workload. Keep that metric unmeasured and exercise the
writer separately in a workload that can reach the threshold.
The bound depends on the initial fill, removal rule and event
counts. It does not apply to live traffic or other workloads.

#### Replaying registered poll intervals

The [interval reader](BENCHMARK_CORPUS.md#replay-registered-poll-intervals)
calls the fixed-ceiling evaluator with its original plan, snapshot
and development indexes. The diagnostic runs after registration.
It reports its own reader hash separately. It retains the recorded
slot order, coverage and verdict, checks each original against the
evaluator's receipt, and rechecks the roster and exclusion indexes
under the campaign lock before returning.

An interval starts at an ordinary poll and ends at the next ordinary
poll. The last interval ends at the poll that discovers completion.
An idle poll and its turn belong to the same interval. Drain ordinals
place event batches among the other consumer calls, including calls
with equal timestamps. The reader charges each turn to its recorded
calls and leaves the rest unassigned. The time between turns and
waits remains separate.

Two deadlines matter. The wait deadline divides time from entry to
observed wake and time from wake to state lock reacquisition. A
request already expired at entry has no wake sample. The next step
after a return can be another wait decision, the idle poll or the
next ordinary poll. These durations describe transitions within
the same interval. Adding them again would double-count time.

The registered poll limit applies from the ordinary start. Only
the part of each phase past that limit contributes to the excess.
The per-task totals inside either turn must agree with that turn's
full and excess durations. The maximum interval and its limit
decision must agree with the original evaluation for each recording.
These elapsed times cannot establish CPU residency or a scheduling
cause.

#### Registering fixed read ceilings

The [registered comparison](BENCHMARK_CORPUS.md#register-two-fixed-read-ceilings)
repeats the ordinary writer-first test without added waits. Each
series consists of equal numbers of four-run blocks. The order
is **112, 32, 32, 112** in every block. The plan fixes the two
commands, executable digest, Python executable and reader sources,
series identifiers, block count, per-attempt timeout, receipt version,
six limits and the complete list of development index digests.

The indexer replays each supplied original. It reserves the original
digest and two separate digests of 1,024 ordered triples of page read,
dispatch and close times. Controls and mixed runs share the same set
across indexes and new series, so changing a label or swapping roles
cannot hide an unchanged timeline. The caller retains the original
pins independently. This checks reuse against the supplied set. The
index cannot establish that the set covers every earlier experiment
or that a host, clock or recorder was trustworthy.

An OS file lock serializes capture, recovery and replay. A persistent
start marker prevents retries. Capture writes each outcome to its
planned position, checks the saved roster against its in-memory
results and seals it before returning. A changed binary stops the
series. A recovery snapshot keeps all gaps and cannot qualify even
if all outcomes are present. Replay checks both digests, the complete
roster, receipt bytes, arm and chronology across series boundaries.

Each intact adjacent pair reports 32 minus 112, regardless of launch
order. The lower difference in request completion uses the upper
bound at 112 and the lower bound at 32. The upper difference uses
the opposite endpoints. Gaps never shift the pairs. A refusal counts
once, leaving the other request unobserved. Page-only delays stay
separate from the six mixed limits. A measured excess takes precedence
over missing evidence. Passing requires a recorder seal, all attempts
and at least one observation of every metric in each arm of every
series. A run with no writer wait contributes zero total wait and
leaves the single-wait maximum unmeasured.

#### Restoring the ceiling at short request completion

The [three-way comparison](BENCHMARK_CORPUS.md#compare-restoration-after-the-short-request)
changes only the ceiling in the [ordinary writer test](#read-ceilings-without-added-writer-waits).
The third mode starts at 32. Before submitting the short request
the fixture registers its ID and expected page count with the
writer. Only a successful file close for that ID advances the
count. The writer checks the next byte offset against the number
of short pages already closed. The last offset alone cannot
trigger a change. A failed write or an unexpected short offset
invalidates the run and wakes a waiting reader.

On the final short close the writer records the number of files
closed across both requests. It publishes this count and the
flush update under the same mutex. A waiting producer rechecks
the removal count and both flush windows. It may use a ceiling
of 112 once it observes that publication. Neither a queued page
nor a known position in a previous run suffices. The initial
128 pages and writer launch order stay unchanged.

The reader reconstructs the switch from all 64 short offsets in
the serial page timeline. It checks the reported close count,
both ceilings and the ceiling observed at each grant. At equal
timestamps, the observed count determines which updates the
producer saw. Entry costs use the count at permit entry. A permit
can start under 32 and finish under 112. The report counts those
crossings, all grants under the restored ceiling and the subset
more than 32 pages ahead. The effective limit may still be lower
because of either flush window. The peak delay report applies
the ceiling in force at the grant and again at each later update.

#### Read ceilings without added writer waits

The [ordinary writer comparison](BENCHMARK_CORPUS.md#compare-read-ceilings-without-added-waits)
uses the owned fixture and the same launch order, queue, drain
credits and flush windows as the [paused trials](#bounding-reads-while-the-writer-pauses).
The writer starts before the first image call. It publishes
feedback as soon as each file closes, with no scheduled pause.
The test rejects a run if a pause started. The reader checks
the selected ceiling, zero injected waits and the actual permit
and flush timelines. A slow real close is still a valid sample.

For each page N from 129 through 1,024, the reader compares
the producer's entry observations with three requirements.
A permit counts toward `ceiling_only_permits` if all three
conditions below hold at entry.

- The consumer has reported at least `2 × (N − 96)` removals.
- Both flush windows allow page N given the posted close count.
- The number of pages ahead of posted closes would exceed
  the fixed ceiling of 32 or 112.

At 112 the third condition cannot hold alongside the second.
The reader records the whole elapsed time for each such permit
and the subset belonging to the short request. A flush window
can tighten during a wait. Entry counts and elapsed times cannot
tell how much sooner the request would finish under another
ceiling. The reader checks the permit again against the limits
and removals at release.

The mixed timeline splits at submission of the short request
and at the close of its final page. The middle interval is
the upper bound on time from admission to close. The reader
counts the remaining pages from their actual order and clips
each later permit and page flush to the interval ending at the
last page close. The two activities can overlap, so their
elapsed times cannot be added. This calculation also permits
the short request to finish last.

Both readers check the page-only and mixed timelines for reuse
and the order of all four trials. The initial image clock and
request bounds follow the [four-ceiling comparison](#comparing-four-read-ceilings).
The six mixed limits and their denominators stay unchanged.

#### Comparing four read ceilings

The [four-ceiling trial](BENCHMARK_CORPUS.md#compare-four-read-ceilings)
uses the [same pauses](#bounding-reads-while-the-writer-pauses)
at 16, 32, 48 and 112 pages. The intermediate settings allow
two or three groups of 16 outstanding pages after the initial
fill, subject to both flush windows and the required removals.
The queue itself always holds up to 128 pages.

Each block contains all four ceilings. Over four blocks each
ceiling appears once in every position and immediately follows
each other ceiling once within a block. The reader computes the
six differences within each block. These comparisons share
observations. Eight blocks give eight observations per ceiling.

The reader checks the order of all four trials in each recording
and requires the next recording to start after the last trial.
It rejects reuse of either the page-only or the mixed page
timeline. The initial image delay runs from queuing page 128
to the first actual image read inside the first image call.
The existing page-to-read limit still covers the three later
image reads measured from their triggering page returns.
The report splits overdue time by overlap with the measured
writer pauses. A missing writer wait leaves the corresponding
difference unavailable.

#### Bounding reads while the writer pauses

The [controlled writer comparison](BENCHMARK_CORPUS.md#compare-read-ceilings-during-writer-pauses)
uses an owned, driver-free workload. Both modes fill a 128-page
queue, start the writer before the first image call and retain the
same drain requirement. Only the mixed trial pauses the writer.
After the first 128 pages, a permit for page N requires all of the
following.

- The capture worker has observed a free slot.
- The consumer has reported at least `2 × (N − 96)` removals.
- N is at most the number of posted closes plus the lowest of
  the 32-sample limit, the 8-sample limit and the selected ceiling
  of 16, 32, 48 or 112 pages.

The [two flush windows](#checking-a-shorter-flush-window-before-reading)
still sample actual flush calls. The owned writer waits after the
file closes and before posting feedback and hashing the page.
The eight pauses follow pages 160 through 272 at intervals of
16 pages. Each requests 400 ms. The waiter releases the gate
mutex and uses its own condition variable so that it cannot take
a notification meant for the capture worker. Closing the gate
interrupts both waits. An interrupted pause cannot supply a close
to the capture worker.

The reader checks both timestamps of every pause against its
own page and rejects a duration below 400,000 µs. An operating
system delay can lengthen the wait. The report intersects these
intervals with the first page having the longest read-to-close time
and with the
[union of overdue intervals](#page-closure-and-consumer-waits).
A pause after closing a page cannot extend that page's own read
to close time. It can delay a later page already in the queue.

A separate split follows the 64-page short request. Its first
interval runs from the start of submission to the first read
start. The second ends when the last read starts. The third
ends when that page closes. Together they give the upper bound
from admission to close. The exact instant of admission lies
within the submission call. The reader also counts how much of
each interval coincides with a writer pause. This makes a shift
from waiting after the last read to waiting between reads visible.

#### Launching the writer before the first image

The [launch order comparison](BENCHMARK_CORPUS.md#compare-writer-launch-order)
changes one decision in the mixed workload. After the queue fills
and the producer waits for space, the caller either submits the
first image and evidence bundle before launching the writer or
launches the writer and then makes both calls. Both paths enter
the first rotation poll after all three calls return. The queue
depth, admission rules and later waves stay fixed within each pair.
The controls retain their existing order.

A thread launch gives the writer a chance to run. The reader
measures how much page work actually overlaps the synchronous
image call. It sums the intersections of page dispatch through
writer return with that call. The single writer serves one job
at a time. This gives elapsed time in page service, including
waits. A close counts only when its timestamp falls strictly
inside the call. The reader checks the first image against its
sweep and verifies the actual intervening job, if any, before
manifest publication.

The [timing comparison](VALIDATION.md#writer-launch-order-on-2026-12-20)
starts at the final enqueue of the initial fill. It follows the
last initial page, the first manifest and bundle, the next poll
and short submission. This common origin includes the cost of
the synchronous calls in either order.

#### Page closure and consumer waits

The optional [page closure comparison](BENCHMARK_CORPUS.md#compare-page-closure-and-consumer-waits)
uses both the pages-only control and the mixed trial. Each must
supply 1,024 published reads outside shutdown. The control must
end before the mixed trial begins. On a list of recordings, the
next control must start after the previous mixed trial ends.
The reader checks both sequences of read, dispatch and close
timestamps for reuse. It still checks the four workload snapshots
when present. Only the mixed trial determines the six pressure
outcomes.

The interval for a page starts at `read_start_us` and ends at
`close_end_us`. The first page in writer order wins a tie for
the longest interval. The reader clips all page flushes to this
interval. Earlier flushes can overlap the read before enqueue.
The existing `earlier_flush_us` in the queue peak only covers
enqueue to dispatch. The new `earlier_read_flush_us` includes
that earlier part of the read as well.

Each page taking longer than 2,000,000 µs contributes the interval
from that deadline to close. `overdue_page_us` is the sum across
pages. `overdue_wall_us` is the length of their union, and
`peak_overdue_pages` is the largest number open beyond the limit
at once. Intervals are half-open. A close and a deadline at the
same tick do not add simultaneous pages.

The slowest read and the union of overdue intervals each have
two sets of counters. `during_page_flush` covers any page flush
call in the trial. `outside_page_flush` covers the remainder.
Each set divides the observed time into consumer sleep calls,
wait calls before and after their deadlines, and time outside
those calls. The control has sleep calls and no deadline waits.
An already expired request takes no time. A wait can include
lock acquisition or delayed return. The counters describe
overlap and cannot establish CPU use or storage latency.

#### Consumer deadlines and admission time

The [owned phase fixture](BENCHMARK_CORPUS.md#check-consumer-deadlines-and-admissions)
uses the same poll ordinals and steady clock as the work counters.
It adds two sets of timestamps to the mixed workload.

* Under the condition variable's mutex, the consumer records the
  number of predicate checks and the first and last check. A post
  already visible on acquiring that mutex satisfies the first check.
  A timeout requires another check at or after the deadline. If the
  consumer sees a post only on reacquiring the state lock, the wait
  still ended without observing that post. A request already expired
  at entry has no gate sample.
* For each of the three scheduled image waves, the caller brackets
  the loop that queues 640 synthetic Live and TI event pairs and
  the call to `ScanExecutableImage` that submits metadata work.
  The recorded enqueue must lie inside the second interval. The
  reader uses action order to match the ordinary poll even when
  multiple timestamps tie. Bootstrap, idle turns and the final
  completion check cannot supply a wave.

Replay splits time past the deadline at the first check, last
check, wake sample and state lock return. The interval between
checks can include scheduling delay, internal retries and time
needed to reacquire the condition variable's mutex. It does not
establish how long the thread slept or when it was ready to run.

For each writer wait the reader intersects those intervals and
the admission intervals with the time before the next removal.
The first removal can leave 384 or more items queued. Every
removal from 384 to 383 advances the crossing counter. The
writer's cursor identifies the last such crossing before resume.
Replay accounts separately for the time between the first removal
and that crossing, and from the crossing to resume. These disjoint
parts, including time outside the measured calls, must sum to the
writer's original wait. The six pressure limits apply to the
original observations.

#### Work after analysis poll entry

On current main, `coverage.pipeline` includes `analysis_work_json`
(`kn.analysis_work.v1`). It uses the same entry timestamp as
[analysis progress](#from-a-wait-return-to-the-next-analysis-poll).
Each ordinary worker poll and each extra poll during an idle window
gets its own sample. Calls from scanners and explicit shutdown
drains have no sample. The worker resolves each poll when the
analysis call returns or throws. A status event generated inside a
poll covers earlier resolved polls. Session reset clears this history.

The two groups count mutually exclusive outcomes. A thrown call,
a stop observed on return or a reversed clock contributes only to
the corresponding counter. For other polls, the following rules
determine which intervals enter the maxima.

| Outcome | First handler | Diagnostic drain | First event record |
| --- | --- | --- | --- |
| No stage ran | — | — | — |
| Only other stages ran | timed | — | — |
| Drain without a record | timed | timed | — |
| At least one event reached the recorder | timed | timed | timed |

Each interval starts at poll entry on the collector steady clock.
The first handler starts at dispatch into the selected stage.
A handler may find its input stale or exhaust its budget.
The drain starts on entry to `DrainPipelineEvents`, before it
applies preparation results. The record timestamp comes from the
first call to `RecordEventImpl` for a removed queue item in that
drain. A periodic status emission alone cannot supply that timestamp.
Entry to the recorder does not establish persistence or acceptance.

Each maximum retains the first poll attaining it, including a
measured zero. A missing maximum is null. The ordinal counts all
resolved polls across both groups. [Replay](BENCHMARK_CORPUS.md#check-work-after-poll-entry)
matches the recorded dispatch order and the removal ledger even
when timestamps tie. The [results](VALIDATION.md#work-after-poll-entry-on-2026-12-20)
keep queue pressure and end-to-end page times visible.
#### Consumer priority during the owned rotation

The private `normal` and `above` variants of the short writing
fixture reuse the unlock clocks without starting a sampler.
After creating the writer, the mixed run calls `SetThreadPriority`
on the calling consumer thread in both variants. It requests
the normal level (0) or one step above normal (1). Capture and
writer threads keep their existing settings.

The guard requires a normal process class and an initial level of
zero. It reads the target back before the first rotation poll and
again after the completion poll. It restores and checks zero before
requesting capture stop and checks the process class again. A failed
check rejects the run. After a successful set, the guard attempts
restoration on unwind and retries a failed explicit restoration
during cleanup. The fixture never changes the process class.

The reader checks both brackets against the writer start, rotation
polls and capture stop. Elapsed times include any descheduling inside
those brackets. The readbacks establish the requested setting at the
sampled points. They cannot establish when the consumer ran.

For each request, subtract the end and the start of submission
from its last page close to bound elapsed time since admission.
Clamp the lower bound at zero. For a pair, subtract opposite ends
of the two intervals to bound the difference. For the FIFO suffix
removed at shutdown, count insertions strictly before the last
turn ended and again including ties. Entries with the same clock
reading cannot be ordered more precisely by these timestamps.

#### Counter coverage during a late wake

The [counter comparison](BENCHMARK_CORPUS.md#compare-consumer-counter-coverage)
keeps the mixed workload, wait predicates, stop clocks, 5 ms sampler
wait and limit of 8,192 attempts. The new mode reads the owned
consumer's cycle count and, if enabled, its context switch count.
It never requests system thread states. The observer and the
last-record reader share the existing dispatch profile. A busy
reader returns a failed observation. The observer joins before the
profile closes.

The counter receipt has one `consumer_counter_waits` entry per
attempt. Only reaching capacity skips the wait and yields a null
entry. Each timeout occurs at least 5 ms after wait entry and
precedes the next attempt. A stop return follows the final drain.
An unavailable consumer handle yields no attempts. A disabled
dispatch profile has no switch readings and can still have cycle
readings. Neither case produces state observations.

The coverage option uses the [release and stop-only windows](#consumer-observations-after-the-wait-lock-is-released)
and also measures the time after a notice or due timeout with no
post observed at wake. These windows start at the later of deadline
and lock acquisition, capped at wake. A notification already present
on lock acquisition contributes no post-release window.

For each counter separately, use consecutive successful readings
strictly inside the window. The gap between the end of the first
query and the start of the second contributes to `paired_span_us`.
The subset with equal readings contributes to `unchanged_span_us`.
`longest_unpaired_us` measures the largest remaining gap, including
query time, failed pairs and uncovered edges. An increase can only
be located within the wider bracket from first query start to
second query end. There is no interpolation across a failed read.

`sampler_elapsed_us` partitions the same elapsed time by observer
activity. The reader clips each phase to the window and repeats
the calculation inside each writer excess interval. Only positive
durations appear. The phases sum to the duration even if there is
no usable pair.

| Phase | Observation |
| --- | --- |
| `counter_batch`, `state_query` | First cycle query start through last query end, with any state query counted separately |
| `to_sampler_wait`, `to_next_attempt` | Time before entering a wait and after a timeout until the next attempt |
| `sampler_period`, `past_sampler_period` | First 5 ms of a timed-out wait and any remaining time through return |
| `stop_wait`, `observer_close` | Final interrupted wait and time after it until close |
| `before_first_sample`, `after_capacity`, `no_counter_samples` | Time before the first attempt, after the cap or without any attempts |

The observer can remain in a timed wait while its readings on
either side form a usable pair. Pair coverage and observer activity
describe different properties of the same interval. Do not add them.

#### Checking for reused pressure recordings

The optional [development check](BENCHMARK_CORPUS.md#exclude-development-recordings)
opens the supplied development plans and snapshots under the
same controller as the comparison. Campaign IDs must be distinct
across both roles. A development plan may have different settings.
Its limit results do not contribute to the comparison.

The reader replays each development roster. A missing attempt
leaves the roster unknown. An explicit failure has a known
outcome and no recording. Each recorded attempt must replay as
observed and match its receipt again when reopened. Each
development series must contribute at least one such recording.

For every accepted mixed run the reader takes the read start,
dispatch and close timestamps of all 1,024 pages in writer order.
It hashes the ordered integer triples. In this mode a repeated
sequence anywhere in the supplied recordings stops the comparison.
Changing the control run, request labels or JSON formatting cannot
make a copied sequence count again.

This check covers only the supplied series and exact sequences.
It cannot detect edited times or establish that a workload or
a machine was kept separate during development.

#### Comparing repeated pressure runs

[Repeated pressure replay](BENCHMARK_CORPUS.md#replay-repeated-pressure-comparisons)
requires the same registered settings and distinct campaign identities.
The paired controller determines each slot's outcome and limit status.
Only observed slots with matching receipt digests enter the comparison.
One missing slot removes its pair and four-run block. Other intact pairs
remain in their own series.

* For each run, sort its 1,024 published pages by read-start to close
  time in ascending order. Break ties by ascending page ordinal. Select
  rank 1,014 and retain the number of pages tied at its duration. The
  result must agree with the paired reader's nearest-rank P99.
* Split that page into read, admission through queue insertion, time
  queued, preparation after dispatch, write, time before flush, flush
  and close. Use the [backlog reader](../tools/analyze-page-backlog.py)
  to partition the queued interval by earlier writer activity. The
  inner sum must equal the queue component. The outer sum must equal
  the selected duration.
* Subtract the baseline run from the candidate within each adjacent
  pair. The pages at the same rank may have different ordinals.
  Component sums explain the sum of paired changes. For the median,
  take the middle signed change or the mean of the two middle changes.
  A median of differences can differ from the difference of medians.
* In an intact ABBA block, compare the absolute difference between
  the two A runs with that between the two B runs. Count a candidate
  range as higher or lower only when both B values lie strictly on
  that side of both A values. Touching ranges count as overlapping.

The reader reports these quantities per series and across the intact
pairs and blocks, with separate pair totals for each starting order.
The range counts describe observed variation. They cannot assign a
cause to a change in latency.

### Queued pages during a flush

A flush that takes 10 ms with 100 pages already waiting contributes 10 ms to writer time and 1,000 page-ms to their combined wait. A page queued halfway through contributes 5 page-ms. A page already dispatched contributes nothing. In the private backlog report, `writer_files.flush_exposure` records both totals in microseconds and page-microseconds. It identifies the longest flush and the one with the largest combined wait separately. Ties retain the first writer page. `--page` also selects a flush by its writer page number.

The reader intersects each page's half-open queue interval with flushes on the serial writer. For a positive-length flush it counts nonempty waits present at the start and waits added strictly before the end. No page can be dispatched inside another page's flush. Prefix sums of queue entry times give the contribution from new arrivals. A zero-length flush has no overlap. The two totals must agree with the existing per-page file times and queue breakdown. The sum across pages can exceed elapsed time.

### Journal work while the P99 page waited

For each observed pressure run, rank pages by read start to close end, breaking ties by ascending writer page. The nearest rank for 1,024 pages is 1,014. `writer_files.journal_service` gives the full image and sweep service intervals and their intersections with **that page's** queue interval. The intersections must add up to the two corresponding peer totals for the ranked page. They do not measure the waiting time of every page.

Fresh image and sweep receipts can include `kn.journal_steps.v1` or [v2](#time-spent-verifying-journal-members). The collector samples the steady clock on entry to commit, after member checks, around the segment save, around index chunk processing and at the end of chunk verification. Each file save includes the start and successful return of its flush. The existing acceptance timestamp separates the verified segment from subsequent work. The first commit interval includes sorting, transaction lookup and validation through the member checks. These boundaries divide the journal call into 14 intervals. Each side must sum to its enclosing duration, both before and after clipping to the page wait. The intervals include scheduling delays. They cannot establish CPU cost, storage device time or power-loss durability.

The collector returns this detail only for a newly written and verified segment and a newly saved and verified index chunk. Failed saves clear their output. Reuse, retries, incomplete indexing, closure and bundles add no such detail. The measurements stay out of journal files, hashes and recovery decisions. A legacy pressure run with no detail keeps the outer intervals. Missing detail counts separately in the arm summary and contributes no inferred durations. A partial set within one run, malformed clocks or a step outside the enclosing interval fails replay.

### Time spent verifying journal members

For fresh image and sweep transactions with up to three members, `kn.journal_steps.v2` keeps all 14 outer intervals. It divides the time from commit entry through member verification into the following parts.

| Part | Work between the two clock samples |
| --- | --- |
| `transaction_setup` | Check journal state, sort inputs and look for an earlier transaction |
| `check_transaction` | Validate the transaction, including paths, dependencies, prior member identities and limits |
| `between_checks` | Enter the member loop, move between members and finish transaction-wide checks |
| `before_open` | Classify a member, check for reuse, prepare its path and pin the directory |
| `file_open` | Open the file for reading and take ownership of the handle |
| `prepare_stream` | Check the handle, attributes, admission and read budget, then prepare buffers and hashing |
| `stream_and_hash` | Read blocks, update the hash and counters, and buffer JSON bytes when needed |
| `finish_digest` | Finish and validate the digest |
| `check_document` | Decode the JSON, check the UTF-8 round trip and validate the document |
| `finish_member` | Return from the read, compare the expected digest and size, check any schema and image catalog, and retain the handle |
| `pinned_reference` | Recognize a previously committed reference whose original handle the journal still holds |

The collector records one entry per member in sorted path order. Each entry carries only a role and steady-clock times. For a first raw reference, `document_end_us` is null. For a pinned reference, the entire `read` field is null. Transaction validation still checks that the reference matches the committed member. The timing array has three slots. Other transaction kinds and larger transactions retain the original timing format without changing the journal's admission limits.

The [backlog reader](BENCHMARK_CORPUS.md#compare-a-flush-with-the-pages-waiting-for-it) checks the specific layout of the owned mixed run. Each image contains a read set, a slice and a reference. The first reference is read once, and the next three remain pinned. Each sweep has one manifest. All clocks must be ordered within the enclosing intervals, allowing equal ticks. Both the complete durations and their intersections with the selected page's queue must sum to the corresponding `through_member_checks` totals. A run mixing the two step versions fails replay. An arm with only older records has zero measured verifications and null inner totals.

### Reference reads and journal publication

A reference open reads up to 64 KiB at a time. The reader adds each complete block, including a shorter final block, to the digest while the bytes are in hand. It still checks the final size, local path and cancellation before accepting the result. Hashing earlier blocks now counts toward the cooperative 30-second check before each subsequent read. A slow open can therefore stop sooner. The final identity and byte check still rereads the file. An existing blob must fit the expected length, reproduce the digest and match all bytes while the reader holds its lease.

A journal and its store lease open each directory with list and attribute access, sharing reads and writes. This permits child publication while excluding new delete access to the directory. Access to list each ancestor is required. The journal can skip another walk for the exact normalized path only while it retains the checked handles for that path and its ancestors. An unfamiliar path still goes through component and reparse checks. Closing the journal releases its handles.

For a fresh commit the writer serializes the sorted, verified transaction once for the segment and its index chunk. One UTF-8 conversion of the segment supplies both its size check and its digest. The segment still goes through publication, flush and verification before indexing. Recovery checks the canonical form from parsed fields. A retry that needs an index rebuilds its input from the accepted record. No serialized transaction survives as a cache for another call.

[The publication comparison](VALIDATION.md#reference-reads-and-journal-publication-on-2026-12-20) checks the on-disk files and the same six pressure limits.

### Work after the ranked page deadline

The [backlog reader](BENCHMARK_CORPUS.md#inspect-a-late-p99-page) selects one page per observed mixed run using the same read-to-close rank as the paired reader. It breaks ties in writer order. The page requested with `--page` does not affect this selection.

`writer_files.p99_overrun` is null when the ranked page closes at or before its deadline. A later close has a [page overrun](#file-preparation-and-page-overruns), including work before enqueue, the queue wait and the page's own file work. Only the intersection of the queue wait with the time **after** the deadline can include prior writer work. When the deadline falls after dispatch, that intersection is empty even if the page closes late.

* `ranked_startup_us` divides the part before the first dispatch. The owned mixed fixture prepares its first image and bundle before launching the writer. The reader uses the metadata and content queue, start, finish, publication and pickup times of wave zero. It also reports the time between those operations. If the new thread dispatches during the caller's launch interval, startup ends at dispatch.
* `ranked_job_gaps` counts gaps between consecutive writer jobs that intersect the late wait. It identifies the two jobs around the longest intersection by family and one-based ordinal, retaining the earlier gap on a tie. `gap_us` measures the whole gap and `overlap_us` measures its contribution. Their boundaries say nothing about whether the thread was running.
* The journal rows keep their full queue intersections. For a late page, `p99_late_service_us` restricts each image and manifest to the late wait. When the corresponding clocks exist, `p99_late_journal_us` and `p99_late_verification_us` divide the journal and verification portions of that same interval. These are nested measurements. Adding them to service would count time twice.

The reader checks the startup, gap and peer sums against the corresponding queue categories. `writer_files.p99_deadlines` sums elapsed times for one ranked page per observed run within an arm. Its slot list includes only strict overruns. A missing run contributes no duration and an arm with no observations has no writer summary.

### File preparation and page overruns

For the [page backlog report](BENCHMARK_CORPUS.md#compare-page-setup-and-overruns),
the endpoint is a successful file close. Add the registered limit to
the **start** of that page's read. A close exactly at the resulting
deadline is on time. If the close comes later, `page_overrun` accounts
for just the time beyond that deadline.

1. `before_queue_us` ends at enqueue when the deadline has already passed.
2. `waiting_us` intersects the remaining queue wait with earlier writer
   work using the [same intervals](#time-ahead-of-a-queued-page) as the
   full wait. The sum can be zero for a late page.
3. `file_us` intersects the page's own dispatch through close with the
   overrun. It splits preparation, write, the wait to flush, flush and
   close. Reporting after this page closes cannot delay its own close.

The three parts sum to `excess_us`. Earlier work can contribute to many
pages at once. Summed excess measures the delay those pages experienced.
It cannot tell how much time the writer would save by changing a call.

The separate `page_file_us` covers the whole dispatch through close.
Setup ends at write start. It includes path construction, the directory
check, byte reservation, file creation and any scheduling gaps. The first
page in each run may need to create a directory. Report it separately
from the remaining 1,023 even if both take the same time. Retain zero
durations in both groups.

#### Preparation worker activity during capture

The [worker activity comparison](BENCHMARK_CORPUS.md#compare-preparation-worker-activity)
uses the same [delivery trace](#preparation-worker-delivery-during-capture)
in both arms. Only the candidate's mixed trial creates one observer
for each pool. Each observer borrows the two worker handles. The
owner stops and joins the observer before joining either worker.
Completing a profile requires four requests and an empty pool.

At submission the owner reads both workers before notifying one.
The worker that gets the request closes the interval after returning
from the wait and reads both handles before selection. These reads
hold the queue mutex. The observer uses a separate mutex to claim
the active ticket and takes its readings outside both locks. It can
sample immediately, then waits 2 ms after each pair while that
ticket remains active. A new ticket can interrupt the wait. There
is room for 1,024 rounds per pool. Reaching the cap stops sampling
and leaves the boundary readings enabled.

Each reading brackets the two calls on the collector clock.
`GetThreadTimes` supplies kernel and user time in 100 ns units.
`QueryThreadCycleTime` supplies cycles. Each has its own error
code. A failed call has null values. Replay checks the number and
order of rounds, ticket and episode, the two worker positions and
the order of successful counters on disjoint calls. A round can
finish after the worker returns, even in a later request.

For each worker, `enclosing_delta` uses the outer readings. It
can include work before the release timestamp and after return.
`inside_delta` needs at least two successful calls for that
metric whose entire readings fit between release and return.
It uses the last value minus the first. `between_queries_us`
runs from the end of the first reading to the start of the last.
The rest of the interval is `outside_pair_us`. These fields
describe sample spacing. They cannot identify the thread that
woke, time spent runnable, or time blocked on a lock. A zero
delta means the counter did not advance between those reads.
Keep cycles in their original units.

#### Preparation worker delivery during capture

The [worker comparison](BENCHMARK_CORPUS.md#compare-preparation-worker-delivery)
on current main keeps both preparation pools, their result slots,
the 384-page limit and the 200 ms idle window. The same executable
runs both arms. The candidate enables tracing only in the mixed
trial, before the first request starts the workers. Each pool
reserves four rows. Reset joins the workers and clears the trace.
The live monitor does not enable it.

Each submission records the registered workers under the queue
mutex and brackets the call to `notify_one`. Bit zero and bit one
identify the two workers within that pool. A worker records entry
to its thread function, entry to the predicate wait, the last
false check if any, and the return with the mutex held. A content
timeout with no work starts a fresh wait. Only the invocation
that picks the ticket contributes a row. The worker copies the
row at job start, before the owner can take the result.

The [reader](VALIDATION.md#preparation-worker-delivery-on-2026-12-20)
matches each row to a ticket, episode and transfer on the same
collector clock. Queue entry, notification start and end, the
timestamp just before releasing the lock, wait return, the start
of selection and job start delimit six consecutive intervals.
Replay checks the native dispatch totals, including the first
longest request on ties. Missing or inconsistent rows invalidate
the slot. For each worker, the next wait must start after its
previous result became ready.

Each pool handles one request at a time in this fixture. The
selected worker either had a registered wait with a false check
at submission or entered after the release timestamp and found
work immediately. Another worker can be registered in that second
case. The mask cannot tell which worker a notification woke.
The interval from the release timestamp to return can include
the rest of the submit critical section, thread startup, scheduling,
the condition wait, lock acquisition and the predicate. Its
`release_to_run_us` and `release_to_wait_enter_us` fields are
overlapping prefixes, each zero when the boundary preceded release.

#### Writer observations inside a page flush

The [owned flush observer](../user/KmonOwnedFlushObserver.h) runs only
in the mixed trial of `pressure-recheck-writer` on development main.
It keeps the [routed order](#when-a-routed-comparison-rechecks-the-file)
and the original synchronous page write, flush and close. The writer
duplicates a query handle to itself and constructs the state probe on
its own thread. It stops and joins the observer before closing the handle
and leaving the thread, including when the writer action throws. If setup
fails, the writer still drains the bounded queue and the fixture fails
after join. No driver is involved.

A view has three separately timed calls. The observer asks whether the
writer has [pending I/O](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-getthreadiopendingflag),
samples the [thread state](https://learn.microsoft.com/en-us/windows/win32/cimwin32prov/win32-thread)
and asks about pending I/O again. The state probe clears its transient
system buffer. It retains only the owned writer's state or an error.
A failed query records a status and a null value. The observer requests
a 5 ms pause between views and stops at 2,048 views or writer exit.
A view already in progress may finish after the writer action returns.

The [offline reader](../tools/analyze-flush-observer.py) validates the
underlying routed workload, the writer lifetime and the order of all
three calls. Both endpoints of a view must fall strictly inside the same
page flush to contribute to its state counts. A tie at either boundary
leaves the view unassigned. Each individual I/O query can still count
inside its own flush. The overdue subset requires the entire interval
to fall inside the union of [overdue queue waits](BENCHMARK_CORPUS.md#compare-concurrent-waits-of-overdue-pages).
The blocked page may differ from the page being flushed.

The two I/O results can differ. Even identical results cannot establish
continuity, identify a specific request or prove that it caused a wait.
A ready writer can have pending I/O. Count these observations together
and keep the elapsed flush time separate. The observer adds work and
can change scheduling. [The pilot](VALIDATION.md#writer-observations-on-2026-12-23)
reports how many views fit inside one flush.

#### Writer CPU time during capture

The [writer comparison](BENCHMARK_CORPUS.md#compare-writer-cpu-time-during-capture)
on current main uses the normal 384-page threshold and 200 ms idle
window. Both arms add the 64-page request at the first ordinary poll
that sees at least 128 completed pages of the 960-page request.
The only experimental change is whether the owned writer measures
its own thread.

The mixed candidate allocates space before launch for 1,024 page
flushes, four image jobs, four evidence bundles and four sweep
manifests. Only its writer binds the recorder. Each operation has
two readings, each bounded by collector clock samples. The writer
uses `GetThreadTimes` for cumulative kernel and user time and
`QueryThreadCycleTime` for cycles. The caller reads the recorder
after joining the writer. No new worker, log file, driver or live
option is needed.

Replay matches the readings in writer order to the existing flush,
artifact service and manifest intervals. Both calls must fit in
the same operation. Success requires canonical nondecreasing
counters. A failed query has a Win32 status and null counters.
It removes that operation from the affected counter total only.
An invalid or misplaced profile invalidates the slot.

For each phase, compare `elapsed_us` against `timed_elapsed_us`
before interpreting `cpu_100ns`. The latter two cover only operations
with two successful thread time queries. One accounting increment
can exceed a short call's elapsed time. A zero increment can coincide
with positive cycles. Keep both observations. Neither subtracting
CPU from elapsed time nor converting cycles to seconds identifies
a disk wait. The bracket around each reading includes any scheduling
gap within it. The [paired measurements](VALIDATION.md#writer-cpu-time-during-capture-on-2026-12-20)
include observer costs outside those brackets too.

For the P99 page, the backlog reader counts overlap with each phase
from queue admission to dispatch. It repeats the calculation for
the part after the page deadline if the page closed late. Only whole
positive-duration operations contribute counter deltas. The reader
reports partial overlaps as `boundary_us` and time outside the four
phases as `other_us`. These clocks describe one writer on one run.

#### Idle window length during writing

The [window comparison](BENCHMARK_CORPUS.md#compare-idle-windows-during-writing)
uses one executable on current main. In the mixed trial, the
ordinary analysis turn enters the production wait loop with a
200 ms interval in the baseline and 100 ms in the candidate.
Both keep the image eligibility offset at 50 ms, a 250 ms
ordinary analysis budget and a diagnostic event slice of up
to 25 ms. Both use immediate diagnostic service at 128 events
and give stop requests priority. At most one extra turn can
run per window. Its budget is capped by the time left in the
window. It cannot admit a new batch.

Both arms start a 960-page request and submit another 64 pages
at the first ordinary poll that sees at least 128 completed
pages. Both keep the 384-page producer threshold. The test
leaves the live scheduler and the persistence path unchanged.

Only the shorter mixed trial carries the `idle_window_ms`
marker. Replay checks its exact value against the selected
mode. It rebuilds each deadline from the internal window tick,
checks the 50 ms preparation wake separately and reconciles the
ordinary and extra turns with the scheduler ledger.

For each observed slot, `analysis_turn_us` sums elapsed time
inside analysis turns, including time the thread was off CPU.
It excludes waits between turns. `pre_shutdown_removals`
counts diagnostic removals before final cleanup. The remaining
removals still count against the shutdown limit. Writer wait
measures diagnostic queue pressure. Producer wait measures
page queue pressure.

#### Capture queue depth during writing

The [two-range depth trial](BENCHMARK_CORPUS.md#compare-capture-depth-during-writing)
on current main holds the [short submission rule](#a-short-request-while-pages-are-being-saved)
fixed. Both arms start a 960-page request. The first ordinary
poll that sees at least 128 completed page publications triggers
the 64-page submission, before the next image wave. The worker
and writer can continue during this call.

Only the mixed trial in the candidate uses the existing 192-page
producer threshold. The baseline and both pages-only controls
use 384. The collector still starts the writer after the initial
queue fills and a producer wait has been observed. Both arms
use the same executable, immediate diagnostic service at 128
events, and the same rules for ordering and persisting pages.

Replay selects the initial fill from the registered mode. It
checks the matching peak, the reduced-depth marker on the
candidate, and the queue stamp of the last page in the initial
fill and next read start on opposite sides of writer startup. For the two samples around
short submission it bounds queue depth using this same threshold
and the recorded operations. The 192-page trial can reach 128
completed pages before the producer has read 384.

The [paired reader](../tools/paired_idle_load.py) retains the
producer's wait counts and elapsed time alongside both requests'
admission intervals. The [last page analysis](#closing-the-last-page-of-a-request)
uses a request's own submission as its origin. A producer wait
can delay a read before that page's two-second clock starts.
Compare both intervals before drawing a conclusion about a
smaller queue.

#### Writer phases during an overdue wait

The reader builds one writer timeline for a trial and uses it
for both page waits and [request waits](#overdue-queue-time-by-request).
Each interval with overdue pages waiting intersects that timeline
once. A blocked report is split at the first consumer wait and
at resumption. Only the intervening time counts as pressure.
A gap between jobs has no recorded work and cannot establish
whether the thread was idle.

For each group of waiting requests the phase times must add up
to the group's elapsed time. Flush time must also equal the
sum for the two flush owners. Across groups the time in each
phase must match that phase in the original overdue queue union.
This last check catches a transfer between phases even if the
overall time stays the same.

#### Overdue queue time by request

The [two-request comparison](BENCHMARK_CORPUS.md#separate-overdue-queues-by-request)
uses the frozen page deadline and the verified writer order. A page
is late if it closes after its deadline. It contributes queue time
only from the later of queue entry and deadline until dispatch.
A page can be late entirely during its own file operations.

The reader checks the capture ID and offset of each page against
the two request ranges. It orders the boundaries of the clipped
waits and tracks the number of waiting pages from each range.
At a shared timestamp all changes take effect together. Each
interval belongs to one of three groups when a page is waiting.
The long request can wait alone, the short request can wait alone,
or both can wait. Several pages of one request still count as
one waiting request.

The total across these groups must match the union of overdue
queue intervals. The reader also checks the sum of individual
page waits. It intersects each group with each earlier flush and
uses the writer page to identify the request being flushed.
These intersections partition the flush portion of the union.
A flush can span changes in which requests are waiting.

#### Work while a final page waits

The [request comparison](BENCHMARK_CORPUS.md#compare-work-ahead-of-a-final-page)
on current main examines each range's final page from its queue
stamp up to dispatch. It intersects that interval with earlier
pages, flushes, image jobs, evidence bundles and sweep manifests.
Page service runs from dispatch through writer return and includes
reporting and any diagnostic wait. Each flush is part of that
page. Adding flush time to page time would count it twice.

An operation wholly inside the interval contributes its duration
and one sample. The job already underway at the queue stamp
contributes only its remaining time. No job can run across the
final dispatch on a serial writer. Touching endpoints contribute
no time. Jobs that start and end on the same tick inside the
half-open interval have a separate count. The mean uses complete
jobs with positive duration. The reader checks that complete and
partial time together reproduce the [queue breakdown](#time-ahead-of-a-queued-page)
for every family, including the flush component of page service.

For each family let `a` and `b` be the full job counts and `x`
and `y` their respective mean times in the baseline and candidate.
The change in full job time is `b*y - a*x`. Split it into the
change in count at the average of the two means,
`(b - a)*(x + y)/2`, and the change in mean at the average of
the two counts, `(y - x)*(a + b)/2`. This gives the same weight
to either run order. Keep both terms and the mean difference
as exact fractions until display.

If either arm has no complete job, the reader leaves the mean
difference and both terms null. It reports the change in complete
time separately. Adding the change in partial time recovers the
change in total overlap in either case. Only pairs with two
observed means enter comparisons of mean cost.

#### Closing the last page of a request

For each observed long and short range in a v12 to v18 plan, the
[backlog reader](BENCHMARK_CORPUS.md#compare-final-pages-by-request)
finds the last page in writer order. It checks the submission
ordinal, capture ID and final byte offset against the verified
traversal. It measures from that request's own submission to the
**start** of the final read. The request profile's last read
milestone uses the end of that read.

The reader splits the time from read start through file close
into the read, transfer to the queue, [time awaiting dispatch](#time-ahead-of-a-queued-page)
and file work through close. Each interval has two recorded
endpoints. A submission has a range of possible admission times.
Compute lower and upper delays to each milestone separately,
clipping at zero when the call overlaps the milestone.

The reader intersects earlier writer waits for diagnostic space
with the time before the final read, the read, the transfer and
the queue interval. While queued it distinguishes waits on a
page of the same request from waits on the other request. Their
sum must match the pressure already charged to the queue.
Subtracting it gives the remaining measured queue time. The
writer could have served different work if those waits had
changed.

Only pairs with both runs observed enter the signed comparison.
For a bounded delay, subtract the baseline upper endpoint from
the candidate lower endpoint and vice versa. Classify by the
short request's final close. An interval wholly below or above
zero means earlier or later. Only two zero endpoints mean equal.
All other intervals touching or spanning zero remain uncertain.
Both requests stay in the same group. For each arm the reader
also counts runs over the cumulative wait limit, the shutdown
limit, both or neither. The paired verdict still uses all six
limits.

#### A short request while pages are being saved

The [active writer comparison](BENCHMARK_CORPUS.md#submit-a-short-request-during-writing)
on current main holds the two ranges at 960 and 64 pages. Its
control submits the short range at the [first full queue](#a-short-request-during-a-long-capture).
The other arm lets the writer run. The first ordinary poll that
sees at least 128 completed pages already triggers the next image
wave. The caller submits the short range between that poll and
wave admission. Extra turns cannot submit it. No new sleep, drain
or writer barrier controls the timing.

The bootstrap image and evidence bundle use the same ID allocator
as the two requests. The v3 profile retains both actual capture
IDs. Replay checks the second against the bootstrap bundle, maps
each page to its submitted range and verifies the reopened bytes
and both traversal events. The page order in the report uses
submission ordinals 1 and 2.

The caller samples progress before and after the short submission.
Each sample has its own clock interval. It reads the producer count,
queue depth, completed page count and producer waits in that order.
The producer increments the count after enqueue. The writer counts
a page after persistence returns. Each can have one page in flight.
The queue stamp precedes insertion and the dispatch stamp follows
removal. Replay bounds possible queue depths using those stamps
and the two counts. The readings need not add up to an instantaneous
snapshot.

A short read may start before submission returns. Its lower delay
bound then falls to zero. The reported next long page is the first
long read strictly after return. If a long read started inside the
call, including either clock endpoint, it may have been the first
one after admission. In that case zero is the lower bound and the
first certain read supplies the upper bound. The revisit gap ends
at that certain read and starts at the preceding long read's end.
Counts of intervening pages in this arm include only reads strictly
after return. The report counts reads inside the call separately.

#### A short request during a long capture

The [arrival comparison](BENCHMARK_CORPUS.md#compare-short-request-arrival)
on current main changes when a 64-page range joins a 960-page range.
Both belong to the test process. They cover the same 1,024 distinct
pages in both arms. The first call submits the long range. A separate
caller action submits the short range either before worker launch or
immediately after the consumer observes the first full page queue.

At the second submission the caller reads the completed byte count,
queue depth and count of producer waits. Before launch all three
must be zero. At the late boundary 384 long pages must have been
read and queued, and at least one worker wait must have finished.
The writer has yet to start. Both progress readings must stay
unchanged through submission. Replay checks the enclosing actions,
the last poll before launch, the queue timestamp of page 384 and
the read start of page 385. The first 384 pages in the late arm
must all belong to the long request.

The delay to the short request's first read and the delay to the
long request's next read both start inside the second submission.
The [same bounds](#service-across-capture-requests) apply to each.
The next long read is its first read in the ready arm and its
385th read in the late arm. Only the late arm has a preceding long
read at this boundary. Its end starts a separate interval that
includes time before the short request was submitted. Neither
measure isolates scheduler cost. Writer startup and a full queue
can delay both requests.

The worker emits one traversal event per request. Either can finish
first. Replay derives each terminal offset from its own range and
uses the traversal sequence to join that result to its removal. The
short request's first byte comes from source page 961. Both ranges
retain the ordinary file checks and per-request page order.

#### Service across capture requests

In the [request comparison](BENCHMARK_CORPUS.md#compare-capture-requests)
on current main, one capture worker reads 1,024 private pages. In
the mixed trial it starts after the caller has submitted either one
range or four contiguous, disjoint ranges of 256 pages. All are
ready at launch. The worker still yields between pages. The writer
still flushes, closes and reports pages in queue order. Both arms
use the ordinary page threshold of 384 and serve diagnostics at
128 events without sampling the consumer.

The single request uses the outer call interval. For four requests
the caller also records a steady clock immediately around each
submission. If submission starts at A and returns at B, the delay
to an observed event at T lies between T − B and T − A. The reader
checks serial submission before worker launch. It follows first
read start, last read end, first close and last close for each
request. The time between successive reads of one request includes
work on other requests and time blocked on the page queue.

For each page, the request number selects the range and the byte
offset selects the page within it. Replay checks consecutive offsets,
source bytes and the reopened file digest. It retains the observed
interleaving without assuming a particular scheduling order. Each
request adds one traversal event. The reader binds that event to the
interval from the last page entering the queue to the next read or
worker join. FIFO removal sequences distinguish the worker's events
from writer events on the same clock tick. Only the final traversal
and final publication receipt may arrive after the completion poll.

All controls retain their original request counts. A valid mixed
recording accounts for every request, page, receipt and diagnostic.
An incomplete attempt leaves the whole slot unobserved. This test
cannot resolve individual outcomes within such a slot or measure
service for requests submitted after the worker starts.

#### Capture queue limit in the pressure fixture

The [v10 comparison](BENCHMARK_CORPUS.md#compare-capture-queue-limits)
on current main varies the number of pages that one producer can
queue before it waits. It uses the same limit for the initial fill
and the rest of the trial. A smaller limit can reduce time in the
queue while delaying the start of later reads.

The mixed `pressure-pages-192` trial uses a private worker setting
of 192. Its v11 receipt must include `capture_queue_limit` with the
decimal string `192`. Other trials omit that marker. The pages-only
control and `pressure-early` use 384. Both mixed runs serve
diagnostics immediately at 128 events and leave cycle, state and
dispatch sampling off. Production [capture waits](#capture-producer-waits),
the 512-slot capacity, immediate continuations and shutdown handling
are unchanged.

The fixture waits for the chosen depth and an observed producer wait
before starting the writer. Replay checks the peak, wait outcomes and
page order. The last initial page must already be queued at writer
startup. The next read can start only after startup. Dispatch is
stamped after removal, so the first replacement may start before the
first dispatch stamp. The second replacement requires two removals,
by which time the first stamp must exist. The same rule applies to
each later read. Equal timestamps are allowed.

`capture_queue_sum_us` sums each page's time from queue entry to
dispatch. It can count the same elapsed time for several pages.
`capture_queue_p99_us` uses the nearest rank of those intervals.
The two `first_read_to_last_*` spans start at the first read and end
at the final read or file close. The corresponding `writer_to_last_*`
spans start at the beginning of the writer startup call. Comparing
both origins keeps the cost of the initial fill visible. These costs
explain the [observed differences](VALIDATION.md#capture-queue-limits-on-2026-12-20).
Only the six registered limits determine the verdict.

#### Space on the page volume

On current main, the owned v11 pressure fixture queries the mixed
trial's page directory immediately after creating it. The second
query follows the worker joins, final drain, observer shutdown and
accounting checks. The page files still exist. Both queries fall
outside the measured worker interval. The destination can be on a
different volume from the saved campaign.

[GetDiskFreeSpaceExW](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-getdiskfreespaceexw)
supplies the bytes available to the caller and the total free bytes
on that volume. Quotas can make those numbers differ. The private
`kn.page_volume_space.v1` object records both as unsigned decimal
strings at each endpoint. A failed query leaves that endpoint null.
No directory name, volume identifier or device serial is recorded.

[Replay](BENCHMARK_CORPUS.md#check-space-on-the-page-volume) validates
the object only in a mixed v11 pressure trial. The receipt digest
covers the original bytes including the measurements. The duplicate
check excludes this optional object within and across series so a
change in available bytes alone cannot create a second workload
observation. This context leaves all six limits, pairing and file
durability unchanged.

#### Earlier flushes and late pages

For each page whose close is strictly later than read start plus
the registered limit, [backlog replay](BENCHMARK_CORPUS.md#trace-earlier-flushes)
keeps two windows. The full queue runs from enqueue to dispatch.
The overdue part starts at the later of enqueue and the deadline.
Both exclude dispatch and ignore empty intervals. A page can miss
the limit during its own write and have an empty overdue queue.

Within a window the reader counts a page once per phase it intersects.
It also counts the pages waiting during each earlier flush, including
a flush by a page that closed on time. The writer is serial. Once a
page starts waiting inside a flush it stays queued through the end of
that flush. Sorted start and dispatch times give the number already
waiting and the number joining. Prefix sums of join times give the
sum of individual waits. The first overlap through the end of the
flush gives the elapsed time covered by at least one wait.

The sum charged to earlier flushes must match the per-page phase
breakdown in each window. The elapsed time covered after deadlines
must also match the independent [queue depth sweep](#concurrent-waits-of-overdue-pages).
The reader adds elapsed times across runs only after intersecting
each writer's own timeline. This analysis leaves file order, flushes,
acknowledgements, shutdown and the registered limits unchanged.

#### Concurrent waits of overdue pages

The [backlog reader](BENCHMARK_CORPUS.md#compare-concurrent-waits-of-overdue-pages)
starts each interval at the later of enqueue and the page's read-to-close
deadline. It stops at dispatch. A page that first becomes late during
its own write contributes no queue interval. A dispatch on the starting
tick also contributes nothing.

Each positive interval adds one waiting page at its start and removes
one at its end. Changes on a shared tick take effect together. Within
each run the reader divides the timeline at these ticks and intersects
each occupied span with the writer's [service intervals](#time-ahead-of-a-queued-page).
It counts each writer microsecond once in the union. Weighting each
phase by its simultaneous page count must reproduce the corresponding
`overrun_waiting_us` value across all pages.

| Measure | Meaning within a run |
| --- | --- |
| `waiting_pages` | Pages with positive queue time past their deadline |
| `page_wait_us` | Sum of those pages' overdue waits |
| `union_us` | Time with at least one such page waiting |
| `shared_us` | Part of the union with two or more pages waiting |
| `repeated_us` | Page wait sum minus the union |
| `peak_waiting_pages` | Largest simultaneous count over a positive interval |

Three pages waiting together for 10 µs contribute 30 µs of page wait,
10 µs each of union and shared time, and 20 µs of repeated time.
Across recordings the reader sums the durations and takes the maximum
peak. The clocks of different runs are independent.

### Time ahead of a queued page

The [backlog reader](BENCHMARK_CORPUS.md#explain-a-page-backlog)
replays the frozen paired series. It rechecks the digest when it
reopens each accepted recording. It reports the same missing slots
and the same six-limit verdict as the paired reader.

Use the mixed trial's steady clock to split the interval from read
start to successful close into three parts. The first runs through
enqueue. The second runs from enqueue to dispatch. The third covers
the page's own preparation, write, flush and close. Reporting for that
page falls outside the interval.

For the second part, intersect each page's queue interval with the
serial writer's work. Earlier pages contribute dispatch to write
start (`prepare`), the write, the gap to flush, the flush, the gap to
close and the time from close to writer return. The last part is split
at diagnostic pressure entry and resumption. Image reads, evidence
bundles and sweep manifests occupy separate intervals. A manifest
starts at its recorded start, after any interleaved job. Time before
the first dispatch and time between jobs stay separate. Neither tells
us whether the writer was runnable.

Each intersection ends at the earlier of dispatch and the end of
the service interval. Touching endpoints contribute zero. Compare
`writer_work_us`, which counts each interval once, with
`page_queue_parts_us`, which counts the overlapping duration once
per waiting page. The latter can exceed total elapsed time.

There are two ways to inspect the part spent waiting for diagnostic
space. `writer_pressure_parts_us` counts the writer's waits once.
`queue_pressure_parts_us` first clips each of those waits to the
page's queue interval. Each breakdown separates the time before and
after the consumer deadline for notice, due and end waits. End waits
include the return to shared state. Expired entries add no condition
time. Time outside the recorded calls stays in `outside`. These parts
sum to the pressure term already included in the corresponding total.
Overlap alone does not identify a wake source.

An observed slot's `end_wait_drains` links a writer wait to each
overlapping [stop-only wait](#stop-only-waits). Identify a row by
`after_turn`, `wait_request` and `writer_page` within that slot.
The first number counts ordinary **and** extra turns through the
ordinary turn just completed. The second counts all requests in that
window, starting at one. A consumer can ask to wait again after a
timeout. Sum the intersections, but count the next turn's work just
once per `after_turn`. The times cover entry to deadline, deadline to
wake, and wake to return, clipped to that writer wait. These are
writer intervals. A queued page may see only part of one.

The next turn's event calls start at the drain count recorded on
idle entry. Each call has its own allowance, elapsed time, exit and
removal count. The list stays empty if no event stage ran. The
last decision samples depth before its selection. A null selection
marks a terminal check when there is a depth. This sample need
not match the depth later observed by the writer. When the writer
starts waiting strictly after idle entry, the change in depth plus
the change in cumulative removals gives admissions between those
two locked observations. Earlier or tied starts leave that calculation
unavailable.

`crossing_to_sample_us` covers non-shutdown removals from depth 384.
It measures elapsed time from the locked removal to the start of
the first recording-thread CPU query. `at_resume` counts the last
crossing identified by each resumed writer. `other` includes any
earlier crossing in the same wait. Neither group measures when a
signal was delivered, CPU time or scheduler preemption. The count
above 1 ms is descriptive and does not change the six registered
limits.

### Time to scheduled image reads

The [backlog reader](BENCHMARK_CORPUS.md#compare-scheduled-image-reads)
uses the mixed trial's three page milestones. Each marks the return
of the writer's page callback. The matching read is the start of the
first read for that scheduled image. The initial image precedes
writer startup and has no page milestone. It still supplies the
preceding bundle call for the first scheduled image.

`writer_offsets_us` measures each endpoint from entry to the
writer-start call in the same recording. The initial bundle can
have negative offsets. Subtract the page offset from the first-read
offset to recover `page_to_read_us`. Compare the offsets separately
to see whether the page moved earlier, the read moved later, or
both. Clock origins are local to a run.

The [seven admission intervals](COMMAND_REFERENCE.md#inspect-analysis-waits)
cover one page-to-read interval. The first, `prior_bundle_us`, ends
when the preceding bundle callback returns and is zero if the page
returned later. Split it at the start of that callback.

- `before_prior_call_us` runs from the page milestone to the start of
  the preceding callback, if the milestone came first.
- `in_prior_call_us` counts only the portion of that callback after
  the page milestone. The full call lasts `prior_call_us`, including
  any part before the page returned.

`prior_consumer_us` partitions the same first interval by observed
consumer activity. It can include more than one bundle callback.
The `bundle` entry counts every intersecting call on that thread.
The writer's later file work belongs to a separate timeline.
`events` includes diagnostic accounting and any status record.
Waits split at their deadlines. Stop-only waits also split at wake
so that `end_relock` covers the return to shared state. Expired
requests contribute zero. Gaps stay in `unassigned`. These measures
cannot establish which thread was running.

The three waits can overlap. The reader sweeps their start and end
times together, counting coincident endpoints at the same instant.
`image_occupancy_us` records how long exactly one, two or three
images awaited their first read. The sum of these durations is
`union_us`. Counting once per image adds `repeated_us`, the duration
with two images plus twice the duration with three. Their sum
recovers the total of the three waits. Compute the union within
each run before adding across runs.

### Diagnostic events at shutdown

In the [owned pressure fixture](BENCHMARK_CORPUS.md#register-mixed-load-limits)
the last ordinary turn can finish with an empty queue. The writer can
still refill it during the following idle interval. The page writer
checks the throttle **before** posting the capture event. It posts a
separate timing receipt afterwards. A last pair can leave 384 events
without another page to encounter the throttle.

The completion poll sees traversal, job counts and sweep completion.
The capture worker can still owe its traversal record. The writer can
still owe the last job receipt. The consumer samples depth, removal
count, completed drain count and time under the queue lock. It does
this inside each ordinary poll, after each event callback, before each
idle interval, after each join and after the final drain. Only the last
sample of each kind and the completion poll are kept. The samples add
no service opportunity. The consumer performs no removals between the
completion poll and the final drain in this fixture.

The [reader](../tools/analyze-analysis-load.py) checks the samples
against the caller and scheduler records. In this lossless FIFO, the
number of arrivals at any sample is removals plus depth. A pop carries
the depth before removal. These counts order equal clock readings.
The writer posts each job result followed by its receipt. A manifest
follows its image and any intervening job. The traversal record is the
only event from the other producer. Its ring sequence locates the
corresponding pop. The reader checks the final receipt's sequence,
each page's depth at insertion and the possible time of every enqueue.
Only the two outstanding records can follow the completion sample.
Neither can arrive after its producer has joined.

The [reported intervals](COMMAND_REFERENCE.md#inspect-analysis-waits)
describe the fixture's shutdown. A running monitor can also drain
events while waiting for its workers to finish. Its stop latency needs
separate measurement.

#### Queue depth and writer waits after an extra turn

The [backlog reader](BENCHMARK_CORPUS.md#compare-writer-waits-after-extra-turns)
uses the first attempted stop-only wait in each extra turn's window.
There is no consumer removal from the end of that turn through window
exit. Subtract the turn's cumulative pop count from all insertions
through its final tick to get an upper bound on the depth. For the
lower bound exclude that tick, then retain at least the depth observed
after the last pop or at idle entry if there was no pop. The final
selection can raise that lower bound.

Both bounds must agree on the class. An empty queue has no entries,
`below_throttle` has 1–383 and `throttled` has at least 384. A tie
across classes gives `ambiguous`. Without insertion clocks the reader
leaves occupancy null. It still measures writer time.

If an extra turn ended throttled after removing events, check the
depth immediately after the last pop. A depth of 384 or more means
the queue stayed throttled after that pop. Otherwise, for a total of
*N* pops, insertion *N* + 384 in one-based FIFO order restored the
threshold. Compare its time with the last pop and record boundaries.
A tie gives `boundary`. The observation interval runs from the end of
identity preparation to the [observation decision](#observation-fields-in-the-event-ring)
and any expansion during preparation.
These are elapsed intervals. They can include time off CPU.

The writer's locked pop cursor identifies the first subsequent pop.
Intersect the wait up to that pop with each interval from extra turn
return through window exit. Split each positive overlap at the first
steady deadline and first wake. A repeated wait stays in the interval
after that wake. Count the prefix, any gaps between matching windows
and the time from the last exit to the pop once per page. A wait that
only touches a boundary contributes no overlap. All these parts and
the unmatched waits sum to the registered time to first pop. Time
from that pop to writer resume is separate.

#### Arrivals before the next deadline

In the mixed pressure self-test on current main, each successful
diagnostic insertion records its steady clock and the preceding depth
under the queue lock. Its zero-based FIFO position is the number of
removals so far plus that depth. The capture worker and the writer
share this order even if their readings tie. Before starting the
producers, the fixture allocates 2,068 writer slots plus one slot
per traversal. It reads them after both joins. The running monitor
keeps no per-insertion history.

The [reader](COMMAND_REFERENCE.md#inspect-analysis-waits) checks
each reading against the original producer interval and any recorded
crossing from 255 to 256. It then replays insertions and removals
against locked observations. It also checks each stage selection.
The depth sample falls between the previous callback or turn start
and the decision timestamp. Events inserted strictly before that
interval must already count. Events inserted strictly after it cannot
count. A push can precede its notification.

Count arrivals strictly after an extra turn returns and strictly
before the first attempted [stop-only wait](#stop-only-waits) reaches
its steady deadline. A request skipped on entry adds no measurement.
If the consumer waits again, the turn still contributes once. The
report keeps insertions on the two endpoint ticks separately.
`queued_before_deadline` equals all insertions strictly before that
deadline less all removals through the turn. It includes any older
events still queued. These readings cannot tell when a thread became
runnable.

#### Shutdown limit during an end wait

For each [post-turn interval](#queue-depth-and-writer-waits-after-an-extra-turn)
with insertion clocks, compare queue depth with the plan's
`shutdown_pops` limit. The comparison is strict. For a limit of 256,
the 257th pending event exceeds it. With *N* completed removals and a
limit of *L*, look for admission *N + L + 1* in FIFO order. No removal
can intervene between turn return and the first wake. If the next
removal and a later insertion share the wake tick, its locked depth
caps how many admissions could have preceded that removal.

| `crossing_phase` | Observation through the first wake |
| --- | --- |
| `over_at_return` | The lower bound at turn return already exceeds the limit. The earlier crossing time is unknown. |
| `turn_tick` | The decisive insertion shares the return tick and its order is uncertain. |
| `before_deadline` | Strictly after turn return and before the deadline |
| `deadline_tick` | On the deadline, including a coincident wake |
| `after_deadline` | Strictly between deadline and wake |
| `wake_tick` | On a distinct wake tick, with uncertain order |
| `not_seen` | No eligible excess through the first wake |

`turn_to_crossing_us` is null for `over_at_return` and `not_seen`.
`remaining_us` runs from turn return to the first attempted end
deadline. The two `above_` durations split the time above the limit
at that deadline and stop at the first wake. A boundary tick adds no
duration. The wake depth bounds exclude or include eligible ties.
The limit serves as a reference here. Only the measured shutdown
removals determine the [registered result](BENCHMARK_CORPUS.md#compare-queue-depth-with-the-shutdown-limit).

For an actual excess, the first over-limit survivor has ordinal
*removals before shutdown + L + 1*. It can have arrived before the
last turn, or after the first wake. The reader checks the remaining
population against the locked sample after both producers joined.

#### When the diagnostic budget expires

The [backlog reader](BENCHMARK_CORPUS.md#inspect-diagnostic-budget-expiry)
pairs each ordinary or extra diagnostic dispatch with its drain in
rotation order. A turn can skip diagnostics. The final shutdown drain
has no finite allowance. Earlier drain formats lack the steady
[budget checks](#first-diagnostic-budget-check) and have a null
`diagnostic_budgets` result.

For a v3 drain, expiry falls at the start of the drain plus its
allowance in microseconds. Use the actual allowance for that dispatch.
An empty queue or the removal cap can end the drain without a denied
budget check. Those drains count in the population and have a null
`budget_expiry`. Only a budget exit measures the interval from expiry
to the first denied check. It excludes the subsequent flush, accounting
and status work. A zero interval is a measured result.

If the first check denies service, split excess time between preparation
and the first check. Otherwise the last admitted pop began before expiry,
and every earlier record finished before that decision. Split excess time
at the [lock readings](#before-a-diagnostic-removal) when present,
at the removal, [handoff readings](#from-queue-removal-to-record-entry),
record entry, record return and denied check. Older inputs without
handoff readings combine removal to record entry. A deadline tied with
a reading has phase `boundary`. The durations still partition the interval.

The first timestamp after unlock can be late. When another insertion
proves that the mutex was already free, intersect the minimum time after
unlock with the excess portion through that timestamp. The lower bound is part of this
duration. Adding it again would double count time. Zero means that
no positive lower bound was established. Missing clocks yield null.

With insertion clocks, count admissions strictly before expiry minus
**actual** removals strictly before expiry. Count insertions and
removals on the tick separately. A pop admitted before expiry may
still be in the queue then. Compare the same tick with the FIFO
suffix left for [shutdown](#which-events-remain-at-shutdown).
The first excess offset uses the registered shutdown limit. A negative
offset means the first survivor beyond that limit had already arrived.
A transient queue depth above the limit alone cannot establish a
shutdown breach.

For each overrun, report concurrent producer insertions, overlapping
writer waits and any [cycle](#cycle-samples-during-a-late-wake) or
[state samples](#consumer-state-samples-during-a-late-wake) strictly
inside the interval. State offsets start at expiry. This comparison
involves no wake notification. These observations cannot distinguish
continuous execution from preemption between queries.

#### Time in the diagnostic queue

The [backlog reader](BENCHMARK_CORPUS.md#measure-diagnostic-queue-time)
measures every diagnostic in an owned pressure run with locked
insertion times. FIFO admission *i* pairs with removal *i*, even
on tied clocks. Its queue time starts at insertion and ends at
removal. It excludes both the producer's earlier wait for space and
the consumer's later work to record this event.

A removal belongs to the ordinary rotation, the single extra turn
in a window, or the final drain after producer shutdown. An extra
turn may skip the diagnostic stage. Each group and the combined
population report the sample count, total, maximum and nearest-rank
percentiles in microseconds. The arm pools individual events across
timed runs. An empty group has no maximum. A zero duration counts.

Intersect each event's lifetime with the consumer's actual wait
requests. A skipped request contributes nothing. Split the time at
the gate wake before evaluating the request's steady deadline.

| Field in `diagnostic_wait_parts_us` | Portion of this event's queue time |
| --- | --- |
| `until_deadline` | Wait entry to the earlier of deadline and wake |
| `late_wake` | Deadline to a later gate wake |
| `relock` | Wake to the return under the state mutex, including an early wake |
| `unknown_wake` | Inside a wait without a recorded gate wake |
| `outside` | Outside all measured waits |

The sum equals queue time. A wait can hold up many events at once.
Their sum measures accumulated delay across events. It can exceed
the elapsed time of the run. The [oldest event](VALIDATION.md#diagnostic-queue-time-on-2026-12-17)
keeps each overlapping request with its reason, wake outcome and
clipped durations. A first post during relock cannot have caused
the earlier wake. The measurements do not identify a scheduler cause.

#### Final survivors at the wait boundaries

Use the [final interval](#arrivals-before-the-next-deadline) selected
by the existing refill report. With an extra turn, use the first
attempted end wait after it. Otherwise use the last attempted request
if it is the final request and its return reached its deadline. There
may be no comparable request.

For each of the deadline, gate wake and mutex return, count the
surviving admissions strictly before, on and strictly after that
reading. These counts describe the final FIFO suffix. They need not
equal the live queue depth at the reading. Compare the first excess
admission independently with all three readings. An early wake can
precede the deadline, and equal timestamps give no order. Missing
insertion times, a missing request or an unmeasured wake leave the
affected comparison unknown. The registered removal count still
determines whether the run exceeded its limit.

#### Which events remain at shutdown

In the [paired comparison](BENCHMARK_CORPUS.md#trace-events-left-for-shutdown),
each of the final removals belongs to exactly one group. Subtract the
number of removals before cleanup from the cumulative admissions at
a locked sample and clamp negative results to zero. That gives the
count of events from this sample that survived. Take the differences
between successive counts.

| Field in `shutdown_origin_totals` | When the surviving events arrived |
| --- | --- |
| `carried_into_idle` | By entry to the final idle window |
| `through_extra_callback` | After entry through the return of the extra turn's event callback, if it ran |
| `through_completion_poll` | After the later of those two samples through the completion poll |
| `through_capture_join` | After that poll through the capture worker join |
| `through_writer_join` | After the capture worker join through the writer join |

A callback from an earlier turn can precede the final idle window.
In that case the second group is empty. Join intervals describe when
the event arrived. They do not identify the producer. This accounting
uses the existing locked samples and works without insertion times.

### Analysis work during idle waits

The worker normally leaves 200 ms between the end of one discovery
cycle and the start of the next, or 50 ms during mapper watch. When
both ordinary boundaries return, a file result, a
[waiting page writer](#page-writer-pressure) or a
[diagnostic backlog](#diagnostic-backlog) can give the worker
**one additional analysis turn** within that interval. Discovery
still waits for the original interval to finish. A failure in either
ordinary boundary suppresses the extra turn for that interval.

Each preparation queue sets its own bit after publishing a ready result.
The first notification stays pending even if it arrives before the wait
starts. Further notices for the same queue coalesce until the worker
claims the bits. The wait mutex protects the bits and the stop flag.
The worker releases it before consulting either queue or invoking any
stage. An expired result or an already consumed notification cannot
start a turn. A metadata pickup can leave a [pending file request](#deferred-file-requests)
when a diagnostic drain spends its budget. If a fresh notice arrives during the
extra turn it remains pending for a later interval. Stop interrupts
the wait, including the remainder after an extra turn. Session reset
clears the notices and statistics after joining the workers.

The worker observes `NextImageSweepMs` before taking file hints. A notice
does not select an image. The same cursor, stage dependencies, live
source checks and per-item validation apply. Another ready stage can
consume the remaining time. For each selection the scheduler uses
the smallest of the stage allowance, the slice cap, the remaining
250 ms turn budget and the time until the original wait would end.
An exhausted turn preserves the cursor. An in-flight callback can
still run past that deadline. The ordinary worker loop never starts
a second discovery pass just because a file is ready.

`analysis_scheduling_json.deadline_limited_turns` counts turns that
started with less than 250 ms available because of this deadline.
`exhausted_turns`, `turn_overruns` and stage deferrals apply to the
effective budget. The maximum normal budget stays at 250 ms.

The private `coverage.pipeline` field `analysis_idle_json` reports
cumulative `kn.analysis_idle.v4` counters in the scheduler clock domain.

| Fields | Interpretation |
| --- | --- |
| `windows`, `completed`, `interrupted`, `suppressed` | Started intervals, intervals ending at or after the deadline, stop interruptions and intervals disabled by ordinary failures. Suppressed intervals can also complete or be interrupted. |
| `metadata_signals`, `content_signals`, `coalesced` | Notifications accepted before stop and repeated signals for an already pending queue. |
| `claims`, `stale`, `late`, `cancelled` | Claims of one or both bits and claims without a turn due to no remaining result, elapsed deadline or a stop during the queue check. |
| `backlog_windows`, `backlog_turns` | Healthy intervals entered with unfinished diagnostic work meeting the retry threshold, and turns started for that reason. A notice may use the opportunity first. |
| `fill_windows`, `fill_turns` | Intervals in which the consumer observed a fresh crossing before giving up the opportunity, and turns started for that reason. A crossing can coincide with a notice or be observed too late. |
| `turns`, `faults`, `overruns` | Extra calls, failed calls and calls returning past the idle deadline. No counter establishes a successful read. |
| `wait`, `signal_to_claim`, `service` | Per-window wait outside result checks and callbacks, time from the first latched signal to the claim, and elapsed extra calls. |
| `waiting` | A wait is in progress at the time of the snapshot. |

A snapshot taken during a turn includes its start count. Duration
samples appear only after return. A claim may combine several results.
Use [queue transfer measurements](#image-preparation-and-delivery)
for file timings and the [owned idle test](COMMAND_REFERENCE.md#check-analysis-idle-wakeups)
for first reads.

### Diagnostic backlog

After an ordinary analysis call returns, the consumer may use the
existing idle turn if at least 256 of 512 diagnostic slots are occupied
at entry. Discovery can run between the call and the wait. In that
gap the queue can reach half capacity even if the ordinary turn saw
no events or drained the queue to empty. Waiting for a new crossing
in this state could leave the queue unattended for the whole interval.

The consumer samples depth and pop count under the queue lock before
acquiring the idle mutex. It consumes the opportunity at that sample,
even below 256. A new analysis boundary or session reset clears it.
An exception or an extra turn cannot grant a retry. Stop, writer
shutdown and a failed worker iteration suppress the entry retry.

The v4 ledger identifies this rule with `backlog_policy` set to
`ordinary_return`. For v2 and v3, replay still requires the ordinary
diagnostic drain to have exhausted its time budget. See the
[entry controls](VALIDATION.md#idle-entry-backlog-on-2026-12-17).

If the queue starts below 256, the consumer can instead react to a
successful insertion that brings it to 256 or more. A layout notice
and up to 16 leads enter as one batch. A batch can take the queue
from 254 to 271 without an observable intermediate depth. The queue
rolls back an incomplete append, preserving FIFO order and the previous
peak. Only a committed nonempty insertion records
the cumulative pop count and a steady timestamp under the queue lock.
The producer releases that lock before posting to the idle waiter.
A rejected insertion never posts. A delayed producer cannot overwrite
a crossing with a larger pop count.

The consumer samples depth and pop count together before entering
the wait. It accepts a crossing only at that same pop count. A
post between the sample and the wait stays visible, even if the
producer finishes before the consumer registers. A pop invalidates
the old crossing. Session reset clears the saved crossing after join.
The notification can end a notice wait. It cannot interrupt a wait
for file eligibility or the remaining wait after a turn.

The worker first checks writer notices and file results due within
the interval. It can still serve local work after a stale claim. A
file due beyond the interval stays pending. Before waiting for another
notice, the worker checks stop and expiry, then runs the usual rotation
with the original deadline if a retry is available. It releases the idle
mutex for service. A turn does not guarantee a diagnostic dispatch or
an empty queue. The worker can only wait for stop or expiry afterwards.

A local turn adds a service sample and increments `turns` and either
`backlog_turns` for work at entry or `fill_turns` for a new crossing.
It contributes no file or writer claim or signal latency. Once the
consumer has finished, claims plus local turns equal all turns plus
stale, late and cancelled claims. The owned
[pressure recording](COMMAND_REFERENCE.md#inspect-analysis-waits)
records each entry position and the insertion, post and observation
times for crossings the consumer saw. Replay checks the FIFO position
and producer interval before attributing the turn.

#### Earlier notification in the owned workload

The [one-build comparison](BENCHMARK_CORPUS.md#compare-two-queue-depths-on-one-build)
changes the consumer trigger in the mixed `pressure-early` trial.
The [sampled variant](BENCHMARK_CORPUS.md#compare-queue-depths-with-state-samples)
uses the same trigger in `pressure-early-state` and `pressure-held-state`.
The fixture sets it to 128 before it starts the producers. The same
threshold governs the retry at entry, registration below the threshold
and the producer's first crossing since the last pop. A batch can cross
in one insertion. The producer posts after releasing the queue lock.
Reset after join restores 256. The live worker keeps 256 throughout.

The 512 slots, writer pressure at 384, writer wake batching, priority
of stop and the single extra turn remain unchanged. A turn still
uses the original deadline and at most 25 ms per diagnostic dispatch.
An earlier turn can leave more time for the queue to refill. Once
that turn ends, a fresh crossing cannot start another one in the same
idle window.

The mixed v11 recording uses the string `128` in `diagnostic_fill_depth`.
Other modes and control trials omit the field. The reader requires
the ordinary return policy and the locked admissions for this trial.
For a fresh crossing after P pops, the one-based admission number
is P + 128 and the preceding depth is 127. The default is P + 256
at depth 255. Replay checks the producer interval and insertion
even when timestamps tie. If a producer completed during an active
wait, a missing crossing cannot be explained by a late post.

#### Consumer sampling at a fixed queue depth

The [observer cost comparison](BENCHMARK_CORPUS.md#compare-consumer-sampling-at-depth-128)
on current main holds the trigger at 128, with immediate service on
both sides. Plan v9 uses the same executable for all slots. It alternates
`pressure-early` and `pressure-early-state` in ABBA blocks. These
modes share the admissions and publication clocks, stop priority,
one extra turn per window and the diagnostic dispatch budget.

The candidate adds the 5 ms cycle and thread state sampler, dispatch
readings and [observer clocks](#time-inside-a-state-observation).
The baseline has no samples. Both reports carry the per-side sampling
periods and `observer_timing_required_by_side`. The baseline periods
are null. Replay rejects a profile on the baseline and missing dispatch
or timing records on the candidate. A missing or invalid slot keeps its
place and prevents a delta for its own pair.

A difference measures the combined observation workload and any
variation between those two runs. Compare both run orders and each
arm's absolute limits. Only the observed arm can provide state
evidence about its own waits.

#### Timing a fresh fill in the owned workload

The live worker and `idle-load pressure` take the first free opportunity.
The [midpoint experiment](BENCHMARK_CORPUS.md#compare-fill-timing-on-one-build)
changes only a fresh crossing in the owned workload. An idle worker that
has observed the crossing waits for a file or writer notice until 100 ms
from the internal start of the 200 ms interval. A crossing first observed
at or after that tick adds no delay. A backlog present at entry keeps
the normal retry policy.

The worker disarms the observed crossing while it waits. Stop still
wins. A writer can interrupt immediately. File readiness still uses
the original sweep time. After a stale claim the worker reuses the
same midpoint. A current claim consumes the single turn, even when
the worker has already observed a fill. The absolute end and the
25 ms diagnostic allowance stay fixed. A late wake can still lose
the opportunity.

The recording marks the mixed trial with `fill_not_before_ms` set to
the string `100`. A shortened `notice` wait needs a matching crossing
observed by the decision time. Its first post can only be a file
or a writer. Replay checks both clocks and rejects an early local
fill turn. A turn started by a notice can precede the midpoint.

#### Timing entry backlog and fresh fills together

The [two-trigger experiment](BENCHMARK_CORPUS.md#compare-when-to-use-the-extra-turn)
keeps the notification threshold at 128 in both modes. In
`pressure-held-state` the consumer can reserve its single idle turn
until 100 ms after the start of a 200 ms window. The reservation
applies to a queue already eligible at entry and to a fresh crossing
observed during the window. Both use the same absolute midpoint.
A late observation never extends the window.

Only a local diagnostic retry waits for that tick. The worker keeps
the original stop, file and writer predicates. A current notice
can use the turn earlier. A stale claim leaves the original midpoint
in place. While holding work, the worker does not arm another fill
wake. The turn keeps the original window deadline and the diagnostic
budget stays at most 25 ms.

The mixed receipt records `diagnostic_not_before_ms` as the string
`100`. This mode requires state and dispatch observations and the
observer’s query and sleep clocks. A short notice wait must follow
an eligible entry or an observed fill. There may be no claims
before or after local service. Replay uses the turn boundary to
separate the two waits even when their claim counts match. Once
the turn is spent, only stop can interrupt the remaining wait.

### Image preparation and delivery

#### Content worker expiry checks

A content worker computes its next check under the queue mutex.
It starts with the 5,000 ms ready lifetime. When a peer is running,
the wait is capped at 100 ms because that peer may already have
finished a load and still be waiting for the mutex. Only published
results have stable finish times. For each ready result the worker
subtracts its age from the lifetime and keeps the shortest remaining
time. Results can finish and publish in different orders. A result
already due gives a zero delay. A finish time ahead of the current
tick bounds the next check to 100 ms.

The worker samples the steady clock before reading the lease tick
and adds the computed duration once. Retries use the same deadline.
The existing predicate rechecks expiry using `GetTickCount64`, stop
and available work before sleeping and on wake. Submissions and slot
releases can interrupt the timed wait. Metadata workers continue to
wait on their predicate without a timer.

An empty pool retains a finite wake time. If no load is running
under the lock, a later submission cannot finish before the sample.
Even if a peer handles all subsequent requests, this check was
scheduled no later than one lease lifetime from the sample.
The system can delay execution after the deadline. A consumer
still checks expiry under the lock before taking a result.

#### Preparation worker notifications

The metadata and content pools each have two workers. Running jobs
and ready results share four slots. A worker can start a queued job
when at least one slot is free. Under the queue lock, submission and
slot release check this predicate and the running worker count.
Publication moves a job from running to ready without freeing a slot.
It still alerts the analysis consumer through its own idle channel.

A take or a ready abandonment releases one slot. Each can signal
one worker, even when two releases precede either worker's return.
Removing an unstarted job frees no output slot. A cancelled load
releases its slot when the worker finishes. One expiry pass can free
several slots and wake both workers. [Content worker expiry checks](#content-worker-expiry-checks)
continue even without a notification. Stop, startup failure and
worker failure still wake all waiters regardless of pending work.

Submission records the waiter count and whether this request is the
only resident entry. It signals a worker under the queue lock if the
predicate allows dispatch. The submitter copies its ticket and drops
its reference before unlocking. The consumer can then transfer or
discard the result before the submitter returns, with no file lease
held by the submitter. Reset and destruction require all producers and
readers to have stopped.

`worker_waiters` counts workers registered inside the condition wait
at the snapshot, including workers waiting to reacquire the queue lock.
`worker_signals` (`kn.preparation_worker_signals.v1`) counts notification
calls on submission, take, ready abandonment, completion of cancelled
work and expiry. Each broadcast counts once. These counters exclude
shutdown and fault broadcasts. They cannot establish that a particular
thread woke or ran. Reset clears the counters after join.

#### Preparation worker dispatch

Each pool reports `worker_dispatch` (`kn.preparation_dispatch.v1`) in
collector steady microseconds. It counts a job at worker start, including
running jobs and later failures, expiry and shutdown. A cancellation
before start contributes nothing. Invalid clock order or an overflowing
sum increments `invalid` and contributes no sample. All counters and
durations are unsigned decimal strings. The three sums cover queue
admission through start.

| Field | Interval |
| --- | --- |
| `queue_to_release_us` | Queue timestamp to the submitter's final timestamp under the lock |
| `release_to_pick_us` | That timestamp to the worker's start of selection under the lock |
| `pick_to_start_us` | Selection through the start of this job, including fair ordering and queue removal |

The first interval includes any submit notification. The middle
interval includes the end of the critical section, any backlog,
capacity waits, scheduling delay and lock acquisition. Neither
isolates the cost of waking a worker. `sole_requests` counts
submissions with no other resident entry in the pool. `signalled`
counts jobs for which submission notified a worker. `with_waiters`
counts those with at least one registered waiter. All three refer
to the sampled jobs and use state at submission. `longest` retains
the first start with the greatest sum, with its ticket, episode,
three intervals, waiter count and boolean flags. It is null before
the first valid sample. See [delivery clocks](#delivery-clocks)
for the separate population of transferred results.

#### Delivery clocks

Both `image_reference_preparation_json` (metadata) and
`image_content_preparation_json` (file content) include
`preparation_delivery`. Each queue records one transfer when the consumer
removes a result under the queue lock. The counters are cumulative until
reset. `prepared` counts successful file operations and `other` counts
the remaining transferred outcomes. A prepared result may still fail the
consumer's identity or episode check. Neither counter proves that a target
read took place.

For each group, `samples` counts transfers with valid intervals.
`invalid` counts reversed clocks or additions that would overflow.
The four sums use the same steady clock in microseconds.

| Field | Start | End |
| --- | --- | --- |
| `queue_us` | Admission under lock | Worker dispatch under lock |
| `worker_us` | Dispatch | Load and result processing complete |
| `publish_us` | Result complete | Ready list updated under lock |
| `ready_to_take_us` | Ready list updated | Consumer removes result under lock |

Queueing time can include waits for free result slots. Publishing can
include waiting to reacquire the lock. The last interval includes any
delay before the consumer can run. An expired, cancelled or discarded
request that never reaches the consumer adds no transfer. The existing
`ready_to_consumer` histogram still uses millisecond ticks from worker
completion to disposition. It has different endpoints. Expiry, retries
and dispatch budgets still use the original clock.

The [preparation test](COMMAND_REFERENCE.md#compare-image-preparation)
ties each metadata and content transfer to the same retained episode.
Only the private test records individual steady clock readings. Each
queue keeps a single last transfer for this check. No per-image history
accumulates in the collector.

The [console reference fixture](VALIDATION.md#console-reference-timing-on-2026-12-23)
uses a single consumer after a reset. It matches both ticket and retention
episode before computing intervals. For a pending ticket the inspector
holds the queue lock and reads only the fields written at submission and
dispatch. The worker writes its finish time outside that lock. The inspector
reads that field only for a published result. It never waits for completion,
takes a result, expires entries or wakes a worker. A timeout records the state seen at
inspection, which may have advanced since the deadline.

#### File identity before queue admission

The console fixture lends the lookup a stack record for the duration of
one call. No worker retains it. On a cached lookup the caller records the
start and return of the file open, the end of the identity comparison
and the return from closing the handle. It marks the call to `Submit`
after invalidating the cached state and building the request. The matching
ticket supplies the queue timestamp. Production callers pass no record.

`CompareDiskFileIdentity` returns `Different` only after comparing a recorded
field. A missing handle, missing reference identity or failed information
query returns `Unavailable`. A mismatch in the first set of fields already
decides the comparison. Extended fields are required only if the first
set matches and the reference recorded them. Only `Same` permits reuse.
Either other result invalidates the cached entry and permits a retry.
The [append test](VALIDATION.md#reference-admission-on-2026-12-23)
also requires a successful close and an observed difference before it
accepts the newly prepared reference.

The two preparation modes have one producer of routine image records.
The fixture checks for a free routine slot before offering the next
comparison. A worker that has already removed a record from its queue
can still hold a slot. The writer releases that ticket after returning
from the image job and before publishing its manifest. A failed check
leaves other stages eligible. Only the writer can free slots in this
workload. The check reserves nothing and does not change admission,
retention limits or scheduling in the live collector.

### Observed ready intervals

Each stage in `analysis_scheduling_json` now includes `ready_service`.
The existing `dispatch_gap` covers all successive calls, including
unrelated arrivals after an idle period. The new counters measure
service while a stage remains ready **at successive scheduler checks**.
They cannot detect a queue that empties and refills between checks.

- `episodes` starts counting when work first satisfies the dependency,
  count and nonzero slice checks. New arrivals during an open interval
  retain the original `ready_since_ms`. An empty queue, a missing source
  or a task that is no longer due ends the interval.
- `first_dispatch` measures from that observation to the first attempt.
  `redispatch` measures between subsequent starts in the same interval.
  Both histograms use scheduler milliseconds. They include an attempt
  that fails, runs out of time or returns without removing any work.
- `closed_unserved` counts intervals that ended without a dispatch.
  `awaiting_first` indicates an open interval still waiting. The sum
  of these two counts and first dispatch samples equals `episodes`.
  A backward clock interrupts every open interval and increments its
  `clock_interruptions`, including an interval already served. A new
  turn after a reversal starts with a fresh observation.

The status task can make the event stage ready even with no queued
events. [Owned rotation replay](COMMAND_REFERENCE.md#replay-analysis-turns)
therefore also measures time to the first actual removal. The caller
uses the same stop and reentrancy guard, rotating cursor, turn and
slice budgets, pending checks and event handlers as the analysis thread.
It supplies its own due image input and one-page comparison, using the
selected allowance. This exercises the analysis boundary without
opening a device or running discovery. The live image source gate
remains in place.

The private trace keeps the scheduler's millisecond samples in selection
order. Separate steady microsecond samples bracket the caller, queue
removals, scan and publication. Batch ordinals order equal ticks.
Neither clock is subtracted from the other. The last pipeline report
provides the scheduler summary for replay. The final diagnostic drain
runs outside the rotation.

`--self-test analysis-scheduler` exercises the actual dispatcher and budgeted
queues with owned guarded mapping metadata and an absent native binding.
The standalone core and independent Python oracle cover fixed/growing arrivals,
churn, blocked/rejoining stages, due clocks, slow calls, exceptions, stop,
recursive entry, clock reversal and final-stage overruns. They establish the
stated cooperative policy, not measured native workload SLOs or completion of P09.

## Resumable discovery scheduling

The analysis worker schedules 26 scanner phases in ten groups. It preserves
each group's phase order and rotates eligible groups after each scanner, rather
than running a whole mapper/user group before considering other due work.
Readiness uses current local due clocks and cheap native-binding checks. The
runtime subscription needs an open device; other groups also require the symbol
binding. These checks do not qualify a loaded module, layout or target. Each
scanner retains its existing source, identity and evidence checks.

| Group | Ordered scanner phases |
| --- | --- |
| Runtime | Runtime provenance subscription |
| Hidden | Process cross-view qualification |
| Mapper | Remnants, pool images, unbacked driver objects, module inventory, image integrity, driver tamper, callbacks, callback lifecycle, platform evidence, input hooks, graphics dispatch, graphics references |
| Kernel pages | CPU integrity, orphan mapped pages |
| User | Stale-watch pruning, watch logging, process triage, handle tables, handle capabilities |
| Inline | Kernel inline patches |
| Threads | Kernel thread checks |
| Channels | Communication surfaces |
| Kernel images | Executable image discovery |
| Page candidates | Admitted executable-page candidates |

The user discovery phase shares one process observation per PID across name
watches, child watches and logging records during a pruning pass. A recorded
creation-time mismatch, an invalid PID or a reported exit can retire a
promoted entry. An access error alone leaves its status uncertain. Explicit PID
watches retain their independent membership.

The file-handle scanner samples the owner before and after a complete native
snapshot and skips an owner whose exit code indicates termination. The
handle-graph scanner retains its owner handle across the device scan and checks
the process wait state before accepting the result. Both record their process opens and closes in the observer timeline.
A promoted owner must match its recorded creation time. Each watch registration
owns its file history and graph cursor. Removing the watch discards that state.
A scan still in progress can publish its batch only if the same registration
and owner generation pass the final check. [Handle scan receipts](TIMELINE_COMMAND_USAGE.md#trace-a-watched-handle-scan)

KMON holds a limited-query handle for the subject when it attempts to change
process logging. Pruning, manual removal and shutdown can request cleanup only
for a generation with an earlier successful request in this controller.
A known mismatch retires the local record. An unresolved identity produces
a cleanup diagnostic. The handle pins the original process object through the
existing control path. [Windows process ID lifetime](https://devblogs.microsoft.com/oldnewthing/20110107-00/?p=11803)

The observer timeline retains each KMON process logging backend attempt with
the acquisition ID of that identity handle. It records the native return and
the mask submitted for each information class. For a driver call, it checks
the response size, PID, class and reported flags before accepting success.
The client holds the device connection lock from the epoch check through the
return. A request carrying an old epoch cannot act through a replacement handle.
The legacy class can echo the requested mask even though it handles only
read/write VM logging. Verification of the target's previous and final
settings requires a separate observation. [Logging request fields](TIMELINE_COMMAND_USAGE.md#inspect-kmon-process-logging-requests)

An ambiguous enable result stays with the watched process generation.
Subsequent scans can recheck identity but cannot submit another enable for
that generation or take cleanup ownership from that result. Losing query
access preserves this record. Removing the watch or ending the KMON session
retires it. If the same process is watched again, a new uncertain request gets
its own acquisition ID and retry diagnostic. These logging setters require
`STATUS_SUCCESS` for cleanup ownership.
A pending, timeout, informational or warning result keeps its raw status and
leaves completion open. [Microsoft NTSTATUS values](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-erref/596a1078-e883-4972-9bbc-49e60bebca55)

A discovery turn has a 250 ms cooperative budget that includes interleaved
analysis service between scanners. It admits at most one dispatch cycle per
group per turn. The worker first gives analysis its independent turn, then
discovery a turn; 250 ms is therefore not a bound on the entire worker loop.
Scanner-internal loops, nested analysis yields and native calls remain
nonpreemptible and can overrun. The outer policy cannot provide a wall-clock
revisit bound while a scanner itself remains blocked.

Each group retains its phase cursor, original cycle due time and separate
periodic/request clocks. Initial delay values and normal/watch interval values
are retained; the next periodic due time starts at the last scanner's return.
Actual cadence also includes waiting for other groups. Mapper events request both mapper and kernel-page
service; user memory follow-ups retain the two-second initial-phase cooldown.
Duplicate pending requests coalesce to their earliest due time. A request
received after cycle start remains for a later cycle, so urgent arrivals cannot
continually restart the current group's head or erase its unfinished tail.
Periodic rescheduling cannot overwrite that retained request.

Exceptions advance the failing scanner's phase and preserve later phases.
Failed cycles have separate counters/distributions. Analysis and discovery
boundaries handle exceptions independently, so a persistent analysis failure
cannot prevent discovery from being called. After an exception the
worker keeps its 50 or 200 ms delay. After both calls return it can
[service one preparation notice](#analysis-work-during-idle-waits)
within that interval. Stop observed
after selection but before scanner entry returns an explicit cancellation:
the selected phase and original cycle debt remain pending. Stop/reset does not
claim those phases were observed. Reset occurs only after the worker joins.

A scanner can also return `Continued`: its phase and original cycle due time
remain pending, but that group cannot dispatch again in the same turn. Other
groups and interleaved analysis can run. Continuations have separate service
samples and counters; they do not count as returned phases or completed cycles.

`coverage.pipeline.discovery_scheduling_json` carries private
`kn.discovery_scheduling.v1` diagnostics: phase attempts, returns, faults,
cancellations, continuations, actual service/gap distributions, partial cycles, due-to-first
dispatch, due-to-cycle return/failure, queued requests and budget deferrals.
An ordinary scanner return can itself mean unavailable, partial or rejected
target evidence; it is not successful target freshness. Completed worker turns
and completed dispatch cycles are not complete source sweeps. These clocks are
runtime diagnostics, not a durable timing journal or individual native API
latency. Clock reversal across turns cannot wrap a partial cycle's duration.

`--self-test discovery-scheduler` runs the actual worker with an unopened device,
owned requests, observed turn completion and joined cleanup. It verifies
readiness, mapper/follow-up admission, cancellation and restart without dispatching
native discovery phases. Its separate user-inventory fixture performs real
read-only Toolhelp/process queries and verifies snapshot ownership across
continuation, cancellation, restart and Stop. The core harness and independent oracle cover rotating
groups, unfinished tails, flooding, binding churn, mid-cycle requests, repeated
head faults, analysis-yield failure, stop/cancel, continuation and clock reversal. Loaded-native
scanner workloads, further scanner-internal continuation, successful per-target
debt and measured SLOs remain separate acceptance work.

### Resumable user process inventory

`ScanUserModeHostility` retains a worker-owned Toolhelp snapshot and the watch /
suspect input cohort across turns. Inventory work stops after 32 operations or
a cooperative 25 ms allowance, checked between operations. One operation can
read a row and resolve its process generation/path, merge a watch/suspect, or
advance an inventory phase. Snapshot creation, native calls, allocation and
initial input copying can overrun; this is not a hard deadline. No mutex or
borrowed image-reference window crosses the continuation boundary.

Each process query keeps a handle open through generation/path lookup and
PID-based fallback reads. A snapshot name is only a scheduling hint; an unknown
generation cannot inherit it as an image path. Suspect merges reject known
generation disagreement. The existing deep-scan handle/generation fence runs
again before target inspection. Snapshot creation failure, walk failure, caps,
cancellation and faults retain distinct incomplete diagnostics. Completion,
fault, stop after worker join, failed Start and restart close owned snapshots.

Only a completed, uncapped inventory can establish absence for cursor pruning.
An older inventory cannot retire layout leads or image-page state observed
since it started, even when the PID's generation differs. Unknown generations
and missing entries in partial inventories preserve pending layout leads.

`coverage.pipeline.user_inventory_json` carries private `kn.user_inventory.v1`
diagnostics for the latest inventory: original start/elapsed time, phase,
operation/query counts, step limit, completion/cap/cancellation/fault state,
service samples and overruns. Completed diagnostics freeze before deep scanning;
they are not a successful target revisit or a durable timing journal.

### Deep inspection above the process inventory limits

The inventory keeps metadata for up to 4,096 snapshot targets, 8,192 including
extra watched PIDs, and 12,288 including suspects. It reads the snapshot to its
end in the same bounded turns. After the snapshot slots fill, it only needs the
PID and a name hint from each subsequent row to choose a candidate. When the
inputs can exceed a limit, it also ranks the eligible watch and suspect PIDs in
bounded turns. A native end-of-snapshot and complete membership in retained
metadata are separate facts. Absence-based pruning still requires both.

On the first complete inventory that exceeds a limit, the first PID refused a
slot gets a deep inspection slot in its own priority tier. Subsequent capped inventories
choose the next eligible PID above the last reserved callback that actually
started. The upper bound is the highest eligible PID observed when that lap
began. When the interval is empty, selection returns to the smallest current
PID and sets a new upper bound. New PIDs above a lap's bound wait for the next
lap. New PIDs inside its remaining interval can participate. All three input
sources share this rotation. A PID denotes a scheduling position. Each
inspection still qualifies its process generation independently.

If the reserved PID fell outside its source's retained metadata, it takes the
last slot for that source. A later watch or matching suspect can recover the
displaced row with its pinned identity. An older suspect generation cannot
override that identity. The reservation costs one of the existing tier slots
within the eight-target cohort. Up to two urgent watches, four watches total,
six watches plus other priority targets, and two background targets retain
their respective budgets. The ordinary cursor advances past the PIDs it
actually selected. A partial or faulted walk cannot propose a new position.
Stop before the reserved callback preserves the preceding position.

Private inventory diagnostics report the previous and proposed lap positions.
`admission_deferred` counts metadata-capacity encounters in this inventory,
including displacements. Up to 32 scopes identify the input source, PID, known
generation, reason, first and latest step clocks, and event count. The displaced
row keeps a scope even when the sample is full. The unrepresented-event count
covers the rest. Duplicate rows can generate repeated
events, and a later input can admit a previously deferred PID. The deep-cohort
diagnostic records whether the reserved inspection passed its stop check. The
existing `oldest_age_ms` uses attempt times for interesting targets in retained
metadata. Measuring time until a successful observation requires separate
generation-qualified evidence.

### Resumable deep process inspections

After inventory and priority selection, `ScanUserModeHostility` retains the
selected cohort, original generation inventory, watch inputs, urgent-slot
assignment and per-target thread quotas. Selection returns before inspecting
its first target. Each later call dispatches at most one selected target through
`InspectUserTarget`, then yields to discovery and analysis. Native thread IDs
are collected lazily and shared within this cohort; their existing process and
thread identity/liveness fences still apply. A retained thread snapshot does
not establish a fresh, complete view of the running process.

`KmonUserDeepScheduling` records returned, identity-rejected, cancelled and
faulted callbacks separately. A target exception advances only that target,
preserving the remainder and the original selection clock. An exception in
failure reporting cannot discard the remaining cohort. Stop before entry or
during an otherwise returned inspection retains the unfinished target and tail.
Stop after worker join, failed Start and restart release cohort metadata. Native
process/module/thread handles and borrowed reference windows belong to the
individual callback; they do not cross the return boundary. Thread enumeration
and query handles also unwind on C++ exceptions.

Layout leads are consumed only after process generation is checked again after
module enumeration. A rejected generation or stop before that point preserves
the lead. `UserLastScanMs` remains the existing attempt/cooldown clock; consuming
a qualified lead, returning a callback and completing the selected cohort do
not establish successful coverage of all target memory or rules. A returned
discovery phase may contain explicitly recorded target faults or rejections.

Private `coverage.pipeline.user_deep_scheduling_json`
(`kn.user_deep_scheduling.v1`) describes the latest selected cohort: original
selection time, remaining indices, PID/inventory-generation bindings, thread
quotas, per-index attempts/outcomes, selection-to-first-dispatch samples,
outcome-specific service times and calls exceeding 250 ms. Service includes
callback cleanup and failure reporting. Cancellation and invalid clocks remain
visible; invalid durations are excluded. Completed diagnostics freeze before
cohort release. These clocks are neither successful-target debt nor a durable
timing journal. Individual native calls and within-target loops can still block
other work, and whole-source latency/SLO acceptance remains open.

The discovery self-test's `worker_native_phases_dispatched` field describes
only its worker with an absent device binding. Separate nested fixtures report
actual inventory queries, dispatcher generation rejection and owned native
thread queries; they do not validate a complete successful deep inspection.

### Process module observation debt

The user-hostility scheduler tracks Toolhelp module inventories by PID and
process creation time for the current monitor session. Its `GetTickCount64`
clock starts when an inventory or inspection first binds work to that
generation. Rediscovery requests a new observation and preserves the earliest
time that request has been pending. The latest attempt, successful acquisition
and inventory sighting have separate timestamps.

A successful acquisition requires a pinned process, a matching nonzero creation
time before and after enumeration, and a nonempty walk with valid address
ranges that ends with `ERROR_NO_MORE_FILES` within the 1,024-row limit.
Cancellation, a partial walk, access denial, a conflicting generation or a
source fault leaves the work pending. Once the source qualifies, a later
inspection exception preserves the receipt. A PID with unknown creation time
can earn its first receipt after a successful pin binds it to a generation.

Every fourth complete, uncapped census may give one deep inspection slot to
the generation that has waited longest since its last success or first
admission. Ties favor the earliest unexpired suspect hint, then an unattempted
or least recently attempted generation. The hint deadline comes from the
existing suspect retention period. The process lifetime remains unknown.
A failed visit has a 30-second cooldown for this slot. An explicitly unsupported
generation can regain eligibility through a successful ordinary visit. The
existing tier quotas still apply. Partial inventories use ordinary selection,
and capped inventories retain their [population reservation](#deep-inspection-above-the-process-inventory-limits).

Private `coverage.pipeline.user_module_debt_json`
(`kn.user_module_observation_debt.v1`) reports up to 32 generation records,
the omitted count, and outcomes for all attempts. It measures time from
admission to first success, intervals between successful acquisitions of the
same generation, and service time from inspection entry through qualification
or failure. It records
cancellation separately and excludes reversed clocks from duration samples.
The session retains up to 12,288 generations. A pinned inventory replacement
retires its predecessor, and complete absence retires a missing PID. Under
capacity pressure the scheduler preserves current generations, records
evictions or refused admission, and counts outcomes without a retained
generation separately. Only retained generations contribute first-observation
and revisit intervals. This source covers the module inventory. Other sources,
durable timing and host-wide unobserved intervals require separate evidence.

### Measuring module observation intervals on Windows

The [owned workload runner](../tools/test-user-module-workload.py) starts
Windows processes in a private job. Each process announces its own PID,
creation time, executable base and ready clock. The controller confirms its
identity using the process handle and confirms termination after the exit
acknowledgement. In a separate owner-loss control the supervisor pins the
child and collector handles before terminating their controller. Those
handles establish termination after the response pipe disappears. A
separate observer has query access to the job. It takes
a kernel census of job members, reopens live generations, then uses the
production inventory, tier selector, inspection scheduler, Toolhelp reader
and observation ledger. The runner checks each acquired executable base
against the value supplied by the child. An additional process outside the
job stays alive throughout the measurement to check scope.

The default fixed and changing workloads each run 16 censuses, paced at least 25 ms
from the preceding admission. The workload assigns tiers using
`(PID / 4) % 3`. In the changing workload one child exits before the first
census, another exits after selection and three observed children retire
as new processes arrive. The controller records time from child readiness
and first admission to the first successful acquisition, then each interval
between successes. For each generation it also takes the longest interval
including the initial wait and the tail through the exit acknowledgement or
the workload cutoff. A child that exits before observation contributes its
full measured ready-to-exit interval. Surviving processes have a right-censored
tail. Observation gaps use `GetTickCount64`. The private trace contains generation
identifiers and executable bases. The [dated measurements](VALIDATION.md#owned-windows-process-module-workloads-2026-11-18)
publish aggregate intervals for these workloads.

`tools/validate-kmon-core.ps1` builds the harness and runs the workload.
To repeat the measurement with the same Release harness, run the following
from the repository root. Add `--trace` to include the private per-process
records on standard output.

```powershell
python tools/test-user-module-workload.py --core-exe .build/kmon-core/Release/kmon-core-Release.exe
```

### Reconstructing module observation gaps

The [interval reader](../tools/owned_module_intervals.py) runs after the
[owned workload decoder](../tools/owned_module_benchmark.py) has checked
each reply against its controller request and the child identity. A
generation starts at the child's ready tick and ends at its exit
acknowledgement or the earlier workload cutoff. The last interval of a
survivor is right-censored. Failure after an already selected process
exits cannot extend the observation window.

Only a qualified module acquisition splits a gap. Timestamps may tie.
The first maximum wins, with null reply references at the two outer
boundaries. The original children form a fixed comparison group even if
a child exits or leaves an inventory. Native debt starts again on
readmission. A child's timeline continues across that break.

Replay recomputes the sample count, maximum and the P95 and P99 bucket
ceilings for first observation, successful revisit and observed service
from the dispatch and admission clocks. Published percentiles of the
reconstructed intervals use exact nearest ranks. Empty distributions
have null percentiles. For failed or cancelled dispatches only the start
and reply times bound service. The reader sorts these bounds and checks
that the reported ranks and maximum admit a nondecreasing sequence of
durations within them. A clock fault precludes timing verification.

For a [registered campaign](BENCHMARK_CORPUS.md#measure-gaps-between-module-observations),
plan v3 binds the limit and the optional idle control before admission.
The campaign keeps every slot, including missing and interrupted ones.
Only verified packages contribute intervals. Per-slot differences use
the changing workload's maximum for the original children minus the
fixed workload's corresponding maximum. These observations share one
development environment and cannot establish a general service guarantee.

After a confirmed exit, the controller can query its private job for up
to one second while accounting catches up. Only a query showing zero
active processes confirms cleanup. A worker without an acknowledged
publication gets no extra wait. Forced termination remains a failed attempt
even if later accounting reaches zero.

Worker failure v2 adds a positive line number in the pinned controller.
The worker reports the deepest controller call site, skipping generic
assertion and native-error helpers. This also covers an exception
rethrown after joining a launcher. The receipt omits paths, traceback
text and exception messages. Replay accepts v1 without a location.

### Timing the initial module census

In a [startup study](BENCHMARK_CORPUS.md#compare-child-startup-and-census-spacing),
the v4 campaign plan binds every ticket to a startup mode and a minimum
spacing. Each four-slot block contains all combinations. The supervisor
derives the worker arguments from the plan. Both publication and replay
check the v3 package settings against the slot. Earlier campaigns keep
their original package formats and evaluation defaults.

The [study reader](../tools/owned_module_study.py) checks the prefix of
each workload after the outside-job control and any pre-census exit.
Serial starts alternate a job assignment and a readiness confirmation.
Batch starts record all 12 assignments before the controller confirms
children in launch order. A child can become ready before the parent's
assignment call returns. Its tick must fall between its own launch and
confirmation. Controller ticks remain ordered and both witnesses must
identify the same process generation. Every census must include exactly
the live members. During campaign replay, the workload event clocks must
fit the assigned worker's recorded interval.

The first census has no pacing delay. Each original child's wait until
admission splits at the last confirmation and the first observation
request. The last confirmation precedes the final image check. In a
paired run, setup and any leading idle request count toward the time
before the observation request. Later pacing starts after dispatch and
any population changes. Its due time is the prior admission plus the
registered spacing. A late arrival can leave zero time in the loop.
Elapsed time in the loop includes any descheduling.

Per-condition distributions include verified packages and keep missing
and failed attempts in the planned count. Differences use only eligible
pairs within a block. Both members must have disjoint, ordered receipts
relative to every other admitted slot, including those in other blocks.
An unresolved earlier admission can affect later slots. Child, census
and pair observations from one host remain correlated. Recorded
environment labels and ticks alone cannot authenticate a host, boot or
clock.

### Sustained module coverage

A [v5 plan](BENCHMARK_CORPUS.md#measure-sustained-module-coverage) registers a
single schedule across the slots. It binds the duration in censuses, the
minimum admission spacing, the initial burst and the replacement pattern.
The v4 package stores both the schedule and the total census count. The
supervisor checks them at publication and the evaluator checks them again
against the plan. The package and transcript byte ceilings stay in force.
The reader bounds the number of requests by the registered round count
and eight dispatches per census.

The [sustained reader](../tools/owned_module_steady.py) independently
rebuilds the tier rotation and the reservation offered on every fourth
census. It checks membership against all live job generations and the
terminal retirement count against recorded exits. Each replacement follows
a confirmed exit. The oldest eligible generation is determined by insertion
order even when readiness ticks tie. The original 12 are never eligible.
The short workload's deliberate exit between selection and dispatch only
applies to the 16-round design.

A controller marker follows the final warmup dispatch and precedes growth.
Source reply order decides which phase owns an observation at that tick.
The original children have a censored tail at the marker and a clipped
start in the next phase. A phase with no success contributes the entire
recorded window. Only successive successes within a phase form a revisit.
The lifetime calculation separately retains intervals spanning the marker.

For each phase and longest gap the reader intersects the interval with
startup through first admission, child launch and exit requests through
confirmation, pacing waits and release through admission. The remainder
includes dispatch, controller work and descheduling. The first sustained
admission interval begins at the last warmup admission. Only the part
after the marker contributes to sustained duration. The same child can
have a long phase gap and a longer whole-lifetime gap.

### Module coverage after load removal

The [recovery plan](BENCHMARK_CORPUS.md#compare-the-same-children-before-and-after-churn)
binds every ticket to the number of censuses per phase, the added population,
replacement frequency and workload order. Plan v6 and package v5 keep the
startup and warmup contract of the sustained workload. The reader follows
the recorded workload order when checking the worker clock. It returns
fixed and changing scopes in a stable order. A single collector and the
same 12 child generations remain active across all phases within each job.

The controller marks the start of pressure, the start of removal and
the first confirmed return to the original population. Process exit can
precede the removal of a PID from the job list. The controller reads that
list after closing all extra children. For up to one second and at most
101 queries it accepts only the complete original set plus any children
just retired during removal. An exact result requires the assigned count
and returned PID count to agree. Query failure, an unknown or missing
member, a duplicate or timeout fails the attempt. Successful packages
retain the observations through the first exact match. The next native
census independently checks the generations.

The [reader](../tools/owned_module_recovery.py) verifies consecutive
dispatches against the same rotation and reservation state, including
across phase boundaries. Reply order resolves equal ticks. Removal time
lies outside the three clipped phases. The whole lifetime retains that
interval and the gap spanning it. Per-generation recovery waits keep
missing observations separate from zero-length waits. No phase comparison
changes the registered lifetime limit. Within a job the tiers of the
original children are constant. Tier composition can differ across jobs,
and a workload pair alone cannot establish causality.

### Staged admission of owned children

The [arrival study](BENCHMARK_CORPUS.md#compare-serial-and-prepared-arrivals)
uses plan v7 and package v6. The supervisor owns the worker and its
descendants throughout the attempt. Only the nested measurement job is
visible to the collector. The worker starts prepared children outside
that job before warmup and holds them on their existing pipes. Serial
children start outside it at the assigned pressure marker. In both
cases the worker checks the original handle's PID, creation time,
liveness and absence from the measurement job before assignment.
It checks membership and liveness again before recording success.
An interrupted assignment fails the run. The worker still closes its
original handles and the supervisor accounts for descendants.

The [reader](../tools/owned_module_entry.py) requires both entry groups
in their registered order. Each assignment must match the next ready
generation of the specified group. The first native census after the
marker must include the entire group. Earlier censuses must exclude
it. The collector's tier cursors and reservation sequence persist
across both arrivals and both removals. The controller retires only the
current group, in order. During a roster recheck only members just
removed in that phase may linger. A return to the exact original set
is required before the next phase.

The assignment timestamps bound a call and its checks. The following
census provides the admission time. Native reply order identifies
which side of a boundary a success belongs to even on equal clock
ticks. The two pressure phases have separate baselines and shared
original generations. Full-lifetime coverage includes the deliberate
hold, drain intervals and any missed observations. The controls retain
their own process identities and tier counts.

### Concurrent image sweeps on an owned cohort

The [image study](BENCHMARK_CORPUS.md#measure-module-coverage-during-image-sweeps)
uses plan v8 and package v7. The supervisor creates a deterministic
data file in its own temporary directory. The worker verifies all bytes
and passes an inherited read handle along with the private job query
handle. The [native collector](../tools/kmon-owned-image-load.h) checks
the header and section pattern independently before parsing metadata.
It compares an in-memory copy against that file with
`AdvanceExecutableSweep`. The fixture is never mapped as executable code.
Both jobs prepare the image before starting the original children.
A pre-census exit remains in the changing job as a negative control.

The comparison thread signals readiness after the first verified
2 MiB slice. It records performance-counter brackets around each call,
requires all pages to match and checks complete byte coverage for
each pass. It checks for a stop at pass boundaries. A stop request
joins the thread and rechecks the leased file. The reader distinguishes
the last slice end, the time when the worker saw the stop and the join.
The last slice may have ended before the stop request. Disconnect or
protocol failure also joins the thread. An incomplete pass, a changed
reference, or exceeding the bounds of 32,768 slices or 60 seconds
prevents a successful load report.

After job teardown the supervisor closes its lease and removes the
fixture. Process accounting can reach zero while an inherited handle
still blocks deletion. The supervisor retries a sharing violation for
up to five seconds. A persistent error remains in the terminal receipt
and prevents a pass. A timed-out attempt keeps its original outcome.

The [offline reader](../tools/owned_module_image.py) reconciles the
registered image size and order with the regenerated file digest, file
identity, collector generation, performance frequency, request bounds
and verified slice count. It uses performance-counter ticks for overlap
and the existing millisecond clock for observation gaps. It excludes
one tick at either edge when comparing different threads. Crediting
overlap requires both a full slice inside the interval from first census
start to last dispatch end and a positive intersection between a
comparison and a native census or dispatch request. The intervals
include preemption and I/O waits. They cannot establish simultaneous
CPU execution.

The pressure phase begins at the controller's start request and ends
at its stop request. The following phase starts after the response.
The full lifetime and per-child stop crossings retain this interval.
The same child can have a shorter pressure peak and a longer gap across
the stop. Quiet phases after an early load can include residual effects.

### Arrivals during image comparisons

The [burst study](BENCHMARK_CORPUS.md#measure-arrivals-during-image-sweeps)
combines the series of job admissions with the same image worker. Plan
v9 fixes both wave orders, the number of arrivals, the image size, the
phase width and the spacing before the first slot. Package v8 retains
the two original jobs and the controller journal. The controller opens
one leased reference and both collectors verify it. Both jobs start with
16 warmup censuses of their own 12 original children.

A baseline precedes the first wave. The fixed job compares idle and
image work. The changing job adds one new batch per wave, with image
work active for exactly one of the two. Each newcomer starts in the
supervisor job, outside the measured job. The controller waits for each
child to confirm readiness, then assigns the complete group before the
next census. It records bounds on the performance counter around each
launch and confirmation, including image identity checks, and each
assignment with its membership checks. These are controller intervals.
The native service intervals come from the collector itself.

The [replay reader](../tools/owned_module_burst.py) orders both sets
of receipts on the same performance counter. A controller interval
cannot be shorter than the enclosed millisecond observations by more
than the reader's 32 ms allowance for clock granularity. In addition to
the [image requirements](#concurrent-image-sweeps-on-an-owned-cohort),
both jobs must show a comparison overlapping an original child's
module dispatch. The changing job must also show a slice completion
during launch, positive launch overlap and overlap during a newcomer's
first successful dispatch. Assignment overlap is reported separately.
The reader checks every group against the census, every dispatch
against its selection and each child's observed generation. Overlap
measures elapsed time and gives no proof of simultaneous CPU use.

Pressure includes image startup when active, the serial launches and
the registered censuses. The resident window starts at the first
admission and ends when removal starts. The drain includes the join,
child exits and checks for exactly the original 12 remaining members.
Only then does recovery begin. The first recovery also supplies the
second baseline. Per-child comparisons use the same original generation
across both waves. Separate crossings retain gaps spanning launch or
drain with successes on both sides. A missing endpoint leaves the
crossing unknown. Lifetime totals still include censored gaps, failed
visits and deliberately unobserved controls.

### Module censuses during child startup

The [pipeline study](BENCHMARK_CORPUS.md#keep-observing-during-child-startup)
holds the image workload active from the end of the 16 warmup censuses
through the second recovery. Plan v10 fixes the wave order, job order,
group size, image size, spacing and phase width. The fixed and changing
jobs each retain their own 12 original children. With arrivals, both
waves start and confirm the new children one at a time outside the
measured job. The supervisor job owns the whole process tree.

In the concurrent wave a launcher has its own population, event list
and cleanup stack. Only the foreground issues collector requests.
A completion signal can interrupt pacing. A census already begun
finishes all dispatches before the handoff. The foreground joins the
launcher, adopts the cleanup stack, appends the buffered receipts
and assigns each child before resuming the census. The blocking wave
runs the same launch loop on the foreground thread. Cancellation stops
further launches and joins the launcher. Errors before transfer unwind
the launcher's stack. Later failures unwind the controller's stack.

Package v9 records the extra census count separately from the fixed
phase widths. Only the changing job's concurrent preparation can add
rounds. The controller fails the attempt if it needs more than 256
extra rounds. The existing image, transcript and supervisor limits
still apply. The [reader](../tools/owned_module_pipeline.py) checks the
launcher's millisecond and performance counter receipts within the
pressure and handoff bounds independently of the intervening foreground
requests. The background launch time can overlap pacing and observation,
so the elapsed breakdown excludes it from serial roster changes.

Each wave must show image work during successful service to an original
after admission. Each incoming group also needs launch overlap with
a slice completion and overlap during a newcomer's first success.
Concurrent preparation additionally requires a positive intersection
of a launch, a successful native dispatch to an original and a verified
image comparison. The reader clips each dispatch to each launch before
applying the one-tick margins. It counts interval intersections, so
one dispatch can contribute more than once. Elapsed overlap alone
cannot establish parallel CPU execution.

The reader checks admission against the first census after the handoff.
It measures crossings using the nearest successful observations on
each side within the adjacent windows. The admission crossing may use
a visit during preparation. Resident service starts at admission,
recovery starts after removal and the last recovery ends before the
image stop request. Whole lifetimes include shutdown through cutoff.

### Incremental admission of owned children

The [admission study](BENCHMARK_CORPUS.md#compare-whole-and-incremental-admission)
uses the [same observation loop](#module-censuses-during-child-startup)
in both waves. Plan v11 fixes which wave admits all arrivals together
and which admits four at a time. The launcher starts each child outside
the measured job. It signals one event per group after confirming its
members. The launcher can continue preparing the next group while the
foreground admits the previous group. It never revisits the population
or journal of a group it has handed over.

The foreground accepts groups in launch order. It checks each identity,
assigns the children and completes a census and all selected dispatches
before accepting another group, even when several are ready. A single
cleanup stack holds all launched peers until join. On a failure, the
foreground cancels further launches and joins the launcher before
unwinding that stack. Normal completion transfers it to the controller.
The supervisor retains the entire tree throughout.

Package v10 records the number of completed censuses since the start of
each wave at every handoff. In the changing job these offsets must
increase within the wave. Only the two final offsets contribute to
the total of at most 256 extra rounds. The fixed job has no extra rounds.
The [reader](../tools/owned_module_pipeline.py) checks the serial
launcher timeline separately from the controller timeline. A later
group can be ready before an earlier handoff. It must still appear in
its own assigned census, with exactly the previous groups and the
original children. The registered residence period starts at the
first census that includes everyone.

Both waves with arrivals require an original child's successful
dispatch during launch and image comparison. The incremental wave
also needs an earlier arrival's first successful dispatch to overlap
a later launch and a verified image comparison. The reader intersects
the native service interval with the launch bracket before testing
image slices. It uses reply order to distinguish first observations
before full admission even when their millisecond clocks tie.
Per-generation differences cover the originals. For newcomers the
reader subtracts group percentiles at the same rank. A missing
population leaves the difference unknown.

### Removing owned process groups

The [removal study](BENCHMARK_CORPUS.md#compare-serial-and-batched-exit-requests)
uses plan v12 and v11 of the package, truth and evaluation formats.
Both waves admit children four at a time under the same 256-census
preparation limit across both waves. Both require evidence of early
service while a later child starts and the image worker compares data.

At the drain marker the controller stops issuing censuses. It closes
each incoming child's private input pipe in admission order. Serial
removal collects the acknowledgement and waits for the process after
each close. Batched removal closes all writers before the first wait.
Each process handle and reader stays owned until cleanup. Partial
failure unwinds the remaining peers under the supervisor job.

[Replay](../tools/owned_module_removal.py) binds each request and exit
to the same process generation. A child can acknowledge while the
controller closes another writer. The acknowledgement must follow its
own request and precede receipt. Confirmation requires a zero process
exit code. The controller's request and wait intervals advance in
order. Only those disjoint intervals count toward roster change time.
The last acknowledgement uses the maximum child timestamp.

After the final confirmation the controller checks the actual job
membership. Recovery begins with the first exact match to the original
12 processes. The next census must include those same generations.
The changing job must also have a measured image comparison overlapping
each drain. A missing overlap withholds the comparison. The fixed job
has no exit witnesses and reports null exit latencies.

For each original, the last successful dispatch in the pressure phase
and the first in recovery bound the gap across removal. A missing
endpoint leaves the crossing unknown. The report splits a measured gap
into time before drain, removal through roster confirmation and time
until the next success. It compares the same original across waves.
Full-lifetime limits also include gaps outside these windows.

## Layout collection and verification scheduling

The layout worker maintains an explicit process ring. New discoveries join
behind existing waiters instead of extending a PID-sorted scan's unfinished
tail. Ordinary turns rotate the head; at most one turn in four may borrow the
oldest eligible due or source-held work without advancing that ordinary head.
Retirement removes membership, and a later rediscovery joins again. Failed
collection preserves the original observation-due time and previous completed
snapshot; its existing retry cooldown still applies. A completed sweep sets the
next observation due time from its actual finish. First discovery is an
inventory PID observation until the process instance is qualified. With a
PID-only watch, the worker checks current membership before opening a process
left over from the last inventory. Name watches recheck the pinned image name
when the process generation changes.

Collection keeps its existing 256-query/10 ms cooperative slice, 50 ms tick,
30-second sweep window and bounded region/name storage. These budgets include
synchronous work that cannot be forcibly preempted. Complete means a finished
non-atomic `VirtualQueryEx` traversal, not clean code, an atomic inventory or
proof that a mapping could not have been replaced between observations. The
worker performs no shutdown sweeps; shutdown only flushes retained notices and
changed candidates through the existing dependency order.

The verification queue admits 160 candidates globally, 128 in either changed
or periodic/initial class, 16 per process instance and 8 per instance/class.
Each class therefore leaves 32 slots available to the other. Refused candidates
remain with the producer's changed-range batch or periodic cursor. Admitted
subjects rotate through a ring, their two classes rotate independently, and
FIFO order is retained inside each class. A bounded oldest-head loan leaves the
ordinary subject and class cursors intact. New subjects cannot join ahead of
existing waiters. Existing per-sweep candidate budgets remain in force.

A duplicate retains the original candidate, queue time and 30-second expiry.
The verifier checks that window before opening the process and again when it
validates the mapping. Candidates already expired at dispatch still count as
attempts. The [observer timeline](TIMELINE_COMMAND_USAGE.md#inspect-process-handle-ownership)
records the handle calls made by both the collection and verification workers.
Last submitted observation time and rediscovery count are recorded separately;
the count describes repeated submissions, not unseen mapping changes. Equality
requires the same canonical process identity, optional EPROCESS/session
assertion set, mapped name, range, attributes and candidate class. An unknown
assertion cannot merge contradictory known identities. If the original is
already expired, a newer observation stays at the source until that original
has been accounted for, then receives its own admission and validation. In-flight
originals likewise leave new source work pending.

`coverage.pipeline.layout_collection_scheduling_json` carries private
`kn.layout_collection_scheduling.v1` data: discovery/due/attempt/completed-sweep
times, held callbacks, remaining cursor, successful/incomplete service and
discovery/due-to-sweep distributions. It includes up to 64 exact resident scopes
within a 65,536 UTF-16-character detail budget, plus up to 128 deferred discovery
PIDs whose instance identity is explicitly unqualified. Omitted scopes and
incomplete inventories remain visible. Failed attempts never renew a completed
sweep timestamp.

`layout_verification_scheduling_json` carries private
`kn.layout_verification_scheduling.v1` data. It separates queue/source wait,
admission/observation-to-mapping-qualification, complete/incomplete handler
service and normal/shutdown outcomes. Qualification is recorded immediately
after the native identity, age, mapping and mapped-name checks; a later handler
fault remains a fault even if that mapping check succeeded. This success does
not establish a byte read, image verification or mapping lifetime. Histograms
use exact maxima and log2 quantile upper bounds. Resident history is limited to
512 keys, with pending/in-flight keys pinned; deferred detail is limited to 64
keys. Exact report rows and escaped text are bounded, with eviction and omission
counts. Identical mapping reuse between observations remains unresolved.

`--self-test layout-scheduler` exercises owned native mapping/guard/expiry and
identity controls, an actual source sweep, fresh-source retry after original
expiry, and a separate shutdown qualification. Core controls and an independent
model exercise quotas, identity assertion conflicts, original clocks, observed
concurrent reporting, bounded history, stable/growing/flooded/reused populations
and source capacity deferral. They do not establish native workload SLOs,
whole-source maximum unobserved intervals or generic pipeline deadlines.

## Publication scheduling and completion timing

The capture writer selects one admitted job at a time from image read sets,
evidence bundles, IRP captures and byte pages. Three ordinary family turns are
followed by a possible loan to the family with the oldest known queue time. A
loan does not advance the ordinary cursor. With all four families continuously
ready, each receives service within six dispatches. This is a dispatch bound,
not a time bound: synchronous file, replay and journal work cannot be preempted.
Image/IRP retention classes still rotate within their own queues and retain
their existing slot, memory and file budgets. FIFO order inside each class is
preserved. A snapshot sees each queue separately; it is not an atomic inventory
of concurrent admission, dispatch and completion.

### Waking the idle publication writer

On development main the writer samples a per-monitor counter before
inspecting any of the four queues. A successful admission advances the
counter under the existing publication lock after the item enters its
queue. An empty or rejected request leaves the counter alone. Producers
notify the condition variable only while a writer is waiting. No producer
holds a queue lock to deliver this notification.

If the picker finds no job, the writer first checks whether publication
has drained. If work may still arrive it compares the counter with its
earlier value under the publication lock. A change before registration
causes a fresh selection immediately. Otherwise the writer releases the
lock as it waits for a change, with the previous 10 ms interval as a
fallback. Several admissions can cause a single retry. A wake gives no
family priority and consumes no dispatch or loan.

The stop path sets the writer stop flag and advances the same counter.
The writer still checks the pending sweep and takes a fresh inventory
after producer shutdown before closing the collection. A counter change
alone cannot authorize closure. The wait retains the current collection's
counters and condition variable until return. Reset advances the counter
and installs fresh state under the lock. An old wait cannot contribute
a notification to the new counters.

This removes a fixed sleep when an idle writer receives work or a stop
request. It does not interrupt a file operation, preempt a job or change
the diagnostic queue's backpressure rules. See the [Windows checks](VALIDATION.md#idle-publication-writer-on-2026-12-23).

### When the writer reads queue timestamps

On an ordinary turn the writer reads each queue's size under its lock.
Only a fourth turn can change the choice based on age. On that turn the
writer scans image, evidence and IRP entries, then scans page timestamps
if any of those three queues had work. Even an entry with a missing or
future timestamp counts as a competitor. A page with a valid timestamp
can take the loan in that case. With pages alone the outcome depends
only on the page count.

Both the normal pick and the preview before a sweep manifest observe
each queue once, in the same order. An empty pick or a blocked preview
leaves the turn available. The writer discards these observations after
the decision. Status reports still inspect every pending timestamp.

### Shutdown and publication timing

The writer exits only after observing the producer-join signal and then taking
a fresh empty queue snapshot. An empty dispatch snapshot taken before that
signal cannot discard the last enqueue. Partial startup failures use the same
producer-join-before-writer-stop order.

Each admitted job carries its local queue timestamp. Actual capture, image,
reference-bundle and IRP producers also pass a `GetTickCount64` acquisition
window around their original acquisition/qualification work. These windows are
collector observations, not individual native read API durations. The writer
never reconstructs them from serialized receipts, wall clocks, the observation
source's separate steady-clock domain, or the time that existing bytes were
queued. Opaque or historical inputs keep an unknown acquisition origin while
still contributing queue and service samples. Failed admission does not become
a publication attempt.

The publisher records primary artifact file API success and journal commit
separately. For image/IRP jobs, the file milestone is the original read/capture
root; reference blobs and recipes keep their existing separate counters. A
failed job can therefore still have preserved dependency blobs.
For byte pages, file success follows the existing write/flush/close path; for
bundles it follows immutable file publication. Those two families have no
per-job collection journal requirement. For image/IRP jobs, complete publication
also requires the existing retention contract's journal and required reference/
recipe members. A raw file surviving a failed journal commit is partial. A
partial or failed job cannot enter complete-service samples. Complete describes
publication of the required artifacts, not semantic qualification of their
contents, a recorded claim's truth, journal indexing, final collection closure
or storage survival under media/power loss.

`coverage.pipeline.publication_scheduling_json` contains the private
`kn.publication_scheduling.v1` report. Each family exposes admissions/rejections,
pending count, oldest known queue age, missing/invalid clocks, outcomes and
normal/shutdown histograms. Queue wait, complete/incomplete service, queue-to-file
and queue-to-journal durations are separate. Known acquisition windows add
start/end-to-file and start/end-to-journal distributions. Per-job receipts
retain both acquisition endpoints; subtracting histogram quantiles cannot
reconstruct an individual acquisition interval. Quantiles are log2 bucket
upper bounds and maxima are exact samples.
An active family and elapsed service/queue wait remain visible during a slow
publication. Shutdown classification is fixed at dispatch; it does not change
when a normal job finishes after a stop request.

Each completed dispatch also queues `coverage.publication` with private
`kn.publication_timing.v1` data linking the original job ID to acquisition,
queue, service, file and journal timestamps. Existing raw files, recipes and
their hashes are unchanged. Receipt-event loss is counted separately; losing
that event cannot undo a file commit. Sweep manifests and final ledgers retain
their original dependency order and remain outside the per-job completion
contract. Image job service ends before the writer dispatches a ready
[sweep manifest](#image-sweep-publication-turns). Its file and journal
milestones still describe the read set's own artifacts.

`--self-test publication-scheduler` runs the actual writer with owned files,
native owned page/bundle reads and synthetic image/IRP inputs. The mixed case removes the
original memory/reference before publication, observes completion before
requesting writer stop, and checks failed shutdown and raw-file-only outcomes.
The core picker tests and independent Python model exercise fixed, growing and
cleared/reused queues. These checks do not establish native workload SLOs,
complete source coverage, generic pipeline deadlines or whole-collection
durability under power loss.

## Page read and publication timing

For a captured page, join `coverage.capture` to
`coverage.publication.page_io_json` by `capture_collection_id` and
`capture_id:chunk_offset` within the session. The private `kn.page_io.v1`
receipt carries the collection ID, job ID, byte count and source digest when
available. A digest alone proves neither a file write nor a unique page.
Repeated content can occur at several offsets. File success requires an exact
write, a successful flush and a successful close. A failure at any of those
steps leaves the published path empty and releases the byte reservation.
Cleanup of an incomplete file is best effort.

On current main, the writer checks the capture directory on each
page. An existing ordinary directory needs no recursive setup. A
missing directory, a failed attribute query, a reparse point at the
leaf or a blocking file takes the original directory creation path.
The writer still reserves bytes under the capture lock and uses
`CREATE_NEW`. The check cannot guarantee that the directory remains
in place. A failed create releases the reservation and leaves any
existing file alone. A later page checks the path again. See the
[owned recovery tests](VALIDATION.md#page-setup-and-overruns-on-2026-12-17).

The receipt uses one local monotonic clock in integer microseconds. Read
endpoints bracket the call supplying the accepted bytes. A fallback records
its own call. The broader capture window can include identity checks,
translation or earlier attempts. For a composite reader the interval covers
the reader call as a whole. Previously retained bytes have no read endpoints.
Do not subtract these timestamps from the millisecond acquisition or provider
clocks, or compare their origins across sessions.

The enqueue timestamp immediately precedes the queue operation. Dispatch
immediately precedes the persistence method. Their difference includes queue
operations and scheduling. Dispatch to write includes directory and file
setup. Separate intervals cover the write, the gap before flush, the flush
and the interval from flush return through close. The writer can spend more
time hashing or reporting the result after close. A close timestamp records
a returned call even on failure. Only a successful timeline with a known
origin yields `read_end_to_close_us`.

`coverage.pipeline.page_publication_json` summarizes finished page writer
attempts in `kn.page_publication.v1`. Either a capture begun during shutdown
or a writer dispatched during shutdown moves the page into the shutdown
population. The two counters can overlap. The existing family report still
classifies by writer dispatch alone. Successful histograms use the same
qualified pages throughout. Known failures contribute only the elapsed time
from read end to failed return. Missing origins and inconsistent timelines
remain counted. A zero sample count means no estimate. Percentiles are log2
bucket upper bounds and maxima are exact.

Inspect acquisition failures, admission rejections, pending work and event
loss separately. Live summaries and receipt delivery can advance at different
times. A completed page file has no page journal entry. This measurement
does not establish recovery after power loss, collection closure or an
end-to-end source deadline.

## Page backlog and overlapping calls

The page persistence queue holds 512 items. The capture worker checks
the backlog before the next read. At 384 items it waits and retries.
An immediate continuation in a kernel quantum uses 388 instead. The
higher threshold applies only to those continuations. An expired
capture shutdown deadline bypasses the wait so queued requests can
be closed with their gaps recorded. Other producers can enqueue
retained pages without passing through this throttle.

### Capture producer waits

The capture worker checks the current depth and registers for space
under the same queue lock. At the threshold it requests a wait of up
to 2 ms. Removing a page wakes registered producers. Each checks its
own threshold under the lock, including after a refill. A bulk drain
or reset can also release a waiter. This path uses a different queue
from the [diagnostic writer](#page-writer-pressure) and does not defer
notifications until a record boundary.

When a wait returns, the worker repeats its loop before selecting
work. It rechecks the shutdown deadline and available space. This
preserves the 384 and 388 thresholds even if a retained page takes
the opening. An expired shutdown deadline still bypasses the throttle.
The timeout limits a single requested wait. It cannot bound scheduling
delay or time spent reacquiring the lock. A wait can end below the
limit even when the notification arrived late or the timeout elapsed.

The two wait outcomes sum to `capture_backpressure_waits` after join.
A live snapshot can catch the counters between updates. Each wait
counts once regardless of how many times the predicate ran. All
counters reset with the pipeline. The aggregate wait duration can
include waits before writer startup and after the last page.
See [capture progress](BENCHMARK_CORPUS.md#compare-capture-progress)
for the separate interval measured at read boundaries.

Use these fields on the same `coverage.pipeline` event after join.

| Field | Interpretation |
| --- | --- |
| `persistence_queue_peak` | Largest observed count in the locked page queue since reset. A page in service has already left the queue. |
| `capture_backpressure_waits` | Completed throttle waits. A long interval above the threshold can cause multiple waits. |
| `capture_backpressure_us` | Sum of elapsed microseconds around those waits including wakeup delay. |
| `capture_backpressure_relieved` | Waits that ended with depth below the applicable threshold. |
| `capture_backpressure_timeouts` | Waits whose final predicate check still found the queue at or above the threshold. |
| `persistence_queue_dropped` | Failed insertions into the page queue. For publication rejections, also inspect the page family in `publication_scheduling_json`. |
| `diagnostic_queue_peak` and `diagnostic_queue_dropped` | Occupancy and loss in the separate event queue. Missing receipts can prevent reconstructing a timeline. |

The live counters can advance between reads. Distinguish an admission
failure from an unsuccessful file operation. A full-queue refusal can
appear in the drop, capture failure and rejection counts for the same
page. Adding these counts would overstate the loss.

The [load analyzer](../tools/analyze-publication-load.py) checks one
owned recording from [publication-load](COMMAND_REFERENCE.md#measure-page-backlog).
Within a collection it compares half-open steady-clock intervals.
Only a positive intersection of a supplying read with another page's
write or flush qualifies as overlap. A zero-duration call, a shared
endpoint, an open handle or concurrent worker lifetimes alone do not
qualify. The broader write-through-close and page-service intervals
are reported separately. These measure call spans observed by the
collector. They cannot establish simultaneous execution on different
CPUs or concurrent media activity.

A page's queue wait can overlap both waiting and service for another
family. `waiting_with` reports the distribution of full page waits
that intersect at least one peer wait, and the portion spent waiting
together. The peer wait starts at its enqueue timestamp and ends at
dispatch. These groups can overlap. `wait_during_service_us` assigns
time within each page wait to disjoint page, bundle, image and manifest
service intervals. The remainder includes dispatch gaps and work
outside those calls. Several waiting pages can count the same wall-clock
interval. The report gives exact nearest-rank sample percentiles and
keeps empty groups distinct from zero-duration observations.

## Page reporting after file close

A successful page can outlive its notification. The writer publishes the file
after a complete write, flush and close. It then hashes the bytes, assembles
a capture event, tries to enqueue it and finishes bookkeeping before returning.
The writer separately queues a publication receipt **after** that return.
A failed insertion cannot undo the file.

Each `kn.page_io.v1` receipt includes a `reporting` object
(`kn.page_reporting.v1`). Its timestamps share the collector's monotonic
microsecond clock. Subtract consecutive endpoints to partition the interval.

| Interval | Endpoints |
| --- | --- |
| `close_to_hash` | Close finished to hash start |
| `hash_call` | Hash start to hash end |
| `hash_to_event` | Hash end to construction of the capture event, including any region update |
| `event_build` | Event construction to event ready |
| `ready_to_push` | Event ready to start of queue insertion, including pressure checks and waiting for space |
| `capture_push` | Call to insert the capture event, including lock acquisition |
| `push_to_return` | Return from insertion to return from the page persistence routine |

`pressure_waits` counts wait requests. On current main a throttled
page requests a [space wait](#page-writer-pressure) once, even if it
finds room or stop at registration. `pressure_sleep_us` measures from
the first unsatisfied predicate to the final locked check. It is
zero on immediate return. It includes scheduling and lock reacquisition
time **within** `ready_to_push`. Earlier polling builds counted separate
2 ms sleep requests and summed their elapsed times. A count of one
cannot identify which build produced the record. Compare the full
interval from `first_wait_us` to `resumed_us` across builds and retain
the binary hash. `pressure_peak` is the largest depth sampled by the
writer during this wait. `capture_depth_before` and
`capture_accepted` come from the same locked insertion into the 512-entry
queue. Other producers and consumers can change the depth between checks.

The `kn.page_publication.v1` snapshot exposes `active_wait_since_us` while
waiting. Its normal and shutdown groups each include a `reporting` summary.
Dispatch and capture phase determine the group. A stop first seen while
reporting can therefore appear under normal work. The summary counts both
insertions separately, including unknown results. A live snapshot can precede
receipt insertion. Reconcile final counts after the writer joins. Each
rejected insertion increments queue loss. A rejected publication receipt
also increments source continuity loss.

The reporting histograms use completed files with ordered clocks, including
retained bytes without a read timestamp. Failed file attempts can contribute
event counts but no close latency. A lost receipt removes the individual
timestamps from replay even if the summary counted that page. Keep exact
percentiles of surviving observations separate from the collector's bucket
bounds for all completed pages. See [the controlled trials](VALIDATION.md#page-reporting-after-file-close-on-2026-12-16).

## Diagnostic event consumption

The consumer and the page writer observe the same diagnostic queue.
A page can wait several times for room. Knowing how long its writer slept
does not tell us when the consumer first made room, or whether another
producer used that room before the writer ran again.

`coverage.pipeline` carries a `diagnostic_drain_json` summary
(`kn.diagnostic_drain.v3`). Each call starts before applying image
reference results and optionally draining captured regions. Setup ends
before the event loop. The interval ends just before updating the counters
and producing any periodic coverage event. The time between calls includes
that work and other activity outside the measured loop. The first call
has no preceding gap. A gap spanning phases belongs to the later call.

The original millisecond budget still controls the loop. Reaching 512
removals ends it before the next budget check. Otherwise the consumer
checks elapsed milliseconds before trying to remove each item. The exit
reason distinguishes the count limit, budget exhaustion and an observed
empty queue. Even a zero-budget call counts. Only calls that remove at
least one event contribute a first-pop latency. `record_calls` measures
the sum of the individual `RecordEvent` spans in each call. The elapsed
histograms use collector microseconds and logarithmic bucket bounds.

### First diagnostic budget check

The consumer samples the collector steady clock before setup and
again before each attempt to pop an event. It compares the whole
milliseconds in that difference with the assigned allowance. For a
25 ms slice, a check at 24,999 µs still permits a removal and a check
at 25,000 µs stops the loop. Dividing the difference avoids multiplying
an unlimited shutdown allowance. A reversed clock cannot authorize
another pop. The scheduler still decides the allowance in milliseconds
and controls the turn and idle deadlines.

The same start applies to a requested content handoff while installing
metadata. When the routine lane has room, the slot sample also determines
`handoff_elapsed_ms`. A handoff that has used the full slice leaves
the existing deferred ticket policy in force. Sweep eligibility and
retry times continue to use scheduler ticks.

In the private v3 trace, `first_check_us` is the first decision and
`first_check_ms` is the elapsed whole milliseconds at that sample.
Each `pop_check_us` precedes or equals the locked removal time and
follows or equals the preceding record's return. The first pop uses
the first sample. A lock wait or a slow record can still carry work
past the deadline. The next decision must account for that time.

An empty queue or budget exit has `exit_check_us` and
`exit_check_ms`. A call with no removals uses the exact first sample
at exit. At 512 removals both exit fields are null. Each call adds a
`to_first_check` sample from setup completion. `first_budget_exits`
counts calls that exhausted the allowance on the first check, including
zero-budget probes.

The [reader](../tools/analyze-diagnostic-drain.py) checks the decision
times against the clock, allowance, record boundaries and exit reason.
Version 2 sampled the collector clock just after its first uptime
decision. Its two readings can disagree at a millisecond boundary.
Version 1 lacks that first sample. Replay preserves both formats
without inferring per-pop decisions from removal times.

A final call or a call entered after a global or writer stop belongs to
the shutdown group. These are consumer phases. They need not match the
phase of the pages represented by the events. Compare finished summaries
after join. A consumer can remove the capture event before its page
publication receipt even exists.

### Relating a writer wait to queue removals

When a page first encounters at least 384 entries, the writer saves the
time, depth and number of completed removals under the queue lock.
The consumer assigns a consecutive number and timestamp to each successful
removal under that same lock. Removing one item at depth 384
leaves 383 entries and records a downward crossing. The writer's
next observation below 384 records its own time, depth and the most recent
crossing. This gives the following intervals for waits that ended with
an observation of room.

| Interval | Endpoints |
| --- | --- |
| `wait_to_first_pop` | First pressure observation to the next removal, even when the clock ticks tie |
| `first_pop_to_relief` | That removal to the last crossing before the writer saw room |
| `wait_to_relief` | Sum of the first two intervals |
| `relief_to_resume` | Last crossing to the writer's depth check below 384 |
| `resume_to_push` | That check to the start of capture event insertion |

The queue can refill. The first crossing need not release the wait.
`wait_refilled` counts waits spanning multiple downward crossings.
A global stop can end the retry loop without a below-threshold check.
Such a wait increments `wait_stopped` and has no resume latency.
Inconsistent observations increment `wait_invalid`. These wait counters
describe reporting attempts independently of file success. The final
insertion still makes a separate decision under the queue lock.

The product keeps bounded aggregates. In the [owned recordings](COMMAND_REFERENCE.md#replay-diagnostic-drains),
the test also retains batch boundaries, removal numbers, depths and
individual recording spans. Replay clips consumer activity to each
resolved writer wait. Time inside a recording call can overlap writer
sleep. The two measurements describe the same interval from different
threads and must never be added. [Measured results](VALIDATION.md#diagnostic-event-consumption-on-2026-12-16)
include counts and the unobserved portions of the workload.

#### Arrivals at the writer threshold

On current main, the [backlog reader](BENCHMARK_CORPUS.md#identify-arrivals-before-a-writer-wait)
uses each locked observation to count all events admitted so far. That count
is the number already removed plus the queue depth. It fixes the FIFO
prefix even if several insertions and removals share a timestamp. In this
owned workload the single writer emits a result and a receipt for each
job. An image manifest may follow one intervening job. The traversal result
can arrive independently, so the reader locates it by its event sequence.

For a resolved writer wait, `threshold_admission` is the last insertion
from 383 to 384 in the entry prefix. `last_admission` is its final member.
Each identifies the source, FIFO position and time to the wait.
`wait_admissions` counts further insertions through the locked resume check.
Only the traversal can insert while this writer waits. A second crossing
during the wait leaves the entry prefix unchanged.

When lock readings are available, `pop_arrivals` groups events admitted
between the preceding pop and the first removal after the wait began.
For the first removal in the run, start with an empty queue. Count events
strictly before the budget check, between check and lock request, or
between request and observed acquisition. Keep equal ticks in a separate
group and count shared boundaries once. The request interval can include
time off CPU. The budget check authorizes one attempt. If that pop reaches
the count limit, no further budget check follows in the same batch.

`relief_pop` identifies the last downward crossing recorded at resume.
A gap to a later batch measures time between removals. The writer can
resume later still. All derived details use the original attempt population,
limits and verdict.

#### When a writer wait exceeds its limit

The [backlog reader](BENCHMARK_CORPUS.md#locate-a-writer-wait-limit)
keeps two clocks for each resolved wait. The page clock starts at
the first observation of pressure and stops at resume. The run clock
adds these durations in page order. It pauses between waits. A run
can exceed its limit even if every page is within its own limit.

Before the next removal, replay follows the consumer's recorded
polls, admissions, turns and decisions. It keeps both ends of a poll
even when its elapsed time rounds to zero. For example, `poll_to_turn`
ends at turn entry and excludes the poll itself. A step tagged
`unassigned` identifies a gap between readings outside the measured
activities. It cannot establish what occupied the CPU in the gap.

For event drains, only the previous removal and the next attempt
can overlap the wait before its first pop. The reader also accounts
for drain setup, exit and status work, including calls with no pops.
It uses [recording boundaries](#recording-a-diagnostic-event) when
available. For condition waits the deadline separates on-time and
late intervals. A post first seen during relock cannot explain the
earlier wake. Older traces without handoff clocks keep the wider
intervals. After the first removal, replay uses the last relief,
the [removal checkpoint](BENCHMARK_CORPUS.md#compare-writer-waits-by-removal-count)
and resume.

Each positive interval contributes its intersection with the part
of the wait past each limit. Equality is within bounds. If a limit
is reached exactly at a boundary, the following positive interval
owns the first excess, even when it belongs to a later page. A tied
registration and resume still count as a wait but add no elapsed time.
The two excess measures can overlap and must be reported separately.

#### Which events survive a writer wait limit

The [backlog reader](BENCHMARK_CORPUS.md#trace-shutdown-events-after-a-writer-limit)
on current main follows the diagnostic queue through the first
interval past the cumulative writer wait limit. This is the same
boundary as [the writer timeline](#when-a-writer-wait-exceeds-its-limit).
If the limit falls between waits, the next positive wait owns the
crossing at offset zero. A run that ends exactly at the limit has
no crossing.

The pressure trial has one FIFO diagnostic queue and admits no
drops. A locked snapshot fixes the number of events admitted so
far by adding the removal count to the queue depth. At offset zero
the entry snapshot gives the exact count. Otherwise entry and
resume bound it. A pop's pre-removal depth and ordinal fix another
count. No admission can occur between acquisition of the queue lock
and removal. The reader uses these observations to narrow the range.

When insertion clocks exist, admissions strictly before the boundary
raise the minimum and those strictly after it lower the maximum.
Ties retain only the order proved by the queue observations.
Contradictory bounds fail replay. A missing insertion clock ledger
still permits bounds from the locked counts.

After the writer joins, the final drain removes the remaining FIFO
suffix. An event in that suffix was already queued at the limit if
its one-based ordinal is at most the minimum admission count. One
above the maximum arrived later. The remaining ordinals have
unresolved order. A separate count uses the resume snapshot to
identify the subset admitted after resume. This comparison cannot
show that a delay caused the [final backlog](VALIDATION.md#shutdown-events-after-writer-limits-on-2026-12-20).

#### Writer limits before the first removal

On current main, the [backlog reader](BENCHMARK_CORPUS.md#inspect-overruns-before-the-first-removal)
splits each wait at the first removal, the last downward crossing
seen at resume, and the writer's actual resume. It applies the page and
run limits independently. For the run limit, subtract all earlier waits
through resume, including any time after their first removal. If the run
has already reached its limit, the next wait counts from its first
microsecond. Equality at the end of a wait contributes no excess.

Each `first_pop_slices` entry clips an original timeline slice to the
time past the applicable limit and before the first removal. The reader
retains the one-based slice number. A wait can exceed a limit entirely
after the first removal, leaving this list empty. Summing the three
parts reconstructs that clock's excess through resume.

Offsets are relative to the first observation of writer pressure.
A negative notification offset means that the queue or file
notification preceded this page's wait.
`request_timing` uses the first publication seen at wake. A publication
first seen during relock cannot account for an earlier wake. A writer
publication must match the waiting page's crossing count. A check of
a pending writer hint can occur after resume, so `writer_check_timing`
retains the observed time and whether the hint was still current.
Its `current` flag compares the crossing counts at wait entry and at
the check. A file ready at that check can still trigger service after
the writer's hint has expired. A missing check says nothing about
whether the writer raised a hint.

`first_pop_progress` uses the [same observation rules](#consumer-state-samples-during-a-late-wake)
inside each clipped interval. A state query touching either boundary
is excluded from the interior sample count. Dispatch counters are
paired only on consecutive successful observations within that slice.
The page and run intervals may contain different samples from the same
wait. The two clocks can overlap and their durations must stay separate.

## Recording a diagnostic event

The queue consumer times each call to `RecordEvent` with the same
`collector_steady_us` clock as the drain. Each normal and shutdown group
in `kn.diagnostic_drain.v2` and v3 adds a bounded `record_cost` summary
(`kn.record_cost.v4` on current main). Other callers of `RecordEvent`
do not contribute.
Only the private [self-tests](COMMAND_REFERENCE.md#measure-event-recording)
retain individual stage endpoints.

Every interval runs from the previous observed endpoint, starting at
`record_begin_us`. The last one ends at `record_end_us`. A skipped stage
has no sample. A zero-duration stage has one. Each valid row therefore
contributes its entire duration exactly once. Invalid timelines have
a separate count and contribute no stage duration.

| Interval | Work included |
| --- | --- |
| `prepare` | Identity, evidence, display policy and watch bookkeeping |
| `state_lock`, `state_copy` | Choose the watch path, construct options if needed, acquire the state lock and read capacity |
| `watch_lock`, `watch_copy` | When needed, acquire the watch lock, copy the live lists and release both locks |
| `filter` | Release the state lock on the direct path or match the snapshot on the other path, then account for retained events and attach any watch ID |
| `ring_prepare` | Prepare the existing owner for publication after filtering. With drain v1 this included allocating and moving the event |
| `ring_lock`, `ring_publish` | Acquire the ring lock, then assign the sequence and append a read-only reference |
| `ring_detach` | Remove the oldest reference if over capacity |
| `ring_unlock`, `ring_retire` | Release the lock, then release the displaced reference if present |
| `log_probe` | Check for a usable file under the log lock when inactive or stopping |
| `encode`, `log_lock`, `log_open` | Build and encode one JSON line, acquire the log lock, check or open the file and rotate if needed |
| `write`, `flush`, `log_return` | File write, any scheduled flush, accounting and return from the logging call |
| `output`, `return` | Optional print queue attempt and remaining work through return to the consumer |

Within `prepare`, the collector measures five consecutive parts. These
are subdivisions of the existing interval. Adding them to the outer
stages would count preparation twice.

| Part | Ends after |
| --- | --- |
| `identity` | Filling absent timestamps and event identity |
| `observation` | Choosing the [ring representation](#observation-fields-in-the-event-ring) and adding defaults for events that need them now |
| `classification` | Assigning the event category and assessment fields |
| `display_policy` | Deciding whether to suppress display |
| `watch_write` | Updating write tracking for watched processes, when applicable |

Each valid call contributes all five samples, including a zero if the
clock did not advance. The final point is the original `prepare` endpoint.
The `prepare_parts` totals cover normal and shutdown work separately.

When a private trace is requested, the same consumer reads its own
kernel and user CPU counters before and after `RecordEvent`. The trace
stores the two sums in 100 ns units. The wall interval from before the
first query through the second includes the recording call. Neither
query belongs to the five parts. The production path skips these
queries. A failed reading leaves the pair unavailable. A measured zero
means the reported sum did not advance. The counter can advance in
coarse steps, so a single delta cannot assign CPU time to a particular
part or establish how long the thread waited for a resource.

Lock intervals include surrounding work and time off CPU. The output
interval ends at the queue, before any terminal rendering. A long event
can extend a drain past its next budget check.

A filtered row has no ring sequence. A matched row stays in the ring even
if its log operation fails, subject to ordinary eviction. An inactive or
stopping collector skips encoding only after checking that it has no open
handle under the log lock. An open file can still accept shutdown events.
After encoding, the writer rechecks the handle and collector state under
the lock. `closed` identifies a refusal there. `failed` covers conversion,
open and write failures. `written` requires the full byte count. A separate
flush result distinguishes success, failure and no attempt. Reading back
closed files checks visible contents without promising crash durability.

### Before a diagnostic removal

The private `kn.pop_handoff.v2` trace samples the same steady clock
just before the consumer calls the queue mutex and just after it
acquires the mutex. A successful attempt has three intervals.

| Part | From | Through |
| --- | --- | --- |
| `check_to_lock` | Check allowing this pop | Reading before the lock call |
| `lock_acquisition` | Reading before the call | First reading inside the lock |
| `acquired_to_removal` | First reading inside the lock | Removal callback under the lock |

The middle interval includes scheduling delays on either side of
acquisition. It cannot establish how long the mutex was contended.
The third covers only the observed portion of the critical section.
A producer insertion strictly inside that portion contradicts the
queue order. In the pressure replay the depth at acquisition must
account for the same admissions as the depth at removal. Equal
microsecond readings are valid.

An empty attempt starts at the exit check. Its two readings must
precede or coincide with drain end. At acquisition every insertion
has a matching removal. Budget and count limits end a drain without
another attempt. The reader keeps empty attempts separate and
rejects mixed versions within an executable run. Earlier traces
retain a single `to_removal` interval in the budget report.

The [backlog report](BENCHMARK_CORPUS.md#inspect-diagnostic-lock-timing)
selects the first maximum of each part over successful attempts,
including shutdown. For a budget exit with a last pop, it also
retains the whole attempt and each endpoint relative to expiry.
Only the intersection after expiry counts toward the overrun.

### From queue removal to record entry

Private trials marked `kn.pop_handoff.v1` or `kn.pop_handoff.v2`
record five intervals after removal.
The first timestamp is the locked removal. Each endpoint is read
on the consumer thread using the same steady clock.

| Part | Ends at |
| --- | --- |
| `through_unlock` | First reading after the locked pop returns |
| `pop_policy` | Return from the depth and elapsed time checks, including any deferred notification |
| `to_cpu_query` | Start of the first CPU query, after any dispatch counter query |
| `cpu_query_to_check` | Record entry check following the CPU query |
| `entry_policy` | Start of recording, after a notification if one was due |

A second thread can prove that part of the first interval elapsed
after unlocking. For removal number N with prior depth D, exactly
N − 1 + D items have been admitted. In the owned pressure test
each admission inserts one item under the same lock. If another
item arrives before the next removal, admission N + D is the first
such insertion. Its timestamp bounds the release of the lock from
above. Any positive time from that insertion to the first reading
after unlock is a lower bound on time since release. A zero bound
leaves the actual delay unresolved.

The first interval can include time after unlocking. The optional
dispatch query for the last record lies between pop return and CPU
query start. The second dispatch query follows the final CPU sample
and precedes the completion check. The checks bound the observations.
They cannot identify the instruction that stopped running.

The [drain reader](../tools/analyze-diagnostic-drain.py) replays
deferred notifications from each registered crossing. It preserves
the first outstanding timestamp through refills. It checks the release
point after unlocking, before entry, at completion and on exit, in
that order. An empty retry can flush a pending notification. A full
batch uses the final completion as the lower bound for its exit
bracket because it has no extra budget check.

The writer rechecks queue state independently. Replay matches the
last crossing the writer saw by removal number. If it carried a
deferred notification, replay compares the writer's return with the
interval from the consumer's decision through its return. A writer
can return before the decision, within that interval or after it.
A tie remains ambiguous. A crossing before registration or a stop
cannot establish a deferred notification. Shutdown notifications
remain immediate and are outside this timing study.

### Timing event classification

The recorder owns three evidence fields. A producer cannot change their values. Other producer fields retain their usual precedence over observation defaults.

For `coverage.capture` and `coverage.publication`, the private ring keeps the frozen kind and drops any producer entries for the three fields below. Recent events and display copies expand the fields using the same policy as an ordinary event. The log writer and saved snapshots interleave the three sorted keys with the observation defaults and producer map, including keys with embedded nulls. They never modify a retained event. A different kind, including `coverage.other`, still stores all three entries during recording.

| Timed part | Policy |
| --- | --- |
| `category_lookup` | Look up the category for the event kind |
| `event_category` | Use the category derived from that kind |
| `maliciousness` | Use `not_established` |
| `assessment_policy` | Use `evidence_v1` |

On the owned workload, `classification_schema` identifies how the last three intervals were spent. In `kn.record_classification.v1` the recorder wrote each field to the map. In `kn.record_classification.v2` each interval covers checking and removing a producer value for a compact event or writing the field for another kind. For a compact event the later expansion falls outside the measured classification interval.

The private trace takes three extra readings in `classification_ends_us`. The first part starts at the end of `observation`. The last ends at the existing `classification` point. The [drain reader](../tools/analyze-diagnostic-drain.py) checks all three boundaries in order, allowing ties. The [record reader](../tools/analyze-record-events.py) includes the version alongside its measurements. Versions cannot mix within one execution. Unmarked traces keep only the outer interval. Live summaries retain the five preparation parts.

The [paired publication test](VALIDATION.md#classification-during-diagnostic-drains-on-2026-12-20) checks retained and logged bytes as well as writer waits.

### Watch lists during recording

The public watch predicate and the recorder use the same list of
unconditional event kinds. For example, all `coverage.` events pass
regardless of the current process IDs, names or drivers. The recorder
reads the ring capacity under the state lock on both paths. For other
kinds it takes the watch lock inside the state lock, copies the three
lists and evaluates the filter after releasing both locks. A rejected
event takes no ring sequence.

The direct path skips only the snapshot for filtering. An active watch
can still need the watch lock to track a write during preparation or
attach an ID after matching. An existing producer ID takes precedence.
Display suppression remains independent of retention.

In `kn.record_cost.v4`, each private trace row carries a Boolean
`watch_snapshot`. Only a true value permits and requires both watch
endpoints. A filtered row must have both. Earlier versions always
include the endpoints and have no decision field. On the direct path
`filter` starts at `state_copy`. A long interval can include time
when the thread did not run. The two watch intervals alone cannot
measure contention from other watch operations.

### Observation fields in the event ring

On current main the private ring keeps the observation context and
producer evidence for `coverage.capture` and `coverage.publication`.
Both kinds always pass the watch filter. Neither display suppression
nor watch bookkeeping needs their generated observation fields.
Recording still fixes missing timestamps, source and identity before
publication. All other event kinds still add defaults to their map
during preparation.

`Recent` and the print queue expand the defaults on an independent
copy outside the ring lock. The logger and `SaveTo` emit them directly,
merging the ordered defaults with the producer map. A producer
value wins on equal observation keys, even when empty. The three
[classification fields](#timing-event-classification) always follow recorder policy.
This preserves the original JSONL key order and escaping. A pinned
event stays read-only across simultaneous reads, eviction and clear.
No reader needs a new clock sample, process lookup or live mapping.

For the two kinds above, the `observation` timer now covers the
decision to keep the context. The `encode` interval includes
formatting the defaults if logging proceeds. An accepted print
adds expansion to `output`. Later snapshots and exports pay their own
cost outside the recording interval. Compare the [measurements by
consumer](VALIDATION.md#observation-fields-in-the-event-ring-on-2026-12-17)
before interpreting a shorter preparation time.

### Event ring publication

Diagnostic producers allocate an event owner before taking the queue
lock, including for events that may later be filtered or refused.
A successful pop transfers the same owner to the consumer. Filtering
releases it outside the queue lock. Direct callers still allocate
only after matching. Under the ring lock the writer uses the supplied sequence
or assigns the next one. It converts the owner to a read-only
reference and appends it. Only a successful append advances an
automatically assigned sequence. The ring then detaches the oldest
reference if over capacity. The writer releases that reference
after unlocking.

Default builds keep a deque of individual references. The
[comparison build](COMMAND_REFERENCE.md#check-event-ring-allocation-and-recovery)
grows the ring in [blocks of 256 references](../user/KmonEventRing.h).
A block holds 4 KiB of reference slots in the tested x64 build.
The logical capacity still counts individual events. A non-aligned
capacity can leave unused slots in the first and last blocks.
The first offset and live count locate the next slot and the
requested suffix without moving the remaining owners on eviction.
When growth is necessary, the writer obtains the block before
updating the count. Failure preserves the retained suffix. After
the last occupied slot of a front block has been moved out, dropping
that block cannot release a live owner. Clear swaps the blocks,
first offset and count together, then retires the old contents
after unlocking.

A concurrent clear or eviction cannot invalidate the writer's own
reference during logging and display. Display still gets an independent
value after the throttle check. Clearing the queue does not cancel an
already running publisher. A normal clear preserves the next sequence.
Starting a new session resets it to one.

Recent-event queries and exports retain the requested references
together under the ring lock. Queries copy values after unlocking.
Exports encode those same retained events in insertion order. A reader
can therefore extend an event's lifetime past eviction. The capacity
limits the number of ring entries. It does not limit the memory held
by readers, a print queue or work still in progress.

The private `ring_publication` report includes two spans calculated
from the endpoints above. `lock_to_unlock` starts at the acquisition
mark and ends just after unlock. `filter_to_release` starts at the
filter mark and ends at unlock or, if the ring was full, after the
writer releases the displaced reference. Both spans include any
scheduling delays between marks. Neither is a measurement of thread
CPU time. Neither should be added to the component intervals.

## Time between diagnostic drains

A drain ends its measured event loop before updating statistics and
possibly publishing a pipeline status event. The next call measures the
gap from that boundary through entry and trace setup. In
`diagnostic_drain_json`, each normal and shutdown group includes
`consumer_gaps` (`kn.consumer_gaps.v1`). Its `gap_stages` report sample
count, elapsed total and maximum in microseconds. The gap belongs to
the later call, including a transition into shutdown. The first call
has no preceding gap. Missing or reversed endpoints increment
`invalid_gaps` and contribute no stage samples.

| Interval | Ends after |
| --- | --- |
| `drain_accounting` | Updating the previous batch counters, retaining any test trace and checking the status deadline |
| `status_build` | Preparing status fields, sampling queue state and allocating the timing copy |
| `snapshot_lock` | Acquiring the publication timing mutex |
| `snapshot_copy` | Copying the timing state and releasing that mutex |
| `status_json` | Formatting the six publication reports from the copy |
| `status_finish` | Completing the remaining fields and any final image progress events |
| `status_record` | Recording the status, setting its next deadline and releasing local status storage |
| `caller` | Reaching the next call, including the previous function's return |
| `entry` | Preparing the next batch and any private trace space |

Only an emitted status contributes the six status intervals. The initial
deadline is zero. A periodic status sets the next deadline 5,000 ms
after its decision tick. A final call always emits. Deadline checks
use the millisecond clock. Durations use `collector_steady_us` throughout.
The status being recorded can report only completed gaps. The final
status has no following gap. Its own costs remain visible in the
[private replay](COMMAND_REFERENCE.md#replay-time-between-drains).

The scheduling, page, diagnostic, artifact, sweep and collection
summaries in a pipeline status share one copy of the publication
timing state. The live mutex protects the copy. The writer can proceed
while the consumer formats the reports. Producer queues, other counters
and the clock passed to the formatter are sampled separately. This
preserves the existing limit on cross-queue consistency. Overlap with
a writer wait alone cannot establish its cause. A reader
holding a copy keeps that view even after a later collection reset.

## Diagnostic work before an image comparison

The [image drain experiment](COMMAND_REFERENCE.md#compare-image-drain-policies)
changes only the caller of the private mixed workload. The ordinary analysis
rotation and its service budgets stay in place. The experiment compares two
independent decisions.

- When the writer has finished 128, 256 or 384 pages, sample the diagnostic
  FIFO under its lock. In `drain` and `both`, give a nonempty FIFO one
  ordinary turn before the next image scan. The 10 ms budget is cooperative.
  A turn can remove zero to 512 entries and can also publish a due status
  event. Always proceed to the image and its retained bundle.
- While waiting for progress after starting the writer, `notify` and `both`
  wait for 32 queued events or a 1 ms timeout. Registration, the predicate
  and queue growth use the same mutex. A successful insertion can wake the
  waiter to recheck the predicate. It leaves all work queued. A timeout
  can also return a nonzero depth. The caller polls the original progress
  condition again. Writer progress by itself does not signal a queue insertion.

The first image precedes writer startup. For each subsequent image, retain
locked depth, removal count, completed drain count and steady microseconds
before and after the decision. Removal counts disambiguate equal ticks.
With one consumer, depth plus cumulative removals cannot decrease. The
analyzer checks these observations against neighboring removals, consumer
calls and the image submission. It measures time from the page writer's
return and from the first locked check separately. A late check can hide a
long wait if only the second interval is reported.

A return depth at or above 32 says what the consumer observed. It cannot
distinguish immediate readiness, a wakeup or an insertion near the timeout.
The policy does not set a bound on scheduling or image publication latency.

## Evidence and image publication timing

For an evidence bundle or an image read set, join the private
`coverage.publication.artifact_io_json` receipt (`kn.artifact_io.v1`) to
the original job by collection, family and ID. The file digest, when
available, covers the primary file's UTF-8 bytes. A recipe or reference
blob has its own identity. The timestamps stay in memory and in private
diagnostics. They do not enter the saved document, its digest, a journal
transaction or a later replay.

The first and last endpoints bracket successful calls for the inputs that
the job retained. In a bundle these include that target's page and the
shared confirmation reads. In an image job they cover exact target parser
calls, including the router's guards and fallback work. They exclude the
secondary view and preparation of the reference image. The window can
include gaps between calls. Its length does not measure CPU time. Compare
the count and byte sum with the retained valid spans or accepted calls.
A mismatch invalidates the timeline. A job queued from historical bytes
keeps its read times null.

| Boundary | What the writer observed |
| --- | --- |
| Primary save | The save call includes validation. A successful rename follows the full write and flush of a new file. The timestamp precedes optional file identity and hashing work. |
| Bundle completion | Rename of the original `.kncase`. Optional receipts and the later session ledger remain separate. Bundles have no image journal transaction. |
| Image completion | The writer verified the new journal segment and accepted the transaction with its primary `.knreads` member and the required supporting files. |
| Index and return | The journal call returns after the index attempt. An index failure can leave the segment committed. An exact retry can confirm membership without a new acceptance timestamp. |
| Writer return | The capture writer returns from the original job before dispatching a ready sweep manifest. Other jobs can still be pending. |

`primary_in_transaction` describes the proposed member list. Check
`journal_committed`, `segment_sequence` and the original job outcome
separately. A missing required recipe can leave a committed raw member.
Conversely, a blocked journal can leave a primary file. Even when neither
milestone succeeds, preserved reference or slice files make the detailed
artifact outcome partial. The older family counts classify partial work
by the primary file and journal milestones.

`coverage.pipeline.artifact_publication_json` (`kn.artifact_publication.v1`)
uses the same collector-local microsecond clock. Each family separates
normal work from work observed during producer shutdown or dispatched
during writer shutdown. The success histograms require a consistent
timeline, live inputs without recorded gaps, complete storage and a fresh
endpoint. The image histogram from rename to acceptance includes any
intervening recipe work. Incomplete jobs with known reads contribute to
a separate return histogram. Missing origins, gaps, invalid timelines and
outcomes can overlap. Inspect upstream rejections and event loss too.

The same summary exposes the two ledger renames, acceptance of the image
closure segment and the writer's end. For a specific job subtract its last
read from the matching endpoint in the same collection after join. Check
[collection status](#collection-publication-timing) and recovery before
claiming success. One ledger can exist when a different phase failed.
Never mix these values with the millisecond family report or the QPC
identity receipt. These timings do not establish power-loss survival.

## Image sweep publication turns

When an image read set completes a sweep, the capture writer holds that
one manifest locally. It finishes the read set's receipt and previews the
next ordinary or age-based selection on a copy of the current picker.
Only a pending evidence bundle or captured page can run before this
manifest. A stop observed at readiness or selection prevents the extra
turn. The page also stays queued if the pipeline event queue has at least
384 entries at selection. An empty selection, another image, an IRP or a
blocked turn leaves both cursor and loan count unchanged. The writer
never waits for a new arrival or skips over a barrier to find work.

The same thread publishes the held manifest next, even if the intervening
job fails or shutdown starts. Another journal user cannot pass it. Its
segment still requires the referenced read sets, recipes and reference
files. Incomplete sweeps stay in the original accumulator until collection
close. The bound is one job. Its duration and the manifest's service time
can both vary. A later page can still wait behind both operations.
The [slice reader](#slice-validation-within-a-single-read) validates
each child separately on both reads during claim evaluation.

`coverage.image_sweep_manifest.sweep_io_json` (`kn.sweep_io.v1`) uses the
collector's steady microsecond clock. Match the collection and sweep ID,
the triggering image job and any intervening family and job ID against
publication receipts. The page ID includes its offset. Readiness follows
assembly inside the triggering job. For an incomplete sweep it marks
removal at close and the trigger is null. The receipt separates waiting,
claim construction, file save including rename, journal acceptance and
the remaining call through the index attempt. Service ends after those
operations, before reporting the event. File publication, inclusion of
the claim, journal commitment and indexing have distinct outcomes.

`coverage.pipeline.sweep_publication_json` (`kn.sweep_publication.v1`)
exposes pending and active start times and reports finished attempts.
Collection-close work has its own group. Other sweeps observed in shutdown
at readiness or start go into the shutdown group. The remaining work goes
into the normal group. Stage histograms require ordered timestamps, a
published claim and a fresh committed segment. Uncommitted attempts have
their own service histogram. Check counts for invalid timelines, reuse and
missing claims. Final summaries can outlive dropped receipts. Compare
them after join with the loss counters and the
[recovered collection](#collection-publication-timing).

## Collection publication timing

`coverage.pipeline.collection_timing_json` adds the private
`kn.collection_timing.v1` report for one capture-writer session. It retains the
session start, earliest and latest known acquisition endpoints, and the actual
writer-finish time. The writer records each closing phase in dependency order:
sweep-manifest flush, evidence-bundle ledger, optional IRP ledger, then the
image-journal closure. File and journal timestamps are taken only after the
existing publication APIs report success. A live report can expose a closing
phase before it returns; no timing mutex is held across file I/O.

`publication_outcome` is `incomplete` until the writer has drained all admitted
jobs, finished its closing phases and reconciled admissions with attempts.
It then distinguishes `empty`, `complete`, `partial` and `failed`. The separate
`closure_outcome` describes the closing operations. Successful closure does
not erase a failed or rejected job, unavailable IRP capture, failed sweep
publication or lost sweep metadata. Normal and shutdown dispatch counts remain
separate. Successful reference, recipe and sweep publication operations,
including verified reference reuse, also preserve a partial outcome when
primary files and closure fail. Their count is not a distinct-file count.
This outcome concerns required publication, not successful reading of
every target or the truth of a captured claim.

Acquisition endpoints come exclusively from the local caller windows already
attached to processed jobs. Dispatch order cannot replace an earlier endpoint.
Historical bytes and absent or invalid clocks remain unknown; zero is a valid
known tick. `known_subset_start_to_writer_end_ms` measures only that known subset.
`acquisition_to_successful_close_ms` is present only for a complete, nonempty
publication whose admitted jobs all have valid acquisition clocks. Empty,
partial, failed and incomplete collections do not improve this success metric.
Duplicate closure cannot renew the original finish time, and protocol errors
prevent a final success classification.

The report is a runtime diagnostic, not an additional journal member or a
recoverable timing receipt. It can be lost with event logging or a crash;
offline closure still requires the original ledgers and verified journal.
Captured page files still have no collection ledger. Per-file formats, hashes
and dependency requirements are unchanged. The report does not evaluate
source-wide observation coverage, authenticate acquisition clocks, measure a
native workload SLO or prove survival under media/power loss. Its producer-queue
snapshot is not atomic; final accounting is meaningful after producer/writer
join.

The publication self-test compares post-join timing with actual journal
recovery, exercises file-only failed closure and empty sessions, and observes
completed jobs before requesting writer stop. The independent core oracle
covers unknown/invalid clocks, out-of-order acquisition, unprocessed admissions,
rejection, missing IRP, auxiliary losses and repeated closure.

## Image observation scheduling

Each resident image-work key records first/last discovery, pending time, last
attempt, last successfully compared slice, and first/last traversal. A traversal
with gaps does not renew the separate last gap-free traversal. Observation debt
uses that qualified traversal time, or first discovery if none has completed.
A fully compared modified page is a successful observation; it does not mean
the page is clean. Reference failure, read gaps and incidental rediscovery do
not renew successful observation times. Continuations do not refresh discovery
age, so polling an exited process cannot keep its cache entry young.

Replacing a reference resets the comparison cursor and starts a new retention
episode while preserving resident history. Successful-slice and gap-free times
carry their episode IDs, so an older reference's completion remains historical.
These entries describe a bounded cache, not continuous mapping lifetime or
complete source inventory. Eviction drops that entry's debt history.

The existing watched/background and first/repeat shares, process rotation,
large-image cursor progress and bounded-tail turns remain. On one in four
**ordinary** turns within the selected class, the oldest observation debt may
borrow priority. That loan does not advance the ordinary process cursor. A
permanently failing old image therefore cannot consume all ordinary service or
the reserved bulk/tail turns. A failed reference becomes eligible for another
lookup after a 30-second cooldown from preparation completion, even without rediscovery.
Live continuations still require an available source and their due clock. The
shared analysis rotation gives them turns under reference/event queue pressure.

The 25 ms cooperative comparison budget starts before reference lookup and,
for continuations, includes source inventory and routing setup. The
verifier preserves its cursor, allows at least one page after preparation, and
always retains the final target/file identity and retained-content checks.
Those synchronous calls, minimum progress and result handoff can exceed the
budget. PE metadata and sweep-range preparation use the workers described below;
native file identity, retained-content and target checks remain synchronous.
Neither path enforces a hard deadline.

`coverage.pipeline.image_scheduling_json` is a private `kn.image_scheduling.v1`
JSON string. It exposes resident/loaded/pending/evicted counts, admission-deferred
attempts, maximum resident debt, and oldest-debt scope details. Details contain
exact boot/PID/create-time/base/path identities and are bounded to 64 rows and
65,536 UTF-16 units for the serialized rows. A scope that cannot fit is omitted
and counted, never shortened into a different identity. An unavailable reference
has unknown remaining pages. Deferred admission still requires source
rediscovery; its sampled existing diagnostics are not a complete denominator.

Lookup and whole-turn durations include completion application and synchronous
cache identity checks. Asynchronous metadata preparation has its own timing
population. Verifier stages measure reference open/retention, identity/secondary
qualification, page comparison, and final identity/content checks. Successful,
failed, not-due and preparation-pending turns are separated, as are normal and
shutdown samples. The legacy unavailable-lookup counter means no ready reference,
including pending work and admission refusal; it is not a file-failure count.
First parser attempt, exact read, traversal and gap-free traversal ages are
counted once per resident key. A parser request can be rejected before a native
read, so that milestone is not native API latency. Times use `GetTickCount64`,
exact maxima and log2 percentile upper bounds. Durability is outside this turn.

`--self-test image-scheduler` exercises production lookup/comparison/reporting
with owned files and synthetic target bytes, plus controlled-time production
selection for fixed, growing and delete/reuse cohorts. An independent Python
model checks the latter sequence. These controls do not establish native-driver
workload SLOs, all-source maximum unobserved intervals, generic stage
budgets/dependencies or durable publication latency.

## Asynchronous image reference metadata preparation

The analysis worker submits PE metadata parsing and executable sweep-range
construction to two dedicated workers. It keeps the original discovery time,
queue ticket and work episode while preparation is pending. Rediscovery does
not enqueue another copy or renew that age. Pending preparation is distinct from
an attempted file failure and cannot produce a successful target observation.
Different paths share a pending request only after the existing alias-open path
compares their full volume/file IDs; that check does not qualify target bytes.
An actual unavailable/unsupported/budget/fault outcome receives a 30-second
retry cooldown from completion. The image debt and previous successful read
remain intact.

Admission includes queued, running and ready results: 64 total and 8 per
canonical process instance. Subjects rotate through a ring, with FIFO jobs
inside each subject and at most one oldest-head loan per four dispatches.
New subjects join behind existing waiters. Four result slots include running
jobs; an unconsumed completion backlog stops further parsing. Each prepared
payload has a 128 MiB retained-storage estimate limit. Parser intermediates and
allocator overhead remain outside that estimate, so it is not a process memory
limit. Existing PE parser bounds also apply.

Workers receive copied requests and never access the live image-work map or
target readers. The analysis thread applies a result only when its ticket,
work episode, path, base and exact process identity assertions still match.
Eviction abandons the ticket; an obsolete completion is counted and discarded.
A newly prepared reference still passes the native file identity check before
a target read. Replacement between preparation and consumption starts a new
episode. Preparation success is metadata availability, not file trust, a live
mapping lifetime, a byte comparison or execution evidence.

Stop closes admission before cancelling queued work and requesting cancellation
on the dedicated worker threads. It then joins them before final pipeline
reporting. A cancellation request is not completion and may not immediately
interrupt a native operation; see Microsoft's
[CancelSynchronousIo contract](https://learn.microsoft.com/en-us/windows/win32/api/ioapiset/nf-ioapiset-cancelsynchronousio).
The parser checks its scoped cancellation flag between file reads and rejects
partial metadata after cancellation. Ordinary parser calls retain their existing
behavior. Partial worker startup also joins every thread that started.

The private `coverage.pipeline.image_reference_preparation_json` field uses
`kn.image_reference_preparation.v1`. It separates queue wait, preparation
service, ready-to-consumer delay and admission-to-ready latency. Prepared,
failed and cancelled service have distinct denominators, and shutdown attempts
are separate from normal attempts. Current and deferred scopes are bounded to
64 each, with a combined 65,536 UTF-16-unit detail budget and explicit omissions.
Image scheduling rows retain the last preparation ticket, admission, attempt,
completion, outcome and successful preparation episode. Cancellation never
rewrites a previous completion or successful-read timestamp.

`--self-test image-preparation` uses owned reference files, controlled worker
gates and a synthetic target. It observes another subject complete while one
worker is held, file replacement after readiness, stale episode rejection,
failure after prior success, and actual monitor stop with queued/running overlap.
The standalone harness also exercises admission and result bounds, loader faults,
generation reuse, native parsing and a dispatch sequence checked by an independent
Python model. It observes both workers parked behind four ready results, holds
two replacement loaders concurrently and checks that cancellation and content
expiry allow queued work to resume. Gates synchronize on observed work, not elapsed sleeps.

Recorded comparisons use the separate content preparation stage below. Alias
and rescan identity opens, page reads and final target/content fences remain
synchronous. Preparation workers can still wait inside native calls. Generic
stage budgets/dependencies, native workload SLOs and whole-source maximum
unobserved intervals remain open.

## Asynchronous image reference content preparation

Each recorded image comparison requests a source-file lease, original bytes and
SHA-256 from two dedicated content workers. These workers are separate from the
two metadata workers, so a backlog of ready file leases cannot occupy every
metadata slot. Each pool admits 64 owners, at most 8 per process, and allows four
running or ready results. A content result holds at most the existing 64 MiB
reference snapshot; parser allocations and publication queues have separate
ownership and limits. This is not a total process-memory bound.

The analysis thread retains only a ticket while preparation is pending. It does
not read the target or count that wait as a file failure. Admission attempts
advance scheduler rotation without renewing original observation debt. A ready
lease can be taken only by its exact ticket and matching process/work episode.
The comparison uses that already-open file and snapshot, then closes the source
handles before queueing immutable original evidence for publication. Source
leases are never stored in the long-lived image cache. Unrecorded comparisons
retain their existing behavior; they did not request whole-file retention.

### When a routed comparison rechecks the file

A recorded comparison needs both metadata and a content lease. When a
cached identity check is due, the analysis thread now requests content
before reopening the file. This order applies only to an exact path,
base, process key, process object and session match in the current
metadata episode. The sweep must be due, the retry delay over, both
page and time allowances nonzero and shutdown unrequested. Direct
metadata lookups keep the [ordinary open](#file-identity-before-queue-admission).

A refused request or a ticket without a ready result ends this turn as
pending. The caller receives no usable metadata, makes no target read
and leaves the last identity check time unchanged. Rediscovery can use
the same pending ticket. Once a result is ready the caller runs the
due identity check before taking it. Readiness alone never authorizes
a read. A different or unavailable file invalidates the episode and
abandons the old content request. Replacing the file while the worker
is parked exercises [both episodes](VALIDATION.md#routed-reference-recheck-on-2026-12-23).
Ready results can expire between the readiness test and collection.
The normal collection path still verifies ticket ownership and compares
the pinned file before a target read.

Ready results expire after a cooperative 5,000 ms retention period.
[Content workers](#content-worker-expiry-checks) schedule checks against
the earliest expiry. Admission and consumer checks also reclaim expired
results. Scheduling and lock delays can postpone native handle closure.
A stale, expired or cancelled result cannot qualify a new work episode. Stop closes both pools, joins their running workers and clears
active tickets. Cancellation preserves previous completed outcomes and success
timestamps instead of turning removed shutdown tickets into expiry samples.

The original final content re-read and file/target identity checks still run
after comparison. Preparing a lease does not establish file trust, live bytes
or successful retention: files that exceed the retention limit keep the existing
explicitly unretained comparison path. Retention failure and file-open failure
remain distinct. A failed content attempt receives a five-second retry cooldown
and cannot renew a prior target success. The cancellation-aware retention reader
checks between read/hash chunks and publishes no partial snapshot.

`coverage.pipeline.image_content_preparation_json` uses the same private
`kn.image_reference_preparation.v1` schema with `phase: content`. Its success
scope is a prepared file lease, with separate retained-snapshot and unretained-
lease counts. Metadata reports identify `phase: metadata`. Both retain their
own queue, service, application, cancellation and shutdown populations. Image
scheduling rows expose pending/last content tickets, original queue time,
completion, successful episode, expiry count and cancellation separately.
Their `content_preparation` object is null until admission, preserving the
existing detail budget without filling unattempted scopes with empty fields.

The preparation self-test observes another subject complete while a content
worker is held, write exclusion while a native lease is ready, lease release
before original bytes are published, failure after success, stale episodes and
queued/running stop. The standalone harness also observes an unused lease expire
and checks exact-ticket consumption and oversized unretained results. Reference
blob controls compare multi-chunk hashes with an independent Python SHA-256.
These controls do not establish native workload SLOs or close the remaining
whole-pipeline timing and synchronous final-fence work.

## Execution reference scheduling

The analysis thread admits execution references through a bounded queue:
1,024 candidates globally, 64 per process instance, 16 per process instance and
reference role, and 256 per role across instances. A subject is boot ID, PID and
creation time; kernel references share one subject per boot. Optional EPROCESS
or session assertions cannot create extra quota. A role is the producing
scanner's declared reference kind, not an authenticated provider or a separate
operating-system source. Existing scanner backpressure can stop discovery
before this queue; its skipped candidates are outside these counters.

Admitted subjects take turns, with roles taking turns within each subject and
FIFO order within a subject/role. New subjects and roles join after those
already waiting. A busy key's rediscovery increments a counter and last-seen
time while preserving the original pending time, wall-clock observation,
anchors, target and expected PEB. It does not claim to retain intermediate
changes. Failed admission does not evict admitted candidates. Deferred work
requires a later source rediscovery; that rediscovery is not guaranteed.

`coverage.pipeline.reference_scheduling_json` contains a private
`kn.reference_scheduling.v1` JSON string. It records exact deferred scope and
reason for the first 128 distinct scope/reason pairs, coalesces repeated attempts
for those pairs, and counts omitted attempts after that bound. These counts are
admission attempts, not a complete distinct-target denominator. Up to 16,384
admitted-key histories retain first/last discovery, pending time, last attempt,
last successful check and last completed outcome. Completed histories may be
evicted; pending/in-flight histories remain pinned. The report exposes resident
and evicted counts, at most 64 scope details (oldest pending first), and omitted
detail count. Maximum observation debt covers only resident admitted keys,
using last success or first admission when no success exists. It cannot establish
the maximum unobserved interval of all source candidates.

The existing ten-second throttle is explicitly an **attempt cooldown**. Failed
identity, architecture, mapping, read or consistency checks and partial paths do
not advance last success. A successful bounded static check requires revalidated
identity/anchors and either a stable supported head-chain ending without a
recognized transfer, or an accepted page observation. It does not prove execution,
complete control-flow coverage, verified file ownership or durable publication.
Older-than-30-second work expires before qualification and does not advance last
attempt or last success. Shutdown leaves any undrained work visible as pending;
it does not count that work as successfully revisited.

Queue waits include all completed dispatch outcomes. Successful and failed
service distributions are separate; expiry and cancellation have no service
sample. Normal and shutdown distributions are separate. Values use collector
`GetTickCount64` milliseconds, exact maxima and log2-bucket percentile upper
bounds. Invalid clock order is explicit. The drain's elapsed-time budget is
cooperative between candidates; a synchronous call cannot be preempted. The
limits are policy, not measured SLOs or a whole-pipeline budget.

`--self-test reference-scheduler` exercises the actual admission/drain and pipeline
report against owned user memory and an unopened native backend. It also checks
that the live-source wrapper leaves work pending when its source is unavailable.
An independent Python deque model checks fixed, growing, flooded, expired and
PID-reused cohorts emitted by the C++ core harness. Native driver workloads,
other pipeline stages, end-to-end durable latency and workload-specific maximum
unobserved intervals remain open.

## Exact image reference replay

`--offline !kmon verify-image` now connects the dump observation source to the
existing executable verifier and a private image case. Each case retains the
complete reference PE as `<sha256>.knblob`, then atomically publishes
`recipe.knverify` last. New captures use the claim publication root described
below; legacy recipe roots remain readable. Original file identity/path and capture time remain
provenance; replay opens only the retained content-addressed artifact. Both
files are private local evidence, not public source inputs.

The `kn.image_recipe.v1` payload records the policy version, source identity and
address width, requested image base/RVA/range, ordered read results, sparse raw
spans, clock intervals and the original comparison. Its normalization record
preserves PE/PDB identity, section RVA/file mapping, relocation basis and
overlapping relocations, loader/dynamic exclusions and declared REL32 targets.
The reference artifact supplies the original bytes for all those inputs.
Before and after comparison, mapped PE/PDB identity must qualify and the header
base must remain equal. Missing, unstable, excluded and compared bytes keep
separate coverage; excluded bytes cannot produce a fully verified result.
Every retained byte span must belong to the declared address width, source and
consistency model, including bytes inside a partially available read.

`--verify-process-image` adds a handle-based live transaction, now written as
`kn.image_recipe.v3`. It uses a duplicated handle bound to the requested PID and
creation FILETIME, explicit residency consent and one shared operation budget.
The actual qualifier, comparator and confirmation reads produce the saved
`kn.read_set.v1`; byte receipts are not reconstructed from later reads. Receipts
retain the full source contract, request, consent, original status and reported
copy count, any native transport metadata, and operation/read identifiers.
The recipe reader verifies counters, ordering, source consistency and parser
projection before replay. Pending, abandoned, missing, overrun, cross-source or
fallback receipts cannot become an executable recipe under this single-source
format. A recorded failed or denied read remains a failed or denied parser input.

When the live capture report goes to a disk handle, the collector compares
Windows file IDs and pins the named input paths. If a case directory already
exists, every name of a hard-linked output on the same volume must resolve
outside it. The check runs before acquisition and again before delivery to
account for paths created during capture. Malformed commands check the stream
used for usage text. Restricted mode suppresses the disk diagnostic before it
opens any named file. [Windows hard-link enumeration](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-findnextfilenamew)

The direct process-image command uses one handle journal for its original
open, the observation source's same-access duplicate and their closes.
The acquisition rows carry Win32 call results and handle-bound PID and
creation time. Sequence numbers order calls across UTC clock adjustments.
The FILETIME values bracket each handle call. The identity check follows
acquisition. Close rows refer to the original acquisition. The collector
queries its own creation time only after the duplicate matches the requested
process generation. The saved capture report retains these facts when an
open fails, a generation differs or the source opens but the reference
fails. A published capture also carries the digest of the inner recipe
used to publish its original claim. Offline source replay checks this
digest against the reproduced case. A case archived with `journal-image`
requires separate retention of the capture report. The caller's file
digest identifies the report bytes. Producer
authentication requires a separate trust source. [Windows handle duplication](https://learn.microsoft.com/en-us/windows/win32/api/handleapi/nf-handleapi-duplicatehandle)

The process image source collection accepts a report after checking its
external digest and replaying the original acquisition. For a published
image it pins the raw claim and PE across the same replay and archives
those bytes. The report digest names the acquisition transaction. A
recorded or interrupted attempt contributes three original files. A
failed attempt contributes one. The closure names every committed member
and counts the supplied attempt. Multiple collections can reference the
same PE. Recovery verifies the handle receipt, original recipe digest,
operation, result and closure ledger. Reproducing the semantic claim uses
the separate source replay command. After retirement the small ledger
preserves the outcome and its denominator. [Archive and replay commands](COMMAND_REFERENCE.md#archive-a-process-image-acquisition)

The one-shot collector registers a console interrupt handler before opening
the target. The handler sets a stop flag. Reads and mapping checks record when
they observe cancellation, including a final mapping check after the last
successful read. Such a recording marks `read_set.cancelled` and can still
reproduce its original scoped claim. `recording_complete` accounts for read
receipts. A cancelled query can leave the requested bytes unverified even
when every receipt is present. Forced process termination still depends on
whether the final case root was published. [Windows console control handlers](https://learn.microsoft.com/en-us/windows/console/setconsolectrlhandler)

The live CLI requests `PROCESS_VM_READ | PROCESS_QUERY_INFORMATION` and returns before driver,
service, symbol or monitor initialization. It uses the Win32 user-address ceiling
with an explicitly assumed legacy LA48 shape; it does not infer CR4.LA57. The
default acquisition budget is five seconds, 64 source calls/receipts and 128 KiB
requested bytes; synchronous reads cannot be preempted. Reference opening,
hashing and parsing precede that acquisition budget. V1, v2 and v3 retain the
same direct byte comparison policy and support post-exit replay. V1 remains readable;
its writer refuses new metadata that it cannot represent rather than dropping it.

### Process mapping observations

V3 adds `kn.process_image_mappings.v1` beside the unchanged v2 read-set format.
The owned process handle supplies `VirtualQueryEx` observations immediately
before and after each byte read, then once for every distinct address/length
pair after comparison. All intervals use the collector's steady clock and must
fit the operation snapshot/deadline. At most 64 byte reads produce 192 mapping
observations and 384 native queries; query calls have their own retained count,
separate from the read-set's charged byte-read calls. Each observation covers
at most 4,096 bytes and two native regions. Cancellation, identity failure,
query failure and malformed/partial results remain explicit.

Every query retains its address, returned byte count, failure-only Win32 error,
region extent, state and defined allocation/type/protection fields. Undefined
fields are null: free regions have no allocation/type/protection, and reserved
regions have no current protection. The canonical parser checks source identity,
before/read/after ordering, complete final range coverage and bounded query
progress. The evaluator compares state/type/allocation/protection only where
the queried ranges overlap; unqueried neighboring extent changes are not conflicts.

Observed identity or attribute conflicts produce `inconsistent_capture`;
failed queries and uncommitted ranges produce `unavailable`. Either mapping
fence withholds reference qualification, clears derived differences and places
the requested comparison range in failed coverage while preserving original
read bytes. V3 claims use `kn.image_claim_policy.process_mapping.v1` with an
additional `observed_mapping_consistent` requirement pointing to the original
`/payload/mapping_set`. Exact approved-change assessment and private archives
use the same gated replay. V1/v2 retain their original schemas, results and
`kn.image_claim_policy.direct.v1` evaluation without synthesized mapping facts.

Stable `MEM_PRIVATE`/`MEM_MAPPED` buffers can support scoped byte comparisons.
`native_image_mapping_observed` requires every successful queried region to be
committed `MEM_IMAGE` at the declared image allocation base. It does not prove
sharing or original backing: copy-on-write pages can still report `MEM_IMAGE`.
Equal queries cannot exclude ABA or pin a mapping lifetime, and final queries
are sequential observations rather than an atomic snapshot. Original and
current replay evaluate retained records without querying a live process.
The query contract is the native AMD64 48-byte structure; other query layouts
and native kernel mapping-lifetime providers remain separate work.
See Microsoft's [VirtualQueryEx contract](https://learn.microsoft.com/en-us/windows/win32/api/memoryapi/nf-memoryapi-virtualqueryex)
and [defined memory-information fields](https://learn.microsoft.com/en-us/windows/win32/api/winnt/ns-winnt-memory_basic_information).

### Native loader intervals for image captures

A v3 direct capture with `--trace-loader` samples the Windows performance
counter before verification and after the final mapping query. Each original
read has a second pair of counters inside its before/after mapping queries.
After publishing the original claim, the collector submits one ETW event
containing the canonical recipe SHA-256, counter frequency and ordered
intervals. Receiving that event in the saved trace establishes which timing
data accompanied the capture. The recipe and original byte assessment retain
their existing formats. [Windows performance counter](https://learn.microsoft.com/en-us/windows/win32/sysinfo/acquiring-high-resolution-time-stamps)

The offline reader reproduces the original claim and verifies the independent
ETL and recipe pins. It compares raw QPC ticks with the recipe's millisecond
timeline, then checks process start and end records for the collector and target
using PID and creation FILETIME. A recorded interval also requires an enclosing
image load and unload with matching base, size, preferred base, checksum, image
timestamp, pointer width and name. Every original read must fall inside that
image and the v3 mapping assessment must qualify it as native `MEM_IMAGE`.
A transition inside the capture has its own disposition. A transition strictly
inside an individual read also identifies that read's ordinal. Cross-thread
timestamps within one QPC tick of a boundary have ambiguous order.

Missing boundaries, lost events, conflicting process generations, ambiguous
ordering and unsupported event layouts leave the interval unqualified. The
comparison describes events visible to one logger. Continuous VAD identity,
collector authentication and instruction execution require separate evidence.
[Trace inputs and command](TRACE_IMPORT.md#native-loader-intervals-for-image-captures)

An optional loader replay receipt links the original claim publication and
retained reference to the exact report produced by replay. A trusted controller
or archive key can attest to the ETL's digest and length. The verification
chain reaches an individual read window only when the regenerated report
matches the requested digest and the recorded marker matches the collector
descriptor, recipe and read clocks. The same receipt can establish that a
report reproduced the absence of a matching marker.
[Loader report replay](TRACE_IMPORT.md#verify-a-retained-loader-report)

### Direct recipe replay

Default `replay-image` uses the recorded policy only when this binary implements
that version. It verifies the artifact hash, recomputes normalization, consumes
the exact original sequence of read requests/results, reruns the verifier and
compares the complete result with the stored one. Missing reference, corrupted
artifact, unavailable policy, changed normalization, read-set mismatch and
result mismatch have distinct failure states. An old stored verdict is never a
substitute for a missing artifact. Future semantic changes to the direct verifier
or reference parser must introduce a new policy version or retain the old engine.

`replay-image /current` explicitly selects current reanalysis. It reports both
policy identifiers and retains the original result separately. Its reader can
combine available recorded spans but rejects contradictory repeated bytes and
overlapping unavailable/cancelled observations. These rereads are historical
data accesses, not new kernel observations. Neither mode proves execution,
collector authenticity, signer approval or an approved original distribution.
Hotpatch epoch is explicitly unavailable.

This path supports AMD64 direct mapping relocation bases and one range of
1..4,096 bytes. A third header relocation base remains unqualified; the live
sweep's independently qualified secondary image view is not silently reproduced
by this recipe version. Limits are 64 MiB reference, 64 ordered reads and 128 KiB
requested read bytes, with a 2 MiB inner recipe and a 4 MiB claim publication root.
File reads check a cooperative 30-second
budget; synchronous I/O and PE parsing have no hard cancellation deadline.
Background KMON/native-fallback publication, secondary-view recipes, signed reference distribution
and isolated parsing remain open. Existing `.kncase` replay still reports
`image_verification_replayed=false`; it does not implicitly discover these cases.

Capture requires a new directory and never replaces existing output. A failed
or interrupted capture can leave an unreferenced blob or temporary file, but no
valid final recipe; callers treat the missing final marker as incomplete. Case
directories currently have explicit/manual retention and no automatic expiry or
cross-case deduplication. Use locally trusted reference files until parser
isolation is available.

### Original direct-image claim publication

New dump and process captures publish `kn.image_claim_publication.v1` in
`recipe.knverify`. Its canonical payload contains the selected v1/v2/v3 recipe
envelope and `recorded_claim`, with a SHA-256 over both. The inner recipe retains
its own observation digest, so claim evidence pointers resolve without a circular
hash. The exact reference blob is still a separate content-addressed input.

After collection, the writer replays only the retained reads against the pinned
reference, verifies the recorded comparison and computes the claim report before
publishing the final root. It makes no additional target acquisition. The root
is flushed and renamed without replacement only after both recipe and claim are
ready. Missing final roots, orphan blobs and `.pending-*` files do not constitute
publication. This is the existing filesystem publication contract, not a claim
of power-loss durability or journal membership.

Offline replay validates the canonical root and inner recipe, then independently
recomputes comparison and claims. `original_claim_replay.status=reproduced`
requires the retained registry/policy to be implemented and the complete report
to equal the stored report. It exposes the root and recorded-report hashes and
sets `original_claim_policy_reproduced` and `assessment_matches_current_report`.
An unavailable claim policy or any changed assessment fails original replay with
`recorded_claim_policy_unavailable` or `recorded_claim_assessment_mismatch` and
withholds proof/current-claim output. Stored assertions are never evaluator inputs.
Future semantic changes require a new policy version and a retained old evaluator
to continue reproducing that version.

`/current` deliberately reports `not_requested` for original claim replay and
evaluates the current policy separately. Bare v1/v2/v3, slice and sweep recipes have
`not_recorded`; they cannot acquire an original claim merely by being replayed.
The frozen `recorded_claim` is the evaluation made immediately before publication:
its conservative persistence and original-reproduction fields remain unchanged.
The separate replay outcome carries the later reproduction result. Hashes bind
local artifact contents without authenticating who collected or approved them.
Direct capture and approval archives preserve this root under their dedicated
collection policies. KMON slice/sweep publication uses the contract described below.

### Original slice and sweep claim publication

Eligible KMON `.knslice` and `.knsweep` files contain
`kn.image_scope_claim_publication.v1`. Its payload binds an unchanged canonical
`artifact` envelope and the complete `recorded_claim` under `publication_sha256`.
Recipe/manifest digests and their evidence pointers still identify the embedded
original artifact; the publication digest binds both artifact and claim. The
whole UTF-8 file must fit the existing **2 MiB** file limit and retention budget.

The writer evaluates the original recipe from retained target/secondary reads
against the published reference, without another target read. Sweep evaluation
replays its declared retained children and checks their publication identities
across reopen. It then publishes one immutable root with the existing flushed,
create-new rename path. Replay, bounded graphs and minimized disclosure accept
the new root. Original replay requires a known recorded registry/policy and exact
report equality; unsupported versions or altered assessments withhold proof.
Slice/sweep `/current` remains unavailable.

If original-claim evaluation or its additional byte budget is unavailable, the
writer preserves the legacy recipe/manifest when its existing publication budget
allows. `original_claim_recorded=false` and `original_claim_failure` identify this
outcome in publication events. Hunt/session counters `slice_claims_written`,
`slice_claims_unavailable`, `sweep_claims_written` and `sweep_claims_unavailable`
separate these outcomes from comparison and file counters. Slice claim counters
cover nonempty queued recipes; `slice_recipes_unavailable` separately counts
inputs that were not recipe-eligible. Missing child evidence never creates an
original sweep claim or a successful collection dependency.

#### Slice validation within a single read

The [slice reader](../user/ImageScopeClaimPublication.cpp) accepts
a canonical bare recipe or a publication containing that recipe.
For a publication it checks the recipe, the report's scope and
bindings, and the canonical form of the entire envelope. It keeps
the decoded recipe local until every check succeeds. A malformed
envelope cannot supply a recipe or an original claim. A subsequent
bare input clears the previous publication.

[Original-policy replay](../user/ImageSliceRecipe.cpp) uses the same
decoded recipe to locate the reference and reproduce the comparison.
Capture still requires a bare recipe. A [sweep](../user/ImageSweepReplay.cpp)
reads the child separately for membership and replay, verifies both
reads and compares their recipe and publication digests. No decoded
result is shared between reads. The [paired measurements](VALIDATION.md#slice-parsing-during-sweep-publication-on-2026-12-19)
separate the parse counts from the time spent publishing manifests.

Journal v3 and later commit the exact physical publication bytes, including recorded
claims, and requires already committed child/reference paths before a sweep
transaction. Recovery and store retention recognize the new sweep roots.
Appending after closure, conflicting files, absent dependencies and reopening
under another journal policy remain rejected. A file saved before its journal
transaction is an uncommitted artifact even if its claim reproduces. Accordingly,
`original_claim_replay.journal_membership_checked` remains false: use separate
journal recovery to establish collection membership. Neither operation proves
collector authentication, complete observation or power-loss durability.

As with direct publications, stored reports keep their conservative prepublication
persistence/reproduction fields. The separate replay outcome records later exact
reproduction. Other adapters' original claims and qualified lifetime joins remain open.

### Direct image capture collections

`!kmon journal-image <case-directory> <private-store> <collection-id>` archives one
existing direct capture into an initialized private store. It pins and validates
the bounded original `recipe.knverify` and its hash-selected reference before
publication. Bare v1/v2 recipes and `kn.image_claim_publication.v1` roots retain
their exact physical bytes. The operation neither opens a target nor reparses
PDBs. It does not move, delete or change the privacy of the original case.

The dedicated `kn.direct_image_collection_journal.v1` policy admits one
`image_capture` transaction and its dependent closure. Its immutable root is
`image-captures/capture-ID-PHYSICALSHA.kncapture` (at most 4 MiB); its exact
reference is `image-references/SHA.knblob` (at most 64 MiB). The capture transaction
ID is the physical root hash and binds exactly these two members. Existing
image/IRP journal v1-v4 encodings remain unchanged and reject this new family.

Publication holds the shared store barrier, private-root guard, collection lock
and admitted file handles. It retains the reference, retains the root, commits
the capture, publishes `image-captures/session-ID.kncaptureledger`, and commits
closure with both original paths as required dependencies. The ledger schema
`kn.image_capture_session.v1` counts one archived capture and its logical referenced
bytes; it does not reconstruct the original live attempt count or new disk usage.
The separate `kn.image_capture_collection.v1` result reports this invocation's
create/reuse, capture commit, closure and index outcomes.

Exact retries reuse files and transactions, including a closed collection.
Conflicting files or a different capture already committed to the collection
fail without replacement. Interruption can leave uncommitted files, an open
verified prefix or a closed collection; derived-index failure remains an incomplete
archive result even when the original transaction committed. These boundaries
do not establish power-loss durability. Recovery's `committed_direct_capture_paths`
lists verified members, not semantically replayed claims. Store inventory and
explicit GC recognize the new namespace; committed members, final ledgers and
files protected by unresolved membership remain protected.

`replay-image <managed.kncapture>` resolves the shared reference from the fixed
parent store's `image-references` directory. Existing case-directory replay stays
valid. Archival validates structure and physical hashes; original-policy replay
independently evaluates the retained reads and reproduces the original claim.
A structurally valid but false saved assessment can therefore be archived while
failing replay. `redact-image` accepts managed roots only through the same
original-policy replay and private original-hash linkage; archival alone does
not authorize disclosure. Neither operation authenticates the collector or establishes
execution, lifetime continuity, complete capture coverage or approved changes.

### Approved image changes

`!kmon assess-image` evaluates a direct case, managed `.kncapture`, KMON `.knslice`
or temporal `.knsweep` under a
separately supplied approval-policy SHA-256. `kn.image_approval_policy.v1` pins
the exact image hash, manifest file hash and issuer identifier, with a policy
epoch and validity window. `kn.authorized_image_changes.v1` repeats the image,
issuer and epoch and declares sorted, disjoint RVA spans with before/after
SHA-256 hashes. Both documents are bounded to 64 KiB and 128 entries; each change
span is 1..4,096 bytes. They are UTF-8 JSON with exact field sets, lower-case
hashes and canonical decimal strings. Whitespace and object-field order do not
affect parsing, but the policy and manifest pins bind their exact file bytes.

The caller must obtain the policy digest through its approval process, separately
from the capture and manifest. The manifest cannot appoint its own trusted
issuer. The evaluator requires the supplied digest to match the policy, and
that policy to name the manifest/image/issuer tuple at the same epoch. Both
validity windows include their start and exclude their end. They must cover the
recorded capture time and evaluation time; a capture dated after evaluation
fails. CLI evaluation uses the host wall clock. Neither that clock nor the
collector's capture timestamp is authenticated. API callers may supply an
explicit evaluation time, recorded as `caller_supplied_time`.

Successful original-policy replay, including any original claim reproduction,
supplies the typed comparison from the same operation. Bare v1/v2 inputs keep
their claim-not-recorded status. The evaluator verifies each span against
replayed expected and observed bytes, requires full comparison of that span,
and accounts for every observed changed byte separately. The v1 hash basis
`non_fixup_compared_bytes.v1` rejects overlap with base relocations, loader or
dynamic exclusions, and rel32 overrides. Accepted spans receive no load-base
adjustment. Addresses introduced by a patch are not automatically normalized;
their exact observed bytes must match the approved hash.
Ranges outside this one capture remain `outside_capture`; missing or unstable
reads cannot become approved changes. A before hash mismatch, unexpected after
hash or additional difference stays unexplained. An exact original span reports
`not_applied`. Incomplete comparison remains explicit even when every observed
difference is authorized.

`kn.image_change_assessment.v1` returns the unchanged original replay alongside
rule outcomes, authorized/unexplained RVA spans, byte counts and completeness.
`R-approved` identifies the exact reference accepted by the caller-pinned
policy. The provisioning receipt records any separate publisher verification.
A replaced local reference can match retained memory and still fail that policy. The result
never changes the recipe, original ownership/difference report, or stored claim.
It proves neither current live state, execution, maliciousness, complete-image
approval nor object lifetime. The assessment and its input artifacts remain
private evidence and grant no disclosure authority.

Slice and sweep inputs use `kn.image_scope_change_assessment.v1`; the direct
assessment format stays unchanged. Their manifest pins the root's exact policy:
`kn.executable_slice.direct.v1`, `kn.executable_slice.secondary.v1`, or
`kn.executable_sweep.temporal.v1`. A temporal sweep can retain supported direct
and secondary children; the original sweep replay validates each child's policy,
reference, membership and recorded result before returning typed bytes. The
approval evaluator derives normalization spans from that replay's verified PE
metadata. It checks the opened root's recipe/manifest and original-claim hashes
against the replay, as well as final file identity and contents. A parent-path
replacement cannot bind another replay to the original root hash.

A change may cross page or slice boundaries only when every byte was compared,
the contributing target identities qualify and the exact assembled before/after
hashes match. Each rule lists its recipe hash, ordinal, RVA, length and capture
time per observed part. `spans_recipe_observations` makes a multi-recipe rule
explicit. These are retained observations from separate acquisition intervals;
`atomic_snapshot=false` applies even to an authorized range. Approval windows
must cover evaluation and every declared child capture time, sweep start and row
observation time. The timestamps remain unauthenticated.

Rules outside retained ranges report `outside_observed_ranges`; holes and
uncompared bytes report `not_fully_compared`. A good observed part may be approved
while missing slices, unreadable ranges or extra differences remain explicit.
The result separates scheduled bytes, observed requested bytes, compared bytes,
authorized/unexplained changes, membership and comparison completeness. A single
slice's denominator is its executed ranges; a sweep's is its original schedule.
Zero executed pages never produce a complete comparison. Raw-publication loss
remains in the unchanged original replay and is separate from byte comparison.
The evaluator admits at most 2,048 slices and 16,384 pages; its output is at most
4 MiB. A result over that limit is unavailable and explicitly omits the embedded
replay rather than returning a truncated successful assessment.

The approval collections below retain direct and scoped assessments under
separate journal policies. Each updated policy requires its own explicit digest.

### Publisher-signed image approval policies

An organization can distribute its image approval policy as a TUF target,
either directly or through a delegated role. The operator configures the
authority's trusted root digest and target name independently of the capture.
`tools/provision-image-approval.py`
verifies the retained root, timestamp, snapshot and targets metadata at an
explicit UTC instant. It checks the exact published policy bytes against the
signed length and every declared target hash. It validates every policy row
before selecting the row that matches the complete reference file, exact
change manifest and issuer. The manifest and policy epochs must agree.

The tool writes a new single-row native policy and returns its SHA-256. Its
validity starts at the later of the policy and manifest start times and ends
at the earliest of their end times and the expirations of the four release
roles and every delegated role consulted for this target. The
verification instant must fall inside that half-open window. This allows a
publisher to endorse an earlier capture within its stated window. The native
assessment independently checks the capture and evaluation times, reopens the
retained reference and reproduces the observed changes.

The approval authority endorses the file and manifest digests with the issuer
label in that row. Version 2 of the source policy also requires a Windows
publisher check for the selected PE. Each row names a signing certificate by
SHA-256 of its DER bytes, a signature source and a revocation policy. An
embedded row uses the PE's Authenticode signature. A catalog row pins the
entire catalog file and requires the PE's SHA-256 member digest to verify
against that catalog. The operator supplies the catalog path. The signed row
contains identities only.

The verifier holds the reference, catalog and their parent directories on a
fixed local volume. It checks the volume and file IDs at the canonical paths
used by Windows, hashes the complete files and obtains the signing certificate
from the successful WinTrust operation. The embedded check requests signature
index zero. Both sources use the file signer from the verified chain. Signing
timestamps and other certificates in the file cannot supply the signer pin.
The whole-file digest remains part of the signed approval even for PE bytes
outside the Authenticode image digest. See the [Windows PE signature format](https://learn.microsoft.com/en-us/windows/win32/secbp/understanding-pe-signatures)
and [Windows catalog member verification](https://learn.microsoft.com/en-us/windows/win32/api/wintrust/ns-wintrust-wintrust_catalog_info).

Windows evaluates code-signing trust on the verifier host. The signed policy
chooses either `none` for revocation checks or `cached_chain` to require chain
revocation checks using the host cache. Both disable network retrieval. A
cache or trust error records the provider status and prevents publication.
The Windows check must begin and finish within the effective approval window.
Its receipt records those host times separately from the operator's TUF
verification instant. Native replay consumes the derived v1 policy. Keep the
Windows receipt, original PE and any catalog for a fresh publisher check on
another host or at another time. See [WinTrust verification flags](https://learn.microsoft.com/en-us/windows/win32/api/wintrust/ns-wintrust-wintrust_data).

The PE distributor signs the image or its catalog membership. The TUF
authority approves the precise change manifest. A personal signature by the
manifest issuer and collector authentication each require separate evidence.

When the authority changes keys, the operator can retain its consecutive TUF
root revisions with the release metadata. The verifier authenticates every
successor under the previous and replacement root policies. The final root
authorizes the timestamp, snapshot and targets roles. Its expiry also bounds
the derived native policy. An independently recorded minimum root version
lets the operator reject an older terminal revision. Both single-root and
rotated references work with either source approval policy.

A v3 publisher reference can retain the delegated metadata for several target
paths in the same release. Each lookup starts with the signed top-level targets
role. For each applicable delegation it checks the snapshot's version and
any length or hashes, then verifies the child's signatures with the keys and
threshold selected by that parent. An earlier sibling's metadata can affect
which policy wins. Its expiry therefore also limits the issued approval. The
provisioning receipt identifies the consulted roles and the role that supplied
the policy. Portable replay checks that receipt against the original envelope.

A publisher history file carries two observations under one independently
pinned root. The predecessor checkpoint binds its original reference and
verification time. Issuance, corpus adjudication and native approval use the
same comparison for root ancestry, timestamp, snapshot and target versions.
The signed snapshot preserves version floors for every listed metadata file.
Archive replay recovers the original predecessor pin from the separately
pinned provisioning receipt and repeats the comparison at issuance time.
[Publisher observation and recovery rules](BENCHMARK_CORPUS.md#check-a-publisher-update-against-a-previous-observation)

The corpus evaluator can also retain the full publisher file and the observed
portion of a candidate. It verifies the complete reference against the signed
target descriptor and compares just the file offsets present in the
registered acquisition. An observed difference disproves whole-file equality.
When every observed byte agrees, a hole keeps that conclusion open. The
operator supplies the capture layout and hole map. Native policy issuance
continues to require the complete signed policy file.
[Publisher file range comparisons](BENCHMARK_CORPUS.md#compare-observed-file-ranges)

For acquisitions made by the Windows file-range collector, the operator can
require an independently pinned controller key and a per-run challenge.
The evaluator derives the compared offsets from signed seek and read results,
checks the case and packed bytes, and reports authenticated acquisitions
separately from publisher file verdicts. The volume, file ID and opened-name
hash identify the source handle observed by the controller. Joining that file
to a loaded image requires additional mapping evidence.
[Signed read receipts](BENCHMARK_CORPUS.md#record-the-file-offsets-windows-actually-read)

A second Windows process can corroborate a file acquisition using a shared
file position, process-wide I/O counters and its own read on a separate
handle. Its signature binds these measurements to the original collector
receipt. Under a required observer policy, an extra process read or conflicting
repeat keeps the final file verdict unknown. The report retains the primary
verdict and identifies the first unconfirmed attempt when its measurements
locate the discrepancy. A packed digest disagreement applies to the capture.
[Two-process file comparison](BENCHMARK_CORPUS.md#corroborate-a-capture-from-a-second-windows-process)

The portable archive below binds the original roots and release roles, source
policy and issuance receipt to one closed native collection. The operator
keeps the trust configuration independently. Discovering a newer revision
and establishing revocation between retained revisions remain open. See the
[publisher reference format](BENCHMARK_CORPUS.md#verify-a-file-against-a-publishers-release).

### Portable publisher approval archives

`tools/archive-image-approval.py` packages one direct or scoped approval
after the native journal has committed its assessment and closure. The
`.knapprovalarchive` file begins with `KNAPARC1`, a little-endian 32-bit
EFS requirement (0 or 1), and seven little-endian 32-bit byte lengths. The
seven records, in order, are the original native session, its two journal
segments, the TUF envelope including any root rotations, the signed source
policy, the exact successful provisioning receipt and the optional Windows
catalog. Only the catalog may have length zero. The rest of the file holds
the original journal members in ordinal path order. Both length and digest
come from the segments. The reader admits only the native role names for
this collection and checks every byte, including the final ledger. The
448 MiB archive limit applies in addition to native per-role limits.

For replay, the operator supplies the digests of the installed debugger,
initial TUF root, original provisioning receipt and published archive from
independently kept records. The operator also chooses the expected
policy target, original UTC instant and any minimum terminal root version.
An optional independently recorded journal head binds the collection to a
specific prior observation. The reader reconstructs a fresh private store
and checks both native journal membership and the original assessment at its
recorded time. It verifies the TUF roles, derives the permitted native row
again, compares its exact bytes and checks the fields of the original
receipt. Source indexes and machine-specific privacy state are disposable.

For a signed Windows row, the original receipt binds the verification window
and the host's result to the independently retained receipt digest. Its
recorded finish must precede or coincide with the native evaluation time.
The journal identifies the selected native policy by digest. A separate
case record identifies which issuance of that policy the operator preserved.
Replay also asks Windows to check the archived PE and any catalog on the current
host. A computed catalog member digest must match the original even when
the current trust provider returns a failure. Reports expose the two
verdicts individually. Historical chain stores, revocation cache contents,
collector identity and the current state of the observed process are outside
the archive's evidence. Current trust failure leaves the historical finding
available with its original scope and comparison gaps.

The archive contains private PE and read evidence. Publication uses a new
file with a protected owner/SYSTEM ACL in an initialized private store. The
writer holds it exclusively through validation, flush, final digest check
and a same-directory rename that refuses to replace an existing file.
An interrupted process can leave a private `.knapprovalarchive.pending-*`
file before that rename and a private scratch directory during replay.
The archive records the output store's EFS requirement. Packing and replay
both reject a destination that would weaken the required encryption.
Power-loss durability requires separate evidence.
[Windows file rename semantics](https://learn.microsoft.com/en-us/windows/win32/api/winbase/ns-winbase-file_rename_info)
and [operator commands](COMMAND_REFERENCE.md#portable-publisher-approval-archives).

### Approved image collections

`!kmon journal-image-approval` archives one direct assessment into an initialized
private store. It accepts a case directory or managed `.kncapture`, the manifest,
the policy, a separate caller policy digest and a collection ID. Original direct
replay and approval assessment must succeed before evidence publication; an
assessment may still contain unexplained differences or incomplete comparison.
Archival does not read a live target or change the source files' privacy.

The dedicated `kn.approved_image_collection_journal.v1` policy admits exactly one
`image_approval` transaction with five members:

| Member | Store-relative path | Limit |
| --- | --- | --- |
| Exact capture/claim root | `image-captures/capture-ID-PHYSICALSHA.kncapture` | 4 MiB |
| Exact reference PE | `image-references/SHA.knblob` | 64 MiB |
| Caller-pinned policy bytes | `image-approvals/policy-SHA.knapproval` | 64 KiB |
| Manifest bytes | `image-approvals/changes-SHA.knchange` | 64 KiB |
| Original assessment | `image-approvals/assessment-ID.knapprovalcase` | 4 MiB |

The canonical `kn.image_approval_publication.v1` root binds the four input hashes,
collection ID, evaluation FILETIME and complete assessment. Its payload checksum
and physical file hash are distinct; the latter is the transaction ID. The final
`image-approvals/session-ID.knapprovalledger` (`kn.image_approval_session.v1`)
counts one archived assessment and the five members' logical bytes. Closure
requires all five previously committed paths. Commit and recovery compare the
catalog's four SHA-256 values with those exact members. A substituted input
stops recovery before the approval transaction. Existing journal policies keep
their original encodings and reject approval transactions. Recovery adds
`committed_approval_paths`; this is membership evidence, not semantic replay.

Publication holds source read leases, the private-root guard, shared store
barrier, collection lock, output directory pins and admitted output leases.
Assessment uses the opened capture's concrete path and checks its recipe and
original-claim hashes, so retargeting the caller's directory alias cannot switch
the evaluated capture after acquisition.
Shared input hashes permit reuse across collections. The assessment's fixed ID
path preserves the first published evaluation time and result, including when
interruption occurs before its journal commit. Exact retries reuse that result
and verify it again at its original time; expiry since then does not replace it.
A changed input, conflicting output or invalid original result fails without
replacement. Index failure preserves a committed prefix and returns an incomplete
archive. Inventory and explicit GC protect committed inputs, assessment roots,
final ledgers and unresolved membership; only eligible uncommitted files may be
removed under a separate exact-member GC policy.

`!kmon replay-image-approval` requires the caller to supply the policy digest
again. The stored digest cannot appoint its own trust. It resolves and pins the
four exact input files, evaluates at the recorded time and requires byte-for-byte
equality with the original assessment. The `kn.image_approval_replay.v1` result
reports `reproduced` only after that equality check. `/current` instead evaluates
the retained policy at the host's current time, keeps the recorded assessment
separate, and reports `reanalyzed`; it does not fetch or select a newer policy.
An expired policy can reproduce historically while current evaluation fails.

The archive wrapper samples host time and supplies it explicitly to the
assessment, so the stored report records `caller_supplied_time`. That historical
clock and the collector timestamp are unauthenticated. Neither membership nor
replay establishes present approval, current live state, issuer signatures,
execution, lifetime continuity, power-loss durability or disclosure authority.
Approval publication, replay results and ledgers remain private evidence.

### Scoped approved image collections

The same commands accept `.knslice`, `.knsweep` and managed `.knscopeapproval`
roots. Scope archival retains the exact root, every declared child recipe and
each raw archive marked as published, including original claim wrappers. A
missing required input makes archival unavailable. An original row with
`raw_written=false` retains its publication-loss evidence without inventing a raw file.
Comparison gaps and unexplained differences can be archived; archival success
does not turn them into approved bytes.

Original scope inputs use `image-scope-inputs/SHA.knscopeblob`, with the physical
content hash as the key. A sorted catalog binds each original logical name to
its hash, schema and byte length. This avoids filename collisions between
different source collections and shares identical bytes across archives. The
reference PE retains the existing `image-references/SHA.knblob` path; policy and
manifest retain their shared approval paths. The catalog permits at most 4,097
logical inputs, 2 MiB each and 256 MiB total. Reference, policy and manifest
limits remain 64 MiB, 64 KiB and 64 KiB respectively. The assessment still has
the 2,048-slice, 16,384-page and 4 MiB limits above.

`image-approvals/scope-assessment-ID.knscopeapproval` is an at-most-8-MiB
`kn.image_scope_approval_publication.v1` root. Its canonical payload records the
collection ID, scope kind, original root/reference/policy/manifest hashes,
catalog, evaluation time and complete assessment. Replay resolves original
logical paths only through the retained catalog. A missing entry or CAS file
never falls back to a nearby original filename. All source artifacts remain
leased, and replay uses their concrete opened paths through publication.

The dedicated `kn.approved_image_scope_collection_journal.v1` policy admits one
`image_scope_approval` transaction containing every unique input CAS file, the
reference, policy, manifest and assessment root. Its ID is the physical root
hash. Membership verification requires exactly the catalog's declared member
set; missing and extra committed members are rejected. Closure requires all
those paths plus the final `scope-session-ID.knscopeledger` member under
`image-approvals`. This `kn.image_scope_approval_session.v1` ledger separates
logical input bytes from unique retained member bytes. Existing journal
policies reject the new transaction kind. Recovery lists its root in
`committed_approval_paths`; CAS sweep files are not standalone replay entry
points in `committed_sweep_paths`.

Private-store admission, directory pins, retained output leases, immutable
retries, prefix recovery and explicit GC apply to this full closure. The fixed
assessment path preserves its first evaluation time/report across interrupted
and closed retries, including later policy expiry. A managed root can supply
the original inputs for retry or a new collection after source removal; a new
collection evaluates the separately supplied policy at its own evaluation time.
Committed inputs and roots, final ledgers and uncertain membership remain
protected from GC. An uncommitted scoped approval also protects every declared
CAS input, including originals shared with a second approval. Other eligible
uncommitted CAS files require exact-member policy.

Scoped archive results use `kn.image_scope_approval_collection.v1`; replay uses
`kn.image_scope_approval_replay.v1`. The caller must supply the policy digest
again. Original replay requires exact assessment equality at the recorded time;
`/current` reevaluates the retained policy at host time. Physical membership can
verify even when a rehashed assessment lies, so semantic replay remains a
separate check. Neither result proves atomic observation, authenticated time,
issuer signatures, native lifetime continuity, current state or power-loss
durability. The direct archive policy and historical report format are unchanged.

### Claim-specific image proof

Successful `replay-image` adds a `kn.image_proof.v1` report generated from the
fresh typed verifier result. It does not authorize a claim from the saved
ownership label alone. The proof policy is versioned separately as
`kn.image_proof.direct.v1`; adding the report does not change the recorded
comparison recipe or its original-policy result.

Two scoped claims are implemented. `recorded_range_matches_reference_policy`
requires qualified mapped identity, the direct normalization basis, complete
unique coverage of the requested addresses, actual comparison bytes and a
matching retained read. `recorded_range_differs_reference_policy` requires
validated difference bytes inside compared ranges and at least two distinct
recorded reads that confirm the compared bytes. Its output ranges are absolute
addresses; the verifier's stored change ranges are RVAs. Excluded bytes remain
outside the claim, even when other bytes support a difference. Each claim emits
`supports`, `contradicts`, `unfulfilled_requirements` and
`next_best_observation`, with recipe-hash/read-index evidence references.

The report keeps seven ledgers separate:

| Ledger | Meaning in this implementation |
| --- | --- |
| Discovery | The explicitly requested range; no complete image inventory |
| Address | Unique compared/skipped/failed/unvisited bytes within that range; contradictory or out-of-range accounting is invalid |
| Temporal | Original collector read intervals; no target execution time or continuous target coverage |
| Semantic | Qualified mapped identity and the supported direct comparison policy; hotpatch epoch and full function equivalence remain unproved |
| Persistence | Verified retained artifact, requested read bytes, retained bytes including repeats, and unique retained target bytes; not a full source snapshot |
| Replay | Original result reproduction or explicitly selected current reanalysis, with both policy identifiers |
| Trust | Unauthenticated local evidence; no approved distribution or established security domain |

Failed replay emits `proof=null`. A supported byte-range claim does not prove
execution, writer identity, maliciousness, authorization of a change, whole-image
integrity or continuous observation. These limits apply equally to current
reanalysis; rereading the saved source cannot create another target observation.
This is a selected image proof path. Generic cross-view, object-lifetime,
deadlock, writer-attribution and live temporal policies remain separate work.

### Common direct-image claim policies

Successful direct recipe v1/v2 replay also returns `claim_assessment`, with schema
`kn.image_claim_report.v1` and policy `kn.image_claim_policy.direct.v1`. The
adapter uses the same code-owned `kn.claim_registry.v1` evaluator as the IRP
adapter. It recomputes the existing typed image proof after reference verification,
ordered replay or explicit current reanalysis. It never accepts a stored claim
or ownership label as an observation. The original recipe, normalization and
comparison-result bytes remain unchanged.

`image_requested_range_matches_reference` requires the full requested range to
match; a qualified stable difference contradicts it even if other bytes are
excluded or unavailable. `image_compared_range_differs_reference` requires two
recorded reads confirming the changed compared bytes; a qualified full-range
match contradicts it. Missing identity, incompatible accounting, incomplete reads
or missing confirmation leave the claim `unfulfilled`. Excluded/unread bytes
are not `not_applicable` and do not establish a match or absence of changes.
Both policies require the original recipe/reference, an explicitly selected
implemented comparison policy, mapped identity, consistent typed comparison
and completed comparison observations before a positive or negative result.

Each report includes code-owned requirement definitions, support/refutation
references containing the recipe payload SHA and JSON pointer, missing
requirements, exact supported/counterexample address ranges and a bounded next
observation suggestion. The suggestion executes nothing. V1 read pointers resolve
under `/payload/reads`; v2 pointers resolve to original receipts under
`/payload/read_set/reads`. All references belong to one recipe. This is not a
cross-capture identity bridge or proof of authenticated collection.

The seven ledgers retain the existing image proof's independent discovery,
address, temporal, semantic, persistence, replay and trust meanings. Repeated
read traffic is separate from unique requested comparison coverage. The replay
ledger describes the comparison policy; `evaluation` explicitly identifies the
current claim policy on replayed observations, and `original_claim_policy_reproduced`
is false. `/current` also sets `recorded_normalization_reproduced=false` because
the current verifier recomputes normalization from the retained reference.
Those fields describe this evaluation itself. For new direct capture roots,
the separate `original_claim_replay` outcome verifies the preserved evaluation
as described above; journal membership remains unchecked.

There are exactly two claims, bounded to 256 Ki UTF-16 code units, with all
difference ranges preserved for the at-most-4,096-byte direct recipe.
`report_complete` refers only to this two-policy projection. Failed replay emits
`claim_assessment=null`. Slice and sweep use the separate adapters described
below; their existing proofs remain available. A scoped
match/difference does not prove execution, writer, maliciousness, authorization,
whole-image integrity or continuous observation. Other object/image adapters,
their original claim publication/reproduction and qualified cross-capture joins
remain open parts of P08.

### Slice and sweep claim policies

Original-policy slice and sweep replay also emits `kn.image_claim_report.v1`,
using `kn.image_claim_policy.slice.v1` or `kn.image_claim_policy.sweep.v1` with the
common evaluator. Slice claims assess all executed requested ranges or the
existence of a stable difference. Sweep claims assess the declared temporal
schedule or a stable difference within one of its verified member recipes.
Neither reports an atomic image snapshot. Unsupported `/current` comparison
reanalysis still fails explicitly; current claim evaluation is a separate step.

`AssessImageSliceClaims` consumes the freshly replayed typed pages and the exact
recipe. It independently checks disjoint range classification, original expected
and observed byte agreement, the recorded direct/secondary normalization basis,
and original accepted parser calls. A difference witness requires two distinct
returned receipts that agree on compared bytes. Failed primary prefixes and
secondary reference reads cannot substitute for those target observations.
The witness identifies the first stable changed range, both parser calls and
their returned receipts, the normalization entry, and secondary inputs when used.
Counts describe all stable difference bytes/ranges; the witness is an explicit
selection, not a complete changed-range listing. The original recipe and legacy
proof retain the full ranges.

Sweep claims are evaluated only after replay checks the root manifest, each
child recipe digest, exact reference, raw artifact when declared published,
target/address-space labels, range membership and acquisition interval. Claim
facts refer to this verified manifest membership; the witness links onward to
the original child recipe. This bridge binds recorded artifacts under one
declared collection. It does not authenticate the collector or establish a
process/mapping lifetime. Substituting another child's digest, target namespace
or interval prevents assessment.

Complete matching requires nonempty complete membership, qualification of every
range and a full comparison under each range's recorded policy. A stable local
difference contradicts that match claim and supports the difference claim even
when another slice is absent, the tail is unknown, or another page failed.
Missing membership/qualification requirements remain visible beside the
contradiction. Exclusions, an unconfirmed change and an empty/unattempted
comparison stay unfulfilled; they are not not-applicable or evidence of a match.

The address ledger keeps one exact compared/skipped/failed/unvisited partition
per original slice, with its policy, relocation basis, range indices, interval
and reference to replayed original ranges. It explicitly makes no combined
coverage assertion across policies or times. Discovery separately records the
scheduled and replayed range counts, missing entries and unvisited schedule
bytes. Temporal coverage remains acquisition-only, without a known event-loss
denominator or mapping lifetime. Persistence separates original target/secondary
read traffic, stored bytes including repeated/failed attempts, and missing raw
publications. A retained recipe can prove its compared bytes despite a missing
separate raw archive; that loss still prevents the legacy whole-sweep publication
claim. Journal membership and claim-report persistence are not inferred.

Reports contain exactly two claim assessments and all original policy partitions,
bounded to 2 Mi UTF-16 code units and at most 2,048 manifest members.
`report_complete` describes that projection, not whole-image coverage or every
possible difference witness. The remaining semantic, replay and trust ledgers
retain unknown hotpatch epoch, original comparison versus current claim policy,
and unauthenticated/undeclared approval limits. Invalid replay emits no claim
report. Eligible original slice/sweep claims are retained and reproduced through
the publication contract above; other object/lifetime adapters remain P08 work.

## Cross-bundle temporal candidates

`TemporalFactStore` relates an explicit set of 2..32 retained `.kncase` files.
The versioned `kn.local_temporal_candidate.v1` policy keeps every observation
separate and evaluates every pair as `supported`, `contradicted` or `unfulfilled`.
A supported edge means the two recorded observations satisfy this target/clock
policy and are close in that recorded scope. It does not mean they share an object or
mapping lifetime, or that one caused the other.

New KMON reference captures can publish `kmon.bundle.v2` / `kmon.evidence.v2`.
Their original hashed payload includes a random collector namespace, collection
ID, read-session ID, locally observed boot ID, native connection epoch and the
`kn.local_collector_binding.v1` policy. The producer compares the native epoch
before and after capture and requires the recorded target boot to match the
local collector. Unavailable or changed binding inputs do not acquire a binding;
the original evidence can still be retained in the legacy format. Requeuing a
historical bundle through another monitor does not confer a new local binding.
The read-session ID is a label, not an object reference or authentication key.

The join requires matching collector/collection namespaces, target boot and
process generation, native epoch, address contracts and recorded identity
assertions. Known/unknown EPROCESS or session assertions do not match, so an
unknown observation cannot bridge contradictory known observations. Different
collectors, VMs or boots cannot join merely by reusing PID, VA, PFN or a boot-ID
string. A separate [clock witness](#witnessed-capture-order) can establish a
capture order across collectors. Target correspondence requires separate evidence.
Collector-origin fields are the publisher's retained assertions.

Capture begin/end, event FILETIME, event tick and arrival tick/sequence each
retain their source. An optional [publication receipt](#original-bundle-publication-time)
supplies the file writer's clock interval. The policy compares capture intervals in the
recorded `GetTickCount64` domain only. Overlapping intervals stay unordered; late
arrival never changes original event or capture times. Gap thresholds refer to
recorded API ticks, not precise wall-clock intervals. The API's resolution is
limited by the system timer; no FILETIME or external-clock conversion is inferred.
See the [Windows clock contract](https://learn.microsoft.com/en-us/windows/win32/api/sysinfoapi/nf-sysinfoapi-gettickcount64).
No continuous observation, intermediate write, execution or causal relation is
established. Equal mapping-generation labels, addresses, PFNs and page hashes are
reported only as similarities, including when a join is denied.

Legacy v1 files retain their existing parser and replay behavior. Missing origin
metadata yields an unfulfilled join, never an inferred namespace. The report
labels its decoded reference representation as `normalized_legacy_compatible`;
legacy address assumptions remain marked separately from original source IDs.
New v2 files require their exact canonical schema and an original address
descriptor; the v1 missing-descriptor fallback cannot supply that requirement.
Old readers can reject that new version
rather than silently discarding its binding. The single-bundle graph below is
unchanged. The temporal report does not rerun image comparison or invent raw
reads, source authentication, mapping continuity or missing collection members.

Input membership is bounded to 32 files / 64 MiB and read under a cooperative
5-second loading budget. An invalid, missing or duplicate observation prevents
publication of partial joins. Query traversal has a separate 0..5,000 ms budget,
1..128 pair decisions per page and a maximum recorded gap of 0..300,000 ms.
Individual synchronous file calls are not interruptible deadlines. All original
observation nodes accompany each page so every relation resolves to its exact
bundle payload and original field location. `ktf1` continuations bind immutable
content membership, policy, gap threshold, limit and canonical pair offset;
path spellings and arrival order do not define identity. Relation IDs also bind
the query interpretation. These are consistency checks, not authorization.

The report is private `kn.temporal_facts.v1`, including renamed JSON. Broader
temporal graph storage, source correspondence for other bundle families, image-sweep/object adapters,
mapping-lifetime change claims, other clock domains and execution/I/O relations
remain separate P07 requirements.

For native process image reads, the offline reader can relate two original
publications from different collectors. A common capture controller signs the
target and boot for each recording. The reader checks both original image
claims, read markers, raw bytes and QPC windows, then applies the same
address-space contract used by local temporal facts. A supported image edge
compares the specified range at the two endpoints and retains the gap between
the supporting reads. The edge can identify differing byte runs even when
the DLL at that address has been replaced. Mapping continuity, code execution
and writer identity during the gap each require independent evidence.
[Cross-collector image comparison](TRACE_IMPORT.md#compare-two-retained-native-image-observations)

The comparison can replay a third native image capture whose entire signed
marker window falls strictly between the two supporting read intervals. It
reuses the endpoint rules for controller identity, target, boot, process
generation, address range and clock. Each successful, identity-revalidated
`VirtualQueryEx` result contributes its own overlap with the requested range
and a JSON pointer into the original claim publication. A query can cover
this range even when the original reader requested the adjacent image header.

A free page within that overlap contradicts a reservation that persisted
across all three observations. A reserved page or a committed view with a
different allocation base or type contradicts the endpoint's committed image
state. The report identifies whether one query saw the whole range free.
The capture window bounds the individual queries, each with its own extent.
A matching intermediate image leaves the time between samples
unobserved. Each endpoint keeps its original byte comparison when the middle
input cannot be bound. [Intervening mapping observations](TRACE_IMPORT.md#check-an-intervening-mapping-observation)

### Witnessed capture order

`!kmon relate /clock-witness` compares original v2 bundle capture intervals
from collectors that can report their boot-relative `GetTickCount64` readings.
A capture controller records two request/response exchanges per bundle. It
reads its own QPC immediately before sending each request and after receiving
the corresponding reply. On the source host, `--capture-clock-sample` echoes
the fresh request ID with its native boot ID and tick. The command needs no
driver. The controller checks the echoed ID, responding source and connection
epoch at both ends and signs the original bundle payload digest with the exchanges.
All exchanges in one statement use the same uninterrupted controller QPC epoch.
This procedure can accommodate different host uptimes and transport delays.
[Windows boot-relative ticks](https://learn.microsoft.com/en-us/windows/win32/api/sysinfoapi/nf-sysinfoapi-gettickcount64)

The input is a compact ES256 JWS up to 32 KiB. The protected header has exactly
`alg` = `ES256` and `typ` = `kn.capture_clock_witness.v1+jws`. Pass the trusted
uncompressed SEC 1 public point independently of the file. The UTF-8 JSON
payload has the following fields. All tick counts, frequencies and native
epochs are canonical unsigned decimal strings. [JWS compact serialization](https://www.rfc-editor.org/rfc/rfc7515#section-3.1)

| Field | Contents |
| --- | --- |
| `schema`, `role` | `kn.capture_clock_witness.v1` and `capture_controller` |
| `reference_epoch`, `qpc_frequency` | Fresh nonzero 32-character lowercase hexadecimal identifier for the witness epoch and its positive QPC frequency in ticks per second |
| `members` | One member for each of the 2–32 supplied originals. Each carries `payload_sha256`, `collector_scope`, `local_boot_id`, `native_epoch`, `before` and `after` |
| `before`, `after` | Each exchange has `request_id`, `source_ms`, `send_qpc` and `receive_qpc`. Use a distinct nonzero 32-character lowercase hexadecimal ID for every request. The controller completes `before` before sending `after`. Source readings must strictly enclose the bundle's capture ticks |

The earliest possible capture tick is `before.send_qpc` minus one, floored at
zero. The latest is `after.receive_qpc` plus one. Expanding the bounds allows
for QPC readings from different controller threads. Comparison uses integer
ticks and makes no assumption about transit symmetry or source clock rate.
Touching or overlapping bounds leave order unresolved. Disjoint bounds yield a
direction and minimum and maximum possible separation in reference ticks.
[Windows QPC ordering](https://learn.microsoft.com/en-us/windows/win32/sysinfo/acquiring-high-resolution-time-stamps)

The `clock_witness` result identifies the statement bytes and trusted key. Each
bound observation carries its `capture_witness_interval`. The witness applies
only to acquisition time. The original event, arrival and publication fields
and the local target relation retain their own evidence. An invalid signature,
inconsistent source clock, different membership or capture outside the anchors
withholds all witnessed decisions. A page cursor binds the exact statement and
key as well as the query and original inputs.

### Original bundle publication time

After flushing a new `.kncase`, the KMON writer samples QPC immediately before
and after the successful create-new rename on the open original file. These two
ticks bound when the final name was assigned. The statement records the clock
frequency, publishing process namespace, publisher boot, SHA-256 of the exact
UTF-8 bytes, volume serial and 128-bit file ID from that handle. The bounds
describe the namespace change. Reader visibility after handle close and
persistence after power loss have separate semantics.
[Windows file rename](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-setfileinformationbyhandle)
and [file identification](https://learn.microsoft.com/en-us/windows/win32/api/winbase/ns-winbase-file_id_info)

The writer protects the statement with the Windows `LOCAL=user AND LOCAL=machine`
policy and publishes `<original filename>.knpubtime` in the log root's
`case-publication-times` directory. The protection identifies the local
security context shared by processes under that user and installation. The receipt is
private and its statement fields are readable. The `coverage.evidence_bundle`
event carries both the outcome of the original save and the receipt status.
Receipts have a separate 8 MiB per-collection budget. A full receipt budget, an
existing receipt name or interruption between saves leaves the successful original
and its byte count in the collection ledger.

With `/publication-times <directory>`, the reader opens at most one receipt
of up to 12 KiB per selected original within the input time budget. It verifies
the protected statement, original byte hash and volume/file ID obtained from
the same handle used to read the bundle. A byte-identical copy with a different
file ID has unknown publication time. File-identity binding requires local
fixed-volume paths with direct parent directories for both inputs. A hard link
can identify the original file object. Its own link-creation time is outside the receipt's scope. A
missing or rejected receipt leaves the observation available with a reason
and a null time. The cursor binds the receipt outcome and available file digest.

`publication_order` compares two bound intervals only when their publisher
namespace, boot and frequency agree. Each endpoint widens outward by one QPC
tick for cross-thread comparison. Touching or overlapping expanded intervals
yield `indeterminate_within_bounds`. Different publisher clocks yield
`different_publisher_clock`, and a missing bound yields `unestablished`.
These comparisons describe the original file publications. Capture ordering
and causal relations use their own evidence.
[Windows QPC ordering](https://learn.microsoft.com/en-us/windows/win32/sysinfo/acquiring-high-resolution-time-stamps)

### KMON index arrival time

KMON samples QPC immediately before and after reading the `GetTickCount64`
value passed to the hunt index under its lock. The resulting receipt carries
the assigned arrival sequence, including when the index retains a historical
or future event. Each index instance has a separate epoch. Clearing KMON can
therefore start sequence 1 again within the same evidence collection.
[Windows clock resolution and QPC ordering](https://learn.microsoft.com/en-us/windows/win32/sysinfo/acquiring-high-resolution-time-stamps)

After saving the original, the collection writer can publish a private
`<original>.knarrival` file under `case-arrival-times`. Its locally protected
statement binds the original byte SHA-256 to the recorded tick, sequence,
index epoch, recorder namespace, boot, QPC frequency and sample interval. The
DPAPI-NG descriptor requires the collecting Windows installation and user.
A byte-identical copy can carry the historical admission evidence. The
original file's publication has its own file-identity check. Each arrival
receipt is limited to 12 KiB with a separate 8 MiB collection budget.
The writer reports a missing sample or a failed receipt alongside the original
save outcome. Loading an old case and queuing it again supplies no sample.

`/arrival-times <directory>` reads at most one receipt per original. A
verified receipt yields `local_admission_sample`. Without a bound sample,
the original receipt's `arrival_inferred` flag distinguishes `index_fallback`
from `supplied_tick`. The former used the greater of the previous arrival
watermark and the event tick. The latter identifies a value passed to the
index. Both retain their numeric values and yield a null measured interval.
Pagination binds the selected evidence, receipt outcome and receipt digest.

For two bound samples, `arrival_order.index_order` compares the assigned
sequences within one recorder, index epoch, boot and frequency.
`sample_time_order` compares inclusive QPC intervals after widening each end
by one tick. Overlap preserves the index order with an indeterminate physical
order. A repeated sequence or a clock running against the sequence has a
separate diagnostic. These fields describe delivery to the collector's hunt
index. Capture, file publication and target event ordering use their own evidence.

### KMON reference and verifier clocks

For a retained execution reference, KMON stamps each verified hop with
FILETIME and a monotonic tick. These are the two reads behind the original
`event_filetime` and `event_tick` in `!kmon relate`. The separate
`reference_filetime` identifies when the reference was first observed or
queued. The producer records how it obtained that value.

| Reference origin | Meaning of the reference FILETIME |
| --- | --- |
| `etw_event_header` | Timestamp delivered by Windows for the native ETW event that supplied the stack. The receipt retains provider, event descriptor ID and version, PID/TID, logger, processor, flags, subscriber generation and ring sequence. |
| `local_surface_scan_start` | Start of the surface scan that later found the reference. |
| `local_reference_queue` | Local clock read before admission to the reference work queue. |
| `caller_supplied` | Value passed with the reference. Its original clock is unknown. |

The TI subscriber uses Windows' converted event timestamp. The event FILETIME
has 100 ns units. The source's UTC error and its earliest possible collector
QPC are unknown. By the time the collector samples the queue clock, it has
already received the header, so the padded end of that sample provides a
one-sided upper bound. Surface, queue and verifier samples bracket their
FILETIME and tick reads with the collector's QPC. The verifier sample applies
to its clock reads within the verification work. [Windows ETW timestamp conversion](https://learn.microsoft.com/en-us/windows/win32/api/evntrace/ns-evntrace-event_trace_logfilew)

After saving the original, the writer protects the recorded clock statement
and its exact byte SHA-256 with DPAPI-NG for the local user and machine. Each
private `case-event-times/<original>.kneventtime` receipt has a 12 KiB limit
and the collection has a separate 8 MiB allowance. The writer reports the
result under `event_clock_receipt`. A missing receipt leaves the raw time
fields readable and the clock origin unknown. Importing an old original or
recognizing a role name supplies no provenance. Any process that can use the
same local protection policy can create a statement. Verification therefore
depends on trust in the collecting account and Windows installation.

With `/event-times`, each decision compares the queue, verifier and, where
both exist, surface samples within a common recorder, boot and QPC frequency.
The comparison widens each endpoint by one tick. Touching bounds give
`indeterminate_within_bounds`. If a delivered ETW event's upper bound falls
strictly before another reference's verifier sample, the corresponding
`left_source_before_right_verifier` or `right_source_before_left_verifier`
is true. A null value leaves the relation open. Two source FILETIMEs alone
leave `source_event_order` unestablished. The report preserves the distinction
through UTC adjustments, recorder restarts and missing QPC reads.
[Windows QPC ordering](https://learn.microsoft.com/en-us/windows/win32/sysinfo/acquiring-high-resolution-time-stamps)

### ETW ring delivery identity

One delivered ETW record can supply several stack references and several KMON
originals. When the TI subscriber assigns a sequence under its ring lock, it
copies a random 128-bit ring epoch into the native record. Its identity in
the retained graph consists of the clock recorder, boot, ring epoch,
subscription generation and sequence. Reading the ring again preserves all
five fields. Clearing the ring preserves its epoch and sequence. A new
subscriber or a sequence rollover gets a fresh epoch. A subscription restart
advances its generation. Generation rollover also renews the epoch. A caller
that supplies its own sequence receives no delivery identity.

After publishing the original and its event clock receipt, the KMON writer
can save a private `<original>.knetwdelivery` companion in `case-event-times`.
The companion binds its ring epoch, generation and sequence to the SHA-256
of both complete files using the collecting user's and machine's DPAPI-NG
policy. A write collision or a depleted budget leaves both earlier publications
available. Each timing file has a 12 KiB limit and the event clock and
delivery receipts share the collection's 8 MiB timing allowance.

`/event-times <directory> /etw-deliveries` verifies both receipts. The
decision's `etw_delivery_relation.identity` gives `same_ring_record` for a
shared key with matching retained header fields. Two sequences in the same
epoch and generation give `distinct_ring_records`. Their `ring_order`
describes the subscriber's assignment order, and `intervening_sequence_positions`
counts the sequence numbers strictly between them. Diagnosing source loss
requires the subscriber's coverage observations. Physical source-event order
still needs independent clock evidence. Windows can deliver records with
equal or decreasing event timestamps. [Windows ProcessTrace delivery rules](https://learn.microsoft.com/en-us/windows/win32/api/evntrace/nf-evntrace-processtrace)

When two selected originals bind the same delivery key to different retained
headers, the store flags every observation with that key before pagination.
Comparisons involving a flagged key and another verified delivery return
`conflicting_delivery_evidence`. The individual clock statements are still
available. A missing or rejected companion leaves the delivery relation
unestablished. Earlier readers can still verify the original clock receipt.

## Retained fact graph

`EvidenceGraph` adapts one validated `.kncase` to evidence, recorded process or
address-space, raw memory-range and address nodes. It preserves missing spans
as missing states. `derived_from` edges identify provenance; `references` edges
require retained bytes reconstructed by the existing slot/head decoder. An
indirect transfer retains both its instruction and slot span references.
Unsupported register targets, inconsistent references, identity conflicts and
future receipts do not create asserted reference targets. Independently valid
static bytes may still yield a reference when other capture spans are missing.

Node/edge IDs bind the policy, original bundle digest and normalized content.
PID, address and PFN alone are never join keys. This version does not join
bundles. Every edge names its original digest, receipt, evidence spans and
shared context: source, dependency group, historical state, collector capture
interval, original comparison coverage and unknown layout/security domain.
The original receipt remains recorded metadata. It is not a new ownership,
execution, writer, whole-system completeness or authenticated collector claim.
Image verification must use its separate recipe/proof path.

Queries run over the materialized graph without acquiring more memory. One
input is limited to 2 MiB/128 spans; materialization rejects more than 256 nodes
or 512 edges. Breadth-first traversal visits both edge directions, with depth
0..8, at most 128 records per page, a cooperative cancellation flag and a
0..5,000 ms traversal budget. File I/O, canonical validation, static replay and
materialization precede that time budget and are not interruptible deadlines.
Original edge direction is retained in output. Records are ordered as visited
nodes followed by selected edges; a page can contain only edges whose endpoints
appeared earlier. Depth zero returns only the root. An edge between two boundary
nodes is not expanded until another depth is allowed.

`kg1` continuations bind graph digest, root, depth, record limit and record
offset. They survive process restart; changed content or query scope rejects
them. The budget can be increased without changing result identity. A cursor is
consistency metadata, not authentication or permission. Failed, cancelled or
deferred queries return no result records and no successful total. `status=ok`
means the bounded query succeeded; gaps and incomplete capture stay explicit.
The output schema is private investigation data and the publication scanner
rejects standalone copies even when renamed. Generic object graphs, qualified
cross-source joins, runtime type layouts and hypothesis/claim graph adapters
remain separate work.

## Offline dump observation source

The ordinary `DumpObservationSource` path and the existing dump analyzer share
their LA48/LA57 translation implementation, including 4 KiB, 2 MiB and 1 GiB leaves.
The new offline source validates AMD64 full-dump run counts, physical bounds,
overlap, declared page counts and file extents before admitting reads. It holds
one disk-file handle with writes/deletes denied, rejects final reparse points
and device namespace paths, and serializes file-position operations. Its source
ID identifies the open connection; it is not a durable artifact hash or a trusted
capture identity. File metadata checks cannot authenticate the original memory.

CR4 evidence or a unique reciprocal module-list probe selects the paging depth.
Contradictions and ambiguous/missing evidence fail the new source open. The
existing descriptive analyzer retains its legacy warning-bearing inference.
Payload reads use the common 4 KiB admission/budget/cancellation contract;
page-table metadata is additional bounded work, at most five entries per page
and two pages per primitive read. Synchronous file I/O has no immediate deadline
cancellation guarantee. Missing captured table/data pages, nonpresent PTEs,
unsupported entries and file I/O failures retain different states. A source
change discards all bytes collected in that primitive. Integer and Unicode
parsers consume only complete declared reads through the same interface.

`--offline !kmon dump-read` exposes `kn.observation_read.v1` with sparse bytes,
address width, source and timing. Its output is private capture data; the
publication scanner rejects it even after renaming. The source uses the dump's
declared root only, does not synthesize uncaptured pages and does not establish
live execution, VTL1 access or support for bitmap/triage/minidump formats.
Read ticks describe this collector's file access, not the target's execution time.

Adding `/receipts` selects the typed walker and returns `kn.dump_read.v1`: the
virtual read, ordered translation receipts and a shared physical read set. PTE
reads, rechecks and payload reads all consume that operation's byte/call/span/
receipt/deadline limits; they are the reads used for the result, not later
evidence-only rereads. Physical file reads retain raw Win32 status and reported
copy counts. A payload hole does not erase a successfully observed translation,
and a failed translation cannot supply payload bytes or permissions. Original
bytes remain usable as evidence after the source handle closes.

This envelope covers the requested virtual range after source initialization.
Header/run validation and paging-depth probes performed while opening the file
are explicitly outside that read set. The physical source's 52-bit ceiling is
the dump format's range limit, not observed target MAXPHYADDR. The dump metadata
does not establish MAXPHYADDR, NXE or 1 GiB feature support, so the receipt's
target fields and paging permissions remain unknown. Its decoded address is
usable for locating captured file bytes, not a verified live CPU translation.
Wider collector migration and durable translation replay remain open.

`dump-read /init-receipts` emits `kn.dump_read.v2`. Its initialization record
belongs to the same deny-write file handle as the requested range. A failed open
returns the decision and any reads already made, with a null range. A successful
open places the existing v1 range observation under `requested_range`. Source
initialization and the requested range have separate operation IDs and budgets.

The initialization record charges each header or physical lookup before it runs.
The fixed ceiling is 45 attempts and 8,544 requested bytes. It covers an 8 KiB
header and the two candidate paging depths, including a list head that crosses
a page boundary. Each logical list read retains the original sparse states and
links to its ordered file attempts. An uncaptured physical range has no file
offset. An actual file call retains the Win32 status and transfer count. File
rows hash only the stable bytes returned by that attempt. The collector issues
no extra reads to populate the log. The depth decision distinguishes a usable
context, a unique list match, disagreement and ambiguity. Collector ticks measure
local access time. Verifying a digest later requires the original saved file.

### Inherited kernel dump input

The [restricted offline launch](COMMAND_REFERENCE.md#diagnose-a-kernel-dump-in-restricted-offline-mode)
admits one literal `-` and a full SHA-256. Diagnosis also supports
[inherited event files](#inherited-event-files). It rejects named sources
before invoking a reader. A failed handle check never falls back to the
file named `-` in the working directory.

Trace and dump readers share `ReopenResidentReadFile`. It checks the
inherited handle's read, attribute and synchronization rights, local
device, fixed volume, unnamed stream and residency. It reopens the same
object with no recall, read sharing only and an independent cursor.
The reopened handle must pass the same checks. The dump reader streams
the hash using 64 KiB blocks, up to 16 GiB and a 30-second budget per
pass. The lease has no caller-supplied path. The debugger gets another
read handle with the same checks and a separate cursor.

The [typed debugger session](#typed-crash-dump-diagnosis) uses the
same engine restrictions and report schemas as the named-file reader.
It checks residency, identity and hash again before accepting results.
The controller checks the local output before reading and at publication.
It rejects a disk destination that aliases the input, including a hard
link. This assumes a trusted parent. The checks cannot undo shell
truncation or constrain a process that forwards the result.
[Validation](VALIDATION.md#restricted-kernel-dump-input-on-2026-12-23)

### Inherited event files

The [offline diagnosis](COMMAND_REFERENCE.md#compare-inherited-events-with-a-kernel-dump)
checks the grammar before opening files. Each optional handle must be
inheritable, separate from the standard handles and eligible for a
resident read. The controller compares file IDs across the dump and
event inputs and checks the output against each input. It rejects
hard links between those roles. The parent controls the original handle
selection. The inheritance flag alone cannot authenticate that parent.

The controller checks the declared event digests before entering DbgEng.
It reads XML through the independent handle. The Windows event log API
needs a path for EVTX. After checking the file header, the reader
derives a volume GUID path from the lease, holds every ancestor against
writes and deletion, and checks that the path identifies the same file.
For [a WER pair](#matching-dump-fields-to-windows-error-reports), the
System archive can also supply a restart record. One archive can supply
both records for a boot window. Separate WHEA
and restart selections must refer to distinct files.

The controller retains the event files and any directory handles through
publication. It checks residency, file identities, archive paths and
hashes again after comparison. A failed final check discards all
comparisons. An admission failure omits the observed digests. Once
admitted, the existing per-schema rules still distinguish a readable
dump from a completed event comparison.
[Validation](VALIDATION.md#inherited-event-files-on-2026-12-23)

### Typed crash dump diagnosis

The offline crash command takes an AMD64 Windows kernel dump and a caller
SHA-256 pin. It holds the local input against writes and deletion, reads
the SDK `DUMP_HEADER64` directly, and gives DbgEng its own read handle
to the same file. After DbgEng ends the session, the retained input must
still have its original identity and digest. Both decoders describe the
same artifact. Capture provenance and the occurrence of a host crash
require additional evidence.

The typed client requests a kernel dump target and records the HRESULT
of each issued query. A matching stop code and four matching parameters
support `matched_stop_data`. A failed initial event can still yield the
stored tuple. Stack collection requires a successful initial event and a
debugger break on the dump. Per-frame module membership requires a
reported loaded range containing the instruction offset. A candidate
component also requires the first frame to match the header's saved
instruction and stack pointers. One contradictory selected register prevents
that finding even when its peer is unavailable. Missing register reads and debugger-unwound frames remain
visible. [DbgEng dump handles](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/dbgeng/nf-dbgeng-idebugclient4-opendumpfilewide),
[typed bugcheck query](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/dbgeng/nf-dbgeng-idebugcontrol-readbugcheckdata),
[debugger stack frames](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/dbgeng/ns-dbgeng-_debug_stack_frame)

The report compares a WHEA stop indication, a component present in the
saved context and possible earlier corruption. A matching `0x124`
tuple in a live-generated, offline-generated or unqualified dump retains
the code and the need for a WHEA error record. A mapped module identifies
a location. Unwind validation, code verification, the first writer,
allocation history and causal attribution require other sources.
The one-shot client uses typed calls with local search paths, module
symbol loading and image mapping disabled. [WHEA stop parameters](https://learn.microsoft.com/en-us/windows-hardware/drivers/debugger/bug-check-0x124---whea-uncorrectable-error)

### Stop-linked exception contexts

[Exception-context diagnosis](COMMAND_REFERENCE.md#compare-a-saved-stack-with-the-exception-context)
requires an ordinary AMD64 dump, identical header and debugger stop
tuples and a successful initial break. The debugger's
[effective processor](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/dbgeng/nf-dbgeng-idebugcontrol-geteffectiveprocessortype)
must also be AMD64 before either record is read. The command keeps
the original debugger selection. No context address is accepted from
the command line.

The [record reader](../user/CrashExceptionContext.cpp) accepts the
documented stop layouts and checks for a zero-extended or sign-extended
32-bit exception code. The supported kernel address interval begins at
`0xffff800000000000`. Each fixed record must fit without wrapping. A
context and an exception record must occupy disjoint spans.
[Virtual reads](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/dbgeng/nf-dbgeng-idebugdataspaces-readvirtual) stop at page boundaries.
The report preserves the HRESULT, requested and returned byte counts,
and SHA-256 of the successfully read prefix for each record. A short
prefix cannot provide fields for that record.

The 1,232-byte AMD64 context must declare control and integer registers
with kernel IP, stack and code segment. The 152-byte
[exception record](https://learn.microsoft.com/en-us/windows/win32/api/winnt/ns-winnt-exception_record) must agree on the code
and instruction and have a valid information count. Neither its nested
record pointer nor its argument array is followed. Missing fields stay
unknown. Contradictions prevent reconstruction.

[DbgEng's context stack walk](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/dbgeng/nf-dbgeng-idebugcontrol4-getcontextstacktrace)
starts from the recorded control and integer groups. The report keeps
up to 32 frames separately from the saved frames. Each frame records
whether its IP and stack pointer agree with the reconstructed register
pair, whether the preceding return address matches, whether the stack
advanced and which saved frames share both coordinates. Frame locations
use the [same module checks](#reported-fault-instruction-and-reference)
as the stop instruction.

`consistent_frame_prefix` counts consecutive frames from the top
with matching reconstructed registers and a confirmed module range.
The first frame must agree with the exception context. Later frames need
a matching previous return address and increasing stack pointer. A gap
ends the count even when a later frame agrees. These are consistency
checks on one source. The unwind metadata, code bytes, execution
history and cause of an earlier corruption remain unverified.

### Reported fault instruction and reference

[Fault-site diagnosis](COMMAND_REFERENCE.md#locate-the-reported-instruction-in-a-saved-kernel-dump)
requires the same pinned AMD64 dump, matching stop code and parameters,
a successful initial debugger break and ordinary dump attributes.
It compares the instruction from the stop record with the saved and
selected IPs and every returned frame. Stack evidence remains bounded
to 32 frames. The saved-context hypothesis cites both agreeing and
conflicting observations. The unwind remains unverified.

The reader requests the [loaded module count](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/dbgeng/nf-dbgeng-idebugsymbols-getnumbermodules)
and up to 4,096 [indexed ranges](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/dbgeng/nf-dbgeng-idebugsymbols-getmoduleparameters).
A failed or incomplete enumeration, an invalid base, an empty or
overflowing range or an unloaded entry prevents using that inventory.
For each address independently, count the containing ranges with an
exclusive upper bound. A unique hit also needs agreement on index,
base and size from the [address lookup](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/dbgeng/nf-dbgeng-idebugsymbols-getmodulebyoffset).
A name is optional. Two addresses share a reported module only when
both locations qualify and their module indices agree.

For the supported AMD64 small-dump layout, the reader checks the
directory at file offset 0x2000, its declared extent and the TRGD
signature before reading the bounded table of 0x90-byte entries.
It compares the multiset of base and size pairs with the debugger's
list. The debugger can merge repeated bases or omit entries. A lost
entry, changed extent or unrecognized directory leaves the inventory
unconfirmed. A qualified address links back to its original entry by
file offset. Other dump types have only the debugger inventory.
The saved-frame hypothesis also needs a confirmed top range. A raw
first-hit lookup can remain visible under the debugger frames even
when this hypothesis is unresolved.

For 0x50, the reader compares the header build with the
[debugger target build](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/dbgeng/nf-dbgeng-idebugcontrol4-getsystemversionvalues).
A read has encoding zero. Nonzero operations need equal known builds
on one side of the [version 1507 boundary](https://learn.microsoft.com/en-us/windows/release-health/release-information).
Build 10240 itself leaves those operations unresolved. Earlier x64 builds
use 1 for a write. Later ones use 2 for a write and 0x10 for execution.
For 0xA and 0xD1, 0, 1 and 8 denote read, write and execute respectively.
Only 0xD1 also accepts 2 for execute. Unknown encodings preserve the
raw field without inferring an operation.

This comparison reads debugger metadata. It does not follow either
address, verify executable bytes, identify the first writer or assign
responsibility for earlier corruption. All observations share one
dump and its provenance limits.

### Stop-linked WHEA records

The optional WHEA query requires a saved AMD64 kernel target at its
initial break, an ordinary dump with recognized attributes and agreement
between both stop decoders on `0x124` and all four parameters. Parameter 1
must describe a documented AMD64-compatible source. Parameter 2 supplies
the sole starting address. The typed client reads through the same dump
handle session and stops at the declared record extent. [Windows WHEA stop parameters](https://learn.microsoft.com/en-us/windows-hardware/drivers/debugger/bug-check-0x124---whea-uncorrectable-error)

Each `ReadVirtual` request stops at a 4 KiB boundary. Successful short
reads extend the contiguous prefix. An error or zero-byte return ends
acquisition. The report retains request offsets, HRESULTs, byte counts
and the SHA-256 of the successfully read prefix. The limits are 1 MiB,
128 descriptors and 512 calls. Header revision `0x0210` and descriptor
revision `0x0300` use the Windows SDK layouts. Descriptors must name
nonempty, disjoint sections beyond their table. Descriptor order,
padding and trailing capacity are preserved by the full record hash.
[DbgEng virtual reads](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/dbgeng/nf-dbgeng-idebugdataspaces-readvirtual),
[UEFI Common Platform Error Record](https://uefi.org/specs/UEFI/2.10/Apx_N_Common_Platform_Error_Record.html)

Memory, generic processor and PCI Express sections expose selected fields
when the producer sets their validity bits. Windows x86/x64 machine-check
section versions 2 through 4 expose the bank status and qualified address
and miscellaneous registers. Version 4 includes the counted extra banks.
Each valid bank can be compared with the two 32-bit halves of the status
in a machine-check stop. Unrecognized sections keep their GUID, extent and
payload digest. [Windows machine-check section](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/ns-ntddk-_whea_xpf_mca_section)

The fatal-error hypothesis checks the header against the most severe
section and retains qualifications such as simulation, recovery, an older
record, a driver-provided source or inconsistent bank status. Missing
bytes and undecodable fields remain explicit. Verifying the crash on a
particular host or attributing it to a device or driver requires evidence
independent of the dump.

### Recovering AMD64 frame registers

On development main, the [module walk](#following-returns-across-signed-images)
can use a saved nonvolatile integer register when a function establishes
a frame pointer. Dynamic allocations can move the current stack pointer
below the fixed frame. The [calculator](../tools/crash_unwind.py) uses
the saved register only after the setup instruction has taken effect.

1. Start with the AMD64 integer group if the context flags include it.
   Use the dump header for `fault` and `top`. For `exception` use only
   the checked exception context inside the saved stack. No value comes
   from the reader's proposed caller.
2. For a completed `UWOP_SET_FPREG` use the register and offset in the
   [conventional header](https://learn.microsoft.com/en-us/cpp/build/exception-handling-x64?view=msvc-170).
   For `WOD_SET_FPREG` use the operand in the
   [V3 descriptor](https://learn.microsoft.com/en-us/cpp/build/x64-unwind-information-v3?view=msvc-170).
   Conventional offsets mark instruction completion. V3 offsets mark
   instruction starts. Subtract the encoded offset times 16 from the
   register. Require an aligned base at or above the current stack
   pointer, within the saved stack. Add the fixed stack adjustment to
   that base. The interval through the return word must avoid excluded
   error and context records.
3. For the next caller, track the eight
   [nonvolatile integer registers](https://learn.microsoft.com/en-us/cpp/build/x64-calling-convention?view=msvc-170)
   other than the stack pointer. Recover pushes in unwind order and
   register saves relative to the fixed frame base. Accept words inside
   the frame or its four [home slots](https://learn.microsoft.com/en-us/cpp/build/stack-usage?view=msvc-170),
   subject to the same capture and exclusion checks. Reject an ambiguous
   save, a partially overlapping save or an alias of the return word.
   An unusable save invalidates the previous register value.

A frame can stop the walk if the source is unavailable or the declared
setup is inconsistent. Paired pushes only contribute their stack size.
The two affected register values become unavailable. An epilog clears
registers for subsequent frames. A V3 epilog requiring a frame pointer
stops the calculation. V1 bodies, machine frames and stack switches
remain outside this calculation. The [report](COMMAND_REFERENCE.md#follow-returns-through-several-signed-images)
retains the source file offset and digest for a register used in a
calculation. See the [independent checks](VALIDATION.md#frame-registers-on-2026-12-24)
for differences between debugger runs.

### Driver names and calculated returns

On development main the [module walk](#following-returns-across-signed-images)
compares each calculated return with the next reader frame while the
two paths still share a starting point. At the first confirmed difference,
the [calculator](../tools/crash_unwind.py) checks the eight bytes just
before the reader's next stack pointer. The position must be aligned,
inside the saved stack and at or above the current stack pointer. The interval
cannot cross an excluded error or context record. A digest ties the word
to its location. The comparison distinguishes a different saved slot
from a word that disagrees with the reader's return or next instruction.
It cannot reveal how the debugger chose a value.

In `top` mode, after the calculation, the [comparison tool](../tools/compare-crash-image.py)
connects [WHEA name matches](#whea-driver-names-and-returned-frames)
to the module entry for each calculated caller. It reads the stop-linked
record again from the saved stack or from up to 32 covering slices in
the dump block table. The record must fit in 64 KiB. The tool checks its
digest, the opaque section bounds and digest, the original text bytes,
and the saved module name and extent. A gap, conflicting copy or invalid
match leaves the driver comparison unavailable.

Each row refers to a return step and all matching text occurrences.
Repeated names count once per position. A return into a range without
a supplied image has its own count. Only a caller with a verified
reference and a file-backed executable position contributes support.
The resulting [report](COMMAND_REFERENCE.md#follow-returns-through-several-signed-images)
preserves the reader's original frame coverage and reports missing
code separately. A name match cannot identify the component that
reported the error or establish execution, device identity or cause.
See the [controlled image comparison](VALIDATION.md#driver-returns-and-image-availability-on-2026-12-24).

### Return positions in fixed AMD64 epilogs

The [module walk](#following-returns-across-signed-images) calculates
the remaining stack change at the current instruction. A fixed epilog
can have already released part or all of the stack. Counting the entire
prolog again could select a different word.

- For V2, the [calculator](../tools/crash_unwind.py) matches the primary
  record's pushes to a narrow sequence of register pops and a near
  return (`C3`) in the reference image. An optional final `pop rcx` can
  consume a trailing eight-byte flags slot. The current instruction must
  start on a pop or the return. Every remaining pop contributes eight
  bytes. This follows the pop ordering in the [.NET AMD64 unwinder](https://github.com/dotnet/runtime/blob/main/src/coreclr/unwinder/amd64/unwinder.cpp).
  Require a fully matched saved window covering the remaining bytes
  and no relocated field in that window. Unsupported transfers, missing
  bytes or inconsistent instructions stop this calculation.
- For V3, use the [preview descriptor format](https://learn.microsoft.com/en-us/cpp/build/x64-unwind-information-v3?view=msvc-170).
  Read the operation pool and instruction offsets, including shared
  descriptors. Restores must precede the final transfer and account
  for the entire fixed adjustment. At the start of an instruction its
  effect is still pending. A transfer back to a parent fragment or a
  V3 epilog in a secondary record stops the calculation. Missing code
  leaves a metadata projection with no confirmation of those bytes.
- For a zero-length V3 prolog with operations, accept only a direct
  unflagged record with one small allocation at offset zero and no
  other payload. Count the allocation only past the entry point.
  [Windows controls](VALIDATION.md#fixed-stack-boundaries-on-2026-12-24)
  exercise this narrow case.

In an epilog the report retains both the full body adjustment and the
remaining adjustment. The prolog operation counts still describe the
prolog. Separate epilog counts describe the remaining work. A complete
zero word at the computed position has its own offset and digest. It
cannot supply a caller or establish that the entire stack is known.

### Following returns across signed images

On development main the [module walk](COMMAND_REFERENCE.md#follow-returns-through-several-signed-images)
extends the [single image calculation](#calculating-saved-return-positions).
It uses one dump, one reader and up to eight operator-supplied images.
Each PE requires its own file and certificate pins. Catalog verification
also requires a catalog path and digest. Several entries may use the same
catalog. Images, the reader and the dump must be distinct files. All input
handles stay open until the final digest checks. The combined PE and
catalog budget is 256 MiB, counting each supplied occurrence.

The [comparison command](../tools/compare-crash-image.py) verifies all
signatures before starting the reader. The initial instruction selects a
single recorded module. Each additional image must match exactly one
other table entry by export name, image size, checksum and timestamp.
The tool never opens a path supplied by the dump. A frame records the
table offset for its own image and the range containing its return.
This lets a path cross into a second image and later reenter the first
one without using the reader's suggested continuation.

For a chained function, the aligned end of the unwind codes or V3 payload
contains a runtime function entry. Chaining can describe separated code
and delayed register saves. [Microsoft x64 exception handling](https://learn.microsoft.com/en-us/cpp/build/exception-handling-x64?view=msvc-170#chained-unwind-info-structures)
The [calculator](../tools/crash_unwind.py) requires the entire three-field
entry to match the same image's sorted function table. A secondary
record may save registers but cannot add another stack adjustment.
The primary's completed allocation contributes once. Parent records
retain their entry offsets and hashes without inventing a current
instruction pointer. Cycles, overlapping record storage, incompatible
flags, missing parents and chains exceeding 16 records stop the walk.

At every attempted position, compare up to 16 bytes with the signed
reference after base relocation when the dump contains any part of the
window. Consistent partial coverage and absent bytes permit a metadata
calculation except for the [V2 pop sequence](#return-positions-in-fixed-amd64-epilogs). Only a fully covered match counts as code agreement.
Conflicting saved copies or a difference from the reference stop the
walk before another slot is used. A code window can therefore exist
without a corresponding return step. The [validation results](VALIDATION.md#returns-across-signed-images-on-2026-12-24)
keep reader agreement, saved code coverage and symbolized checks separate.

### Calculating saved return positions

On development main, [`--unwind`](COMMAND_REFERENCE.md#check-return-positions-against-an-image)
requires a successful [signed image comparison](#comparing-saved-code-with-a-signed-image).
It tests how many consecutive reader transitions agree with a second
calculation from that image's exception directory and the saved stack.

The starting instruction and stack pointer must match the first reader
frame. The saved header supplies both for `top` and `fault`. A fault
reported at a different instruction cannot borrow this stack. Selected
registers must agree when available. For `exception` the tool rereads
the context from the saved stack, checks its digest and uses the saved
exception IP and SP. It excludes exception records and the linked WHEA
record from the stack spans traversed in the relevant modes.

[The calculator](../tools/crash_unwind.py) checks the size, order and
disjoint ranges of the runtime function table. Each lookup uses a
half-open range. Missing entries leave the frame unresolved. The tool
keeps the directory digest, entry position, record extent and digest,
operation counts and byte adjustment. It applies only operations
preceding the current instruction. Multiple saves at a common completion
offset can accompany one stack adjustment. Repeated adjustments at
that offset leave the calculation unresolved.

| Format | Interpretation for fixed stack positions |
| --- | --- |
| V1 | Use completed prolog operations. Stop in the body because ruling out an epilog would require instruction decoding. [AMD64 unwind codes](https://learn.microsoft.com/en-us/cpp/build/exception-handling-x64?view=msvc-170) |
| V2 | Read the leading epilog descriptors, including padding and offsets from the end. Exclude epilogs before interpreting the prolog codes. [AMD64 unwinder](https://github.com/dotnet/runtime/blob/main/src/coreclr/unwinder/amd64/unwinder.cpp) |
| V3 | Use instruction starts, including extended offsets, and check packed operations and inherited epilog descriptors. This format is a preview. [Microsoft V3 specification](https://learn.microsoft.com/en-us/cpp/build/x64-unwind-information-v3) |

For each supported position, add the fixed adjustment to the current
SP. Read one eight-byte value there and advance to the next slot.
Require the value to fall in a single recorded kernel module range.
For a return within the image, require executable backing and look up
the next record. For a different module record the boundary and stop.
The next module's code has no signature or byte comparison in this run.
Only the starting window was compared with bytes in the dump.

The projected positions never use the reader's return values as inputs.
At each step compare current IP and SP, the reader's return, and the
next IP and SP. Stop counting agreement at the first difference or
missing transition. Later positions can still be calculated independently
and carry a null comparison. The analysis is bounded to 32 transitions
and 64 KiB of saved stack. Chained records, register-dependent frames,
machine frames, epilogs and stack switches remain outside this check.
No code or handlers from the reference are executed. Even a matching
prefix leaves actual execution, unwind correctness and cause unverified.
See the [saved example](VALIDATION.md#saved-return-positions-on-2026-12-24).

### Comparing saved code with a signed image

The [offline comparison](COMMAND_REFERENCE.md#compare-a-saved-instruction-with-a-signed-image)
on development main asks whether a specific set of saved bytes agrees with
one reference file. The operator supplies all paths and SHA-256 pins. The
tool never chooses a file using a name from the dump.

1. Hold distinct regular files on local fixed volumes, including their parent
   directories. Check the reader, dump, image and optional catalog digests.
   Windows must accept the embedded signature or the explicitly supplied
   catalog membership and signature. The leaf certificate must match the
   caller's DER digest. The trust check requests chain revocation checking
   with cached URL retrieval only. [Windows trust flags](https://learn.microsoft.com/en-us/windows/win32/api/wintrust/ns-wintrust-wintrust_data)
2. Start the pinned reader with the open dump as standard input. Capture the
   process image path check, exit status and report digest. Require a clean
   session end, the expected report version and a complete [saved window](#saved-bytes-at-the-reported-instruction-pointer).
   Reread the directory and all covering slices from the same file. Verify
   both window hashes, the slice records and the selected module range.
3. In the supported AMD64 small dump layout the 144-byte module entry
   supplies the name offset, load base, image size, checksum and timestamp
   at offsets `0`, `0x38`, `0x48`, `0x80` and `0x88`. Require a single
   matching range, the ASCII export name from the PE, equal image size
   and matching nonzero checksum and timestamp. These are build checks.
   They cannot authenticate the resident module.
4. Read up to 16 bytes by relative virtual address in a single executable,
   non-writable section backed by file data. Exclude the declared import
   address table. Add the base delta to each overlapping 64-bit field
   before slicing it. [PE base relocations](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format)
   Skip padding entries. Unsupported types, overlapping fixups and missing
   relocation data for a moved image leave the result unresolved.
5. Recheck the digests and report the saved, file and adjusted window
   hashes with the affected relocation offsets. Neither outcome proves
   what ran. Loader changes beyond these fixups, hotpatches, instrumentation
   and earlier writes need independent evidence. The [validation record](VALIDATION.md#signed-image-comparison-on-2026-12-23)
   distinguishes generated positive controls from a saved incident.

### Saved bytes at the reported instruction pointer

On development main, four [saved dump reports](COMMAND_REFERENCE.md#locate-the-reported-instruction-in-a-saved-kernel-dump)
can include `instruction_window`. The role and the evidence pointer
identify the source of the address.

| Role | Address selection |
| --- | --- |
| `reported_fault_ip` | The stop parameter identifying the instruction must have a confirmed loaded range. An unknown access kind still leaves the fault assessment incomplete. |
| `exception_ip` | The exception records must qualify and the reconstructed top must agree with the exception context at the located instruction. |
| `saved_stack_top` | After the WHEA driver name comparison, the saved IP and SP must match the debugger's top frame, its range must be confirmed and the selected context must have no known conflict. This also applies to storage windows. |

The supported layout is the AMD64 small dump checked against the raw
module directory and debugger inventory. The reader takes at most 16
bytes starting at the selected IP and stops at the end of its module.
It rejects overlap with another loaded range or the declared stack.
The tested layout has the block table offset and count at offsets
0x78 and 0x7c relative to the triage header. Each 16-byte entry describes
a virtual start, file offset and length. The reader requires a bounded
table after the names, stack and debugger data, with no separate legacy
data page. Block storage must follow the table and fit before the
trailer. Shared file extents are rejected even if the bytes would agree.

The reader checks at most 1,024 entries and 32 intersecting slices.
Exceeding either limit leaves the result unresolved. Each slice records
the entry index, file offset, offset within the window, length and
SHA-256. Adjacent pieces can supply a complete window. Virtual overlaps
must agree on every shared byte. Coverage counts unique positions. Full
copies count individual entries spanning the whole request. A gap or a
conflict prevents a debugger read for this comparison.

Only a complete consistent window is compared with a single
[DbgEng ReadVirtual](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/dbgeng/nf-dbgeng-idebugdataspaces-readvirtual)
call under the existing local dump policy. Even a successful call can
return fewer bytes than requested. The comparison requires an exact
count, successful status and equal bytes. A missing or short read leaves
the saved digest visible. Only fully read buffers receive digests.

Both readers use one unauthenticated dump. Agreement cannot establish
the original code identity, instruction boundaries, execution or cause.
The report retains hashes and offsets and omits the actual bytes.
[Validation and limitations](VALIDATION.md#saved-instruction-windows-on-2026-12-23)

### WHEA driver name comparison

The [driver comparison](COMMAND_REFERENCE.md#compare-driver-names-with-opaque-whea-sections)
operates on the saved file only. It requires matching AMD64 small-dump
types, an initial debugger break and matching stop tuples from the header
and debugger. The stop must be `0x124` with source `0x10`. The attribute
word must be zero or have only the kernel triage flag among the ten bits
defined by the SDK. The report preserves all remaining bits. Unknown
attributes still prevent ordinary stop qualification. The mode cannot be
combined with event, reboot or other analysis options.

The reader follows the second parameter once through the
[bounded CPER reader](#stop-linked-whea-records). It never searches the
dump for signatures or follows addresses in section bodies. Comparison
requires a complete fatal record marked as driver reported with no
other record qualifiers. Only sections with unrecognized types enter
the text comparison. Recognized types, including the opaque x86/x64
processor section, stay outside it.

The raw directory and debugger must agree on all loaded ranges, up to
4,096. Ranges may touch but must be disjoint. The name table must fit
between the module directory and the triage trailer and occupy at most
4 MiB. A counted name has 1 to 1,024 UTF-16 units without embedded zeros.
The leaf of each eligible `.sys` image must agree with the debugger image
name after ASCII case folding. An eligible stem has 4 to 64 ASCII
letters, digits, underscores or hyphens.

The reader compares two forms of text with the complete stem. It checks
a printable ASCII prefix ending at a control byte or the section end,
and maximal runs of printable ASCII code units in UTF-16LE aligned to
the section and terminated by a full zero unit. Matching ignores ASCII
case. Each row carries the section index, byte offsets within the section
and record, encoded length excluding the terminator, module range and
file offsets of the directory entry and counted name. A duplicate matching
stem or a 65th hit withholds the entire list. Empty results cover only
these encodings and eligible names.

Both sources are part of one unauthenticated file. A match cannot
establish a field's meaning, driver execution, who reported the error or
which device failed. [Validation and limitations](VALIDATION.md#driver-names-in-saved-whea-records)

#### WHEA driver names and returned frames

The [name comparison](COMMAND_REFERENCE.md#compare-driver-names-with-opaque-whea-sections)
and the [storage reset window](COMMAND_REFERENCE.md#compare-a-storage-reset-with-a-saved-restart)
also report how much of the returned stack can be compared. The reader
collects up to 32 frame instruction pointers and their module lookups
before it checks the loaded inventory. For the top component hypothesis,
these two modes now require a confirmed range in addition to the usual
context checks. An unavailable inventory leaves the hypothesis unresolved.

After a successful text comparison, each row in
`whea_driver.driver_frame_comparison.driver_frame_rows` refers to one
zero-based entry in `dbgeng.frames`. A frame needs exactly one containing
loaded range. Its index, base and size must agree with the lookup for
that instruction pointer. The range includes its first byte and excludes
the byte immediately after its end. The reader uses the loaded index to
link all matching entries in `driver_text_matches`. It counts a frame
once even if a name occurs several times.

A confirmed frame with no matching name has an empty index list. A frame
outside the inventory or with a missing or conflicting lookup has a null
list. A missing stack has null rows. Zero returned frames have empty
rows. If the underlying text comparison failed, the entire frame
comparison is null.

The range hypothesis reports an observed overlap even if other frames
are missing. A negative result requires at least one text hit and one
frame, all returned ranges confirmed and no frame limit hit. Otherwise a
lack of overlap leaves the hypothesis unresolved. These fields describe
the frames the debugger returned. Unwind quality, execution, identity
of the reporting driver and the cause remain separate questions.
[Validation](VALIDATION.md#whea-driver-ranges-and-stack-coverage-on-2026-12-23)

#### Saved stack words and return slots

Both [WHEA driver comparisons](#whea-driver-names-and-returned-frames)
can inspect the declared stack in the pinned small dump after the name
comparison finds at least one driver. The reader checks that the aligned
kernel stack origin equals the saved control context's SP and that the
extent fits before the triage trailer, outside the header and the region
from the module directory through the counted names. It accepts 8 bytes
through 64 KiB. It checks the entire read and records its offset, byte
count and SHA-256. Missing context, an inconsistent origin or an invalid
extent leaves the stack comparison unresolved without discarding the
independent result of comparing names.

The reader walks the block in eight-byte steps from its declared origin.
It counts incomplete tail bytes separately and skips every complete word
that intersects the error record at stop parameter two. Each remaining
value is compared with the disjoint loaded ranges that matched the
record text. The report gives the byte offset within the block and all
matching text indices for each hit. Repeated text counts once per word.
The first 128 hits are listed in order. Counts cover the full block,
including any omitted hits. No stored value is followed as a pointer.

For every returned caller, the reader tests a conventional AMD64 return
slot eight bytes below its stack pointer. The top frame must agree with
the saved controls and the selected context must have no known conflict.
The caller's range must be confirmed, its IP must equal the previous
return address and both stack pointers must be aligned and advance
within the saved block. The slot must also avoid the error record.
The check records a reason when it cannot compare, or reports agreement
or conflict with the saved word. Matching slots count caller transitions.
`driver_return_word_hits` counts distinct words that match both a
driver range and at least one of those transitions.

These comparisons use one unauthenticated source. A value can be data,
a stale address or a return. Stack switches and other frame conventions
can disagree with the slot rule. The checks cannot establish execution,
verify the unwind or identify the cause. See the
[example](COMMAND_REFERENCE.md#compare-driver-names-with-opaque-whea-sections)
and [validation](VALIDATION.md#saved-stack-words-and-return-slots-on-2026-12-23).

### Storage resets between saved starts

The [storage reset comparison](COMMAND_REFERENCE.md#compare-a-storage-reset-with-a-saved-restart)
reads one specified record during the [saved boot scan](#saved-boot-windows).
The entire requested range must be consecutive, classified and from the
same System channel and computer name. The selected record must precede
the restart record. This comparison supports one observed classic
`stornvme` template for [Event 129](https://learn.microsoft.com/troubleshoot/windows-server/backup-and-storage/windows-server-mpio-troubleshooting).
It requires version 0, level 3, qualifiers 32772 and no provider GUID.

The typed Windows properties and XML must agree on the source, record
ID, template, creation time, unnamed `\Device\RaidPortN` string and
64 binary bytes. The decimal port number must fit in 32 bits and use
canonical spelling. The report stores this number, the two times and
SHA-256 hashes of the rendered XML and binary data. The binary payload
remains opaque.

Record order and creation time independently place the warning relative
to the two latest OS starts. A gap, clock step, intervening shutdown,
ambiguous boot markers or conflicting placements leaves the archive
hypothesis unresolved. A warning in the receiving startup counts against
the hypothesis that it appeared between the two starts.

The comparison separately records equality of the stop code and four
parameters, and whether the [driver text matches](#whea-driver-name-comparison)
include `stornvme`. A matching name cannot identify the device. Even
when the dump header and debugger agree on a stored second, computing
the time difference requires an ordinary matching stop, a completed name
comparison, the whole dump second in the previous window and a compatible
uptime estimate. The interval subtracts both ends of that second from
the warning timestamp. It measures publication relative to the recorded
second. Request latency, common host and boot, and cause remain unknown.

### Saved WHEA event comparison

An optional second fixed-drive input holds the XML of one Windows System
event. Its own SHA-256 pin and read lease bind the comparison to the
export's bytes. The command uses XmlLite in document mode with DTDs
prohibited, external resolution disabled and a 32-level depth limit.
Input is bounded to 8 MiB, 4,096 reader nodes and 1 MiB of decoded
payload. The event parser accepts XML namespaces and consumes named
fields only at their Windows Event schema locations. Duplicate identity
or payload fields leave the comparison unresolved. [Windows Event schema](https://learn.microsoft.com/en-us/windows/win32/wes/eventschema-eventtype-complextype),
[Windows event rendering](https://learn.microsoft.com/en-us/windows/win32/wes/rendering-events)

The installed WHEA-Logger version-zero templates for IDs 1–3, 16–29
and 40–47 expose `Length` and binary `RawData`. The comparison checks the
System channel, provider name and GUID, event ID and version, record ID,
UTC timestamp and decoded length. If the dump has a linked CPER, the
report compares the complete byte lengths and SHA-256 digests and cites both
observations. A partial dump or unavailable event retains the corresponding
missing evidence. Matching bytes corroborate the representation in the
two inputs. Export provenance, host identity, boot identity and the
cause of the crash remain separate questions.

### Reading a WHEA record from an archive

The [saved System log comparison](COMMAND_REFERENCE.md#compare-a-whea-record-in-a-saved-system-log)
uses the same 256 MiB archive bound, file lease and unique record selection
as the [reboot query](#saved-reboot-event-comparison). It discards the
record if the file fails revalidation. A record number is a positive
unsigned 64-bit value. The report stores it as a decimal string.

Windows renders the selected handle as typed system properties, typed
user properties and XML. Both views must identify the same System
provider by name and GUID, event ID, version, record ID and exact
100 ns timestamp. The version-zero templates above have between 2 and
25 properties. The reader checks the expected count for each ID, the
positions of `Length` and `RawData`, their types and the binary length.
The typed bytes must match the decoded XML payload in full. Each body
and XML rendering is limited to 256 KiB. The XML hash covers the UTF-16LE
bytes before the terminating null.

Only then can the reader compare the payload with the [stop-linked
record](#stop-linked-whea-records). Both renderings use the Windows event
service API and the same record. Their agreement cannot establish that
the archive and dump came from the same boot. A reboot selection in the
same command keeps its own outcome.

### WHEA publication and saved boot markers

The [joint comparison](COMMAND_REFERENCE.md#place-a-whea-event-between-saved-boot-markers)
keeps one read lease on the pinned System archive while selecting both
unique records and scanning the requested range. A failed final file
check discards both selections and the history. The entire range must
be present in increasing ID order, with the same System channel and
computer label as the endpoint. Every row needs an event ID and a
provider name. A complete suffix can still support the separate
boot report when an earlier row is missing.

The `kn.whea_boot_window.v1` report compares two observations. The
record ID must fall strictly between the last two starts or between
the later start and Event 41. The typed WHEA time must agree with its
XML. The earlier time interval includes the previous start and excludes
the receiving start. The later interval includes the receiving start
and the endpoint timestamp. A clock step or unresolved change across
these boots prevents placement. The publication hypothesis can still
have an answer if the dump differs.

The signed time difference requires agreement on both the complete
error bytes and all five stop fields, no shutdown marker after the
previous start, and an uptime estimate containing that start. The
entire dump second must fit in the earlier interval. Subtract its last
100 ns tick from the publication time for the minimum and its first
tick for the maximum. Both bounds are decimal strings. The range
accounts for second precision only. Host identity, clock accuracy,
fault occurrence and cause remain unverified.

### Saved reboot event comparison

The offline crash command accepts a separately pinned, fixed-drive EVTX
archive up to 256 MiB. It holds the archive and its parent directories,
gives Windows the volume path from the open handle and rechecks the file
identity and SHA-256 after querying the saved record. A record is
eligible only after enumeration returns exactly one result and reaches its
end. The query records Windows errors and limits the rendered document to
256 KiB. The shared System event reader checks the namespace, provider name
and GUID, channel, record ID, UTC timestamp and named fields. A duplicate
field or conflicting payload leaves the tuple unresolved.
[Windows event queries](https://learn.microsoft.com/en-us/windows/win32/api/winevt/nf-winevt-evtquery)

Kernel-Power 41 templates 2 through 10 supply a decimal stop code and four
hexadecimal parameters. Version 1 supplies the code alone and version 0
has no stop fields. A dump qualifies when its header and DbgEng agree at
an initial stop, its attributes describe an ordinary dump, and its code is
nonzero. The comparison preserves a missing parameter, a zero event code,
a different tuple and an unavailable record as distinct outcomes. Host and
boot identity require separate provenance. Windows writes the event during
the next startup and can report a zero code after a bugcheck. Keep the
archive and reports with the private dump.
[Microsoft's Event 41 interpretation](https://learn.microsoft.com/en-us/troubleshoot/windows-client/performance/event-id-41-restart)

With `--compare-time`, the command reads the saved target time and uptime
from DbgEng at the initial stop. Each reading has whole-second precision.
It compares each with the corresponding dump header value rounded down to
the second. An unavailable, zero or out-of-range reading leaves that clock
unresolved. If both wall time and uptime agree, their difference gives a
range for when the crashed system booted. A clock adjustment during that
boot can shift the estimate. [DbgEng target time](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/dbgeng/nf-dbgeng-idebugcontrol2-getcurrenttimedate)
and [system uptime](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/dbgeng/nf-dbgeng-idebugcontrol3-getcurrentsystemuptime).

From the same saved Event 41 record, Windows returns a typed FILETIME and
an XML UTC timestamp. When these agree to 100 ns and the dump stop and wall
time qualify, the report subtracts both ends of the debugger second from the
event time. Two negative bounds put the dump after the startup event. An
interval containing zero leaves the order unresolved. The assessment keeps
stop-field evidence and timing evidence separately so a matching tuple and
conflicting times can both be inspected. Relating the two clocks to one host
and boot requires other evidence. [Windows event rendering](https://learn.microsoft.com/en-us/windows/win32/wes/rendering-events)

### Saved reboot clock changes

The optional clock history enumerates an inclusive interval of record IDs in
the same pinned EVTX as the selected Event 41. IDs retain their meaning
across a backward clock step. Each contributing record must carry the same
System channel and computer label as the endpoint. The report counts all IDs
read and those in scope. A complete saved window requires every requested ID
once in increasing order and enough fields to classify the records. A
duplicate or reversed ID invalidates the sequence. Enumeration is limited
to 8,192 IDs with a cooperative 15-second deadline.

For Microsoft-Windows-Kernel-General Event 1, versions 0 through 4, the
reader checks the provider name and GUID, template version and record ID.
It reads the old and new UTC values from the original rendered XML and from
two named FILETIME properties. Each pair must agree to 100 ns before the
reader subtracts old time from new time. The assessment cites observed
forward and backward steps even in a filtered export. A complete window
describes the records in that file. Clock discipline between discrete
steps, the origin of the dump and correspondence across boots need separate
evidence. [Windows clock reset events](https://learn.microsoft.com/en-us/troubleshoot/windows-server/active-directory/client-clock-reverts-to-previous-time)
and [named event properties](https://learn.microsoft.com/en-us/windows/win32/wes/rendering-events).

### Saved boot windows

The boot-window reader uses the same pinned EVTX and bounded record scan as
the clock history. It retains the two latest Kernel-General Event 12 candidates
before the selected Kernel-Power Event 41. For each start it checks the
provider name, GUID, record ID and version-zero template, then compares
the named XML `StartTime` with the native FILETIME property. The payload
records the OS start time. Event 41 records the prior unexpected shutdown
during the following startup. [Windows startup and shutdown events](https://learn.microsoft.com/en-us/troubleshoot/windows-server/performance/troubleshoot-unexpected-reboots-system-event-logs)
and [Event 41 timing](https://learn.microsoft.com/en-us/troubleshoot/windows-client/performance/event-id-41-restart).

Placement requires an unbroken sequence of classified System records with
the endpoint's computer label, from the older start through Event 41.
Earlier gaps can coexist with a complete suffix. A second restart report
or a shutdown marker after the newer start makes the receiving boot
ambiguous. A shutdown marker during the older boot records initiation.
Completion of that shutdown needs further evidence. Clock changes are
counted separately on either side of the newer start. A nonzero or
unresolved step in either interval, or incompatible marker times,
suspends placement and preserves the observed fields.

The candidate interval includes the older start and excludes the newer one.
The debugger's whole-second precision can put a dump across either boundary.
The report also tests whether the older start falls inside the boot-time
estimate derived from the dump clock and uptime. The incident hypothesis
retains supporting and contrary observations together. Missing startup
events, sleep and clock behavior outside the captured records remain possible.
Linking the files to the same host and boot requires independent acquisition
provenance.

### Matching dump fields to Windows error reports

The [dump diagnosis](COMMAND_REFERENCE.md#compare-a-kernel-dump-with-windows-error-reports)
uses the [cross-channel reader](#cross-channel-windows-error-reports)
with two distinct, separately pinned EVTX files. Named and inherited
inputs share the same report logic. Both archive handles and their
directory leases stay open until the report is written. File identities,
contents and volume paths are checked again after the comparisons.
Admission failures withhold observed digests. A failed final check
discards the comparisons.

Each selected record is compared directly with the saved stop code and
each of the four 64-bit arguments. A missing or zero dump code leaves
these comparisons unavailable. The verdict also requires a kernel dump,
an initial debugger stop, matching debugger and header fields, ordinary
dump attributes and a confirmed debugger session end. Raw matches with
unknown attributes remain visible. They cannot qualify the dump.

The assessment cites supporting, conflicting and missing observations
separately. A recorded contradiction takes precedence over incomplete
evidence. An optional restart must match through the same continuous
System interval as in the two-log reader. Equality of stop fields
cannot authenticate an incident, a host, a boot or a cause. Multiple
Application records with one report ID do not count as separate crashes.
[Validation](VALIDATION.md#windows-error-reports-and-a-kernel-dump-on-2026-12-23)

### Cross-channel Windows error reports

The offline WER reader pins each local EVTX by SHA-256 and reads a unique
record at the supplied ID. Each file is limited to 256 MiB. It checks the
XML provider name and GUID, channel, event number, template version, record
ID, computer label and creation time against native event metadata. It
decodes the System version-one `param1` as a hexadecimal stop code and
four parameters and `param3` as a nonzero report GUID. On the Application
side it accepts the version-zero `BlueScreen` template and reads
`ReportId` and hexadecimal `P1` through `P5` by name. The JSON writes
the numeric stop fields as decimal strings, including 64-bit parameters.

Two distinct pinned archives, matching report GUIDs, matching stop tuples
and identical recorded computer labels support a report correspondence.
The individual comparisons retain missing and contrary values. Repeated
Application submissions can share the same GUID. Either channel's record
number locates a row only within its own archive. The Application event
time records a report submission and can fall in a later boot.

An optional System Event 41 supplies a second comparison. The reader
checks the entire same-label System interval through the WER record,
up to 8,192 inclusive record IDs under a 15-second scan deadline. A gap,
an unclassifiable record, reversed endpoint clocks, or an intervening
startup, shutdown, restart or System WER report withholds corroboration.
The observed stop tuple can still match. The separate Application report
comparison remains available. Verifying the physical host and boot, the
contents of a reported dump and the component responsible for a crash
requires additional evidence. [Windows System reboot records](https://learn.microsoft.com/en-us/troubleshoot/windows-server/performance/troubleshoot-unexpected-reboots-system-event-logs)

## Cooperative callbacks and pending I/O

`!callbacks` and `!minifilter` control only the exact cooperative
`KnLiveDbgMiniFilterFixture` target's CREATE bodies, through its control port.
The provider owns rundown, owner restoration and lifecycle callbacks. `all`
selects supported bodies; it does not select arbitrary external registrations.
Registered pre/post pointers remain unchanged. External pointer replacement is
unavailable because entry-time rundown does not protect a pointer fetched before
entry or arbitrary pending completion contexts.

The managed protocol is version 1. The independent pending-I/O protocol is
**7**, with **32-byte requests** and **528-byte status replies**, in
[KnLiveDbgPendingIo.h](https://github.com/kernullist/kn-live-dbg/blob/v0.0.36/shared/KnLiveDbgPendingIo.h).

- The fixture locks READ buffers before asynchronous completion and manages
  logical/worker references independently.
- Pairing requires the same callback data, a live owner, and the current
  instance topology generation. Detach/reconnect retires stale reservations.
- Target exit checks use a process reference and termination signaling; exit
  code 259 alone does not establish that a target is still alive. A stale watch
  result cannot retire a new ARM or replacement requestor.
- QUERY authorizes the port cookie/current caller and captures a local status
  snapshot under `g_Lock`. It releases the lock before delay/copy; it retains no
  client/port pointer across that interval. Reply copying is exception-guarded.
- `g_Control` serializes control/owner mutations. QUERY avoids that long path so
  status remains observable during target-watch work. Query counters are
  diagnostics, not a replacement for Filter Manager callback lifetime.
- Stop disarms reservations, wakes/joins workers and releases ownership.
  Unregister drains callbacks and instances before the final audit.
  Only final ledgers require all active counts zero and started/completed pairs
  balanced; a live query includes itself.

Python runners keep independent cleanup steps so a report/log failure does not
skip resource release. The failure supervisor starts a gated child in a
kill-on-close Windows job and recovers only the verified owned fixture service.
Injected child failures remain failures; the parent separately verifies cleanup.
Supervisor termination and OS failure are outside that recovery guarantee.
See the [lifecycle test checklist](MANUAL_TEST_CHECKLIST.md#pending-io-and-runner-failure-validation).

Raw `!kmon iotrace` does not use this cooperative contract. Its separate
[publication and unload limits](DRIVER_INTERACTION_TRACKING_DESIGN.md) remain open.
