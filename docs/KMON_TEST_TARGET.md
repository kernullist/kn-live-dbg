# KnLiveDbg kmon Test Target

`KnLiveDbgKmonTarget.exe` is a lab-only positive-control process for `!kmon`
user-mode hostility. It creates artifacts inside copies of **this** binary. It
does not inject into a third-party process, does not resume a replaced image,
and does not unlink processes from the kernel.

DKOM hide classification is covered by the existing `hidden-process-view-classification`
console self-test, not by this harness.

## Build

```powershell
.\tools\build.ps1 -Configuration Release
```

Build the solution (`kn-live-dbg.sln`), not the vcxproj alone. The solution
`OutDir` is:

```text
x64\Release\tools\KnLiveDbgKmonTarget.exe
```

A direct vcxproj build lands under `kmon_test_target\x64\Release\tools\` and
will miss the console self-test lookup next to `KnLiveDbg.exe`.

## Scenarios

Parent modes use `%TEMP%\kn-live-dbg-kmon\ordinary-kmon-target.exe`.
Only `/masquerade` uses `notepad.exe`, because its purpose is to exercise a
Windows-name/path mismatch. Watched main-image verification is independent of
the filename. Sequential runs retry `DeleteFile` + `CopyFile` while a previous
fixture copy is in use. `/seconds N` holds the artifact (default 45), and
`/seconds 0` holds until termination. Children use `CREATE_NO_WINDOW`.

`/replace-main` unmaps only at the original ImageBase, allocates the private
replacement at that same base, and does not resume the process. If
`VirtualAllocEx` cannot land at the original ImageBase, the scenario fails
instead of leaving PEB ImageBase unmapped.

| Flag | Artifact | Expected `process.hollow` / related layer |
|---|---|---|
| `/masquerade` | temp `notepad.exe` copy, no memory patch | `process.masquerade` |
| `/overwrite` | NOP patch on own `.text` (`0x90` sled over the section head, `kOverwritePatchBytes`), RX restored | `finding.code_modified`; COW is `coverage.image_cow` |
| `/overwrite-tail` | 16-byte change in the last page of the inert 1 MiB `.kntail` executable section, never called | `finding.code_modified` at the page containing the printed `KMON_TAIL rva` |
| `/stamp` | in-memory `TimeDateStamp` rewritten | `hollow` |
| `/nomz` | ImageBase MZ wiped | `exe_no_mz` |
| `/orphan-private` | `VirtualAlloc` RX page with MZ | `exe_orphan_private` |
| `/orphan-image` | delete-pending `SEC_IMAGE` map, not in the loader | `exe_orphan_image` |
| `/orphan-mapped-rx` | anonymous headerless `MEM_MAPPED` section with inert RX bytes, never executed | `mapped_exec` on an explicitly watched copy; no execution is inferred |
| `/mapped-readonly` | same section bytes with `PAGE_READONLY` | no executable-orphan finding (negative control) |
| `/replace-main` | suspended self-copy, EXE unmapped, private MZ, **never resumed** | `exe_private` |
| `/ghost` | running copy then delete the file | `ghost` |

`/ghost` needs `GetFileAttributesW` to fail with file/path not found. Access
denied remains a coverage gap. A delete-pending file
that is still visible is not `layer=ghost`; the fixture prints a warning in
that case.

`/orphan-image` still fires through its RX text sub-region. The orphan image
layer requires an executable region at the allocation base, so read-only
`LoadLibraryEx(LOAD_LIBRARY_AS_IMAGE_RESOURCE)` views left by icon/version
readers (single orphan `MEM_IMAGE` + `PAGE_READONLY` region) stay silent.
The fixture opens its own backing file with execute access before creating
`SEC_IMAGE`; omitting that access produces `STATUS_ACCESS_DENIED`. It also
requires a complete write and successful delete-pending disposition before
mapping. Its minimal PE has a valid `.text` entry RVA and is never executed.

Stdout line:

```text
KMON_FIXTURE pid=<pid> scenario=<name> image=<path>
```

PID is also written to `%TEMP%\kn-live-dbg-kmon\artifact.pid`. Every mode prints that line and writes that pid file; `/overwrite` announces before its destructive step because the `0x90` sled lands on the code that emits them, so a `/child overwrite` run still leaves the documented readiness signal.

All modes contain the same `.kntail` section. `hold` and `mapped-readonly` keep
it intact, providing normal tail bytes as well as the modified tail control.
`validate-kmon-live.ps1 -ImageSweepFixtures -RequireImageCompletion` adds the
tail scenario and requires full traversal without read failures of the fixture,
KERNEL32, KERNELBASE and ntdll in every scenario, plus complete byte comparison
of the fixture itself. Loader-mutable exclusions remain partial and are counted
separately. It uses completed sweep events,
not a zero queue depth or a sum of repeated page reads. Loader layout changes
already classified as observations are counted separately from findings; their
raw events remain in the evidence.

`/seconds` accepts decimal values from 0 through 4,294,967. Zero explicitly
requests an indefinite hold. Missing, malformed, negative, or larger values
fail before copying or modifying the fixture; milliseconds cannot wrap.

## Live `!kmon` pass

Elevated, driver loaded:

```text
write on
!kmon /name ordinary-kmon-target.exe /background
```

Other console:

```powershell
.\x64\Release\tools\KnLiveDbgKmonTarget.exe /overwrite /seconds 60
```

Then `!kmon` to attach the tail. Bounded user/image scans rotate through
targets; use `!kmon status` to inspect progress and overdue work. Repeat with `/stamp`, `/nomz`, `/orphan-private`,
`/orphan-image`, `/orphan-mapped-rx`, `/mapped-readonly`, `/replace-main`, `/ghost`, `/masquerade`.

`/replace-main` leaves a suspended process; the fixture terminates it when the
hold expires.

`add` / `remove` only work after collection is already running. `/verbose` and
`/log` apply only on the first start.

### Automated live matrix

From an elevated PowerShell, after building the solution:

```powershell
.\tools\validate-kmon-live.ps1 -ObserveSeconds 180 -ProbeDriver
# Also fail on collector/analysis/capture/persistence queue losses:
.\tools\validate-kmon-live.ps1 -ObserveSeconds 180 -ProbeDriver -RequireQueueHealth
```

The runner starts an actual `!kmon` session and six owned children: `hold`,
`mapped-readonly`, `overwrite`, `orphan-mapped-rx`, `orphan-private`, and
`orphan-image`. It checks emitted JSONL events, requires a user reference
observation for every child, and rejects findings on the two negative
controls. The image case must produce `exe_orphan_image` and must not be
mislabelled `private_exec_pe` or `private_exec_wiped`. `-ProbeDriver` additionally
loads the bundled probe and requires an observed driver lifecycle event.
It does not enable raw I/O interposition.

By default the runner adds both the fixture name and each child PID to the watch
list. Add `-NameOnlyFixtures` to omit explicit child PID watches and exercise
current-name qualification for the same controls. It can be combined with
`-AllProcessLayouts`; the layout scope remains all processes. `validation.json`
records `fixture_watch_policy` as `explicit_pid_and_name`, `name_only`, or `none`
for `-SkipFixtures`. `-NameOnlyFixtures` cannot be combined with `-SkipFixtures`.

`-RequireQueueHealth` requires zero reported event loss, layout/reference drops,
capture/persistence/diagnostic/catalog queue drops, and reference cursor eviction.
Reference expiration is included in reference drops. Pending work and ordinary
read failures remain visible and are not claims of complete host coverage.

Evidence defaults to a fresh `.build\kmon-live\<timestamp>` directory. Use
`-OutputDirectory <new-directory>` to choose a location. The runner saves
console output, fixture PIDs, case/layout exports and `validation.json`,
including first detection times, executable hashes, final pipeline coverage
counters and cleanup results. Case/layout identities and every completed
capture's file length and SHA-256 are checked against their event records.
Each fixture also needs an examined thread-metadata observation during the
live window, with its exact process creation time, a boot identity, a successful
bounded source result and at least one thread record. An unavailable/failed
coverage event cannot satisfy that gate. `user_reference_coverage` separates
examined visits from unexamined events and completed thread inventories; it
reports first-visit delay and the largest gap, including both window edges.
These visits do not establish complete APC/callback coverage or execution.
The driver-free counterexamples run with
`powershell -NoProfile -ExecutionPolicy Bypass -File tools/test-kmon-reference-coverage.ps1`.
The execution-policy option applies only to that process running the repository test.
The live runner refuses an existing KnLiveDbg service and keeps its creation-time process
handle across the console's PPL transition. A timeout, missing expected event,
early child exit or fallback service cleanup fails the run.

This is a bounded observation test. `-ObserveSeconds` controls the observation
window, not a detection deadline guarantee. Coverage, capture failures and
queue loss must still be examined in the logs; a passing fixture matrix is
not proof that the whole machine was scanned. Direct `/child` launches avoid
the parent modes' shared temporary executable, and readiness uses each
child's stdout rather than the shared `artifact.pid` file.

## Automated primitives

`KnLiveDbg.exe --self-test console` includes `kmon-artifact-primitives`:

1. A write to self `.text` makes `QueryWorkingSetEx` Shared=0 (`exe_cow`), then
   bytes are restored.
2. A private MZ page is `MEM_PRIVATE`.
3. `GetMappedFileNameW` returns a path for the current EXE mapping.
4. With the fixture under `tools\` or next to `KnLiveDbg.exe`, the parent
   starts a `/child overwrite` process. The child announces before the
   write. The parent waits to observe the full
   [contract marker](../kmon_test_target/KmonTestTargetContract.h) in
   the child image. A detectable short marker fails the case.
5. The parent requests query and memory-read access for the child. It
   checks one image page up to 20 times with waits of up to 50 ms.
   Only a successful [working set query](https://learn.microsoft.com/en-us/windows/win32/api/psapi/nf-psapi-queryworkingsetex)
   with a valid page and the shared bit clear produces
   `cross-process COW private page observed`. A valid shared page with
   no later private sample fails the case, even if a later query fails.

Check both the suite exit code and the result line. The suite can pass
its other checks while reporting `cross-process COW half skipped`.
The reason identifies a missing fixture, launch failure, refused process
access, unavailable image base, missing marker, early child exit or no
valid working set sample. The [Windows controls](VALIDATION.md#cross-process-cow-samples-on-2026-12-29)
distinguish an observed private page from these gaps.

That gate does not require `write on` or `!kmon`. The standalone
`tools/validate-kmon-core.ps1` also compares an executable page in its own
ordinary-name EXE against the relocation-aware disk reference, changes a byte
in the middle of its second executable probe page, verifies the mismatch,
and restores it. See [verification and manifest usage](KMON_DETECTION_VERIFICATION.md)
for queue, short-lived capture, native PDB and mapping-reuse controls.

The independent `kmon-mapped-section-artifact` console gate creates a real
anonymous section, verifies `MEM_MAPPED` plus executable protection and readable
sample bytes with the production candidate helpers, changes it to read-only,
and verifies rejection. The bytes are never executed. This gate does not depend
on a process-name alias or on loading the driver.

`kmon-user-memory-regression` checks independent kernel-section identity,
unreadable samples, ghost/path failure distinctions, CoW page selection,
bounded process scheduling, and live thread-start query primitives. Neither
this gate nor launching a fixture proves that a running `!kmon` emitted an
event; that requires the live pass above.

## Large-image and dynamic-relocation controls

`/child large-clean` and `/child large-tail` create and load an owned DLL with
a 16 MiB executable section. The tail control changes 16 bytes in its last page.
`/child rel32-clean` and `/child rel32-invalid` load a small owned DLL with a
version 1 function-override DVRT. The former selects a declared alternative;
the latter selects an undeclared destination one byte beyond that alternative.
All four use `LoadLibraryExW(DONT_RESOLVE_DLL_REFERENCES)` and never call the
generated code. These controls do not patch Windows DLLs or other processes.
Their exact generated Temp paths may produce a `drop_module` metadata lead
with `maliciousness=not_established`. The harness reports those separately;
it never exempts a code-modification or orphan-mapping finding.

Run the four controls as a separate cohort with
`tools/validate-kmon-live.ps1 -ImageStressFixtures -ObserveSeconds 300 -ProbeDriver -RequireQueueHealth -RequireCompletedWork -RequireImageCompletion`.
The same watched-process layout scope as the ordinary fixture suite is retained.
Large host background DLLs are assessed separately from the watched controls
using final `coverage.image_progress` records and their actual compared bytes.
`-MonitorExecutablePath` permits comparison with a saved monitor binary; keep
that binary beside its compatible driver and runtime dependencies.

## Full-process layout queue controls

Add `-AllProcessLayouts` to the ordinary fixture suite:

```powershell
tools/validate-kmon-live.ps1 -AllProcessLayouts -ImageSweepFixtures -ObserveSeconds 300 -ProbeDriver -RequireQueueHealth -RequireCompletedWork -RequireImageCompletion -RequireLayoutNameAccounting -RequireFreshLayouts
```

The harness starts KMON without a PID/name filter, then adds the owned control
processes to the watch list. This preserves the latched full-process layout
scope. It saves the pre-stop inventory and post-stop layout export and checks
`scope=all_processes`, a complete inventory, no process-cap omissions, and more
processes than the control cohort. Queue health also requires zero abandoned
source changes and reconciles every admitted candidate and completed layout
against its processing counters and persisted coverage records. Completion
requires the retained source changes and notices,
the admitted layout queue, analysis queue, and capture work to be drained.
The same five positive and two negative controls and all 28 fixed image
traversals remain required. A zero-loss result is not a claim that every byte
of every host process was verified. See the [full-process validation report](https://github.com/kernullist/kn-live-dbg/blob/v0.0.36/docs/KMON_ALL_PROCESS_LAYOUT_VALIDATION_20261023.md).

`-RequireLayoutNameAccounting` additionally reconciles successful and failed
name collection against unique image allocations in every available final
snapshot, checks the failure categories and API error totals, and enforces the
entry and character storage budgets. It requires `-AllProcessLayouts`; omit it
when comparing older binaries without these fields. See the
[candidate freshness and name collection report](https://github.com/kernullist/kn-live-dbg/blob/v0.0.36/docs/KMON_LAYOUT_FRESHNESS_VALIDATION_20261023.md)
for the remaining gaps and repeated live results.

`-RequireFreshLayouts` additionally requires zero `candidate_expired` rejection
records in the full-process run. Mapping changes, process exits, and access
failures remain explicit rejection records; they do not count as verified work.

## Secondary image views

Add `-SecondaryViewFixtures` to the full-process command above. It adds six
owned, inert PE32/PE32+ images: `alias32-clean`, `alias32-code`,
`alias32-reloc`, `alias64-clean`, `alias64-code`, and `alias64-reloc`.
Each file has two executable pages and two base-relocation slots, including
one crossing a page boundary. The fixture holds two image views and requires
the secondary view, the disk preference, and the OS relocation base to differ.
It never calls the generated bytes or loads third-party code into a target.

The code controls change one ordinary byte; the relocation controls change
only one byte inside a relocation slot. A positive finding must identify the
exact secondary base, file, page, and one-byte changed range. Negative controls
must remain free of unexpected findings. All six secondary images must compare
8,192 bytes without skips or read failures, with the independent image-view
basis and the fixture's relocation address. Completing the primary mapping
does not satisfy this check. Together with `-ImageSweepFixtures`, the suite
contains 13 controls and requires 58 image traversals. Run it separately from
`-ImageStressFixtures`. See the [validation report](https://github.com/kernullist/kn-live-dbg/blob/v0.0.36/docs/KMON_SECONDARY_IMAGE_VALIDATION_20261023.md).

These views deliberately lack loader-list entries. Their orphan-image,
image-PE, foreign-architecture, and temporary-path leads remain expected
structural observations, with `maliciousness=not_established` and zero compared
bytes. The harness accepts them only for the two inventoried fixture mappings
or the exact fixture path; it does not exempt code-change findings. Thus a
clean secondary control is negative for byte modification, not for the
presence of an unlisted image mapping.

The harness also accepts a metadata-only `finding.executable_memory` for an
inventoried secondary fixture page only when its process generation, address,
capture hash, full 4 KiB contents, relocated pointers, and any intentional
one-byte change match an independent fixture oracle. It requires
`no_execution_reference` and `maliciousness=not_established`. The count is
reported as `expected_secondary_page_observations`; no code-change finding is
exempted by this rule.

## Observing an actual vctip secondary view

`-ObservedProcessId <PID>` adds an existing process to the watches after KMON
starts, retains its process handle and creation time, and requires it to survive
through the final drain. The harness exports that process's cases and full layout.
It closes its handle without terminating the external process. In
`-AllProcessLayouts` mode this does not narrow the host layout scope.

On the validation PC, a minimal compile with the installed **Hostx86** MSVC
compiler creates the real 32-bit `vctip.exe` and both PE32 `System.Data.dll`
views. A Hostx64 invocation produced only a single GAC_64 view. Identify the
actual executable, PID, creation time, and mappings instead of assuming that any
process named vctip exercises the case. Do not terminate an existing process
owned by another workload to force the reproduction.

Take read-only snapshots before and after the all-process harness run. To
isolate the actual process's image coverage while still collecting layouts
across the host, use `-SkipFixtures`:

```powershell
python tools/validate-kmon-vctip.py snapshot --pid <PID> --out .build/vctip-before
tools/validate-kmon-live.ps1 -AllProcessLayouts -ObservedProcessId <PID> -SkipFixtures -ObserveSeconds 300 -ProbeDriver -RequireQueueHealth -RequireCompletedWork -RequireLayoutNameAccounting -RequireFreshLayouts -OutputDirectory .build/vctip-live
python tools/validate-kmon-vctip.py snapshot --pid <PID> --out .build/vctip-after
python tools/validate-kmon-vctip.py audit --run .build/vctip-live --before .build/vctip-before/snapshot.json --after .build/vctip-after/snapshot.json
python tools/test-kmon-vctip-audit.py
```

`-SkipFixtures` requires `-AllProcessLayouts` and at least one observed PID,
and cannot be combined with fixture selectors. Its live-harness result verifies
liveness and pipeline health; it must be followed by the separate image gate.
For concurrent positive/negative controls, replace `-SkipFixtures` with
`-ImageSweepFixtures -SecondaryViewFixtures -RequireImageCompletion` and allow
at least 600 seconds. This adds load and does not guarantee that the actual
vctip image will finish; preserve a failed additional gate as a coverage gap.

Snapshot requires 64-bit Python and read access to the target; the live harness
requires elevation. Use fresh output directories. The snapshot locks the reference
against writes/replacement, parses PE32 HIGHLOW relocations independently, reads
each page twice, and saves expected/observed executable bytes. It neither executes
nor modifies the observed image. The offline gate checks process generation,
exact mapped path/base, relocation basis, both complete image traversals, zero
skipped/failed bytes, and absence of System.Data byte/identity findings. Passing
the synthetic controls alone cannot pass this additional gate. These non-atomic
observations do not attest unrelated runtime changes. See the
[actual reproduction report](https://github.com/kernullist/kn-live-dbg/blob/v0.0.36/docs/KMON_VCTIP_VALIDATION_20261024.md).

## Not covered here

- Live DKOM `ActiveProcessLinks` unlink (needs a kernel fixture).
- Cross-process injection into a real inbox `notepad.exe` / `svchost.exe`.
- Game + anti-cheat idle FP soak (manual on the game machine).
- Kernel mapper / pool PE / unbacked hook positives (those stay on `!pool pe`,
  `!kpage`, `!mapper`, `!callbacks`).

The implemented observations and remaining gaps are listed in
[KMON_DETECTION_COVERAGE.md](KMON_DETECTION_COVERAGE.md).
Use [validation status](VALIDATION.md) for the dated live-host evidence and
[the manual checklist](MANUAL_TEST_CHECKLIST.md) for current all-process runs.
