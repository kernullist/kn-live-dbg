# Validation status

The released baseline is **v0.0.36 / 6646461**. Development verification of the
retained investigation path and subsequent reference/TI queue fixes was recorded
on **2026-10-29**, through **e73932d**, separately from the **2026-10-25** release
validation. Each section identifies its binary and test scope. Documentation
updates do not renew these observations. Follow the
[manual checklist](MANUAL_TEST_CHECKLIST.md) to validate another binary or host.

## Disk completion and resumption

On 2026-12-13 KST the Windows x64 development tools compared
[the same ten thread selections](#file-lifetimes-in-shared-waits)
in one saved public TaskbarLatency trace. The [wake report](COMMAND_REFERENCE.md#compare-disk-completion-with-readythread-and-dispatch)
linked 18 guarded disk fragments to 15 issuer episodes. All 15
requests started before switch-out and completed during Waiting.
ReadyThread followed completion by 17 to 170 ticks at 10 MHz.
The issuers resumed before the enclosing file operations ended.
All 15 ReadyThread events reported DPC context. One selection
had no disk request in the shared windows. A separate incomplete
CPU ownership comparison kept its original partial status.

The [replay test](../tools/test-scheduler-io-wake.py) uses TDH
to reconstruct the thread boundaries, switches, ReadyThread and
file records. TraceEvent reads the original stack bytes and checks
their order against the indexed stack. The 15 original stacks
contained 379 frames. Five indexed stacks had a further 116 frames
in total. Only the original frames were compared by module, build
and relative offset. The strict whole-stack mode rejected a longer
indexed stack. A separate six-stack regression retained its original
132 frames.

Controls cover a competing completion, tied and conflicting
coordinates, missing file context, ambiguous stack selection,
a query shortfall and exact report replay. The sample cannot tell
which request satisfied the wait or how much time it caused.
These results cover current main on saved input. No live driver
or published v0.0.36 behavior was tested.

## File lifetimes in shared waits

On 2026-12-13 KST the Windows x64 development tools compared the
[same ten selections](#file-operations-and-faults-in-shared-scheduler-windows)
in one public TaskbarLatency ETL. The [lifetime check](COMMAND_REFERENCE.md#compare-file-lifetimes-in-shared-waits)
covered 15 file starts. Each had a recorded operation end. None
had observed create and close boundaries. Nine selections returned
partial lifetime results. The fifth had no contributing requests.

For every read the file key agreed with the disk completion's
file object value. The fault value agreed with the file key for
seven reads and differed for eight. It differed from the file start's
object value for all 15. Each key had a later rundown spelling.
The three reads in the second selection shared one spelling record
at ordinal 936,133. The 2,756 ticks when both issuers had requests
in flight remained unresolved. Neither the spelling nor an equal
key established a common open.

The [regression](../tools/test-scheduler-file-lifetimes.py) compared
the [typed names](../tools/TraceEventSwitchTest/FileNameEvidence.cs)
and [lifetime witnesses](../tools/TraceEventSwitchTest/FileLifetimeEvidence.cs)
with original operation and boundary records. Two reads at QPC
6,024,545,150,083 exposed an ambiguous timestamp selector. Including
the issuing TID distinguished the following records.

| Read ordinal | Issuing TID | Create | I/O end | Close |
| ---: | ---: | ---: | ---: | ---: |
| 561,133 | 10,252 | 558,328 | 561,135 | 574,655 |
| 561,134 | 7,988 | Unobserved | 562,548 | Unobserved |

Only the second read belongs to the third scheduler selection.
The first is a separate positive control. Further controls used
three bracketed reads, conflicting boundaries, a truncated history
and a write without a recorded close. In separate in-memory tests,
inserting one shared open or two distinct opens assigned all 2,756
ticks to the corresponding category. Withholding the name scan
preserved those open intervals. The observed trace supplies no
positive example of a common open for two concurrent requests.

This covers current main on saved input. It leaves the path at
I/O, the reason for the wait and released v0.0.36 behavior unverified.

## File operations and faults in shared scheduler windows

On 2026-12-13 KST the Windows x64 development tools repeated the
[ten disk selections](#disk-requests-across-shared-scheduler-windows)
on the same public TaskbarLatency ETL. These are observations from
one trace and can share records. The [file comparison](COMMAND_REFERENCE.md#check-file-operations-and-hard-faults-in-shared-windows)
used 10 file table queries and 19 native pages. The
[regression](../tools/test-scheduler-files.py) independently paired
file operations from [TDH windows](../tools/etl-hard-fault-oracle.cpp)
around the disk endpoints. It checked the original field values and
recomputed both verdicts for each actor's share of each overlap.

All 15 disk reads had an enclosing file read and a hard fault on
the same issuer. There were 18 disk fragments and 20 comparisons
of an actor's time in those fragments. The three reads in selection
2 contributed to eight such comparisons. The fifth selection had no
contributing reads. The ninth retained its unresolved CPU owner.

| Comparison with the fault | Reads | Ticks summed by actor |
| --- | ---: | ---: |
| Disk fields matched and file range agreed | 7 | 120,355 |
| Disk fields differed and file range was disjoint | 8 | 224,195 |

The file object's reported value differed from the fault's in all
15 cases. Even an exact range and a matching disk completion left
contrary file evidence. The 344,550 ticks include simultaneous
activity on both threads. They cannot be attributed to a single
request or added to the wall-clock wait.

In a separate replay control, changing the reported file object
relationships to agree produced one matching file read per span in
selection 2. Withholding the fault object values left both layers
unresolved. Restricting the reader to two pages preserved the file
coverage and left the fault comparison unavailable. These checks
cover current main. They establish neither persistent file identity
nor the cause of a wait, and do not cover v0.0.36.

## Disk requests across shared scheduler windows

On 2026-12-13 KST the Windows x64 development tools ran the
[shared disk query](COMMAND_REFERENCE.md#compare-disk-requests-with-shared-wait-windows)
on the [ten scheduler selections](#scheduled-contexts-during-ready-time)
in one 10 MHz TaskbarLatency ETL. The selections share source records.

The [TDH reader](../tools/etl-hard-fault-oracle.cpp) found 241
disk events in 23 packet histories. These yielded 17 completed
reads, 95 writes and 8 flushes. A final write at record 1,091,129
had no observed completion. It fell outside the selected comparisons.
The [regression](../tools/test-scheduler-disk.py) checked the two
native pages and 20 SDK queries, replayed each issuer's scheduler
records, and cut each window independently at the disk endpoints.

| Selection in the scheduler table | Confirmed requests | Shared ticks with a selected request |
| --- | ---: | ---: |
| 1 | 1 | 36,850 |
| 2 | 3 | 2,915 |
| 3 | 1 | 27,074 |
| 4 | 2 | 38,510 |
| 5 | 0 | 0 |
| 6 | 1 | 38,340 |
| 7 | 1 | 36,830 |
| 8 | 1 | 37,438 |
| 9 | 4 | 86,602 |
| 10 | 1 | 37,235 |

All 15 contributing requests were reads. The 18 disk fragments
totalled 341,794 elapsed ticks across selections. Both issuers had
reads in flight for 2,756 ticks in selection 2. Counting each issuer
separately gave 344,550 ticks, all during Waiting and within the same
issuer's hard-fault intervals. Adding the two durations would count
the same time twice. The ninth report remained partial because of
an unresolved CPU owner. Its disk comparison evaluated independently.

The fifth selection had no selected request in the covered windows.
This result cannot exclude other I/O. The trace cannot determine
which request caused a wait or how long a device serviced it.
These results describe current main. They do not establish behavior
for v0.0.36.

## Process generations in scheduler windows

On 2026-12-13 KST the Windows x64 development tools replayed the
[ten selections](#scheduled-contexts-during-ready-time) with
[`--process-generations`](COMMAND_REFERENCE.md#check-process-generations-in-scheduler-windows).
These selections reuse parts of one 10 MHz TaskbarLatency trace.
Their counts include repeated observations across selections.

The [TDH reader](../tools/etl-hard-fault-oracle.cpp) with
`--process-boundaries` resolved the PID and key by property name.
The 1,093,447 source records included 4 process starts, 4 ends,
219 observations at each rundown and 36 defunct markers. The
[regression](../tools/test-scheduler-processes.py) compared the
native lifetime rows with those records and original Thread events.
It used the ordinals of the two bounding switches to check each
assignment independently of the time lookup. The CPU comparison
also checked all 62,025 switches against TraceEvent.

The ten reports contained 8,185 phase windows and 2,932 Ready
parts. The 94 additional queries and 20 actor selections produced
114 thread bindings to 48 observed process brackets. All those
process brackets used rundown at both ends. Four of the contributing
threads started and two exited during the trace.

| Ready context on the next dispatch CPU | Actor ticks across selections |
| --- | ---: |
| Same observed process generation | 1,796 |
| Different observed process generation | 10,605 |
| Idle thread | 525,195 |
| Unresolved | 704 |

Nine reports evaluated. In the ninth selection, the CPU slice
extended beyond the recorded thread bracket. No process was assigned
to those 704 ticks. Synthetic controls covered PID and TID reuse,
repeated keys, conflicting loggers, tied timestamps and an intervening
defunct marker. Prior v6 sections were unchanged in all ten reports.
This is current main evidence for one saved trace. It does not
establish launch identity, scheduling causality or v0.0.36 behavior.

## Scheduled contexts during Ready time

On 2026-12-13 KST the Windows x64 development reader replayed the
[TaskbarLatency example](COMMAND_REFERENCE.md#measure-cpu-activity-during-ready-time)
with ten thread selections. The [regression](../tools/test-scheduler-dispatch.py)
compared the [TDH reader](../tools/etl-hard-fault-oracle.cpp) and
[TraceEvent](../tools/TraceEventSwitchTest/TraceEventSwitchTest.cs)
on 62,025 switches. It reconstructed each processor's timeline and
checked the selected SDK slices, thread lifetimes, Ready intervals and
intersections with recorded interrupts.

The QPC rate was 10 MHz. Wall ticks count shared time with at least
one side Ready. The last four columns are actor ticks. If both sides
were Ready for one tick, each contributes one actor tick. The selections
reuse parts of one trace.

| Left PID/TID | Right PID/TID | Wall ticks | Parts | Idle | Matching PID | Other PID | Unresolved |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 8384/41796 | 10784/8828 | 668 | 3 | 668 | 0 | 0 | 0 |
| 88/8932 | 88/33228 | 7,410 | 55 | 4,229 | 65 | 3,438 | 0 |
| 4556/7988 | 10784/8828 | 7,962 | 19 | 7,962 | 0 | 0 | 0 |
| 14980/14984 | 5800/6656 | 24,779 | 57 | 24,779 | 0 | 0 | 0 |
| 10784/8828 | 39424/34248 | 3,495 | 37 | 6,213 | 0 | 0 | 0 |
| 4556/7992 | 10784/8828 | 10,628 | 30 | 9,670 | 0 | 958 | 0 |
| 8940/9056 | 10784/8828 | 2,889 | 8 | 2,889 | 0 | 0 | 0 |
| 880/17544 | 10784/8828 | 861 | 2 | 861 | 0 | 0 | 0 |
| 20068/39452 | 10784/8828 | 260,817 | 1,033 | 257,213 | 37 | 2,863 | 704 |
| 29208/32900 | 10784/8828 | 215,751 | 1,688 | 210,711 | 1,694 | 3,346 | 0 |

The 29 batches covered 2,733 Ready episodes. The 2,932 parts
intersected 57 recorded interrupt fragments counted per part and
side. In the fifth selection, all 3,422 Ready ticks of thread 8828
coincided with idle residency on its subsequent processors. DPCs
accounted for 1,152 of those ticks. In the ninth selection, a missing
lifetime bracket left 704 ticks unattributed and the report partial.

The observations establish scheduled residency on this trace. They
cannot determine whether the target could have run on that CPU sooner,
or attribute delay to the recorded thread. These results cover current
main and do not describe v0.0.36.

## Interrupts during scheduler waits

On 2026-12-13 KST the Windows x64 development reader replayed the
[TaskbarLatency example](COMMAND_REFERENCE.md#measure-interrupts-during-scheduler-waits)
with the CPU and memory adapters, hard faults and interrupts. The
[regression](../tools/test-scheduler-interrupts.py) used the
[Windows TDH reader](../tools/etl-hard-fault-oracle.cpp) to recover
the original events, thread lifetimes, transitions and subsequent
dispatch processors. The ten selections contained 8,185 phase windows
and 9,660 spans with recorded interrupt activity on at least one
subsequent CPU. Spans split when the phase or participating fragments
changed. The QPC rate was 10 MHz.

| Left PID/TID | Right PID/TID | Spans | Wall time in ticks | Same CPU on both sides | Distinct CPUs active together |
| --- | --- | ---: | ---: | ---: | ---: |
| 8384/41796 | 10784/8828 | 0 | 0 | 0 | 0 |
| 88/8932 | 88/33228 | 537 | 80,555 | 0 | 110 |
| 4556/7988 | 10784/8828 | 1,544 | 326,966 | 0 | 352 |
| 14980/14984 | 5800/6656 | 1,045 | 251,888 | 26,930 | 523 |
| 10784/8828 | 39424/34248 | 969 | 134,373 | 0 | 242 |
| 4556/7992 | 10784/8828 | 1,716 | 469,468 | 15,388 | 2,200 |
| 8940/9056 | 10784/8828 | 718 | 98,139 | 0 | 93 |
| 880/17544 | 10784/8828 | 0 | 0 | 0 | 0 |
| 20068/39452 | 10784/8828 | 708 | 113,502 | 11,295 | 81 |
| 29208/32900 | 10784/8828 | 2,423 | 558,719 | 0 | 2,318 |

The last two columns are subsets of wall time in ticks. Selections
reuse threads and periods, so their durations cannot be summed into
one duration for the trace. The first and eighth selections retained
evaluated zeroes alongside separate memory sampling gaps.

Four pages covered 4,284 DPC and 2,411 ISR parents. The SDK activity
index and original filtered record number happened to coincide for
only two parents. Removing nested intervals independently produced
6,804 exclusive fragments, all checked against the SDK. The adapter
reported 72 threaded DPC records outside this table. The two selections
with overlapping hard faults and interrupts contained 15 intersections.
No entire memory observation bracket lay within one interrupt span.

The regression also enumerated 4,050 short interval pairs with shared
and distinct processor assignments. A three-page cutoff withheld
all interrupt totals. This evidence covers one saved trace on current
main. It does not establish eligibility to run, dispatch delay caused
by a handler or support in v0.0.36.

## Hard faults during scheduler waits

On 2026-12-13 KST the development reader on Windows x64 replayed
ten thread pairs in the public [TaskbarLatency trace](COMMAND_REFERENCE.md#measure-hard-faults-during-scheduler-waits).
The [independent Windows TDH reader](../tools/etl-hard-fault-oracle.cpp)
and [overlap regression](../tools/test-scheduler-faults.py) checked all
17 hard faults. The ten selections contained 8,185 guarded scheduler
windows and 62 intersections with a fixed phase and fault set. The
native and SDK-assisted results agreed on the intersections. The SDK
matched all 17 selected rows. Reported times use a 10 MHz QPC.

| Left PID/TID | Right PID/TID | Selected faults | Intersections | Union in ticks |
| --- | --- | ---: | ---: | ---: |
| 8384/41796 | 10784/8828 | 1 | 3 | 37,557 |
| 88/8932 | 88/33228 | 5 | 8 | 3,256 |
| 4556/7988 | 10784/8828 | 1 | 6 | 28,063 |
| 14980/14984 | 5800/6656 | 2 | 6 | 38,750 |
| 10784/8828 | 39424/34248 | 0 | 0 | 0 |
| 4556/7992 | 10784/8828 | 1 | 6 | 40,571 |
| 8940/9056 | 10784/8828 | 1 | 3 | 37,253 |
| 880/17544 | 10784/8828 | 1 | 6 | 38,700 |
| 20068/39452 | 10784/8828 | 4 | 21 | 90,065 |
| 29208/32900 | 10784/8828 | 1 | 3 | 37,463 |

For PID 88, both threads had a recorded fault throughout the 3,256
ticks. Both were Waiting for 2,798 ticks. The left was Ready while
the right was Waiting for 131 ticks. Both were Ready for 322 ticks.
The remaining five ticks were near transitions. No memory observation
bracket fell entirely within a fault fragment. The first and eighth
selections had no memory samples in their shared phase windows and
returned partial reports with the fault results retained.

The regression enumerated 2,592 pairs of synthetic fault intervals
and rejected inconsistent lifetime, CPU, switch version, readiness
and dispatch evidence. The two largest selections required 24 and
29 native pages respectively on the left. These measurements are
scoped to the development reader and this trace. The timing alone
establishes neither a particular disk request nor the cause of delay.
It does not describe v0.0.36.

## System memory samples during scheduler waits

On 2026-12-13 KST the Windows x64 development reader replayed the
[four TaskbarLatency selections](#waiting-and-ready-in-a-recorded-trace).
The [memory example](COMMAND_REFERENCE.md#check-system-memory-during-scheduler-waits)
uses the first selection. The threshold of 23,996,000,000 available
bytes is a test input chosen to exercise both outcomes.

| Left PID/TID | Right PID/TID | Windows with samples / total | Observations | Below threshold |
| --- | --- | ---: | ---: | ---: |
| 10784/8828 | 39424/34248 | 5 / 48 | 16 | 8 |
| 5092/28072 | 20224/24960 | 0 / 86 | 0 | Unknown |
| 5800/6656 | 5772/3372 | 8 / 47 | 15 | 7 |
| 4412/44312 | 10784/25428 | 2 / 11 | 7 | 2 |

The [independent reader](../tools/etl-memory-oracle.cpp) visited
1,093,447 records, using Windows TDH to resolve the fields of 16
manifest records by name and reading 16 classic payloads directly.
All 26 page counts agreed in each pair. The [regression](../tools/test-scheduler-memory.py)
checked the resulting observations against the raw timestamps, source
logger and SDK rows. All eight replays, with and without the CPU adapter,
agreed on the memory results. In the first selection, observed available
memory ranged from 23,978,119,168 to 23,996,325,888 bytes. The second
selection returned partial coverage and no byte summary.

SimpleAllocator supplied an independent trace with no memory rows.
A prior pool adapter lacking the memory query returned an unknown
window count. The checks also covered 10,428 clock conversions, 576
single-field changes, 128 truncated inputs and 12 byte-identical v1
and v2 scheduler replays. These are system-wide samples on development
main. No live memory collection, sustained pressure, individual thread
memory usage, cause of delay or v0.0.36 support was established.

To repeat the regression, use an x64 Visual Studio developer PowerShell
at the repository root. Keep the paths from the memory example and set
`$allocator` to the original SimpleAllocator-dotnet6.etl. The
[trace inventory](../tools/test-etl-platform.py) gives the two sources
and their expected hashes. The test checks both hashes before replay.

```powershell
$testDir = [IO.Directory]::CreateDirectory((Join-Path ([IO.Path]::GetTempPath()) ([guid]::NewGuid().ToString('N')))).FullName
$oracle = Join-Path $testDir 'memory-oracle.exe'
$object = Join-Path $testDir 'memory-oracle.obj'
cl.exe /nologo /EHsc /std:c++17 /O2 /W4 /WX /DNOMINMAX /DUNICODE /D_UNICODE tools\etl-memory-oracle.cpp "/Fo$object" "/Fe$oracle"
if ($LASTEXITCODE -ne 0) { throw 'Memory oracle build failed' }
python -I -B tools/test-scheduler-memory.py --exe $reader --etl $trace --empty $allocator --oracle $oracle --memory $memoryAdapter --cpu $cpuAdapter
```

## Waiting and Ready in a recorded trace

On 2026-12-13 KST the development reader on Windows x64 replayed four
pairs from one public [TaskbarLatency recording](COMMAND_REFERENCE.md#separate-simultaneous-waiting-and-ready-phases).
The table gives raw QPC ticks at 10 MHz. Each state pair reads from
left to right. The last column gives the time in ticks within either
ready transition, counting each tick once.

| Left PID/TID | Right PID/TID | Windows | Waiting/Waiting | Waiting/Ready | Ready/Waiting | Ready/Ready | Uncertain |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 10784/8828 | 39424/34248 | 48 | 85,941,654 | 69 | 690 | 2,718 | 38 |
| 5092/28072 | 20224/24960 | 86 | 786,466 | 2,322 | 5,105 | 375 | 60 |
| 5800/6656 | 5772/3372 | 47 | 81,105,327 | 680 | 1,625 | 2,875 | 36 |
| 4412/44312 | 10784/25428 | 11 | 35,614,111 | 830 | 250 | 109 | 8 |

The [regression](../tools/test-scheduler-phases.py) reconstructed
90 episodes from Windows TDH, checking all 270 switch and ready event
coordinates and both lifetime boundaries. Microsoft TraceProcessor
matched 90 ready rows and 90 activity rows. Native and SDK-assisted
results agreed on all 192 windows. Across the four selections, 655
point lookups checked the edges of those windows. The first pair also
reproduced the same partition in four smaller SDK queries.

The test enumerated 7,056 small clock pairs. Reversing the selected
threads reversed the state labels. A short native page budget and a
foreign PID withheld the totals. Changing SDK flags, target identity or
dispatch coordinates excluded the affected episode. Replaying all four
pairs without the new options reproduced the prior v1 bytes.

These measurements cover only the qualified intervals in this file.
They establish neither complete thread histories nor the cause of a
wait. They apply to development main and do not describe v0.0.36.

## Caller and worker timer overlap on Windows

On 2026-12-13 KST the development reader replayed 32 private, in-process
Windows x64 ETLs across five paired studies. Both the scheduling and
timer observations were enabled. The [command example](COMMAND_REFERENCE.md#measure-caller-time-off-cpu-during-a-worker-timer)
uses the first study's settings. The table reports bounds on the median
candidate minus baseline change in **caller time off CPU while the
worker timer was pending inside the join**, in milliseconds.

| Timer settings in ms | Caller pause in ms | Pairs | Median change in ms | Direction by pair |
| --- | ---: | ---: | --- | --- |
| 2 to 220 | 35 | 4 | 91.95130 to 185.10395 | 4 longer |
| 220 to 2 | 35 | 4 | −188.62750 to −92.18350 | 4 shorter |
| 170 to 170 | 20 | 3 | −60.83310 to 61.95600 | 3 unresolved |
| 130 to 290 | 15 | 3 | 5.41510 to 221.07490 | 2 longer, 1 unresolved |
| 1 to 2 | 100 | 2 | 0 to 0 | 2 equal |

An independent Windows ETW reader checked all 1,396 marker headers
and the dispatch and WCT payloads. Microsoft TraceProcessor matched
all 1,396 headers, including a unique SDK row for each of the 329
records cited by the combined measurements. Native and SDK-assisted
replays produced the same paired bounds. The [independent checks](../tools/etl_handoff_residency_checks.py)
enumerated possible groups of observations and tested 3,584 small
caller and timer timelines. Changing the two observer identities to
one withheld the combined result.

Eight prior reports reproduced their exact digests with the new option
omitted. Replay rejected three plans missing one or both observation
modes. These are finite measurements of the owned handoff workload.
A complete context-switch timeline, the cause of descheduling and a
product-wide performance change remain unverified.

## Fixed worker queue waits on Windows

On 2026-12-13 KST the development tools ran the [five controls](COMMAND_REFERENCE.md#measure-worker-queue-waits)
on Windows x64 with Python 3.12.10. The second command compiles the
[.NET observer](../tools/io-wait-state-oracle.cs) with the x64 .NET
Framework compiler in a temporary directory.

```powershell
python -I -B tools/test-queue-waits.py
python -I -B tools/test-queue-waits.py --managed
```

| Control | Outcome | Potential cycles |
| --- | --- | ---: |
| One worker | The client timed out and then took the completion job. | 1 |
| Two waiting workers | Both calls timed out. The queued job ran once. | 1 |
| Spare worker | The second worker took the job before the wait. | 0 |
| Independent job | The second worker finished its job and took the request. | 0 |
| Cancellation | The controller removed the pending job and signalled the event. | 1 before removal |

All 11 recorder and replay tests passed. In six intervals between native
observations, the independent reader reported Waiting on all 30 checks
and matched both process and thread generations. The reader rejected
changes to initial FIFO order, controller identity and wait limits.
Keeping both individual wait intervals while removing their overlap
withheld the potential cycle. An unconfirmed worker exit also withheld
the edges.

These results cover a private application FIFO with up to two workers.
They cannot establish permanent deadlock, continuous scheduler state or
the behavior of another queue. No driver or release binary was changed.

## Shared readers and recursive mutexes on Windows

On 2026-12-13 KST the development recorder and graph reader ran on
Windows x64 with Python 3.12.10. The [five workloads](COMMAND_REFERENCE.md#measure-shared-and-recursive-lock-waits)
use only locks initialized inside the test process. The second command
builds the [independent reader](../tools/io-wait-state-oracle.cs) in a
temporary directory with the x64 .NET Framework compiler.

```powershell
python -I -B tools/test-lock-waits.py
python -I -B tools/test-lock-waits.py --managed
```

| Workload | Observed ownership and waits | Potential cycles |
| --- | --- | ---: |
| Shared | Two simultaneous readers, one remaining reader, then one exclusive owner with a waiting reader | 0 |
| Recursive | The other thread stayed in the same wait while the mutex depth went from two to one | 0 |
| Cycle | One reader waited on the writer's mutex and timed out | 1 |
| Serial | The reader timed out before the writer began waiting | 0 |
| Fan-in | Both readers waited on the writer's mutex during the same writer wait | 2 with a common interval |

All 12 CLI and recorder tests passed. A separate managed check took
five readings in each of 17 intervals bracketed by the native sampler.
All 85 readings matched both generations and reported Waiting. The
recorder's final probes acquired both locks without blocking. Three
additional runs per workload reproduced the counts. An independent
calculation checked 210 ticks around edge boundaries. Changing a native
state, owner or client ID field invalidated all 117 altered projections.

A review found that the last depth-one interval initially omitted the
second acquisition from its evidence. The reader now cites all four
transitions. A forced deadline stopped the child without publishing a
journal. A competing output file survived publication. These results
do not establish continuous blocking, permanent deadlock or behavior
in another process. No kernel trace or driver change was involved.

## Replaying directory waits and packet returns

On 2026-12-13 KST, development main was checked on Windows x64 using the
[same collector](#one-parent-signal-during-a-lab-wait) in private temporary
directories. The [graph reader](COMMAND_REFERENCE.md#replay-directory-wait-conditions-as-a-graph) ran offline on the original journals.

```powershell
python -I -B tools/test-io-wait-graph.py --exe $reader
```

| Workload | Observed result |
| --- | --- |
| Eight directories changed in a specified order | Windows selected 8, 1, 5, 3, 4, 7, 2, 6. The shrinking rosters yielded 36 wait edges and 36 request dependencies. |
| Wait-all on two directories with one change | The set timed out. One request completed and the other ended with error 995. |
| Two requests watching the same directory | Both returned signaled with distinct requests and events. |
| Three directories and one completion port | An independent change notification confirmed the two writes. Packets for requests 2 and 1 preceded a timeout. Request 3 returned an aborted packet in the drain phase. |
| Change while the issuer was writing its timeout record | The drain packet and final result both showed successful completion despite a cancellation attempt. |
| Event wait with a separate terminal packet observer | Both status blocks and packets agreed. Altering a packet context or a result word withheld the event links. |

All eleven graph tests passed. A conflicting directory and port handle
initially left unrelated queue edges visible. Repeating that case after
the fix yielded no queue edges. In a separate check, 723 consecutive
prefixes across 14 capture configurations retained their coverage limits.
The previous reader and this one emitted identical bytes in 42 comparisons
of existing commands. These runs did not measure kernel wake causes or
cross-provider IRP identity.

## Replaying overlapping and serial mutex calls

On 2026-12-13 KST, the development version on Windows x64 recorded six
workloads using two owned participants and the [same collector](#one-parent-signal-during-a-lab-wait).
The [reader](COMMAND_REFERENCE.md#replay-mutex-ownership-and-wait-cycles) ran offline after the participants exited.

```powershell
python -I -B tools/test-mutex-waits.py --exe $reader
```

| Workload | Potential cycles | Observed limit or control |
| --- | ---: | --- |
| One-way | 0 | The waiter acquired after release |
| Reciprocal | 1 | Both calls were outstanding together |
| Retry | 2 | Separate attempts on the same handle |
| Serial | 0 | The first timeout returned before the reverse wait began |
| Abandoned | 0 | The waiter acquired, with the last owner's identity unresolved at return |
| Interrupted | 0 | Partial report with a missing return |

All 14 tests passed. Checks included a serial run with launch metadata,
replay from separate originals, the start and end of a cycle, a changed
name on the mutex without a waiter and an incomplete retry. A separate
run compared 54 boundary ticks with direct interval membership. The five
pre-existing workloads produced byte-identical ordinary reports with
the previous reader and this one. The counts above describe these runs.
No scheduler trace or driver was used. These intervals cannot establish
continuous kernel blocking or rule out deadlock in unsampled time.
[Earlier participant observations](#cooperative-mutex-waits-on-windows)

## Replaying a recorded object wait graph

On 2026-12-13 KST, development main was exercised on Windows x64 with
the [same collector](#one-parent-signal-during-a-lab-wait). The graph
runs offline. These observations apply to the two [graph commands](COMMAND_REFERENCE.md#replay-a-saved-object-wait-graph)
and their retained evidence.

```powershell
python -I -B tools/test-wait-object-graph.py --exe $exe
```

Six graph tests passed. Actual event and semaphore probes confirmed the
selected effects for `any` and `all`. A timeout retained all operands
with unknown selections. The largest passive capture had 16 objects
and eight samples. Named and inherited aliases, conflicting comparisons,
a disputed maximum count, missing clocks, a sequence gap and seven torn
prefixes exercised the identity and timing rules.

The operation cases reopened both checkpoint versions. An interrupted
operation retained the child's returned wait when available and never
received a verified parent edge. Replacing the child journal, changing
the head or checking a graph from another run failed verification.
Separate checks resolved all cited source spans and JSON pointers and
compared 50 existing assessment, slot and investigation outputs with
`914f68c` byte for byte.

This evidence covers one collector generation at a time. Kernel wakeup
attribution, whole-system deadlock diagnosis and deployment on other
Windows builds remain outside the tested scope.

## One parent signal during a lab wait

On 2026-12-13 KST, the development [parent signal workflow](COMMAND_REFERENCE.md#signal-one-object-during-a-lab-wait)
used a Windows x64 host and the existing development collector from
`7693e07` with SHA-256
`6e386017a8215004f714f71ce34ef2fdcfbc52465a592075d8e76160756e0bf0`.
The collector and driver were unchanged. This test covers local disposable
objects and the associated Python readers.

```powershell
python -I -B tools/test-wait-lab-signals.py --exe $exe
python -I -B tools/test-wait-lab-operation.py --exe $exe
```

The six signal tests passed for both wait modes with auto-reset events,
manual-reset events and semaphores, including the last slot in a
16-object array. Each run compares the original native return, parent
call, remaining states and offline replay. Negative controls cover
concurrent admission, interrupted publication, an expired wait, a
different thread generation, failed object comparison, failed call,
cleanup error and rewritten checkpoints with recalculated hashes.

An initial loop of back-to-back queries missed the wait or straddled
entry in five of twelve trials. The revised sampler waits on the
retained thread between queries and requires two Waiting observations.
All twelve repeated trials qualified with the final sample fully inside
the native wait. This local result does not guarantee sampling coverage
under other loads. The command example ran through recovery in Windows
PowerShell and PowerShell 7.

The [owner reader](BENCHMARK_CORPUS.md#check-wait-answers-against-parent-probes)
can independently check a consumed permit or signal after the parent's
input. A manual-only success remains unknown to that reader. The lab
does not establish continuous waiting, the kernel actor that readied
the thread, scheduling latency or attribution for arbitrary handles.

## Repeated model comparisons

On 2026-12-13 KST, the development [two-order comparison](BENCHMARK_CORPUS.md#compare-two-models-in-both-orders)
ran on Windows 11 x64 build 28000.3501 with Python 3.12.10 and
`cryptography` 50.0.2. The broker, CPU worker, test probe and first
model used the [previously recorded hashes](#recorded-worker-decisions).
The second model was [SmolLM2-360M-Instruct-Q4_K_M.gguf](https://huggingface.co/bartowski/SmolLM2-360M-Instruct-GGUF/commit/ab928a97ee49f3a015f35194879f68211291d6ca),
270,590,880 bytes. Its SHA-256 matched the [published digest](https://huggingface.co/bartowski/SmolLM2-360M-Instruct-GGUF/blob/main/SmolLM2-360M-Instruct-Q4_K_M.gguf)
`2fa3f013dcdd7b99f9b237717fa0b12d75bbb89984cc1274be1471a465bac9c2`. Both models ran locally in the same worker build.

The first attempt failed at sealing. The report repeated the package
digest inside each round, so the live and sealed reports differed.
An empty registration reproduced the failure. After moving the digest
to the combined report, the empty registration sealed as incomplete
and the full comparison ran again. Only the sealed rerun supplies
the observations below.

`tools/test-claim-repeat.py` ran with `--exe`, `--probe`, `--worker`,
`--worker-sha256`, `--model`, `--second-model` and
`--second-model-sha256`. All seven tests passed. The [mixed roster](#mixed-reference-comparisons)
had six questions from three originals. Each question ran twice per
arm with identical prompt bytes and reversed order. All 24 dispatches
had distinct worker generations, replayed CPU choices and complete
job accounting. The independent labels in question order were
`AAABBB`. The submitted labels were all unknown.

| Local model | Round 1 | Round 2 | Verified in both rounds | All questions verified twice per original |
| --- | --- | --- | ---: | ---: |
| SmolLM2 135M | `BABACA` | `BABACA` | 1/6 | 0/3 |
| SmolLM2 360M | `ABBBBA` | `ABBBBA` | 3/6 | 1/3 |

Across the six questions, the median of the two-order differences
for 360M minus 135M was +1.8334536 s of broker elapsed time and
+178,716,672 bytes of peak job commit. The test recomputed all eleven
metrics from the signed observations. The job includes controller and
console work. Host load and caches were uncontrolled. Other validation
work overlapped part of the run. These observations cannot establish
a general accuracy or speed ranking.

The controls covered abstention, interruption, a skipped slot, a lost
response, stale approval, altered history, overlapping windows and a
missing peak measurement. An additional 64-question missing-input
fixture retained 256 slots with zero observed workers and undefined
known-label accuracy. The tests replayed after removal of the signing
key and trial store. This remains a local controller observation with
the [existing trust limits](ARCHITECTURE.md#within-question-model-comparisons).

## Signed dispatch costs

On 2026-12-13 KST, the development [accounting option](BENCHMARK_CORPUS.md#measure-dispatch-costs)
ran on Windows 11 x64 build 28000.3501 with Python 3.12.10,
`cryptography` 50.0.2 and the four [local artifact hashes](#recorded-worker-decisions).
The release baseline did not change.

`tools/test-claim-costs.py` used `--exe`, `--probe`, `--model`,
`--worker` and `--worker-sha256`. Its eight tests covered alternating
order, a stale approval, a lost reply, skipped slots, a changed boot,
a failed launch, an expired watchdog, missing counters and inconsistent
signed records. Two controlled probes supplied paired arithmetic
including an abstention. Replay after removal of the key and store
reproduced the sealed results.

The first live check saw five job members in total, with three still
active just after broker exit. Separate console creation controls
reproduced the extra members. The controller now checks the final
population before crediting a sample. In the first concurrent test
run the one-way wait fixture exceeded its 35-second acquisition limit
before dispatch. The full suite passed alone with the same limit.

In that isolated run all six [mixed questions](#mixed-reference-comparisons)
had a measured CPU dispatch and a measured probe dispatch. The CPU
choices were `BABACA`. No CPU versus probe difference was reported.

| CPU arm, six dispatches | Observation |
| --- | ---: |
| Sum of broker elapsed time | 5.6926688 s |
| Sum of enclosing windows | 5.7705695 s |
| Sum of job user time | 4.578125 s |
| Sum of job kernel time | 0.9375 s |
| Read, written and other job bytes | 1,992,735,795 / 15,362 / 200,070 |
| Largest job commit | 259,436,544 bytes |

These measurements include controller work and console hosts inside
the job. They do not establish physical disk traffic, resident memory,
game latency or system-wide overhead. This run used one real model.
See the [subsequent two-model run](#repeated-model-comparisons).
Repeated runs under controlled host load remain open.

## Recorded worker decisions

On 2026-12-13 KST, [worker recording](BENCHMARK_CORPUS.md#record-a-worker-decision)
was exercised on Windows 11 x64 build 28000.3501, using Python 3.12.10
with `cryptography` 50.0.2. The development x64 Release build used
the pinned llama.cpp revision `1579b02545274244eb159d204218d8dfab37baf0`.

| Local test artifact | SHA-256 |
| --- | --- |
| KnLiveDbg.exe | `6e386017a8215004f714f71ce34ef2fdcfbc52465a592075d8e76160756e0bf0` |
| KnOfflineModel.exe | `153fbe20ab00bd7bc1b19d0d7d0d2e1264f333ce762c855a0e8a3086acfdab9b` |
| KnOfflineModelProbe.exe | `d534a8b5bfe0ac4b2d00203802074ede1b67a9293082287a75d50e4fd1420ae2` |
| SmolLM2-135M-Instruct-Q4_K_M.gguf | `2e8040ceae7815abe0dcb3540b9995eaa1fa0d2ca9e797d0a635ae4433c68c2d` |

`tools/test-worker-receipts.py` passed eight tests with `--exe`, `--probe`,
`--model`, `--worker` and `--worker-sha256`. The [six mixed questions](#mixed-reference-comparisons)
ran on both the CPU worker and the controlled probe. The 12 trials
had 12 distinct worker generations. Six CPU decisions replayed from
the three token scores. The model chose `BABACA`, including one
abstention. One answer agreed with the independent reference and
passed native verification. The probe contributed no CPU decisions.

For nine additional wait questions the witnessed worker agreed on
every choice and prompt token count with the original choice command
and a separate worker using grammar filtering and greedy selection.
This control checks how the worker selects a token. It does not label
the underlying wait.

The checks decoded the binary frames at fixed offsets and compared
them with the approved model, prompt, admission, worker identity and
broker lifetime. A test controller signed inconsistent receipts with
altered scores, actor identities, clocks, digests and duplicate process
generations. Replay rejected the contradictory assessments. A missing
return left the slot occupied. An early report incorrectly included
the worker in the scope of a successful broker observation even
when the worker role was wrong. The corrected report retained broker
coverage and recorded zero confirmed workers for that case.

A v1 registration created by the parent implementation at `a0134fe`
gave the same partial status and four-trial sealed report under both
readers. Windows PowerShell and PowerShell 7 ran the [CPU registration
and replay examples](BENCHMARK_CORPUS.md#record-a-worker-decision).
The verifier reproduced each result with the signing key and trial
store removed. Python audit hooks observed no new process, connection
or file write during these replays.

These checks cover the local worker protocol and signed observations
on one host. The three returned scores allow replay of the selection
rule. Their origin still depends on the approved worker, broker,
controller and host. The small fixture does not establish general
model accuracy or hardware attestation.

## Mixed reference comparisons

On 2026-12-13 KST the [mixed comparison](BENCHMARK_CORPUS.md#freeze-references-for-a-mixed-cohort)
ran on Windows 11 x64 build 28000.3501 with Python 3.12.10 and
`cryptography` 50.0.2. These are development results. The broker,
workers and GGUF match the [signed execution tests](#signed-local-broker-executions).
`tools/test-claim-references.py` passed ten tests with `--exe`,
`--probe`, `--worker`, `--worker-sha256` and `--model`.

Six questions shared three originals. The wait selected an automatic
event and left the semaphore intact. The directory run recorded a
successful change and a cancelled request. The primary mutex waiter
had a direct path to its peer. All six submitted references were
unknown. The independent observations supported the first three
questions and refuted the last three.

| Configuration | Correct and verified answers | Originals with every answer verified |
| --- | --- | --- |
| Probe always answers A | 3/6 | 1/3 |
| Probe always answers B | 3/6 | 0/3 |
| Local model, choices `BABACA` | 1/6 | 0/3 |

The two probes ran as a registered pair. Only the A probe verified the
entire mutex recording. Neither probe verified every question on the
other two recordings. Each family reader reproduced its own decisions
and evidence identifiers. A separate single-arm model run abstained
once. These small controlled runs check scoring and replay. They do
not estimate performance on an independent population.

Removing one original before registration left one verified positive
out of two overall and one out of one observable. Adding a missing
original only at registration earned no independent credit. A
64-question plan with two arms retained all 128 missing trials. A
65th question was rejected. A separate arithmetic check covered 11,664
combinations of two questions, two arms, three reference states and
six answer or verification states per trial.

An initial replay could check the derived challenge without comparing
the verifier's own nonce. The revised replay rejected both omission
and substitution. Other controls covered a different valid archive
and challenge for the same decisions, changed receipts, missing
captures, conflict, deferral and interruption before publication.
Both Windows PowerShell and PowerShell 7 ran the documented commands.
They recovered the same partial result from just the two archives and
approved values after removal of the controller store and key. Python
audit hooks observed no launches, writes or connections during those
offline reader checks. These observations cover the local broker and
saved evidence on one host. Worker execution, host integrity and the
time of issuance remain outside the check.

## Participant references for wait paths

On 2026-12-13 KST, development checks ran on Windows 11 x64 build
28000.3501 with Python 3.12.10 and `cryptography` 50.0.2. The broker,
workers and GGUF match the [signed execution tests](#signed-local-broker-executions).
`tools/test-wct-claim-references.py` passed nine tests with `--exe`,
`--probe`, `--worker`, `--worker-sha256` and `--model`. Both Windows
PowerShell and PowerShell 7 ran the [three examples](BENCHMARK_CORPUS.md#check-wait-paths-against-participant-journals)
and reproduced the exact WCT bytes and signed control verdict.

One run of each controlled scenario produced the following references.
Which queries overlap depends on scheduling. The tests recompute overlap
and adjacency from the actual call records and reader clocks.

| Participant behavior | Direct primary path | Overlapping reciprocal paths | Consecutive rounds within one pair of attempts |
| --- | --- | --- | --- |
| Only the primary issued a wait | Supported | Refuted | Refuted |
| Both waited | Supported | Supported | Supported |
| Primary timed out and retried | Supported | Supported | Supported |
| Owner exited while holding the mutex | Supported | Unknown | Unknown |
| Participant interrupted | Unknown | Unknown | Unknown |

The Windows virtual environment initially returned a launcher PID that
differed from the mutex owner's PID. Launching the base interpreter
directly fixed capture and two independent controls. The process identity
checks stayed in place. Ten cooperative mutex tests and ten process wait
tests passed in that environment. The retry fixture recorded launch
digests without starting a scheduler trace.

An early check accepted negative references after a retained mutex name
changed. Changing either slot now withholds all three decisions. Other
controls covered unrelated objects, missing clock and boot data, gaps
between attempts, two versus three ticks of query overlap, substituted
sources and missing or altered signed records.

A local SmolLM2 run chose B on six questions from four captures.
The two answers that matched the participant evidence concerned a
one-way wait. The original WCT policy could not establish those negative
claims. None of the six answers earned verified credit. These questions
share observations and do not measure general model accuracy. The
reference depends on the trusted collector, controller and participating
programs on one host. It covers direct waits on the selected pair of
mutexes. It cannot establish the cause of a stall or confirm a deadlock.

## Directory completion references

On 2026-12-13 KST, the development [I/O reference reader](BENCHMARK_CORPUS.md#check-directory-completions)
ran on Windows 11 x64 build 28000.3501 with Python 3.12.10 and
`cryptography` 50.0.2. The broker, workers and GGUF match the
[signed execution tests](#signed-local-broker-executions).
`tools/test-io-claim-references.py` passed 11 tests with `--exe`,
`--probe`, `--worker`, `--worker-sha256` and `--model`.

In a separate check, each run used two fresh directories. After
observing the monitor record, the controller left both quiet, wrote
to just one, or wrote to both in either order. Each row includes
basic and extended notifications.

| Controlled action | Runs | Success | Abort | Unknown |
| --- | ---: | ---: | ---: | ---: |
| No changes, private port | 2 | 0 | 4 | 0 |
| Change one directory, private port | 4 | 4 | 4 | 0 |
| Change both, private port | 4 | 8 | 0 | 0 |
| Event only, quiet or one change | 4 | 0 | 0 | 8 |

Changing the normalized result or byte count left the corroborated
outcome intact and exposed a Win32 conflict. Changing one packet's
status or information removed that request's outcome. An early reader
accepted exchanged event inputs. It now checks the input and operation
event of each active generation. The same exchanges left zero qualified
results. Tests also exercised missing and duplicate receipts, a wrong
operation context, gaps, clock regression, incomplete or conflicting
signed trials, repeated provider runs and changed trust values.
The word-width controls used edited records. Native acquisition was x64.

A local SmolLM2 run answered A on all six questions about three requests.
Three answers matched both the reference and original verification.
All six submitted labels were unknown. The two opposite questions per
request share evidence. This small check exercises scoring and cannot
estimate model accuracy. A separate signed control snapshot produced the same
report with the previous reader. Both [PowerShell examples](BENCHMARK_CORPUS.md#check-directory-completions)
ran under Windows PowerShell and PowerShell 7.

The two channels share a local process and host. Evidence is conditional
on the collector sampling the status block. No independent host
attestation, general I/O error coverage or causal inference was tested.
This run used user-mode directory notifications only.

## Owner probes and model answers

On 2026-12-13 KST, the development [wait reference reader](BENCHMARK_CORPUS.md#check-wait-answers-against-parent-probes)
ran on Windows 11 x64 build 28000.3501 with Python 3.12.10 and
`cryptography` 50.0.2. The broker, workers and GGUF match the
[signed execution tests](#signed-local-broker-executions). Run
`tools/test-wait-claim-references.py` with `--exe` and `--probe` for
the controlled tests. This run also supplied `--worker`, `--worker-sha256`
and `--model` for local inference.

For a separate check of the probe rule, a Windows test performed
both `any` and `all` waits on all 343 triples of seven initial states.
Each object was a fresh manual or automatic event or a semaphore
with zero, one or two permits. The test kept the Windows return value
outside the reader. In 300 of the 686 calls, parent probes showed a
decrement. All 300 decisions matched the actual selection and the
expected consumption for that selection. The other 386 calls received
no independent verdict.

The end-to-end tests used the lab launcher's retained checkpoints.
One control changed the child's recorded selection while retaining
the offer and the parent's actual probes. The submitted labels agreed
with that altered journal. The owner check reported two disagreements
with each. The controlled model still matched one owner label, but
neither answer was both correct by that measure and verified by the
journal. The original signed evaluation kept its one verified match.

In a separate trial the real model answered six questions about two
waits. The submitted labels were all unknown. Parent probes established
all six references. Three answers matched and passed the evidence
check, two abstained and one failed verification. The six questions
share two observations. This run does not estimate general accuracy.

One trial used 16 semaphores with 16 permits each. Among 64 questions,
48 concerned detectable effects. All 128 slots for two configurations
remained unfilled, with zero correct answers and undefined accuracy
among answers. Other controls covered missing witnesses, manual-only
success, timeout, errors during probing or cleanup, an unavailable
original, an incomplete approval and a changed checkpoint.

After publication of an individual journal, a competing writer failed.
Stopping the first process at that point left no completion archive.
A fresh directory accepted the same pinned operation. Replay also
worked after removing both stores, the individual journals, the
plan and the signing key. Windows PowerShell and PowerShell 7 both
completed the documented workflow.

The signed execution regression initially failed during a slow
concurrent status read. Delaying that read by 6.5 seconds reproduced
a broker exit with code 2 and no prompt delivered. Its input window
is five seconds. The test now runs competing commands after admission
and before process creation. A second synchronization point checks
the actual PID, exclusive lease and file locks before prompt delivery.
The delayed control then passed with matching process times. Broker
and controller time limits are unchanged.

The owner evidence relies on a trusted parent and independently
retained hashes. It covers only the disposable objects in that
operation. It does not attest to the parent or model worker and
cannot prove a timeout from the absence of a decrement.

## Signed local broker executions

Testing of the development
[recording tool](BENCHMARK_CORPUS.md#record-signed-local-broker-executions)
began on 2026-12-12 KST on Windows 11 x64 build 28000.3501 with Python 3.12.10 and
`cryptography` 50.0.2. The broker, workers, GGUF and owned fixtures
match the [recorded-choice tests](#recorded-model-choice-evaluation).
Each test generated its own Ed25519 controller key. Run
`tools/test-claim-execution.py` with `--exe` and `--probe` for the
controlled paths. The measured run also supplied `--model`, `--worker`
and `--worker-sha256` for the real model.

The two controlled configurations produced ten distinct broker
generations across five questions after deletion of the input plan and
originals. Both configurations answered two of the four known labels
correctly. The owner observation had an unknown reference. The real
model answered six questions in separate broker processes. Its choices
were A, A, B, B, B, A. Five questions had known labels and three of
those matched and passed complete verification. The operator's reader
reopened the snapshot after removal of the local store and signing key.

One test paused after process creation and before prompt delivery. A
second process opened the broker by PID and read its creation, exit,
kernel and user times from that handle. All four values matched the
signed return. A concurrent dispatch and a concurrent snapshot read
were refused while the first call held the store. The test could not
open the broker, worker, GGUF, registration or admission for writing.

Another controller exited immediately after receiving a real controlled
reply. The reopened slot showed `unknown` and rejected a second call.
A broken output pipe after publication left a recoverable signed
answer. An invalid executable produced a signed launch failure with
zero confirmed brokers. An unavailable original, zero budget, failed
worker, partial journal and abstention stayed in the registered counts.

A controlled timeout fired before image verification while termination
was delayed. The initial controller still sent the question and read
344 bytes from the broker. It assigned no credit. After adding a
deadline check before the write, the same condition produced no prompt
delivery and zero output bytes even with a matching broker image.
When termination happened immediately, three reads of the process
times returned zero for the exit time. Waiting on the process handle
before reading the times resolved all three cases. A missing exit
time cannot confirm a broker or earn credit.
In a separate control the broker returned 344 bytes but the process
times were unavailable. The signed attempt retained the response and
earned no credit. An image mismatch prevented the prompt write.

Tests independently checked signatures and rejected altered scope,
wrong challenge, wrong signer, an original hard-linked to the signing
key, mismatched slots, missing records and altered responses. Even
after signing test edits again, changing the prompt, reversing the
process lifetime, reusing a generation or changing the assessment
digest failed verification. A new store with copied files could not
stand in for the registered directory.

An initial trial exposed a missing completion-port selector during
shared review construction. The fixed path passed both file modes.
The virtual environment's Windows redirector also had a different PID
from its child. The fixture now starts its actors with the base
interpreter and still checks their exact process identities.

The existing 11 lab-operation, 10 recorded-cohort, 28 proposal and
100 public-content checks passed. A comparison with `10a11d0` found
byte-identical previews, four controlled decisions, four stale-approval
refusals, unsigned packages and reports. Windows PowerShell and
PowerShell 7 both completed the documented signed workflow.

The signature authenticates the controller's account of the broker.
It does not independently attest to the worker process, the model's
internal computation, external labels or the integrity of the host.
These tests cover local user-mode calls and controlled interruptions.
They do not cover a malicious controller, power loss or deployment.

## Recorded model choice evaluation

On 2026-12-12 KST the development
[claim evaluator](BENCHMARK_CORPUS.md#evaluate-recorded-model-choices)
ran on Windows 11 x64 build 28000.3501 with Python 3.12.10 and the
[Release broker and worker used for waits](#local-model-proposals-for-waits).
The test copied the broker and worker into a private directory.
The controlled worker SHA-256 was
`29790dcb1e6ca58b0bbdc9761baca645191d46d5c707b636a7d787b55b7ee87a`.

`tools/test-claim-cohort.py` used a signaled event, a quiet directory,
a three-directory port monitor, a two-thread wait cycle and an owner
capture. Two questions shared the quiet journal. The reference for
whether an owner was sampled was unknown. Five other labels came from
the fixture conditions. The tests checked the event separately, watched
the changed directories and waited for the actors' returns.

| Recorded configuration | Known answers correct | Verified and correct | Known supported claims answered A |
| --- | --- | --- | --- |
| Always A | 3/5 | 3/5 | 3/3 |
| Always B | 2/5 | 2/5 | 0/3 |
| SmolLM2 135M Instruct Q4_K_M | 3/5 | 3/5 | 2/3 |

The real model chose A, A, B, B, B, A in registration order. It missed
the quiet request's unsuccessful outcome and the observed wait cycle.
Its B for owner sampling disagreed with the evidence but had no
external label. The controlled pair split the five known questions
three to two. Precision for the arm that never chose A was undefined.

A separate seven-question plan included a conflicting reference, a
partial journal, a zero view budget, a stale approval, missing results
and missing or changed originals. Four of six originals matched their
pins. Three questions had complete original replay. A matched one of
seven labels, on the partial journal, and scored zero of seven after
requiring complete verification. A verified proposal against a
deliberately conflicting reference received no credit. C earned no
credit and had no answer accuracy denominator.

The suite replayed the package in another process after removing the
input directory. It also read a separately constructed 64-question,
two-configuration package with one answer and 127 absent attempts.
It rejected changes to the selection, budget, policy, worker response,
citations and decisions. Editing the prompt and updating all dependent
hashes did not reproduce the original question. A duplicate plan key,
an unexpected filename, missing envelope entries, stale pins, oversized
output and a file still open for writing prevented admission.

The first writer denied the directory sharing needed by its own
rename. After the fix, a competing destination created immediately
before publication survived intact. Attempts to write or rename the
plan, original, review and assessment at that point failed. The handles
were released on both paths. A broken output pipe returned exit 3 and
the already published package remained readable. Both Windows
PowerShell and PowerShell 7 ran the documented example after switching
to a .NET digest in the registration step.

The three existing proposal suites ran 28 tests and the public-content
suite ran 100. These are bounded checks with owned fixtures and recorded
labels. They do not establish execution provenance, real-world model
accuracy, independent heldout performance or deployment readiness.

## Local model proposals for wait chains

On 2026-12-12 KST the development
[WCT proposal command](COMMAND_REFERENCE.md#review-a-local-model-proposal-for-a-wait-chain)
ran on Windows 11 x64 build 28000.3501 with Python 3.12.10, the
[Release application and local worker used in the wait tests](#local-model-proposals-for-waits)
and SmolLM2 135M Instruct Q4_K_M. All actors belonged to the tests.
The collector finished before the model received any question.

In this run, the checker verified 5 of the model's 18 choices. The
other 13 were refutations of observations that the original captures
supported. For example, the model denied an observed cycle yet supported
corroboration in consecutive rounds. The checker rejected the first answer
and verified the second. These results describe those particular prompts
and recordings. They give no estimate of accuracy on other workloads.

| Questions | Verified | Rejected |
| --- | ---: | ---: |
| Same-process traversals and series | 3 | 4 |
| Two-process paths | 1 | 2 |
| Mutex waits and owner samples | 1 | 7 |

On a second collection, a separately built worker constrained by a
three-letter grammar agreed with the production worker's choices and
input token counts on all 18 prompts. This checks choice extraction.
The standalone evidence reader supplies the verdicts.

`tools/test-wct-claim-proposals.py` exercised the following controls.

* The controlled worker selected both verdicts and abstained. The tests
  compared selected proposals with `replay-wait-chain.py --check-claims`,
  checked required witness kinds and recomputed the fact IDs. A later
  exit required a separate citation from the initial cycle.
* A window procedure and sender confirmed a synchronous message. Two
  processes waiting on each other's mutexes recovered after a timeout.
  The owner fixture observed acquisition, release, reacquisition and
  abandonment. Replay left continuous ownership and deadlock unproven.
* The reader distinguished owner creation times in a modified record
  with reused IDs. A missing first sample and a tied clock boundary
  each left the comparison unresolved despite later agreement. Reusing
  approval across aliases of one named mutex failed.
* Across 20 recordings in six formats, the first run exercised 366
  choices and deferred 151 questions without relevant observations.
  Controls included both same-process policy versions, a changed budget,
  invalid inputs, malformed worker replies, open writers and closed output.

The example and four alternative questions ran on Windows PowerShell
and PowerShell 7. A process audit observed no broker start in six
preview and rejection controls, then exactly one for an approved run.
While the reply was held, exclusive read/write opens of the four inputs
all failed with sharing violations. All four reopened after exit. One
check observed a further 235 ms delay for the broker image.

The standalone wait-chain regression initially lost its temporary
directory. In another run the fixture failed to observe a thread wait
within its deadline. All 21 cases passed twice in isolation with a
dedicated temporary directory and the original deadlines. The causes
of the two earlier failures were not isolated.

The existing event, semaphore and directory tools also ran against their
previous implementation on the same inputs. All 52 paired invocations
matched in output and exit status. These tests concern local historical
evidence. They do not authenticate the collector or establish production
deployment readiness.

## Local model proposals for directory requests

On 2026-12-12 KST, the development
[directory proposal tool](COMMAND_REFERENCE.md#review-a-local-model-proposal-for-a-directory-request)
ran on Windows 11 x64 build 28000.3501 with Python 3.12.10 and the
[same Release application and worker as the wait tests](#local-model-proposals-for-waits).
All directories belonged to the tests. The operator supplied local
files and their SHA-256 values. The tool read the notification journals
offline.

The test asked SmolLM2 135M Instruct Q4_K_M nine questions about the
first request in a quiet wait-all capture and one about the third
request in a completion-port capture. A separately built worker using
a three-letter grammar agreed on all choices and prompt token counts.
The original journal checker then evaluated each proposal.

| Claim | Model | Journal | Assessment |
| --- | --- | --- | --- |
| Admission | No | Yes | Rejected |
| Submission accepted | Yes | Yes | Verified |
| Pending at first probe | Yes | Yes | Verified |
| Cancellation accepted | No | Yes | Rejected |
| Final I/O succeeded | Yes | No | Rejected |
| Final I/O aborted | Yes | Yes | Verified |
| Both closes succeeded | No | Yes | Rejected |
| Selected on last wait | Yes | No | Rejected |
| Pending at post-wait probe | Yes | Yes | Verified |
| Packet dequeued during monitoring | No | No | Verified |

These ten observations describe one model on two recordings. For
example, it supported both successful and aborted completion on the
same request. Only the abort matched the original result.

`tools/test-io-claim-proposals.py` also used a controlled worker to
exercise support, refutation, abstention and eight malformed replies.
It compared each selected proposal with `replay-io-lifecycle.py --check-claims`, recomputed fact IDs and checked which observations
the proposal cited. Cases included two requests for one directory, a
completion during cancellation, a mismatched packet and a declined
directory. Removing a result left a claim open. A separate review of
the intact recording refuted that proposal and retained the original
check.

Across twelve journal formats and selected prefixes, the tests
exercised 1,938 choices. Another 33 questions lacked observations and
deferred. The tests checked stale approvals, changed file identity,
budget boundaries, output collisions and failed delivery. Both Windows
PowerShell and PowerShell 7 ran the example with ordinary and port
journals. For the existing wait tool, 24 paired invocations against
the previous implementation produced identical output and exit codes.

The results cover local user-mode evidence. They do not authenticate
a provider, establish a kernel IRP identity, prove cancellation caused
a result or assess production deployment.

## Local model proposals for waits

On 2026-12-12 KST, the development
[wait proposal tool](COMMAND_REFERENCE.md#review-a-local-model-proposal-for-a-wait)
ran on Windows 11 x64 build 28000.3501 with Python 3.12.10 and the
MSVC v143 Release x64 application. The application SHA-256 was
`ccbcf1120da940a4bc644ca30e6d9bd5662439db24f167b2bd72f81bdbfd4a4a`.
The worker and SmolLM2 135M Instruct Q4_K_M hashes match the
[image and IRP model test](#local-model-claim-checks) below.

One wait-any call selected a signaled auto-reset event in slot 0 ahead
of a semaphore in slot 1. The parent observed a clear event and both
permits remaining on the semaphore. For each of the eight questions
about slot 0 and the consumption question about slot 1, a separate
worker using llama.cpp grammar filtering and greedy selection agreed on
the letter and prompt token count.

| Model result | Independent replay of the same native observation |
| --- | --- |
| A for initial readiness, B for readiness in every sample | Both verified |
| B for a change, selection, the predicted transition and lab approval | All four refutations rejected |
| C for wait satisfaction and consumption on either slot | Three abstentions, no verified proposals |

These nine prompts describe one owned operation. The results do not
estimate model accuracy or establish the authenticity of other recordings.

* The [proposal suite](../tools/test-wait-claim-proposals.py) tested both
  verdicts on all eight hypotheses with a controlled worker. It checked
  the original bytes, independently recomputed evidence IDs and compared
  results with the standalone claim checker. Tests covered v1, v2 and v3
  journals, timeout, refusal, another slot, a changed name, stale pins,
  missing witnesses, shared writers and redirected output.
* The launcher paused before recording its child's completed wait.
  The worker answered about the four-line offer prefix. The launcher
  then published its return and effect checks. The proposal tool
  rejected the stale response. The final operation still verified.
* For four native journals the reader exercised 68 prefixes and gaps,
  including the full recordings. Across 1,088 hypotheses, 424 lacked
  relevant observations. For the rest, injecting each possible choice
  produced 38 verifications, 280 individual matches on partial journals,
  1,010 rejected proposals and 664 abstentions. All 5,312 malformed or
  mismatched response controls were rejected.
* The broker rejected a held-open input, disk streams, invalid UTF-8,
  an oversized prompt, wrong hashes and eight malformed worker replies.
  The console refused the pipe operation. The existing image and IRP
  regression made 163 calls, including 32 independent checks and ten
  console cases. Their test listener received zero provider requests.
  Both PowerShell hosts ran the documented preview and approval on
  a journal and a retained operation with a controlled worker.

The Release application passed all ten proposal tests, 362 restricted
launch checks and the inventory check for 80 contracts and 261 command
routes. A separate Clang AddressSanitizer build of the offline broker
passed the nine controlled tests. It omitted real inference. MSVC
reported the same warnings as the preceding build, including the
existing alignment diagnostic for `KmonHuntIndex::NextQueryEpoch`.
The sanitizer build reported missing-field initializer warnings in
`PendingIrpReader.h`. This change leaves those declarations untouched.

The tests used local files and disposable user-mode objects. They cover
one worker and one model on this host. Deployment, remote use and access
by other principals remain outside the tested scope.

## Local lab wait recovery

On 2026-12-12 KST, the development [operation launcher](COMMAND_REFERENCE.md#recover-a-local-lab-wait-operation)
ran on Windows 11 x64 build 28000.3501 with Python 3.12.10 and the
unchanged Release x64 user application from `b4014aa`. Its SHA-256 was
`63a90d8e5a9a1191282b90bd349f0b653633f2963852d5f7207a2f0a45d986b4`.
All 11 tests in `tools/test-wait-lab-operation.py` passed. The three
PowerShell examples ran under Windows PowerShell and PowerShell 7, with
a fresh shell for recovery. The adjacent wait-object, journal restoration
and public-content suites passed 31, 15 and 100 tests respectively.

* Two processes reached the same admission boundary before either
  could reserve it. Only one launched a child. The recorded parent PID
  matched the winner. A changed generation or initial state stopped dispatch.
  Wrong approval, another operation's digest and an identical executable
  copied to another file failed before admission.
* Stopping the launcher at each of the five boundaries after preparation
  preserved the last checkpoint. A parent terminated with a live worker
  left the observed child process handle signaled. Closing the result
  pipe lost delivery but preserved the verified result. Delaying the
  reply until worker exit preserved the native skip and the approval
  write error. Flush failures and a torn reservation prevented reuse.
* After removing the test executable copy, separate CLI reads tried all
  64 subsets of six files. Six contiguous histories gave the expected
  status. The other 58 were unavailable. The reader also rejected
  individual required-field omissions. Relinking the final probes to
  native prefixes of four through nine lines never established verification.
* Independent parent waits checked manual and auto-reset events,
  semaphore counts, selection order, wait-all timeout and a 16-slot
  wait. Replaying the original bytes produced the same slot assessment
  as the standalone reader. Changes to probes and close results prevented
  verification. A stale head, directory substitution, broader ACLs,
  hard links and extra data streams prevented pinned or private reads.

This checks one local account and newly created objects only. The tested
restarts were process restarts. Power loss, hostile storage rollback,
cross-account or remote authorization, kernel operations and deployment
readiness remain unverified. Keep an independent head digest. A user
able to remove the admission record and its successors can erase the
local evidence of a prior attempt.

## Confirmed lab waits

On 2026-12-12 KST, Windows 11 x64 build 28000.3501 ran the development
MSVC v143 Release x64 user application with SHA-256
`63a90d8e5a9a1191282b90bd349f0b653633f2963852d5f7207a2f0a45d986b4`.
The [documented parent](COMMAND_REFERENCE.md#approve-one-lab-wait)
created a private semaphore and approved one wait. Replay of its saved
journal showed the count going from one to zero. Omitting consent created no
journal. A second launch preserved the existing file.

The [application checks below](#restricted-event-and-semaphore-collection)
covered 362 restricted launch results, including 169 output checks.
The test listener accepted zero connections. The inventory covered 79
contracts and 261 command routes. All 31 wait-object tests, 15 journal
restoration tests and 100 public-content tests passed. The six lab
cases also passed under Clang AddressSanitizer in a separate test launcher.

* The parent independently checked auto-reset, manual-reset and semaphore
  states after wait-any, wait-all and timeout. Sixteen distinct handles
  selected together produced 32 observations. A named object, a type or
  access mismatch, missing consent or an insufficient limit prevented
  the call. Two aliases produced a recorded skip.
* Decline, stale approval, extra bytes, a closed reply pipe and a partial
  reply held through expiration left both objects ready. Disconnecting
  journal delivery before supplying a matching approval preserved the
  semaphore count. In a second run a C# observer checked process and thread
  creation times and observed the issuing thread waiting after intent.
  The parent disconnected the output and supplied two permits. One
  remained. Both children exited 3. The second journal ended at intent
  and the reader left the native outcome unknown.
* The reader and claim checker evaluated all 1,696 plan-retaining subsets
  of five journals covering any, all, timeout, decline and alias rejection.
  Charges, close results, authorization and return verdicts matched
  expectations for each prefix. Removing one required field at a time
  produced 430 refusals. Ninety-six comparisons of complete and partial
  v1 and v2 output against `e91680c` matched byte for byte.

These checks cover trusted local test parents and owned Windows objects.
The challenge confirms a specific offer within one invocation. It gives
no assurance about the identity of the operator or persistence of pipe
data. Kernel permissions, other hosts and deployment readiness remain
outside this validation.

## Restricted event and semaphore collection

On 2026-12-12 KST, Windows 11 x64 build 28000.3501 ran the development
Release x64 user application built with MSVC v143. The executable SHA-256
was `9d6bd570f350f9330ac5a9323301c52a3c2903de091d4970a4ba0453c85abd93`.
[The Windows Python example](COMMAND_REFERENCE.md#collect-approved-event-and-semaphore-samples)
produced two signaled samples and preserved the original file on a second run.

The restricted launch suite checked 282 results, including 133 checks
of diagnostics and output destinations. The local test listener accepted
zero connections. The inventory check covered 79 contracts and 261 command
routes. The wait-object suite passed 25 tests. Its six collection tests
also passed with the capture code under Clang AddressSanitizer in a
separate launcher.

* The parent checked the remaining auto-reset signal and semaphore permits
  after exit. It changed the semaphore only after receiving the first sample.
  Counter readings placed the change between the recorded intervals.
* Sixteen handles and eight snapshots charged 128 observations. A budget
  of 127 refused the same request. With 4,100 inherited test handles and
  one selector, the bounded walk produced a partial result, one charge,
  no qualified state and successful cleanup.
* An existing file, a second link, the input file, a read-only handle and
  a nonzero position failed output checks. After observing the additional
  handle held during sampling, the parent changed the empty destination.
  The child preserved those bytes and returned 3. A disconnected pipe also
  returned 3. The handle count returned to the parent baseline in both cases.

For a two-slot, eight-sample journal, all 2,048 subsets retaining the plan
reported the expected contiguous counts and close evidence. The reader
rejected 161 deletions of required fields or changes of schema. Eighty
comparisons against the reader at `9162b58` gave byte-identical results
on complete and partial v1 input. The restored-journal suite passed 14
tests, including approval and recovery of the recorded collection totals.
The public-content suite passed 100 tests.

To repeat the application checks, use Python 3.12 on Windows, the user
executable and the compiled `tools/io-wait-state-oracle.cs` helper.

```powershell
python -B tools/test-restricted-launch.py --exe $exe
python -B tools/test-source-capabilities.py --exe $exe
python -B tools/test-wait-objects.py --exe $exe --oracle $oracle
python -B tools/test-journal-followup.py --exe $exe
python -B tools/test-public-content.py
```

These tests used local objects owned by the fixtures. The checks cover
the child process and its selected journal rows. Unselected handles can
appear inside its Windows snapshot. The final file check cannot prevent
a concurrent change between that check and the write. Parent identity,
downstream handling of pipe data, kernel collection and other Windows
builds remain outside this validation.

## Restored journal claim checks

On 2026-12-12 KST, Windows 11 x64 build 28000.3501 ran Python 3.12.10
and the [development console](#restricted-launch-and-inference-output).
All 13 [journal follow-up tests](../tools/test-journal-followup.py)
passed. Windows PowerShell 5.1 and PowerShell 7 ran the
[review example](COMMAND_REFERENCE.md#check-a-restored-journal)
with separate processes for preview and approved execution. Both
reopened the saved receipt, reproduced it and verified a revised claim.

The test-owned Windows fixtures exercised semaphore and event waits,
a skipped wait, two requests sharing a directory, a late successful
completion after timeout, and packets drained after cancellation.
The shared wait-all case retained the first request's release but
omitted the second. Restoring the second request qualified the first
request's wait result and its post-wait probe. A separate wait-any
case changed which return was last. The receipt kept the earlier
decision alongside the result from the complete copy.

Independent controls used 58 selections on complete journals and
2,754 constructed partial histories, including every subset retaining
the plan on five short recordings. The planner covered all 12,928
claims that changed from inconclusive to decisive in these cases.
Projection rejected 7,405 altered retained lines and 1,274 altered
tails. Across 120 comparisons with `1787388`, legacy output and errors
were unchanged. Investigation and proposal reports added planning fields
and retained the prior verdicts, citations and exit codes.

Two simultaneous publishers contended for one fresh receipt path.
Only one succeeded. A simulated flush failure left no receipt or
temporary file. A broken output pipe after publication allowed
verification of the existing receipt. Changed approval inputs, altered
receipts, foreign citations and output aliases failed their checks.
The existing 19 wait-object, 10 I/O claim, 18 lifecycle, 9 completion-port
and 100 public-content tests passed.

These checks cover local user-mode fixtures. They do not establish
historical authenticity, recovery of an arbitrary damaged line,
durability across a power failure or kernel request identity.

```powershell
python -I -B tools/test-journal-followup.py --exe .\x64\Release\KnLiveDbg.exe
```

## Directory request claim checks

On 2026-12-12 KST, Windows 11 x64 build 28000.3501 ran Python 3.12.10
with the [development console](#restricted-launch-and-inference-output).
The [claim suite](../tools/test-io-lifecycle-claims.py) passed 10 tests.
The existing [lifecycle](../tools/test-io-lifecycle.py) and
[completion-port](../tools/test-io-completion-port.py) suites passed
18 and 9 tests respectively. Windows PowerShell 5.1 and PowerShell 7
ran the [capture and proposal examples](COMMAND_REFERENCE.md#check-claims-about-a-saved-directory-request)
in private temporary directories.

The fixtures captured 11 event-based journal formats and a completion-port
journal. One change completed two requests on the same directory. Another
change arrived after an observed timeout and the final query succeeded.
The checker rejected citations copied to the other generation. Replacing
a packet key, operation address, port or byte count in a test copy
withheld both completion verdicts. A replay with a missing sequence
retained an earlier verified probe and reported partial coverage.

The [event witness](../tools/test-io-event-witness.py),
[issuing thread](../tools/test-io-thread-waits.py) and
[port thread](../tools/test-io-port-thread-waits.py) checks passed.
The claim reader also checked 18 generations from the six event witness
runs. In the mixed wait-all run, the post-wait probes found one completed
request and one pending request after the same timeout.

Separate replay controls checked 766 generation selections on journal
prefixes and 690 after removing a record. They compared wait selection
against 64 cases of manual-reset signal states and returns, varied
cancellation, event and final results in 72 cases, and checked 128
combinations of matching and conflicting port observations. These
counts describe constructed cases. They do not measure field error
rates, establish cancellation causality or identify kernel requests.
No driver was loaded for these checks.

```powershell
python -I -B tools/test-io-lifecycle-claims.py --exe .\x64\Release\KnLiveDbg.exe
```

## Event and semaphore claim checks

On 2026-12-12 KST, Windows 11 x64 build 28000.3501 ran the
[wait object suite](../tools/test-wait-objects.py) with Python 3.12.10
and the [development console](#restricted-launch-and-inference-output).
All 19 tests passed. Windows PowerShell 5.1 and PowerShell 7 ran the
[capture, replay and proposal examples](COMMAND_REFERENCE.md#verify-event-and-semaphore-claims)
using that binary and private temporary files.

The owned fixtures distinguished a ready but unselected event from the
winner of a wait-any call. A successful wait-all consumed a semaphore
permit and an auto-reset signal. The manual-reset event stayed signaled.
A timeout left the selected slot unknown. In a separate run a
[second reader](../tools/io-wait-state-oracle.cs) observed the issuing
thread waiting before the test released three permits. The successful
call consumed one. The count went from zero to two, refuting the
prediction that the wait alone explained the change.

The tests covered 16 slots with eight snapshots, conflicting object
properties, a reused name, a missing return, a gap in sequence numbers,
and proposals at 32 KiB and one byte over. The checker rejected citations
for another slot, an earlier serialization or an incomplete set of
observations. A partial replay retained exit 1 even for a verified claim.
Output aliases left the original journal and proposal intact. A fresh
request succeeded after an output failure.

A separate calculation checked 5,544 verdicts in 792 synthetic histories
with varied signal states, counts, return codes and clock availability.
Across 61 legacy replay calls, output bytes, errors and exit codes matched
the reader at `9be0ddc`. The public-content checks identified reports and
proposals in four text encodings. This validation covers one Windows build
and test-owned objects. The recorded state cannot identify an external
actor or rule out changes between observations.

## Claims about one recorded mutex

On 2026-12-12 KST, Windows 11 x64 build 28000.3501 ran Python 3.12.10
with the [wait replayer](../tools/replay-wait-chain.py) and the
[development console](#restricted-launch-and-inference-output) as the
capture producer. The [owner tests](../tools/test-mutex-owner-history.py)
passed 13 cases, including five focused on claim verification. The
[command examples](COMMAND_REFERENCE.md#check-a-selected-mutex-in-a-saved-wait-capture)
reproduced verified proposals for a single view, paired views and a retained
name without owner snapshots in Windows PowerShell 5.1 and PowerShell 7.

Two owned processes supplied the original observations. Separate controls
covered an inherited mutex with the same owner as a named mutex, different
owners, abandonment, release and reacquisition between samples, and 16
selections over eight rounds. A claim about all 16 samples of slot 15
verified with all citations and failed when one was removed. A failed
selection had zero bound owners even when other selections had 12 bound
samples. Altered copies tested changed creation times, an incomplete first
comparison, equal clock readings and distinct name and owner indices.
The replayer left uninterrupted ownership and direct transfer unproven.

The WCT, two-process, retained-name and synchronous message suites passed
21, 10, 8 and 5 tests respectively. Across 32 legacy calls on four saved
inputs, the console output, errors and exit codes matched the replayer at
`02bbc59`. Redirecting either output stream to a hard link of the input
or proposal preserved the file. A read-only output returned 3, and the
next check reproduced the original bytes. The public-content checker
flagged actual reports and proposals in four text encodings. These
checks cover the recorded samples on one host. They cannot establish
the collector's identity or what happened between samples.

## Restricted launch and inference output

On 2026-12-12 KST, Windows 11 x64 build 28000.3501 ran the development
Release console with SHA-256
`4ef50e00fc67af2ec5b6875b937ae1d3f17bc88bcc62ffc68bf6884d425b12e7`.
The [preceding build](#follow-up-claim-resolution) appended 79 to 218 bytes
to a disposable input through a hard link in five rejected or malformed
launches. Replaying the same five cases preserved the exit codes and added
zero bytes. Three more checks rejected an alternate stream for a restricted
report and both a nonempty file and an alternate stream for inference.

The [restricted launch suite](../tools/test-restricted-launch.py) passed
205 CLI checks, including 97 output checks. Separate Windows console checks
confirmed visible help, a policy refusal and three usage errors. The 93
synthetic trace checks and V8 profile tests passed with the Release console
and an AddressSanitizer build of the trace reader. The instrumented offline
reader also passed synthetic output checks with a controlled worker.

The [local inference test](../tools/test-offline-inference.py) observed the
approved worker running before a second writer changed the output file.
The console preserved that writer's bytes and a retry with fresh output
succeeded. These checks cover the handles at admission and before writing.
They cannot undo truncation by a shell before launch, prevent a later write
or control forwarding by a pipe reader. The tests used local fixtures and
owned listeners. They did not exercise a remote share or establish host-wide
network isolation. See the [launch rules](COMMAND_REFERENCE.md#restricted-one-shot-launches).

## Follow-up claim resolution

On 2026-12-12 KST, Windows 11 x64 build 28000.3501 ran the development
Release console with SHA-256
`dcf307b59255c3c708d93f1e446e77421aa0edff62c2f689eb98f6eec1657e25`.
The [resolution test](../tools/test-followup-resolution.py) used nine
synthetic selections. It independently calculated the expected counts,
new evidence IDs, approval and receipt digests. All 390 calls passed with
each producer, the new console and the
[preceding console](#local-model-claim-checks). The new console reproduced
the preview, receipt and verification bytes. In each run the 24 direct
console cases also checked 72 denials from other
origins or during a remote session. The command history and AI transcript
remained unchanged. No requests reached the owned provider listener.

The test covered missing, stale, duplicate and foreign citations, altered
approvals, receipts and source files, a second proposal selecting only
one updated claim, and UTF-8 input at 8,192 and 8,193 bytes. Excluded and
unreadable image ranges left the match inconclusive. Previously settled
claims stayed outside the updates. Each original investigation reproduced
after the revision checks.

Separate tests redirected output to a read-only empty file for a decided
IRP case and two image cases, one still open. With and without a revision,
the command returned 3 and left the file empty. Normal output then
succeeded. Changing the receipt and updating the revision to cite its
new digest still failed the replay check without producing a report.

Release regressions passed 3,111 command checks, 581 console checks,
1,141 disclosure checks, 152 image follow-up calls, 251 IRP follow-up
calls and 150 controlled model proposal calls. Public content tests also
covered partial JSON records in UTF-8 and both UTF-16 byte orders.

A separate run used the [local model and worker](#local-model-claim-checks)
below. The model chose refutation on three incomplete packages. Each
original check remained `verdict_not_established`. After an explicit
review and replay, only the changed image agreed with that prediction.
Each new proposal with the correct verdict and new citations passed.

| Claim | Recovered evidence | Updated verdict |
|---|---|---|
| The original IRP report omitted claims | The retained report recorded omissions | Supported |
| The clean image matched over the recorded extent | All 8,192 bytes matched | Supported |
| The modified image matched over the recorded extent | One of 8,192 bytes differed | Refuted |

The [PowerShell example](COMMAND_REFERENCE.md#resolve-claims-after-a-follow-up)
displayed both IRP updates and their four distinct witnesses. These checks
used stored fixtures without starting a driver or collecting from a live
target. They establish neither collector identity nor model accuracy.

## Local model claim checks

On 2026-12-12 KST, Windows 11 x64 build 28000.3501 ran the development
Release console and CPU worker with SmolLM2 135M Instruct Q4_K_M. The
worker used the pinned llama.cpp checkout at `1579b02545274244eb159d204218d8dfab37baf0`.

| Input | SHA-256 |
|---|---|
| Console | `714241f5d3fb8c91130971fd59fa751a5f2e4b19221fa56b8c3ae8dae8fc1e6b` |
| Worker | `f3424ccc7880fc9d435444a3b7a6d5bd2fac1e69377dafbc077ae0c52f3797e4` |
| Model | `2e8040ceae7815abe0dcb3540b9995eaa1fa0d2ca9e797d0a635ae4433c68c2d` |

The model chose B (refute) for all three real inference calls below.
The checker accepted one choice and rejected the two incorrect answers.
These synthetic cases test how the console handles model errors. They
provide no estimate of accuracy on other inputs.

| Historical claim | Fixture evidence | Checker result |
|---|---|---|
| Any compared byte differed | Zero differences in 8,192 bytes | Verified refutation |
| Any compared byte differed | One difference in 8,192 bytes | Rejected refutation |
| At least one IRP was retained | One retained request | Rejected refutation |

An independent local control used the preceding worker source with
llama.cpp grammar filtering and greedy selection. For a separate
8,184-byte comparison with one difference and the one-request IRP case,
it matched both the choice and prompt token counts of the new worker.

The [proposal test](../tools/test-model-claims.py) also used a separate
test worker to force both answers for all eight hypotheses, abstention,
incomplete evidence and eight malformed or failed replies. It checked
each prompt against the expected fields and independently derived the
review and evidence hashes. The runner counted 162 calls, including 32
independent proposal checks and nine direct console tests. The console
denied all 27 attempts from other origins or with an active remote
session. No provider requests reached the owned listener. A Clang 23
AddressSanitizer build of the offline reader passed 139 calls using the
controlled worker, including 29 independent proposal checks. It omitted
interactive dispatch and real model inference.

The earlier text-only worker could not complete a claim request.
When a second writer changed the output after the worker started,
the console refused to publish and preserved the other writer's bytes.
Separate tests covered tied and nonfinite scores, vocabulary restrictions,
ordinary text inference and both existing 96-token evidence explanations.
The Release regressions passed 3,111 command checks, 581 console checks,
1,141 disclosure checks, 152 image and 251 IRP follow-up calls.
These checks did not start a driver, access a live target or dispatch a
suggested follow-up.
[Command and exit codes](COMMAND_REFERENCE.md#check-a-local-model-proposal)

## Restored image sweep entries

On 2026-12-12 KST, Windows 11 x64 build 28000.3501 ran the development
Release console with SHA-256
`93ca9d916b80f0249593daee045d14b36f2dc1198e559cdeace76003e8b5f73f`.
The [image follow-up test](../tools/test-image-followup.py) removed one
entry from each of six two-page fixture manifests. It preserved the
original terminal metadata and copied the native read sets, recipes and
reference. Two cases also carried claim reports constructed from the
native replay. The test removed the original input pathname after creating
the package and supplied the retained files explicitly.

| Recovered comparison | Verdict for a qualified match |
|---|---|
| 8,192 bytes compared, zero differences | Supported |
| 8,192 bytes compared, one changed byte | Refuted |
| 8,184 equal bytes and 8 excluded | Inconclusive |
| 4,096 equal bytes and 4,096 unreadable | Inconclusive |

The test compared both proof hashes with independent `replay-image`
invocations. It checked the counts against the fixture expectations and
computed the input, request, citation and receipt digests in Python.
Changing a UTF-8 BOM required new approval even when the replay proof
stayed the same. Different sweeps, changed prior rows, overlapping ranges,
missing or busy files, offline attributes, corrupted artifacts, changed
proposals and altered receipts produced no accepted result. Structural
preview tests covered 32 and 33 slices, the 2 MiB file limit and the
32 MiB combined limit. These budget controls used synthetic placeholders
that could not pass replay. A separate local directory test rejected a
junction to the correct read sets and accepted a physical copy.

The Release suite passed 152 calls with this producer and another
152 using packages and replay reports from `c6849e3`. A Clang 23
AddressSanitizer build of the offline reader passed 136 calls without
the console and help checks. The [disclosure validation script](../tools/validate-evidence-disclosure.ps1)
runs the image tests when supplied a console binary. The same Release
run passed 1,141 disclosure checks and 251 IRP follow-up calls. Separate
checks passed 3,111 command and 580 console assertions.

The interactive checks used the real dispatcher with a local test
listener, a policy status control and an open, unused input pipe. They
covered nine exact results, four rejected calls and 39 denied attempts
from remote or AI origins or with an active remote session. No follow-up
contacted the listener or changed command history or the AI transcript.

These tests used synthetic historical evidence, including one encrypted
package. They covered a missing manifest row with the underlying slice
still available. They did not recover lost bytes, authenticate a collector,
start a driver or observe a running target.
[Commands and limits](COMMAND_REFERENCE.md#check-restored-image-sweep-entries)

## Redirected AI status with localized paths

On 2026-12-12 KST, Windows 11 x64 build 28000.3501 ran the Release
console with SHA-256
`917393a949a85725a89fb51f23ed06fea1177bfbf1c1d958bb6955b6d9195abb`.
At `23fb5ed`, the [disclosure test](../tools/test-evidence-disclosure.py)
failed when the temporary settings directory contained Korean text and
a supplementary Unicode character. The status line ended inside the
path and ran into the next JSON document.

The updated dispatcher reported the same complete settings path in
`ai status`, `ai config status` and the save confirmation. Its captured
status and unredacted test transcript contained the original wide text.
Separate pipe and disk checks used both ASCII and localized directories.
The pipe carried two complete claim reports. The nonempty disk output
still rejected both private reports.

A separate build of the same output buffers checked a status block
larger than 64 KiB. The pipe and disk sink each produced 70,038 bytes of
UTF-8 with CRLF. The UTF-8 log preserved 70,034 bytes with LF and the
wide capture matched the input. With the pipe reader closed before the
write, the stream reported failure and the independent log retained the
status block. These checks address redirected status and save messages.
They do not test glyph rendering in a terminal.

## Interactive IRP follow-up checks

On 2026-12-12 KST, Windows 11 x64 build 28000.3501 ran the Release
console with SHA-256
`051995026c0ff9daae9efd8331afeec99c66bd1ec9b87a2bc52fc047849a948b`.
The [follow-up test](../tools/test-irp-followup.py) exercised the console
tokenizer and dispatcher with a local test provider configured and an
empty input pipe held open. It compared the complete JSON lines from
[preview, run and verify](COMMAND_REFERENCE.md#replay-a-missing-irp-report)
against offline output. The four cases covered an ACL package, an EFS
package with omissions, no captured reference and a one-claim proposal.

An approval for the full selection failed on a subset. A receipt from
a different selection failed verification. A missing approval, a device
path and unsolicited command fields in a proposal and receipt each
produced a diagnostic without a report. The 18 commands yielded 12
matching reports and six rejections. All 54 attempts from a remote origin,
an AI plan or an operator in a remote session were denied.

The test retained an ordinary `ai policy status` command in history and
in an unredacted transcript. Neither changed during the private checks.
The listener received only its control request. The isolated temporary
directory was empty after every invocation. A test process exit alone
does not verify a receipt. The Python test also checks the output and the
listener. This exercises the dispatcher without starting the driver or
testing terminal rendering.

The initial test used `ai status` as the control. Its redirected status
text ended partway through a Korean settings path, leaving the JSON on
the same line. The policy control avoids printing that path. A
[subsequent check](#redirected-ai-status-with-localized-paths) covers
the status output itself.

## Reviewed IRP report replay

On 2026-12-12 KST, Windows 11 x64 build 28000.3501 ran the development
Release console with SHA-256
`b422ee91b84bf13b18e3765ab6ea09042e06765458b4d9c92a03c3b4e6b77d28`.
The [disclosure harness](../tools/validate-evidence-disclosure.ps1) runs
the [IRP follow-up test](../tools/test-irp-followup.py) when given the
console, IRP fixtures and their native publisher alongside the image inputs.

The test used 21 native captures and a derived case with zero retained
reference bytes. It removed the working raw copies before review, checked
both replay hashes against native replay, and independently calculated
the receipt counts, verdicts, evidence IDs and pointers. A second process
verified each receipt. The Release run passed 233 calls. A reader built
with Clang 23 AddressSanitizer and `/OPT:REF /OPT:NOICF` passed 230 calls,
as did the Release reader with packages from the previous console at
`5241050`. Alternate readers skip three launch and help checks.

Cases included ACL and EFS packages, a single selected claim, changed
approval inputs, an unrelated capture, a modified report with a recalculated
publication digest, a changed raw replay hash and altered package counts.
Missing, substituted, busy and unexpected references failed. A valid
adjacent reference could not replace an explicit selection. Altered,
truncated and unrelated receipts failed. The configured local listener
received only the test's control request. The [PowerShell example](COMMAND_REFERENCE.md#replay-a-missing-irp-report)
reproduced the same receipt digest with a Korean path.

The product replay and publication suites passed 57 and 649 checks.
The disclosure suite passed 1,135 checks, the command suite 3,111 and
the console suite 579. Interactive coverage included completion, help,
malformed input and rejection of an AI-originated call. Successful
follow-up replays used the offline entry point. These tests cover local
historical consistency. They leave live behavior, collector identity,
publication time and journal membership unverified.

In the separate local model regression, the first image explanation
timed out. A full rerun with the same 60-second worker limit reproduced
both 96-token explanations. The cause of the initial timeout remains
unconfirmed. The IRP follow-up commands do not use this worker.

## Follow-up selection for package claims

On 2026-12-12 KST, Windows 11 x64 build 28000.3501 ran the Release
console with SHA-256
`11dbc564cc0a2b860e48bb58f422bd19253159b3299fba2b846ce72978d1e068`.
Across 42 private test packages, 130 responses matched the previous
`f37012b` console on every pre-existing report field and exit code. The
Clang 23 AddressSanitizer command path linked with `/OPT:REF /OPT:NOICF`
produced identical output to Release on all 130 cases.

The [native package test](../tools/test-disclosure-claims.py) ran once
with each producer. Each run exercised 13 packages, 49 verdicts and 26
invalid proposals. A missing IRP report produced one suggestion covering
both dependent claims. Checking only the inventory claim yielded no
suggestion, including when its proposed verdict was reversed. Reversing
the order of submitted claims preserved each recommendation.

Seven additional synthetic partitions on a test copy exercised mixed
coverage gaps, equal byte counts, a decisive difference and an unknown
change count. The [PowerShell example](COMMAND_REFERENCE.md#check-claims-against-private-package-counts)
selected unobserved coverage for a sweep that compared half the extent,
then verified a decisive assertion about the compared bytes alone.
The command and console suites passed 3,111 and 578 checks. The disclosure
suite passed 1,135 checks including both interactive report comparisons.
These checks cover selection from retained counts. They do not establish
whether a suggested observation exists or would resolve the claim.

## Private claim checks in the console

On 2026-12-12 KST, the Windows 11 x64 Release build on 28000.3501
used console SHA-256
`93aee66f1dff0ea05edc55d9a39c8c32036a1638aee539761fd009fe786d8f52`.
The [disclosure suite](../tools/test-evidence-disclosure.py) exercised the
interactive command dispatcher with an active loopback provider. It checked
an image claim and a deliberately reversed IRP claim. The reports matched
the offline command on both packages, including the hash of each 8,192-byte
proposal. The console input pipe stayed open and empty throughout the test.

The dispatcher retained an ordinary `ai status` command in history and an
unredacted transcript. Neither changed during the private checks. The tests
exercised missing and extra arguments, device input, a remote command,
an AI plan origin and a local command with the remote flag set. The two
successful handler runs each issued only the four expected requests from
the existing sharing and general question controls. A separate run rejected
a missing file, a file marked offline, 8,193 bytes, invalid UTF-8 and an
unknown proposal field. A valid file then verified successfully.

The disclosure suite passed 1,135 checks, with 19 requests to the owned
listener and no remaining child processes. The console and command suites
passed 578 and 3,111 checks respectively. The offline checker reproduced 49
verdicts on packages from `f4effd1`, and the local model workflow passed with
both evidence families. The handler tests ran without starting a driver.
They did not exercise an elevated interactive session, a live remote client
or a terminal recorder. [Console workflow](COMMAND_REFERENCE.md#review-a-package-in-the-local-console)

## Historical image and IRP claim checks

On 2026-12-12 KST, the Windows 11 x64 Release console on build 28000.3501
checked packages prepared by both the preceding `d524b84` console and the
new console. The new executable had SHA-256
`8ef6eafe6f38cd8a7ff7136cdf4456f562393e22ecb886d926b672eac8475344`.
Each run exercised eight image and five IRP packages, including an EFS
directory. All 49 verdicts per run agreed with the expected fixture outcomes.
Python recomputed the file hashes, resolved the field pointers and reproduced
each evidence ID. The checker ran without a model worker. The test listener
received only its final control request. [Native claim checks](../tools/test-disclosure-claims.py)

Two sweeps each compared 4,096 of 8,192 bytes. Zero differences left the
whole-extent match inconclusive. One difference refuted it. The IRP tests
covered a missing original report, a report with zero claims and a report
with 196 possible claims, 92 emitted and 104 omitted. The last report
contained 29 contradictions. Removing the test's IRP originals after
publication preserved each package's results.

The checker rejected 26 invalid proposals per run, including duplicate keys,
a command field after a valid claim and a proposal over the 8,192-byte limit.
It also refused offline files, hard-linked output, a nonempty file and a
destination inside the package. Separate checks
covered an opposite verdict, an incomplete citation, IDs from another
package, and a changed manifest with identical facts. The documented
PowerShell example verified the first decisive claim from a partial sweep.
The local model workflow returned the same package hashes and facts as the
checker. Submitting its full free-text explanation as a proposal failed.
[Proposal example](COMMAND_REFERENCE.md#check-claims-against-private-package-counts)

The Release console passed 3,111 command checks. The existing disclosure
harness passed 1,121 checks with the console, including 19 requests to the
owned loopback provider for its separate transport tests. The evidence
supports statements about these historical packages. Accuracy of arbitrary
model prose and the authenticity of the original collector remain unmeasured.
[Disclosure regression suite](../tools/validate-evidence-disclosure.ps1)

For a separate memory check, a Clang 23 AddressSanitizer build of the
offline command path matched all 130 Release responses across 42 packages.
With LLD's identical code folding enabled, the sanitizer flagged a two-byte
read at the start of a two-byte empty wide string. A standalone two-file
program using only the standard library reproduced the warning. Relinking
the same objects with `/OPT:REF /OPT:NOICF` cleared the warning in both
programs. The 130 comparisons used that setting and also passed on a
separate build with `/OPT:NOREF /OPT:NOICF`.

To repeat the native claim checks, use the fixture directories from
[`validate-image-slice.ps1`](../tools/validate-image-slice.ps1) and
[`validate-irp-binding.ps1`](../tools/validate-irp-binding.ps1) as
`$slices` and `$irps`. Set `$cli` to the console under test. Add
`--previous-cli` with the path to the prior console to check its packages.

```powershell
$publisher = Join-Path $irps 'irp-binding-selftest.exe'
python -I -B tools/test-disclosure-claims.py --exe $cli --slices $slices --irps $irps --irp-publisher $publisher --efs
```

## Local explanations of reviewed evidence

On 2026-12-07 KST, a non-elevated Windows 11 x64 console on build 28000.3501
used SmolLM2 135M Instruct Q4_K_M to explain two private packages. The Release
controller SHA-256 was `dd64ad4e0b26a0e31e2708ea82f42011e504fa06ed2a011cd835572472486ddd`
and the CPU worker SHA-256 was `17fe310a0c97f50b9e604bfa29f1c05b67951546a24801f05517d550a69ce101`.
One package came from a replayed image comparison with changed bytes. The
other came from a raw v2 IRP recording whose source copy was removed after the counts were
derived. For each package, the test independently computed the review SHA-256,
matched the prompt to the exact bytes in `facts.knshare`, and sent that prompt
directly to `ai infer`. The direct response and the reviewed response agreed
on text, token counts and stop reason. Both reached the 96-token limit. The
test verified the input and delivery of the response. The factual accuracy
of generated prose remains unmeasured. [Evidence review commands](AI_ASSISTED_WORKFLOWS.md#explain-a-reviewed-image-or-irp-package-locally)

A separately approved test worker hashed the bytes received on its input pipe.
The hash matched the displayed prompt for both families. The previous approval
failed after changing the package, manifest, model or worker. Preview rejected
an extra facts field even after its manifest digest had been updated. The test
covered ACL-only stores and an image package using the default EFS policy.
Windows reported encryption on the directory and each file. Files
marked offline and hard-linked output files were refused. The configured
loopback provider received zero inference requests and answered an independent
control request. Package contents were unchanged after successful inference.
[End-to-end test](../tools/test-offline-inference.py)

In a separate run, a second writer added text to the selected output file
after Windows reported the test broker's worker had started. An intermediate
build accepted that destination. The final build refused delivery and the
file retained exactly the second writer's text. Saving to a fresh empty file
succeeded. At the end of testing there were zero model workers and zero
outstanding profile receipts.

The Release console passed 3,111 command checks. The same disclosure code
passed 1,006 existing checks. The private-store
harness passed 787 checks each in Release and with Clang 23.1.7 AddressSanitizer,
including EFS and four interruption checkpoints. The 100 public-content tests
cover renamed, nested and truncated review records, including UTF-16 output.
To repeat the end-to-end test, add `--image <native-slice.knslice>` and
`--irp <native-capture.knirp>` to the model test command below. Include
`--efs` on an EFS-capable test volume.
[Private-store harness](../tools/validate-evidence-privacy.ps1) · [Disclosure harness](../tools/validate-evidence-disclosure.ps1)

## Isolated local model inference

On 2026-12-07 KST, a non-elevated Windows 11 x64 console on build 28000.3501
ran `--offline ai infer` with the SmolLM2 135M Instruct Q4_K_M GGUF. The
Release controller SHA-256 was `eac9b78d7e30fa84687f31d009ecb0b6055b3074eb6044d2f7fa9c12c32c21d4`.
The CPU worker built with MSVC 14.44.35207 and llama.cpp revision
`1579b02545274244eb159d204218d8dfab37baf0` had SHA-256
`17fe310a0c97f50b9e604bfa29f1c05b67951546a24801f05517d550a69ce101`.
Its direct import table listed KERNEL32, USER32 and ADVAPI32. The model
was 105,454,432 bytes. [Model and build instructions](AI_ASSISTED_WORKFLOWS.md#run-a-local-model)

The model answered two independently supplied capital-city questions. It
produced Paris in seven tokens and Tokyo in eight, both after 24 input tokens
including the chat template. The Paris response also matched with a console
line and with a redirected input file. The configured loopback provider received
zero requests. File substitutions, a conflicting writer, a directory junction,
malformed input and excess input tokens all failed. A redirected hard-link
alias retained its original bytes on rejection, including with a misplaced
`--mode`. [End-to-end test](../tools/test-offline-inference.py)

A separately approved test worker received the complete 8,192-byte prompt on
stdin. It checked that the marker was absent from its command line, the provider
key was absent from its environment and an adjacent test DLL was absent from
its code directory. The broker escaped terminal and bidirectional controls,
recognized both stop reasons and suppressed output on eight malformed or failed
replies. The shared worker's 65 Release checks passed, including child-process
and memory limits, IPv4/IPv6 TCP and UDP delivery controls, timeout, cancellation
and parent exit. The application left no running test worker or outstanding
profile receipt. This run covered operator text and one model. Investigation
accuracy, retained evidence inputs and host-wide data retention remain unmeasured.
[Worker controls](../tools/validate-parser-worker.ps1)

The same Windows 11 machine passed all 65 worker checks with Clang 23.1.7
AddressSanitizer and its matching runtime using default interception. The
installed MSVC 14.44 AddressSanitizer runtime stopped during interceptor
initialization, before the test program entered `main`. The Release console
also passed 3,111 command checks. [LLVM 23.1.7](https://github.com/llvm/llvm-project/releases/tag/llvmorg-23.1.7)

On GitHub-hosted Windows Server 2025 build 26100, the shared worker exited with
`0xc0000142` during startup. Four fresh runners compared the preceding `ff3e023`
with this change in Release and AddressSanitizer builds. All four recorded the
same startup status, 33 passed checks and 23 failed checks. Local inference on
that Server configuration remains unverified. [Hosted comparison](https://github.com/kernullist/kn-live-dbg/actions/runs/47823449104)

To repeat the model and protocol checks with the setup above, run these commands
from the repository root with the paths and approved worker digest for your build.

```powershell
cmake --build .build/offline-model --target KnOfflineModelProbe
python -I -B tools/test-offline-inference.py --exe x64/Release/KnLiveDbg.exe --worker .build/offline-model/KnOfflineModel.exe --worker-sha256 $workerSha256 --model $modelPath --probe .build/offline-model/KnOfflineModelProbe.exe
```

## Paired Microsoft Defender custom scans

On 2026-12-07 KST, Microsoft Defender Antivirus on Windows 11 build
28000.3501 completed 12 custom scans in six counterbalanced pairs. Each
folder contained identical copies of 48 ZIP archives with 96 ordinary CSV
documents apiece. The platform was 4.18.26100.4, engine 1.1.26100.4 and
security intelligence 1.463.642.0 in all 12 arms. Replay verified the
archive inputs and the start and finish records for every scan in its
own EVTX. The six-pair study predates the recorded folder exclusion
field. A later check of a retained folder returned access denied under
the account that collected these scans.

The provider's 12 scan intervals totaled 179.1203596 seconds. During
the six observed scans, KnLiveDbg completed 30 image-path checks of the
matching `MpCmdRun.exe` generations and recorded zero linked investigations
over 5.3958339 verified client process-seconds. Each reader interval fell
inside its corresponding Defender scan. Three pairs ran the baseline
first and three ran the observed arm first.

| Observed minus baseline | Median of six pairs | Smallest to largest |
| --- | ---: | ---: |
| Defender scan elapsed time | +3.1581 s | −6.2316 to +5.3403 s |
| Client process lifetime | +2.9749 s | −6.1700 to +5.3943 s |
| Engine user CPU in the sampled interval | +406.25 ms | −1,640.625 to +2,375 ms |
| Engine kernel CPU in the sampled interval | +148.4375 ms | −453.125 to +703.125 ms |
| Engine working-set change | +727,040 B | −36,007,936 to +16,293,888 B |

The raw engine I/O counters increased by 25,682,101 bytes read and
11,682 bytes written in every arm. The paired differences for both
metrics were zero. Windows denied a query-only process handle to
`MsMpEng.exe` on this host. Windows performance counters supplied the
engine measurements, which can include other activity in the same
service. Scan elapsed time varied in both directions. These samples
cover one custom-scan workload and the image-path rules. Full driver
hunts, other security products, real-time protection workloads and
per-file scan coverage require separate evidence.
[Acquisition, comparison rules and replay](BENCHMARK_CORPUS.md#measure-image-path-hunt-cost-during-a-defender-custom-scan)

Windows' event decoder independently read all 12 retained EVTX files and
reproduced the scan durations and all six paired differences. In a separate
run with eight seconds between reader rounds, both scans finished. The
reader recorded one live round before its client exited. Replay retained
that publication, counted zero matched pairs and left the investigation
rate empty. A 50 ms measurement deadline also retained two completed
scans with zero matched pairs.

The interruption test held live handles to the scanner and reader before
terminating their supervisor. Both handles signaled exit. The same
Defender service process reported cancellation (event 1002) for that
scan ID. The interrupted collection left its plan and no final study.
Offline controls excluded a changed engine start time even with the
same PID. When the start counter was missing, the comparison retained
the scan duration and left the engine costs empty.

The documented PowerShell 5.1 example installed its dependencies in a
fresh environment and completed four scans in two matched pairs. The
six image-path rounds covered 0.3173512 client process-seconds with
zero linked investigations. A PowerShell 7 run returned an incomplete
comparison despite four provider completions. A fresh run matched both
pairs and verified six rounds over 0.4360308 client process-seconds
with zero linked investigations.

On Windows 11, the v2 test used six archives and 576 loose CSV files
in each folder. Four scans yielded two matched pairs. An independent
write-open of a loose CSV failed while the scanner and reader were live.
Replay rejected a changed CSV and an output stream redirected into the
retained input.

The initial Windows Server 2025 run rebuilt `81a6847` and passed the
existing hunt, CLR and game suites. Defender reported four completed
scans on the runner, but no image-path reader completed during those
scans. A separate runner check confirmed a scan exclusion on the native
temporary fixture. Capture now records the exclusion status of its
generated folder. [Initial verification](https://github.com/kernullist/kn-live-dbg/actions/runs/47737294786)
and [owned-folder check](https://github.com/kernullist/kn-live-dbg/actions/runs/47739079547).

The first run of `f47f665` independently confirmed exclusions for four
completed scans. On a new covered volume, another four scans lasted
6.83 to 10.32 seconds. Both readers published output, and one reported
an incomplete observation. The two-pair check failed. A separate
Windows 11 sample with 16 archives matched two of four registered
pairs. In the other two, the scanner exited during the reader's three
rounds. The retained reports identified one and two live rounds.
[Covered-volume verification, first attempt](https://github.com/kernullist/kn-live-dbg/actions/runs/47741229210/attempts/1)

An independent repeat of that commit verified all four exclusions on
the runner's temporary folders. Its covered volume completed two of two
pairs with 48 archives and 4,608 loose CSV files per arm. Six rounds
covered 0.3109191 client process-seconds with zero investigations. The
interrupted scanner produced event 1002. [Second attempt](https://github.com/kernullist/kn-live-dbg/actions/runs/47741229210/attempts/2)

Two further Windows Server schedules matched two of three pairs and
three of three pairs with the original event trigger. In the incomplete
arm, the provider start reached the controller about 1.11 s into a
5.51 s scan. The scanner had already exited by the time the native
reader checked its handle. [Native enrollment timings](https://github.com/kernullist/kn-live-dbg/actions/runs/47742871862)

In three Windows 11 timing checks, read progress from the bound service
appeared 0.073 to 0.373 s after launch. The provider start became visible
1.088 to 1.404 s after launch. A v3 run with 576 loose documents per
folder started both readers on confirmed read progress. Two of two pairs
qualified, all six rounds fell within the source scans and no
investigations were recorded over 0.3197871 client process-seconds.
Another four-pair v3 study used 16 archives per arm and matched two
pairs. One excluded observer lost its client before the third round.
The other observed three live rounds, but its controller interval
extended 69 ms past the provider finish. Replay preserved both reports.

The first Windows Server run of `371b09e` completed four covered scans
with 64 archives and 6,144 loose CSV files per arm. Both observers
started on service read progress. The first launch was requested 56 ms
into a 14.97 s scan. Its native reader found the client had exited and
recorded zero live rounds. The other reader completed all three rounds
inside its scan. One of two pairs qualified.
[Covered-volume run with read-progress admission](https://github.com/kernullist/kn-live-dbg/actions/runs/47744212970/attempts/1)

A second run of the same commit confirmed four excluded scans with zero
matched pairs. All four scans on the covered volume completed and both
pairs qualified. Both observers started on service reads and completed
six rounds in total over 0.3115274 client process-seconds, with zero
investigations. The median scan-duration difference was +82.002 ms.
The service reported event 1002 for the separate interrupted scan.
[Covered-volume repeat](https://github.com/kernullist/kn-live-dbg/actions/runs/47744212970/attempts/2)

## Paired Freedoom timedemo cost

On 2026-12-04 KST, Windows 11 build 28000.3501 completed eight registered
pairs of the Freedoom Phase 2 MAP10 timedemo. Crispy Doom 7.2.0 completed
all 16 launches with 5,444 game ticks each, 87,104 in total. Four pairs ran
the baseline first and four ran the observed game first. Their launch-to-exit
QPC intervals totaled 75.1024097 seconds.

The x64 Release image-path reader sampled each observed game six times with
a registered 150 ms pause. The original reports and publication receipts
covered all 48 rounds, 6.6923015 verified process-seconds and zero linked
investigations. Every reader finished after the game renderer expanded its
wall-segment array and before the game reported its timedemo result.

| Game metric, observed minus baseline | Median of eight pairs | Smallest to largest |
| --- | ---: | ---: |
| Engine elapsed ticks (35 Hz) | +1 | −2 to +46 |
| Launch-to-exit elapsed time | +37.99 ms | −77.62 to +1,298.11 ms |
| User CPU time | −23.4375 ms | −234.375 to +187.5 ms |
| Kernel CPU time | −7.8125 ms | −31.25 to +78.125 ms |
| Peak working set | +73,728 B | −2,125,824 to +274,432 B |
| Process I/O bytes read | 0 B | −15,816 to 0 B |
| Process I/O bytes written | −1 B | −4 to +1 B |

For the eight reader processes, the median launch-to-exit time was
885.55 ms, including the five pauses. Median user CPU was 15.625 ms,
kernel CPU 7.8125 ms and peak working set 14,422,016 B. These measurements
cover one headless, software-rendered demo and one image-path rule set.
Interactive frame pacing, long sessions, host-wide cost and driver-backed
hunts remain open. [Acquisition and replay](BENCHMARK_CORPUS.md#measure-image-path-hunt-cost-during-a-freedoom-timedemo)

A second schedule placed 15 seconds between two scans. Both games completed,
but the observed game exited before the second scan. Replay retained the
published hunt and its one live round. It returned zero matched pairs and
an unavailable investigation rate. A 50 ms deadline also retained both
registered launches with zero completed games. The cleanup test stopped
the supervisor while the game and reader were live and verified that both
process handles signaled exit.

In a separate matched pair, an independent process opened its own handles
to the running game and reader and kept them through exit. It queried the
two PIDs, creation and exit times, user and kernel CPU, all six I/O
counters and peak working sets. Both PIDs and all 22 measurements matched
the stored terminal records.

Windows Server 2025 build 26100 rebuilt commit `8267a11` and completed
both registered pairs with three scans per observed game and a 50 ms
pause. All four games completed. Six live scans covered 0.2040076
process-seconds with zero linked investigations. The median engine elapsed
difference was +0.5 ticks. The same job passed the late-reader, deadline,
retained-input and supervisor-exit controls, along with the five existing
hunt and CLR suites. [Hosted verification run](https://github.com/kernullist/kn-live-dbg/actions/runs/47295154064)

## Frame submissions during paced Freedoom playback

On 2026-12-07 KST, a Windows Server 2025 runner replayed the same Freedoom
Phase 2 MAP10 demo at normal speed with the SDL dummy and Direct3D 11
renderers. Both game processes exited normally after about 157 seconds.
The controller witnessed the renderer's wall-segment diagnostic and a
further ten seconds of live gameplay in each process. The DXGI and D3D9
providers recorded zero presentation starts for the dummy game, leaving
its submission interval unavailable. [Paced playback and raw event comparison](https://github.com/kernullist/kn-live-dbg/actions/runs/47749240201) · [Collection and comparison code used for this run](https://github.com/kernullist/kn-live-dbg/blob/7dbf681acbdea0d1413e8ea6bac35c85a3a4b138/tools/probe-game-frame-source.py)

PresentMon 2.6.1 reported 5,482 submissions from the Direct3D 11 game.
All 5,482 matched a captured DXGI start by process ID, swap chain and
raw performance counter. The Windows reader found 5,484 starts in total.
In the ten-second window, 350 submissions on one swap chain formed 349
complete intervals. Their median was 28.6561 ms and their 95th
percentile was 30.0627 ms. The capture measured application submissions.
Display timing and the effect of enabling a hunt require separate
measurements. An earlier 35-second run produced 1,219 submissions and
ended before the gameplay diagnostic appeared. It supplied no
intervals for that window. [Short playback control](https://github.com/kernullist/kn-live-dbg/actions/runs/47748660804)

Six published Intel traces provided an independent reference. The v2
decoder reproduced all 1,448 reference rows. Of 1,486 v1 rows, 1,391
identified DXGI or D3D9. Each matched an original start and its measured
time inside the API agreed with the Windows start/stop pair within
0.000001 ms. The other 95 rows identified their runtime as `Other`.
[Intel's pinned ETLs and reference CSVs](https://github.com/GameTechDev/PresentMon/tree/95d0312ab564d89f4b98278a3501ba347259f6cb/Tests/Gold)

A separate Windows 11 headless playback exited normally after 162.023 s.
After the game reported rendering, the native reader completed three
image-path checks over 2.0355865 client process-seconds and linked zero
investigations. The attempt to start a file-backed ETW session returned
Windows error 5 before provider registration. Frame timings for this
observed game remain unavailable.

## Paired image-path hunts during paced Freedoom

On 2026-12-07 KST, Windows Server 2025 played four complete MAP10 demos.
SDL reported `direct3d11` in all four game logs. The renderer diagnostic
appeared 100.43–100.60 s after launch. Each subsequent 15-second window
contained 525 verified submissions on one swap chain and 524 consecutive
intervals. Across all four windows the Windows reader and PresentMon
matched 2,100 submissions, with zero unmatched starts or inconsistent
intervals. The image-path reader completed six rounds across its two
games, recorded 4.0035354 process-seconds and linked zero investigations.
[Counterbalanced Windows Server run](https://github.com/kernullist/kn-live-dbg/actions/runs/47754700193)

| Pair and playback order | Baseline median / p95 (ms) | Hunt median / p95 (ms) | Hunt minus baseline median / p95 (ms) |
| --- | ---: | ---: | ---: |
| 1, hunt then baseline | 28.65480 / 30.1300 | 28.68925 / 30.4213 | +0.03445 / +0.2913 |
| 2, baseline then hunt | 28.63620 / 30.1346 | 28.68870 / 30.0013 | +0.05250 / −0.1333 |

The median paired difference was +0.043475 ms for the submission median
and +0.0790 ms for its p95. Neither pair yielded a display-sync delay.
The display pass reported no display time for any of the 2,100
submissions, so replay returned exit 1 with both submission comparisons
available. These two pairs cover one paced demo and one virtual runner.

The same job retained both game launches at a 75 ms deadline. In a
separate software-rendered pair, the three-round reader finished after
the registered 250 ms window and the comparison remained unavailable.
Terminating the collector while the game and reader were live ended both
actors and the worker stopped its ETW session. Terminating the worker as
well left an orphan that the recovery command closed. A second recovery
confirmed absence. An earlier implementation had mistaken a retained
handle to an exited collector for a live process.
[Earlier recovery failure](https://github.com/kernullist/kn-live-dbg/actions/runs/47753448195) · [Final recovery and failure controls](https://github.com/kernullist/kn-live-dbg/actions/runs/47754700193)

On 2026-12-07 KST the x64 native reader processed six original Intel
graphics traces. Among 1,486 v1 reference rows, it verified 1,387
successful graphics calls and left 99 unmatched. Within the 1,387
verified calls, the published display delay landed on 1,233 original
VSync events, 17 HSync events and 38 flip events. The reference marked
99 of the verified calls dropped. The 1,250 sync events supplied the
display-delay distribution. Controlled changes to the clock, markers,
frame duration, adjacent submission, endpoint multiplicity and window
boundary withdrew the affected samples.
[Pinned traces and reference CSVs](https://github.com/GameTechDev/PresentMon/tree/95d0312ab564d89f4b98278a3501ba347259f6cb/Tests/Gold)

The two production PresentMon passes also ran offline on these originals.
For one reference process in case 2 they matched 54 VSyncs, two flips
and one dropped frame. For a process in case 3 they matched one VSync
and 17 HSyncs. These checks exercise display timing on traces with a
recorded sync endpoint.
[Reproduce the decoder checks](BENCHMARK_CORPUS.md#compare-paced-freedoom-frames-with-and-without-an-image-path-hunt)

A Windows 11 account without graphics-session access received Win32
error 5 on all four registered arms before any game launched. Replay
retained both pairs, with zero measured pairs and null timing deltas.

## Image-path hunts across successive Freedoom maps

On 2026-12-07 KST, each Windows Server 2025 study ran four Direct3D 11
games through MAP03 → MAP10 → MAP22 → MAP23 → MAP03. The first and last
entries were about 479 seconds apart. Each observed game completed 45
native image-path checks. In all three studies
the four successive intervals contained 9, 17, 8 and 11 checks in each
observed game, with one whole check inside each 12-second graphics window.

| Windows Server study | Verified submissions | Consecutive intervals | Paired submission / display windows | Median change in submission median (ms) | Verified process-seconds | Run |
| --- | ---: | ---: | --- | ---: | ---: | --- |
| Initial comparison | 6,735 | 6,719 | 8/8 · 0/8 | −0.01105 | 880.0689426 | [Capture and replay](https://github.com/kernullist/kn-live-dbg/actions/runs/47761701262) |
| Recovery controls | 6,737 | 6,721 | 8/8 · 0/8 | +0.00615 | 880.0719414 | [Capture, replay and worker interruption](https://github.com/kernullist/kn-live-dbg/actions/runs/47762855131) |
| Final candidate | 6,739 | 6,723 | 8/8 · 0/8 | −0.008225 | 880.0728871 | [Final crossed pairs and failure controls](https://github.com/kernullist/kn-live-dbg/actions/runs/47765146639) |

Each row compares the window medians within the same map ordinal and
pair before taking the median of those differences. In the final study
the median change in the window p95 was +0.05665 ms. The two final
rotation elapsed differences ranged from −54.6304 to +48.7365 ms
and from −59.3801 to +43.9167 ms after propagating the map-entry
timing bounds. All three studies recorded zero linked investigations.
The recovery test terminated
the graphics worker while the game and reader were live. Both child
processes ended. Two recovery calls confirmed absence of the orphaned
map session while an independently owned control session stayed live.

On 2026-12-07 KST, four Windows 11 games using SDL's software renderer
reached MAP03, MAP10 and MAP22 in that order. Each process stayed alive
across both transitions. The baseline ran first in pair 1 and last in
pair 2. The native reader completed 32 image-path rounds in each
observed game. The MAP03 and MAP10 intervals contained 14 and 18 rounds
in the first game, and 12 and 20 in the second. All 64 rounds could be
assigned to an interval. The two observed games contributed 435.5508614
verified process-seconds and zero linked investigations.

| Windows 11 pair | Baseline MAP03 to MAP22 (s) | Observed MAP03 to MAP22 (s) | Observed minus baseline (s) |
| --- | ---: | ---: | ---: |
| 1 | 271.3356–271.4036 | 270.2194–270.3705 | −1.1841 to −0.9652 |
| 2 | 286.8624–286.9429 | 255.7532–255.8705 | −31.1896 to −30.9920 |

The table rounds each timing range outward. Each bound comes from the
two reads bracketing a map-entry diagnostic. The two pairs describe
these four runs on a shared host. The study registered process costs
only. Its first pair was independently replayable from checkpoint 2
while the remaining games were still running.

The original four demos contain 2,664, 5,444, 2,743 and 4,662 game
tics respectively. Demo 3 also contains 197 bytes after its command
terminator. Replay checked the whole original file. Changing a game
generation or the owned stop code invalidated a resealed arm. Widening
a map's timing uncertainty until it contained every round of an
interval withdrew that comparison. Withholding an I/O snapshot left
its cost missing and preserved the other comparisons. A controlled
copy reproducing the native reader's missing-boot enrollment result
initially prevented replay of the study. After correction, replay retained the failed
enrollment and zero attributed rounds. A conflicting boot identity
still invalidated the evidence.

On the same Windows 11 account, the 75 ms deadline expired before the
first map in both games. With a 26-second deadline both games entered
MAP03, both graphics-session requests returned Win32 5, and the native
reader timed out. Replay retained the pending map and both registered
runs. In a separate interruption test the first game exited with an
externally assigned code. The collector sealed that exit, started the
next game and was then terminated. Its job ended the live game.
Checkpoint 1 recovered the first exit and preserved the second game's
unknown status at that checkpoint.

A further software-rendered pair finished both transitions with the
graphics decoders registered. All four requests for ETW returned
Win32 5. The process comparison qualified, with 28 rounds, 175.7036626
verified process-seconds and zero investigations. Submission and
display comparisons both remained at 0/2. An independent Windows
process held a handle to the baseline game and took 1,360 samples.
Its readings bracketed all 27 cumulative counters at the three map
entries and matched all 11 terminal values. The three live working-set
snapshots were read separately because the working set can shrink.
The checkpoint-file example also ran in Windows PowerShell 5.1 and
PowerShell 7.6.
[Reproduce the measurement and recovery](BENCHMARK_CORPUS.md#compare-an-image-path-hunt-across-successive-freedoom-maps)

After the games exited on Windows 11, a separate process made 100
successful DXGI vertical-blank waits on the attached output. Across
those reads, the desktop compositor reported 76 distinct vertical-blank
timestamps and zero nonzero displayed-frame timestamps. Supplying the
test process's own window handle returned `E_INVALIDARG`. Windows
requires a null window handle for this query starting with Windows 8.1.
The desktop timestamps therefore supply no game-frame identity for the
display-delay comparison.
[Desktop composition timing API](https://learn.microsoft.com/en-us/windows/win32/api/dwmapi/nf-dwmapi-dwmgetcompositiontiminginfo)

### One-hour software-rendered rotation on Windows 11

On 2026-12-07 KST, Windows 11 build 28000.3501 ran one registered pair
of Freedoom games, baseline first. Each game used the SDL software
renderer and reached 31 map entries over 30 intervals. Both exceeded
the registered one-hour threshold between the first and last entries.
The collector bracketed each entry with two reads of the game log.
The table rounds those QPC bounds outward.

| Game | First to last map entry (s) | Separate map observer, minimum (s) | Game user CPU (s) | Game kernel CPU (s) |
| --- | ---: | ---: | ---: | ---: |
| Baseline | 3,782.404–3,782.477 | 3,709.960 | 114.65625 | 4.625 |
| Image-path hunt enabled | 3,807.830–3,808.045 | 3,807.717 | 107.9375 | 4.953125 |

An independent Windows clock that excludes time asleep covered at least
3,186.111 seconds of the baseline. Its observer attached after the
first five map entries. It covered at least 3,807.207 seconds of the
second game. Separate handles to the second game and its reader matched
the collector's terminal CPU, I/O and peak working-set readings.

The native reader completed 64 checks at a requested interval of 57
seconds and recorded 3,594.7669934 verified process-seconds with zero
linked investigations. The original timestamps put 63 checks fully
inside 29 map intervals. The last interval, MAP10 to MAP22, contained
none. The study therefore retained **0 of 1 pairs** for the cost
comparison. The observed game also failed its coverage requirement, so
the investigation rate had no eligible exposure. These scripted runs on
a shared host did not measure input or
display latency, or the cost of a driver-wide hunt.

The baseline checkpoint replayed identically twice while the second
game was running. The native receipt also replayed while that game
was alive, after its 29th entry. Both games, the native reader and the
collector had exited at final verification. Two recovery attempts found
zero registered graphics sessions. The final study SHA-256 was
`27939ec4809a6812e39cb3291f90a577ede7b4d179181274edd880b16a08f49e`.
[Registered rotation procedure](BENCHMARK_CORPUS.md#compare-an-image-path-hunt-across-successive-freedoom-maps)

### One-hour confirmation with 59-second sampling

A separately registered pair on the same Windows 11 host put the
observed game first. Both games followed the same four-map sequence
with the software renderer. The plan registered 30 intervals, 64 native
reads in the observed game and a 59-second pause between reads.
The plan SHA-256 was
`e4a1b4f25aaa2194b5c5ac03a4b8a3e31f6a7eed65aca4103824040b4c97ebb0`.
[Capture parameters and one-hour criteria](BENCHMARK_CORPUS.md#compare-an-image-path-hunt-across-successive-freedoom-maps)

Both games reached 31 map entries and the pair met the registered timing
and coverage criteria. Two independent observers followed each game from
its first entry. One bracketed the log lines using QPC. The other also
read the Windows clock that excludes time asleep. The table rounds the
elapsed bounds outward and the independent minima down.

| Game, in run order | First to last entry (s) | Independent QPC minimum (s) | Awake time minimum (s) | Game user CPU (s) | Game kernel CPU (s) |
| --- | ---: | ---: | ---: | ---: | ---: |
| Image-path hunt enabled | 3,806.842–3,806.908 | 3,806.631 | 3,806.286 | 87.59375 | 4.84375 |
| Baseline | 3,782.970–3,783.037 | 3,782.542 | 3,780.626 | 89.265625 | 3.984375 |

In this pair the observed game took **23.805–23.937 seconds longer**
from the first entry to the last. It used 1.671875 seconds less user CPU
and 0.859375 seconds more kernel CPU. The two games recorded the same I/O
operation and byte counts over that span. These measurements cover one scripted
pair on a shared host. Interactive input, frame presentation and
driver-wide collection require separate measurements.

All 64 reads fell fully inside the 30 observed intervals. Each interval
contained one to three reads. The reader held the same process generation
for 3,721.1180117 verified process-seconds, including the pauses. Summing
the 64 acquisition windows from their QPC brackets gave 44.014–44.046 ms.
The native record contained zero linked investigations. The rate for this
game was 0 per observed process-hour. The record replayed while the game
was still alive, after its 30th map entry.

The first checkpoint replayed identically twice while the baseline
game was running. It already contained the observed exposure and count.
The paired cost was still unavailable. Five checks on disposable copies
rejected a wrong checkpoint digest, a native record, receipt or arm from
the preceding study, and a missing receipt. Restoring the original bytes
reproduced the checkpoint output.

The replayer from the registered source revision `965ffa04` reproduced
the final report and the live checkpoint byte for byte. Substituting the
preceding study's baseline on a copy caused full replay to reject the
pair. The original observed checkpoint still replayed. Separate process
handles agreed on terminal CPU, I/O and peak working set for both games
and the reader. Both games, the reader and the collector had exited.
Two recovery passes found zero registered graphics sessions. The final
study SHA-256 was `582342c77daf64cdb9435ec7f5af61060cb139be1fb0b24460cfc4248c0ec71b`.

## Private CLR declarations during an image-path hunt

On 2026-12-04 KST, an owned x64 .NET Framework process compiled and
invoked 194 named arithmetic expressions on Windows 11 build 28000.3501.
The controller checked every cumulative result. The native reader held
the matching process generation for 90.0343009 measured process-seconds
and sampled its image path four times. It linked zero investigations.

After both processes exited, replay read the original private ETL, hunt
and publication receipt. Each expression had one JIT start and a matching
method load. Native QPC brackets placed 192 pairs inside the hunt interval,
one before it and one after it. All 192 fell between individual image
scans. None of the four scan windows intersected a pair. The registered
run reported zero lost events and buffers.

The ETL contained 394 records, including 196 CLR method loads. A separate
x64 decoder compared all 196 ranges with Windows TDH's named properties.
It reported zero field mismatches. The 194 workload declarations covered
8, 9 or 11 bytes apiece. The report records declared ranges. This trial
did not sample instructions or read executable pages.

A second controller ran the same compiled workload through 17 image scans
with 100 ms pauses and 15 requests per gap. On alternating gaps it scheduled
the requests for 97 to 112.4 ms after the preceding round notice. It retained
the actual request clocks and the original ETL and hunt for the same replay
command. This schedule placed 240 of 242 JIT pairs inside 1.7338367
observed process-seconds. Request 45 fell inside scan 4 and request 128
inside scan 10. A separate read of the ETL's raw QPC values put both the
JIT start and the load strictly between the inner QPC bounds in each case.
The two outside controls stayed outside. The image-path rules linked zero
investigations. All 244 method loads in the 490-record ETL agreed with TDH.

A disabled-provider trial retained all eight arithmetic requests and
returned eight unobserved results. Shifting a request's awake timestamps
into an earlier image scan conflicted with the native QPC bounds and
withheld that pair from the qualified count. A reversed native boundary
and an ETL from another process generation failed replay. Four comparisons
against the preceding reader produced identical stdout, stderr and exit
status for existing hunt inputs.
[Capture and replay commands](BENCHMARK_CORPUS.md#compare-a-private-clr-workload-with-image-path-hunt-rounds)

The documented example passed on Windows PowerShell 5.1 and PowerShell 7.
In an interruption test, the controller had both the worker and the hunt
reader running. Terminating it signaled both process handles and left the
study unpublished. In the initial Windows Server 2025 run the x64 build
and four existing hunt suites passed. The new workload stopped at the
running-image check. A local hard-link control reproduced an image-path
mismatch with a matching executable. The workload controller now compares
the volume and 128-bit file ID of the held executable and the image path
returned by the process handle. The control accepts the same file under
a second name and rejects a separate byte-identical copy.
[Initial Windows Server run](https://github.com/kernullist/kn-live-dbg/actions/runs/47287918431)

Windows Server 2025 built the x64 Release reader from `5a902c0`. The
process-lifetime, latency, recovery, publication and private CLR suites
passed on the first run of that revision. The CLR suite exercised both
file identity controls, replay after process exit and interruption while
the worker and reader were live.
[Windows Server verification after the image identity fix](https://github.com/kernullist/kn-live-dbg/actions/runs/47289521802)

## Native hunt publication before collector completion

On 2026-12-04 KST, a Windows 11 build 28000.3501 trial registered three
attempts against two process generations. The test held the supervisor
inside its second reader-start callback. The native x64 Release reader
continued sampling and published the source, its receipt and a digest
in an independent directory. An observer used a matching process handle
to confirm that the reader had exited while the supervisor was still at
the start checkpoint. It retained the digest, terminated the supervisor
and closed both target processes before starting recovery.

The second source and the exact receipt bytes matched their pre-stop
digests. Independent native-report replay reproduced the linked finding
and publication interval. The checkpoint still had one completed attempt
out of three. The second reader's exit remained unknown to the supervisor
and the third attempt had no admission. Recovery from the earlier admission
checkpoint kept the publisher generation unconfirmed.
[Capture and recovery commands](BENCHMARK_CORPUS.md#recover-a-native-hunt-publication-before-collector-completion)

The temporary-path image's first positive round contained two linked rows.
The system-path target had two negative samples. In a separate run against
a target that had already exited, the timed-out attempt left no witness.
The following reader published a partial source and a matching receipt.
Two concurrent readers competing for one witness name produced one accepted
digest, bound to the winner's source, receipt and process generation.

Rehashed controls with a different Windows boot or a changed creation tick
passed standalone source replay and failed when joined to the study.
Conflicting stdout bytes also failed the join. A matching prefix from a
reader with exit code 2 kept the reader error and recovered the native
receipt independently. Seven ordinary v1 checkpoint prefixes matched the
previous reader's output bytes and exit codes. The existing package reader
also replayed a full study produced with the new witness option. The
operator example passed in Windows PowerShell 5.1 and PowerShell 7.

In a live output-failure control, an observer closed the native reader's
stdout pipe after the first of two rounds. The reader returned 2. Its
independent digest still verified the source and receipt after the target
exited, and standalone replay recovered the finding.

A separate x64 .NET Framework process compiled and invoked arithmetic
expressions while the same interrupted collection ran. The observer checked
the cumulative sum after each batch. Batches containing 3,424 expressions
fell wholly inside the native 90.0346208-second awake interval. All four
image-path observations were negative, yielding zero linked investigations
over 90.0346208 observed process-seconds. After the reader, collector and
managed workload exited, standalone replay verified the source and receipt.
The host's CLR performance-counter classes returned no per-process rows,
so the expression count comes from the checked batches. Executable-page coverage and
long-running game workloads remain open.

Windows Server 2025 built the x64 Release reader from `ad10b93`. The
process-lifetime, latency, checkpoint recovery and native publication
suites all passed on the first run, including the independent digest
race and the partial source after a real timeout.
[Windows Server verification](https://github.com/kernullist/kn-live-dbg/actions/runs/47282955179)

## Hunt evidence after collector and target exit

On 2026-12-04 KST, a Windows 11 build 28000.3501 study registered three attempts
against two suspended instances of the same Windows executable at its system
and temporary paths. The first reader finished two rounds. A separate process
retained the checkpoint digest, hashed the native source and read its
publication receipt. It then matched the second reader's PID and creation
time through a live process handle, killed the supervisor and observed that
reader exit. Both target generations exited before recovery.

A fresh interpreter received only the checkpoint files and the previously
witnessed digests. One of three attempts had a completed outcome. Its one
source and one receipt both matched their pre-interruption digests. Independent
native-report replay reproduced the first positive round's two linked rows
and its publication interval. The second attempt retained its reader start
and the third had no admission at the supplied checkpoint. The system-path
target kept its observed negative rounds and both unresolved attempts.
[Capture, recovery and independent replay](BENCHMARK_CORPUS.md#recover-a-hunt-study-after-interruption)

Recovery also reproduced a finished v1 package byte for byte, including its
timeout. When a competing writer claimed the final package path during
capture, the journal reconstructed a package that the existing reader could
open. A second capture could not take over the journal, and Windows denied
write and delete access to acknowledged records while the collector was live.
Missing records, substituted reader generations and a rehashed receipt
naming a different source were rejected. A complete source with its receipt
removed in a replay control recovered zero verified pairs out of one
source. The first finding was still available.

A second Windows 11 trial restarted the temporary-path image after the
collector and both enrolled processes had exited. The replacement received
a different PID and creation time. While it was alive, the original journal
replayed byte for byte as it had before the restart. A new scan found the
replacement using its own creation time. Pairing its PID with the old
creation time yielded an incomplete observation and zero linked findings.

A controlled stop after native exit and before the supervisor published the
completed checkpoint established the recovery boundary. The last witnessed
digest still identified a reader with an unknown outcome. The original
file, pinned separately before the stop, replayed with its finding. That
checkpoint could not supply the detached publication receipt. Power loss
and a driver-backed whole-host capture remain unmeasured.

Windows Server 2025 rebuilt the x64 Release reader from `0b8d99e` and
passed the process-lifetime, latency and interruption suites on the first
run. They covered the original/receipt pair, the live reader's exit, the
full v1 reconstruction, a timeout and an actual Windows launch failure.
On Windows 11, four previously supported package replays matched the parent
reader's output bytes and exit codes. The documented capture and recovery
commands also passed in Windows PowerShell 5.1 and PowerShell 7.
[Windows Server verification](https://github.com/kernullist/kn-live-dbg/actions/runs/47278435985)

## First hunt finding and capture latency

On 2026-12-04 KST, the x64 Release reader on Windows 11 build 28000.3501
observed two suspended instances of the same unmodified Windows executable.
One used the original system path and the other a temporary directory.
An independent process sampled the Windows awake clock before and after
creating each instance. Both native creation ticks fell within those
intervals. Both handles returned the registered PID and creation FILETIME.
[Reproduction and clock definitions](BENCHMARK_CORPUS.md#measure-time-to-the-first-hunt-finding-and-its-capture)

Three registered readers had deadlines of 800, 9,000 and 150 ms for
three rounds spaced 650 ms apart. The first and third readers timed out
after emitting two and one round notifications respectively. The middle
reader published six linked finding rows for the temporary image and
three negative samples for the system image. Its first positive round
and the published file gave the following intervals.

| Origin | First recorded finding | Publication of its original report |
|---|---:|---:|
| Process creation, system tick clock | 1.9094880 s at both bounds | 3.3057171–3.3076147 s |
| First attempt start, precise awake clock | 1.1387366–1.1390036 s | 2.5352154–2.5374618 s |

In the successful attempt, the first finding occurred 0.0003–0.2673 ms
after enrollment. The supervisor reopened the report by 2.5567325 s
after the first attempt started. The two timed-out attempts retained
their place in the result. Their notifications alone could not establish
whether either target had produced an earlier finding.

Interrupting the supervisor terminated its observed reader. The previous
reader's original survived in the temporary directory and replayed with
its finding. Two concurrent retries then started against the same
destination and one published.
Controlled full hunt rows verified the same reduction for a driver-format
report. Four retained inputs produced identical default replay bytes and
exit codes with the parent and candidate readers. The live timing trial
exercised the standalone image-path rules. A driver-backed whole-host
timing run remains open.

A replay control kept an exited reader's original rows when its publication
fell after the registered deadline. A second control retained a reopened
source after its publication receipt was lost and took the first timed
publication from the next reader. The registration, capture and replay
example also passed in Windows PowerShell 5.1 and PowerShell 7.6.9.

A separate Windows 11 trial delayed the supervisor's deadline check
until the reader exited. Two rounds spaced 500 ms apart produced exit
code 0. Replay retained the original and classified publication after
the registered 100 ms deadline. In a forced-stop trial, the source
matched a digest taken before interruption and still supplied two linked
rows after both the target and the reader exited. The raw report alone
could recover neither the detached publication times nor the complete
attempt history.

Windows Server 2025 rebuilt the same x64 Release source. Its path
control placed the first finding at 223.9523–225.0193 ms on the
process-creation clock and 0.0005–0.3839 ms after enrollment. The
timed retries, reader cleanup and recovery of the earlier original also
passed. [Windows Server run for 81c8e42](https://github.com/kernullist/kn-live-dbg/actions/runs/47274658590)

## Hunt investigations per observed process-hour

On 2026-12-04 KST, the x64 Release reader on Windows 11 build 28000.3501
sampled the built-in hunt image-path rules seven times while a Python
process calculated SHA-256 and a Windows PowerShell process compressed
data with .NET. Both processes stayed alive for the measured 60.0633318
awake seconds, giving 120.1266636 observed process-seconds. The fourteen
image observations produced zero finding rows and zero investigations.
A separate observer checked both image paths, creation times and the
clock bounds. These numbers describe the two workloads and rules sampled.
[Capture and replay](BENCHMARK_CORPUS.md#measure-hunt-investigations-per-observed-process-hour)

A path control enrolled four concurrent process generations for three
rounds. Two suspended instances of the same unchanged Windows executable
in a temporary directory produced twelve finding rows in one finding
class. They accounted for two investigations, one per process. An instance
at its original system path and a Python process produced zero. The
denominator equaled four times the observed awake interval.

Terminating one process after the first confirmed round retained its two
earlier rows and its minimum observed lifetime. Replay withheld the cohort
rate and preserved the other process's measured time. A stale creation
time also withheld the rate. Replay rejected altered rows, image paths,
indices and a sequence that reported a live process after its exit.
Interrupting a collector before publication left its destination free.
Two retrying collectors reached their first round before one published
the digest-matched report.

The full hunt report formatter and reader were exercised with controlled
findings. Two page rows in one class and a row in another class yielded
two investigations for one process. A foreign finding stayed outside
the cohort. The live workload measurements above cover the standalone
image-path command. A live driver-backed `!hunt /burden` run and longer
workloads with independently classified alerts remain open.

Four default hunt reports, including populated process and finding arrays,
matched the parent revision's native formatter byte for byte. The
documented capture, SHA-256 check and replay passed in Windows PowerShell
5.1 and PowerShell 7.6.9.

On the same Windows 11 host, 32 held process generations completed all
64 rounds. Replay confirmed 2,048 observations and the exact sum of
their observed time. The command rejected a 33rd target. Windows Server
2025 rebuilt the x64 Release reader and independently reproduced the
four-process path control, target exit, concurrent publication and
controlled full-report checks. [Windows Server run for 9adbecf](https://github.com/kernullist/kn-live-dbg/actions/runs/47269889343)

## Live channel alert burden

On 2026-12-04 KST, Windows 11 build 28000.3501 measured a registered
PowerShell Operational rule while two ordinary Windows PowerShell
processes calculated a square root. Six matching events from those
processes carried two distinct activity IDs. Each invocation emitted
events 40961, 40962 and 53504 under its own activity. An independent
`Get-WinEvent` reader checked the process IDs, provider, event types and
activity groups in the recovered EVTX. The channel-wide report also
counts matching events from other processes running during the trial.
[Registration and replay](BENCHMARK_CORPUS.md#measure-alert-incidents-per-observed-host-hour)

Two subscriptions also covered the same normal workload for one minute.
Three Windows PowerShell processes hashed a system DLL, loaded the .NET
compression assembly and ran a numeric loop. A second reader checked
each recovered EVTX. An external observer sampled the Windows awake clock
before launching each collector and after it finished. All four signed
watermark samples fell inside those independent bounds for each channel.

| Registered channel and rule | Delivered records after anchor | Alert events | Activity incidents | Measured awake seconds |
|---|---:|---:|---:|---:|
| PowerShell Operational, 40961 / 40962 / 53504 | 13 | 9 | 3 | 60.0113893–60.0131712 |
| CodeIntegrity Operational, 3076 / 3077 | 0 | 0 | 0 | 60.0103236–60.0120560 |

Each of the three processes accounted for one PowerShell activity. The Code
Integrity subscription had the same opening and closing record, matching
the empty delivery stream. The two intervals overlap on the same machine.
These results describe the two registered rules during this workload.

Portable signed controls included an eight-record public Sysmon export.
The opening record was the only type-1 event. The seven subsequent
records therefore produced a measured zero for that rule. A type-6 rule
matched one event with no activity ID and retained the time with its
incident rate unknown. Removing one interior delivery, repeating a
delivery, shortening the observation or losing subscription status
withheld the rate. An unavailable Windows channel produced a signed
failure with no observed host time.

On the classic Windows PowerShell channel, ID 65535 excluded all delivered
events despite their missing provider GUIDs. ID 400 left a possible match
undecided and withheld the rate. Terminating an armed collector left the
output path free. Two collectors then armed against that same path and
one published a complete, replayable package. The documented capture,
replay and EVTX recovery commands passed on Windows PowerShell 5.1 and
PowerShell 7.6.9.

On the same date, Windows Server 2025 delivered seven matching events
across three provider activities in 7.5045675–7.5057565 awake seconds.
`Get-WinEvent` independently agreed on all seven and their activity
groups. Ubuntu 24.04.5 replayed the portable signed controls, including
omitted deliveries and altered signatures. [Windows and Ubuntu run for a8f9eed](https://github.com/kernullist/kn-live-dbg/actions/runs/47264017365)

## Distinct Windows event counts

On 2026-12-04 KST, replay of a signed Windows 11 Security submission
identified 256 distinct originals. Independent `Get-WinEvent` enumeration
agreed on all 256 identities and on the registered event-type verdicts.
Nine originals matched the rule, 247 did not, and the reader raised zero
false alerts among those 247 observable negatives. Two genuine System
events from separate archives shared record number 136. Under one task in
one partition they counted as two originals. [Replay and denominators](BENCHMARK_CORPUS.md#count-distinct-windows-events)

A controlled, signed reader receipt supplied an incorrect event type for
one Sysmon record. Eight false-positive rows across two family labels
counted as one alerted original. In a separate run, a Windows EVTX
re-export of that record had different file bytes. Comparing an accurate
XML reading and a deliberately altered one produced one conflicting
original and one observed false alert. Omitting a required export receipt
withheld both the submitted and fresh-reader event scores. Changing one
microsecond in a separately filed submission withheld its event scores.
Twelve archive reports matched the preceding revision byte for byte, with
the same exit codes, when the event-count option was omitted. These tests measure
recorded event types. Incident linkage and observation time for a
workload-wide alert rate still require separate measurements.

The documented signed replay displayed all 256 originals in Windows
PowerShell 5.1 and PowerShell 7.6.9. Both shells also displayed the
registered counts when a mismatched filing withheld the scores. A larger
registration placed 4,096 case rows and family labels in 512 task and
partition combinations. Two native processes read the two selected
originals. Each combination reported eight rows and one distinct event.

Windows Server 2025 build 26100 and Ubuntu 24.04.5 reproduced the
repeated-alert and conflicting-read cases. In the two-Server trial, a
collector exported two test-channel records and a second host read both.
The report counted two distinct originals and kept both source truths
unknown because the provider supplied no manifest GUID. The same-host
System control had known truth for both originals. [Windows and Ubuntu verification run](https://github.com/kernullist/kn-live-dbg/actions/runs/47259224563)

An eight-record Sysmon archive and a native re-export of its first and last
records spanned the same 2,912,186 FILETIME ticks. The re-export omitted
the only type-6 event. Measuring continuous observation across that interval
requires evidence of what the collector covered between the endpoints.

## Original Windows event submissions

On 2026-12-04 KST, Windows 11 build 28000.3501 issued a new signed submission
over 256 previously retained Security records, split evenly between development
and heldout. The registration contained zero assessments. An independent
`Get-WinEvent` enumeration found nine records matching the registered type and
247 others. All 256 submitted decisions matched. The verifier confirmed 256
distinct reader process lifetimes and recovered the original v1 results document.
Changing one elapsed time by one microsecond in a separately pinned copy
preserved the signed original and withheld the filed copy's scores.
The three documented commands also ran against all 256 cases in Windows
PowerShell 5.1 and PowerShell 7.6.9. Stopping the submitter after its first
retained native output left the final path available. Two retries to that path
published exactly one valid 256-process submission.
[Issuance and verification commands](BENCHMARK_CORPUS.md#issue-and-verify-the-original-event-submission)

Two published Sysmon selections exercised three cases with two different
registered type rules. Two actual processes generated all three decisions.
An ordinary later run using a separate key and challenge reproduced the
same filed results. Omitting an original left one of two registered queries
unexecuted. Controlled receipts also exercised a reader that returned the
wrong event type for the right record, producing one false positive, and
signed result documents with altered verdicts, evidence or attempt times.
Nine reports from the preceding revision, including three with host enrollment,
matched byte for byte with the same exit codes outside submission mode.
These trials measure the recorded event type and statement of the enrolled
submitter. Independent detection performance and historical delivery time
need their own evidence.

Windows Server 2025 build 26100 also produced and independently reproduced
the three Sysmon assessments. In a separate test two Server workers shared
a DNS name and reported different enrolled SMBIOS system UUIDs. One worker
exported two events from its test channel. The other issued a signed submission
from those originals. Both process lifetimes and both selected records matched.
The classic provider supplied no manifest GUID, so both submitted rows remained
unavailable for binary classification. A Windows 11 reader repeated the test
on the same exports. The Server same-host control produced two bound binary
decisions, and Ubuntu 24.04.5 passed the portable signed-document checks.
[Windows and Ubuntu verification run](https://github.com/kernullist/kn-live-dbg/actions/runs/47254624899)

A Windows 11 limit test registered 4,096 case rows over two records, including
the maximum UInt64 selector. The submission retained exactly two process
lifetimes, with 2,048 rows referring to each one. In a separate controlled
reader-error test, eight registered false-positive rows in one development
group referred to a single selected event. Case counts and distinct reader
queries are available separately.

## Signed Windows event collection and reader hosts

On 2026-12-04 KST, a Windows 11 build 28000.3501 collector exported two
System records into separate packages. A second Ed25519 key on the same
computer signed two later reader processes over the recovered EVTX bytes.
Each output matched the original event identity. An export from an absent
channel retained its Windows error, and a successful empty selection retained
its header-only EVTX. Both replayed with exit 1. With two collectors racing
for one output path, exactly one published a verifiable package. The documented
capture, original recovery and two-source replay commands matched both records
in Windows PowerShell 5.1 and PowerShell 7.6.9. Both shells also opened the
error-only receipt and returned its Windows error without creating an EVTX.
[Collection and replay commands](BENCHMARK_CORPUS.md#trace-a-channel-export-to-its-collector-and-reader)

Controlled receipts over two published Sysmon archives exercised different
enrolled host labels and the eight-record and one-record original populations.
Swapping the readers' output between the two files withheld the host relation.
Missing, untrusted or duplicate export evidence, a changed query and a legacy
reader without signed host information also prevented a complete provenance
report. Three earlier signed-run reports and their three ordinary corpus
reports matched the preceding revision byte for byte. A 4,096-slot plan
verified its last export. A 4,097-slot plan and an 8,193-record range were rejected.

In the first two-host trial, separate Windows Server workers returned the same
physical DNS name. The test rejected that identifier as proof of distinct
hosts. Host plan v2 registers the system UUID. On Windows 11, the UUID from the
raw SMBIOS table matched the independently queried CIM value. Name-only plans
keep the verified original bytes and leave the host relation unresolved.
Replaying the first trial's two signed exports on Windows 11 matched both
original event identities and withheld both host relations.
[First two-worker trial](https://github.com/kernullist/kn-live-dbg/actions/runs/47248724054)

In the corrected run, a Windows Server 2025 build 26100 worker wrote two events
to a dedicated test channel and signed their exports. A second Server 2025 worker
with a different enrolled system UUID recovered both originals. Its two native
queries matched the independently decoded event identities. These workers also
had different DNS names. A separately enrolled Windows 11 reader repeated both
matches against the same two packages with a fresh challenge. The classic test
provider supplied no manifest GUID, so both event-type verdicts remained unknown.
The Server same-host control matched both System records, and Ubuntu 24.04.5
passed the portable replay tests. These checks establish the enrolled acquisition
and reading instances. Earlier custody and the event emitter require other evidence.
[Two-host verification run](https://github.com/kernullist/kn-live-dbg/actions/runs/47250082806)

## Maximum record numbers in saved Windows logs

On 2026-12-04 KST, Windows 11 build 28000.3501 ran the previous and updated
x64 Release readers against the same saved logs. Test copies carried new
record numbers and recalculated chunk checksums. Unfiltered Windows enumeration
confirmed the complete event XML for every copy, including each new number.
At `18446744073709551615`, the preceding Sysmon selector returned
`record_not_found` for a present event. Its reboot and WER selectors returned
Windows error 15001. The new selector also read the ten sampled record numbers
below the maximum, including values on either side of the signed 64-bit boundary.

| Product command | Evidence from the controlled archives |
| --- | --- |
| `--capabilities --probe-etl --platform --driver-load-evtx` | Read the Sysmon event at the maximum ID, matched the independent reader's XML digest and native properties, and replayed the receipt. Its adjacent number was absent. Both original public receipts kept their published digests. |
| `--crash-diagnose --compare-time --clock-history-from` | Read a two-record clock-change and reboot interval ending at the maximum. Selecting only the endpoint excluded the change. A request for 8,192 IDs kept both observations and marked the interval partial. A duplicate maximum left the reboot anchor ambiguous. |
| `--wer-reports --restart-record` | Read the System and Application reports at the maximum in their respective logs. All three IDs from restart to report were present. With the interior record omitted, the reports still agreed and restart coverage was incomplete. An absent maximum returned `record_not_found` with Windows error 259. |

The original System export yielded 4,020 consecutive records and one clock
change. The adjacent boot regression covered 585 records and two OS starts.
Of 87 Application WER records, 46 agreed with the selected System report and
41 differed. The original restart-to-report interval held 16 records. On
ordinary record numbers the four v3–v6 crash reports and both WER reports
matched the previous build byte for byte. Windows PowerShell 5.1 and
PowerShell 7 ran the four documented reboot examples at the maximum ID. These
comparisons establish what the saved logs contain. Associating either archive
with a particular dump, host or incident requires separate evidence.
[Saved reboot commands](COMMAND_REFERENCE.md#compare-a-reboot-event-with-a-saved-dump) · [Saved WER commands](COMMAND_REFERENCE.md#compare-windows-error-reporting-records-across-saved-logs)

In a three-record copy containing two OS starts and the final reboot, the
boot-window command placed the controlled dump within the previous boot.
Introducing a gap preserved both starts and left placement unresolved. A
public VBS boot-policy record at the maximum also retained its native fields.
Removing its one intervening System record identified the missing number
`18446744073709551614`. Its original lower-numbered receipt matched across
the two builds.

On `e3bd75d`, Windows Server 2025 build 26100 ran the signed reader
against the maximum-number Sysmon copy. Ubuntu 24.04.5 decoded that copy
with libevtx and replayed the signed portable controls.
[Windows and Ubuntu event corpus run](https://github.com/kernullist/kn-live-dbg/actions/runs/47240980917)

A separate Windows Server 2025 job built the x64 Release product. The
Sysmon command read and replayed the maximum record, reported the adjacent
number absent and reproduced both published receipts from the original logs.
The reboot clock and cross-channel WER cases above ran on Windows 11.
[Windows Server product run](https://github.com/kernullist/kn-live-dbg/actions/runs/47240960728)

## Signed Windows event reader executions

On 2026-12-04 KST, Windows 11 build 28000.3501 ran its installed `wevtutil.exe`
on two public Sysmon selections. A separate invocation produced the expected
UTF-16 XML for each. The signed capture identified two distinct process
lifetimes and reproduced both original stdout byte strings. The registered
event 6 rule scored one true positive and one true negative. A second package
attributed those same XMLs to an unused executable. It received zero reproduced
decisions. Changing only the registered configuration also withheld credit.
The fresh reader's two observations remained available in both controls.
[Capture and verification commands](BENCHMARK_CORPUS.md#capture-and-verify-a-windows-event-reader-run)

In two previously sealed Security exports, a new process read each of 256
registered records. All 256 process generations returned zero. The captured
output and the independent EVTX reader agreed on 9 matches for event 4624
and 247 other records. The original submissions identified `Get-WinEvent`.
The new run reproduced zero submissions under that tool identity. Replaying
the same signed evidence twice produced identical reports. These counts cover
the registered event types in the two exports.

Two 1 ms deadlines expired on Windows 11. Both children had a recorded exit
and final code 1. An unreadable log produced a nonzero native exit and a
recoverable stderr stream. A missing EVTX produced no process. Two concurrent
256-query captures overlapped at one destination. One published a complete,
replayable archive and the other returned exit 2. Forcibly stopping the
controller after a completed read left its private scratch files. The final
path was still absent and a retry at that path completed all 256 queries.

A 4,096-case control exercised 4,096 families across 512 scopes with two
shared queries. Both score sets retained every case. Twelve concurrent
replays agreed byte for byte. Seven reports across v1 through v4 also matched
the preceding evaluator byte for byte with the new options omitted. Windows
PowerShell 5.1 and PowerShell 7 ran all three documented command blocks,
including recovery of the original reader XML.

A controlled one-record EVTX retained the Sysmon event and set its original
record number to the largest UInt64. Windows enumeration and libevtx both
returned `18446744073709551615`. On Windows 11, numeric XPath equality
returned error 15001 and quoted equality returned zero records. A strict
comparison with the preceding integer selected the expected XML. Querying
the adjacent number in that log, or the maximum in the original log, returned
zero records. The signed configuration identifies which predicate ran.

Windows Server 2025 build 26100 and Ubuntu 24.04.5 passed the corpus checks
on `5cd61b5`. Windows ran the installed Event Utility, including the present
and absent maximum-number cases. Ubuntu decoded the controlled EVTX and
verified independently signed test receipts, including rejection of a changed
query. [Windows Server and Ubuntu verification](https://github.com/kernullist/kn-live-dbg/actions/runs/47237650534)

## Event type verdicts from retained reader output

On 2026-12-04 KST, Windows 11 build 28000.3501 compared two public Sysmon
records using libevtx, the Windows Event Log reader's typed properties and its
XML output. The registered rule selected Sysmon event 6. The original events
had IDs 1 and 6. Reversing only the submitted outcomes produced two
disagreements and preserved the one true positive and one true negative.
Reversing the registered labels also preserved both scores. Changing the
reader XML to report the opposite type for each original produced one false
positive and one missed positive. These last two XMLs were controlled inputs.
[Corpus usage and exit codes](BENCHMARK_CORPUS.md#adjudicate-a-recorded-windows-event-type)

In a second comparison, Windows exported 128 allocated events from each
of two Security logs. The plan fixed the provider GUID and event ID 4624
and registered all 256 labels as unknown before collecting the reader
observations. The native reader found 1 match in the development log and
8 in the heldout log. EVTX replay and all 256 bound reader XMLs agreed on
those 9 matches and the 247 remaining records. The archives shared zero
recorded origins. These counts measure event type agreement for the two
exports. Host provenance and independent sample-family membership remain
unverified.

In the compatibility checks, v1 and v2 declarations and two previously
sealed v3 packages reproduced the preceding evaluator's reports byte for
byte. Sixteen concurrent v4 replays agreed. A 4,096-case control retained
all cases across 256 scopes and counted two distinct source events. Changing
a stored rule or observation after the initial package check made replay
exit 2 with empty stdout. Both documented capture commands ran under
Windows PowerShell 5.1 and PowerShell 7 with each shell's native modules.

Windows Server 2025 build 26100 and Ubuntu 24.04.5 passed the corpus and
event type checks on `13e37c4`. The Windows test captured the Sysmon reader
XML with `Get-WinEvent`. Ubuntu exercised portable replay with XML decoded
by libevtx. Both ran the reversed-submission, changed-reader-output and
missing-evidence controls. [Windows Server and Ubuntu run](https://github.com/kernullist/kn-live-dbg/actions/runs/47230496537)

On Windows 11, `wevtutil qe` also returned UTF-16 XML for both registered
Sysmon events. A separate control attached those same observations to the
bytes of a different executable that had never read the events. The type
scores were identical and the v4 report kept producer execution unverified
in both cases. The separately signed reader run above exercises this control
with a measured process for each query.

## Event overlap between corpus partitions

`tools/test-event-corpus.py` compares retained EVTX selections with original
Windows Event Log properties. Its public cases cover an event re-exported
into a new file and two System records with the same record number,
provider and event ID on different computers. A separate control selects
different events in two files that contain the same underlying records.
[Registration and replay](BENCHMARK_CORPUS.md#check-windows-events-across-partitions)

On 2026-12-04 KST, Windows 11 build 28000.3501, Windows Server 2025
build 26100 and Ubuntu 24.04.5 tested commit `b308c67`. All three read
eight distinct origins in one public EVTX and one in the other, with zero
overlap. A storage control preserved all eight records in a second file.
Even when the two case selectors differed, replay reported all eight common
origins and withheld scores. On both Windows systems a native re-export
preserved the origin of the selected event. Two public System records with
the same record number, provider and event ID on different computers
remained distinct. [Windows Server and Ubuntu runs](https://github.com/kernullist/kn-live-dbg/actions/runs/47223228852)

Windows 11 also replayed a 30,596-record Security export against a
128-record subset. The two selected events differed. Replay found all 128
shared origins and returned the first 32 witnesses. A native export from
two operational channels contained record number 1 twice. Replay counted
both origins and marked that selection ambiguous. When the evaluator was
terminated after its temporary EVTX copy exceeded 8 MiB, its temporary
directory emptied and the same package replayed all 30,596 records.

The v1 and v2 declaration reports, retention receipts and retained reports
matched the parent revision byte for byte on the compatibility cases.
An additional Windows check found that \`b308c67\` rejected an extended
input path when a separate file received the declaration report. The
previous evaluator returned the full 8,127-byte report for the same input.
Twenty concurrent v3 replays returned identical output. A 4,096-case
control retained the planned denominator and counted two distinct selected
origins. These checks cover allocated records in clean EVTX 3.1 and 3.2
files. The source comparison leaves the submitted outcomes and the truth
labels independently unverified.

Commit `3ad4123` restored redirected reports for Windows extended input paths.
On Windows 11, v1 and v2 plans in a Unicode directory with spaces each
returned the same 8,127 bytes as the parent of the feature. Checks on
stdout and stderr still protected the inputs through their original names
and hard links, including malformed invocations.

Windows Server 2025 and Ubuntu 24.04.5 passed the 24 evaluator tests and
the public EVTX comparisons on the corrected commit. On an earlier run
Ubuntu passed those 24 tests, then GitHub returned HTTP 403 when the
fixture reader reached the anonymous API rate limit. The final run fetched
the two EVTX files directly from the pinned revision and checked their Git
blob IDs and whole-file SHA-256 hashes. The earlier Sysmon reader reproduced
both original evidence hashes. [Rate-limited run](https://github.com/kernullist/kn-live-dbg/actions/runs/47224734302) · [Final Windows Server and Ubuntu runs](https://github.com/kernullist/kn-live-dbg/actions/runs/47225658889)

## Driver loads recorded by Sysmon

`tools/test-etl-driver-load.py` compares saved event 6 records with native
Windows Event Log properties and independent TDH reads of the ETL computer
and clock. The Windows publisher manifest includes six field layouts across
event versions 2 through 4. The comparison exercises the older UInt64
sequence, the two orders of the signature fields and layouts that omit the
signature status. The clock cases cover a millisecond split by either
endpoint of the captured boot interval. [Microsoft publisher manifest](https://github.com/microsoft/SysmonCommon/blob/6678ccf265e13ea7b849f3ff479e1da5b42cb6e3/manifest.xml) · [Command and output](COMMAND_REFERENCE.md#read-a-recorded-sysmon-driver-load)

For a positive file comparison, the test reads the published six-field
event XML for the Windows USB scanner driver and hashes the corresponding
Microsoft PE. A second Windows driver provides the mismatch control.
The published XML and the two native EVTX archives exercise different
source formats. The hosted check also reads the runner's Sysmon channel
when it contains driver load records. [Published event XML](https://github.com/EricZimmerman/evtx/blob/3a133b4e9a809c03bee2bb20e42f4419c3e953f9/evtx/Maps/Microsoft-Windows-Sysmon-Operational_Microsoft-Windows-Sysmon_6.map) · [Microsoft USB scanner reference](https://msdl.microsoft.com/download/symbols/usbscan.sys/57899BE213000/usbscan.sys)

On 2026-12-04 KST, Windows 11 build 28000.3501 and Windows Server 2025
build 26100 tested commit `ea114bf`. Both passed 649 XML parser checks
and 39 driver load cases. Each public EVTX yielded one version 3 event.
Its seven fields matched the native Windows reader, including four named
hashes and a signature status of `Valid`. Each record produced the same
evidence hash on both hosts. The public ETL came from a different computer
in both cases. Neither test host had a Sysmon channel. The same-computer
boot window and unsigned cases used fixtures. [Windows Server run](https://github.com/kernullist/kn-live-dbg/actions/runs/47216428849)

The separate six-field XML example reported `Microsoft Windows` and
`Valid` for `usbscan.sys`. Its recorded SHA-256 matched the entire
46,592-byte file from Microsoft. The PE certificate table was empty.
The recorded signature status and these file checks leave the certificate
chain at load time unverified.

On Windows 11, all thirteen preceding report versions and their replays
matched the previous executable byte for byte. A v14 request exercised
twelve independent file pins and 48 output aliases. During separate
twelve-reader runs, Windows denied write and delete access to the event
archive and the reference file, then released both after replay.

## Boot configuration settings in Security audits

`tools/test-etl-bcd.py` compares each selected 4826 v0 record with
Windows Event Log properties, the original rendered XML digest and an
independent TDH reader for the ETL's computer and time bounds. It checks
the historical publisher layouts and Windows message resources before
comparing the ten settings. The public cases pair each Security archive
with the System archive from the same published case. The hosted
`etl-ci-policy` workload also exports the runner's own boot audits and
compares them with its WPR capture. [Command and output](COMMAND_REFERENCE.md#read-boot-configuration-settings-from-a-security-audit) · [Windows boot configuration audit](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4826) · [Museum Security archive](https://github.com/AndrewRathbun/DFIRArtifactMuseum/blob/b26e860e0168a47870da9ce8e7681b87691c7ab7/Windows/EventLogs/Win11/TheTechHiveScenario/Security.evtx) · [RDP Security archive](https://github.com/Velocidex/velociraptor/blob/2aa234ceceda1016f22fa580458f9464105793ee/artifacts/testdata/files/RDPAuth_Security.evtx)

On 2026-12-04 KST, Windows 11 build 28000.3501 and Windows Server 2025
build 26100 tested commit `1599a1d`. Both passed 520 XML parser checks
and 30 boot configuration cases. The server exported three original
4826 records. One matched the computer and the boot-to-end time interval
of its WPR capture. The other two fell outside that interval. [Windows Server run](https://github.com/kernullist/kn-live-dbg/actions/runs/47206097720)

The three public records all reported kernel debugging, hypervisor
debugging and test signing off. Both Museum records gave `Auto` for VSM
and hypervisor launch. The RDP record gave `Off` for both. They followed
the nearest recorded Windows start on the same computer by 3.29 to
5.09 seconds. Each Security archive produced the same evidence hashes on
both test systems. The ETL used with these public archives came from a
different computer in all three comparisons. The enabled kernel debugging
case used a fixture. Actual debugger attachment remains unknown.

On Windows 11, the twelve preceding platform reports and their replays
matched the previous executable byte for byte. One v13 request exercised
eleven independent file pins and 44 output aliases. During twelve concurrent
replays Windows denied write and delete access to the audit file. All twelve
replays matched, and both access modes became available afterward. The command
example ran in PowerShell 5.1 and 7. After the shared XML parser change,
the existing boot and clock checks also passed on 585 boot interval records
and 4,020 consecutive System records with one recorded clock change.

## VBS policy in the recorded Windows boot

`tools/test-etl-vbs-boot.py` reads Kernel-General 12 and Kernel-Boot 153
or 156 from a pinned System EVTX. An independent Windows Event Log reader
compares the native values, rendered XML and original record numbers with
the product. Windows TDH supplies the source ETL's computer and time
bounds and enumerates the installed publisher's field and value maps.
Tests cover an export clipped to its endpoints, a boot from a different
session, changed file pins, unknown reason codes, additional policy bits,
and warnings. [Command and output](COMMAND_REFERENCE.md#read-the-vbs-policy-reported-during-windows-boot) · [Windows TDH value maps](https://learn.microsoft.com/en-us/windows/win32/api/tdh/nf-tdh-tdhgeteventmapinformation)

The public inputs are the same three fixed System archives used for the
Wininit comparison. Two Windows 10 publisher manifests provide historical
field layouts and the VSM policy bit definitions. The hosted test also
compares the runner's System log with its own WPR capture. [System archive sources](#recorded-credential-guard-configuration-and-startup) · [Build 17134 Kernel-Boot manifest](https://github.com/repnz/etw-providers-docs/blob/d5f68e8acda5da154ab44e405b610dd8c2ba1164/Manifests-Win10-17134/Microsoft-Windows-Kernel-Boot.xml) · [Build 18990 Kernel-Boot manifest](https://github.com/repnz/etw-providers-docs/blob/d5f68e8acda5da154ab44e405b610dd8c2ba1164/Manifests-Win10-18990/Microsoft-Windows-Kernel-Boot.xml)

On 2026-12-04 KST, Windows 11 build 28000.3501 and Windows Server 2025
build 26100 tested commit `d14a37e`. Both passed 450 parser checks and 64
VBS attribution, reason and policy-bit cases. The three public archives
yielded the same per-archive receipt sets on both systems. One of the
server's three original policy records matched its WPR boot and reported
enabled VBS. The reader left the other two unassociated with that capture. [Windows Server run](https://github.com/kernullist/kn-live-dbg/actions/runs/47198532592)

Across the three public archives, six original event 153 records reported
registry-enabled VBS with policy word `0x2283`. Its five bits specify VBS
enabled, VSM required, HVCI, boot-chain soft signer enforcement and Measured
Launch. The other four originals reported disabled VBS and policy word zero.
In the six enabled boots, Wininit recorded Credential Guard configuration
zero five times and configuration two followed by a successful start once.
Pairing records carrying different computer names from the same archive
preserved both endpoints and withheld the association.

A local System log contained 65 original boot and policy pairs under four
computer names. All 65 policy records reported disabled VBS. Across those
ranges the full export reproduced all 220 live XML records. A filtered export
retained the same 130 endpoints and 77 of the 90 intervening records. The
seven omitted EventLog 6008 records and six omitted 6013 records left gaps
in nine intervals. The reader identified the first missing number in each,
retained the observed policy, and found all 65 intervals continuous in the
full export. All 130 results replayed against the unrelated public ETL.
None of the seven distinct saved ETLs checked locally supplied a matching
computer for these boots.

On Windows 11, the documented command ran in PowerShell 5.1 and 7. The
eleven preceding platform reports and their replays matched the previous
executable byte for byte. A ten-file request exercised ten independent
pin failures and forty output aliases. Thirty concurrent replays preserved
the receipts for three different selections. The Windows manifests and
constructed inputs cover warning 156. An original event 156, evidence of VBS
execution at trace end, and VTL visibility remain open.

## Recorded Credential Guard configuration and startup

`tools/test-etl-wininit.py` compares selected records with the native
Windows Event Log fields and the SHA-256 of each original rendered XML.
An independent Windows TDH reader checks the ETL's computer, boot,
capture start and end. The hosted `etl-ci-policy` workload also compares
the runner's System events with its own WPR capture. Test cases exercise
per-record attribution in mixed selections, absent records, unknown
configuration values, pin changes, damaged archives, concurrent writers
and redirected output. [Command and output](COMMAND_REFERENCE.md#read-credential-guard-configuration-and-startup-records)

Three public System archives supply an actual successful startup, current
three-field configuration records and older two-field configuration records.
The test checks the full files at fixed revisions and SHA-256 values before
selecting records. A separate public ETL supplies a repeatable comparison
with a different computer. [Windows 11 System archive](https://github.com/AndrewRathbun/DFIRArtifactMuseum/blob/b26e860e0168a47870da9ce8e7681b87691c7ab7/Windows/EventLogs/Win11/TheTechHiveScenario/System.evtx) · [Velociraptor System archive](https://github.com/Velocidex/velociraptor/blob/2aa234ceceda1016f22fa580458f9464105793ee/artifacts/testdata/files/RDPAuth_System.evtx) · [EVTX reader System archive](https://github.com/omerbenamram/evtx/blob/93fd7e045150be88243761d6eed372c2cfc09666/samples/system.evtx)

The parser tests cover version-zero payload layouts in the installed
provider and two Windows 10 manifests. These include the older `Level`
field on 13 and 15, and the required error values on 16 and 17.
[Build 17134 manifest](https://github.com/repnz/etw-providers-docs/blob/d5f68e8acda5da154ab44e405b610dd8c2ba1164/Manifests-Win10-17134/Microsoft-Windows-Wininit.xml) · [Build 18990 manifest](https://github.com/repnz/etw-providers-docs/blob/d5f68e8acda5da154ab44e405b610dd8c2ba1164/Manifests-Win10-18990/Microsoft-Windows-Wininit.xml)

On 2026-12-04 KST, Windows 11 build 28000.3501 and Windows Server 2025
build 26100 ran x64 Release commit `287d84d`. Both reproduced the same three
source receipts for the eleven public records. In the Windows 11 public
archive, a configuration value of 2 preceded a successful startup by
6.1147 ms on the same computer. The other two public archives held four
two-field configuration records. None of the eleven belonged to the
computer in the public ETL. [Windows Server validation run](https://github.com/kernullist/kn-live-dbg/actions/runs/47190083221)

The local Windows 11 archive contained 63 configuration records and one
secure-kernel absence record. Windows recorded configuration value 2 only
once, 12.1 µs before the absence report. On Server, one of three actual
configuration records matched the computer and boot window of a fresh WPR
capture. The other two came from the same computer outside that window.
Original events 16 and 17 were unavailable in these archives. Their
payloads and failure meanings were checked with manifest-based controls.

Both hosts passed the 408-check event parser suite, 31 Wininit attribution
and selection cases, ten independent pin failures and forty redirected
output cases. On Windows 11, a saved ETL without a computer row left both
selected original events unattributed. Six permutations of a genuine
Wininit event, an unrelated boot record and a missing record reproduced
one partial receipt. The documented command ran in PowerShell 5.1 and 7.
Ten genuine files composed a v11 report, and all ten previous platform
reports and their replays matched the previous executable byte for byte.
Thirty concurrent replays preserved three distinct selections and the
original archive.

## Recorded Code Integrity file evaluations

`tools/test-etl-ci-evaluation.py` compares every reported record with
the original Event Log properties and rendered XML. An independent Windows
TDH reader checks the saved ETL's computer and time bounds. The test uses
a private copy of a resource-only DLL with no entry point, imports, TLS or
executable sections. A control child loads it. A second child sets its own
Microsoft-only binary signature policy before attempting the same bytes.
The test exports the resulting Code Integrity activity and checks the
decision and detail separately, including exports retaining just one side.
The hosted `etl-ci-policy` workload performs the attempt during its WPR
capture. Manifest controls use the installed provider's field definitions.
[Command and output](COMMAND_REFERENCE.md#read-a-recorded-code-integrity-file-evaluation) · [Windows process signature policy](https://learn.microsoft.com/en-us/windows/win32/api/winnt/ns-winnt-process_mitigation_binary_signature_policy)

On 2026-12-04 KST, Windows 11 build 28000.3501 and Windows Server 2025
build 26100 ran the x64 Release reader from `9ecb17c`. On both hosts the
control process loaded the resource DLL and the restricted process received
Windows error 577. Windows recorded a 3033 file decision and a 3089 unsigned
detail with the same activity ID. Selecting either record reproduced both.
On Server, both timestamps fell inside the WPR capture and the recorded
computer matched the original ETL CPU row. Each host passed 214 checks
against 20 installed manifest templates. Each also detected nine independent
input-pin failures and protected all nine inputs in 36 output-alias cases.
[Windows Server validation run](https://github.com/kernullist/kn-live-dbg/actions/runs/47182160650)

A separate Windows 11 archive contained five 3004 file decisions and
thirteen 3089 signature details. All five file records named executables.
Each had one detail at index zero, verification error 12 and two 48-byte
TBS hashes. Eight details had no supported file decision in the export.
Reading their activities again from the original channel found six 3002
events and two 3005 events. The reader retained those event IDs and their
record numbers and left the file evaluation unresolved. Successful kernel
driver load and the signer at load time still require a driver-specific record.
The flat-hash comparison for 3076 and 3077 used controlled manifest inputs.

On Windows 11, nine genuine files composed one replayable platform report.
The documented command ran in PowerShell 5.1 and 7. One report and its
replay for each of the nine earlier platform versions matched the previous
executable byte for byte. Thirty concurrent replays of three selections
preserved their respective receipts and the original archive.

## Membership in supplied driver catalogs

The `etl-driver-metadata` workload compares the reader with .NET
SignedCms and an independent ASN.1 reader. The fixtures include the four
architectures in the publisher-pinned Wintun 0.14.1 archive and catalog
members from the Windows installation under test. The product reads the
explicit catalog supplied with the case. The test can locate the installed
catalog for an inbox fixture. Cross-paired files, damaged signatures,
receipt replay and output aliases exercise the partial and failure paths.
[Publisher's archive and SHA-256](https://www.wintun.net/) · [Command and output](COMMAND_REFERENCE.md#verify-a-driver-against-a-supplied-catalog)

On 2026-12-04 KST, Windows 11 build 28000.3501 and Windows Server 2025
build 26100 reproduced the same four v9 catalog receipts, five v8 embedded
signature receipts and four v7 driver build receipts from the source tree
of `62d5a91`. All twelve cross-architecture driver/catalog pairs returned
`no_matching_catalog_member`. [Windows Server validation run](https://github.com/kernullist/kn-live-dbg/actions/runs/47173394651)

| Wintun driver | Matching signed catalog entries |
| --- | --- |
| AMD64, x86 | One per file. Its identifier and signed image digest both used SHA-1. |
| ARM64, ARM | Two per file. One carried a SHA-256 identifier and signed image digest. The other carried a SHA-1 identifier. |

All four catalog signers used SHA-256. Each driver and catalog also had a
whole-file SHA-256 pin for replay. On both hosts, `null.sys`, `npsvctrig.sys`
and `beep.sys` had empty PE certificate tables and two matching signed
catalog entries each. In the server's own WPR trace, `null.sys` loader
record 1118 matched the supplied file on all six build fields. Its catalog
verified and the platform result was `available`. The signer at load time,
chain trust and trusted timestamp remain unknown.

Both hosts withheld membership for a damaged catalog signature and for a
changed signed image digest even with a second matching row. Both passed
four catalog format and size controls, eight incorrect input pins, 32 output
aliases and replay after a writer released the catalog. On Windows 11, the
documented command replayed in PowerShell 5.1 and 7. Eight genuine input files
preserved the earlier platform evidence, and ten complete v8 reports and
their replays matched the previous executable byte for byte. Separate
original signed catalogs exercised the nested content comparison locally.
Coverage of a naturally nested catalog signature remains open.

## Embedded signatures of supplied driver files

The `etl-driver-metadata` workload also runs
`tools/test-etl-driver-signature.py`. A separate .NET PEReader and
SignedCms reader extracts each original certificate table, signed image
digest, signer certificate and nested message. The comparison uses four
pinned Microsoft driver files and the dual-signed Dia2Lib assembly from
the locked TraceEvent dependency. Controls exercise damaged primary and nested signatures,
changed file data, unsigned inputs, incomplete tables, receipt replay and
input/output aliases. [Command and output](COMMAND_REFERENCE.md#verify-the-embedded-signature-of-a-driver-reference)

On 2026-12-04 (KST), Windows 11 build 28000.3501 and Windows Server
2025 build 26100 ran the x64 Release reader from `358b27e`. Both hosts
produced the same v8 source evidence SHA-256 for each of five reference
files. All four driver signatures verified. They shared the signer common
name `Microsoft Windows` across three distinct certificate SHA-256 values. The
two `disk.sys` files still differed from their respective ETL records in
checksum and version. The `partmgr.sys` and `volmgr.sys` files matched all
six recorded fields. The unrelated Dia2Lib reference had a SHA-1 primary
signature and a SHA-256 nested signature. Each used a different certificate
with the common name `Microsoft Corporation`. [Windows Server validation run](https://github.com/kernullist/kn-live-dbg/actions/runs/47165541987)

Both hosts returned partial reports for all four changes to test copies.

| Change | Signed image digest matched the file | CMS signature verified |
| --- | --- | --- |
| File description changed | No | Yes |
| Primary signature damaged | Yes | No |
| Signed image digest changed | No | No |
| Nested signature damaged | Yes for both messages | Yes for the primary, no for the nested signer |

Both hosts also checked an unsigned file, ten certificate table boundary
cases, seven incorrect input pins and 28 attempts to redirect output to
an input. The hard-link tests use private copies, which lets the fixtures
and temporary directory reside on different volumes. Windows 11 reproduced
the preceding reader's v1 through v7 output on the tested inputs. A request
with seven genuine input files preserved the recorded boot, kernel, CPU,
CI policy, WHQL and driver evidence. The command example replayed the
same partial report in PowerShell 5.1 and 7. Certificate chain trust,
trusted timestamps and the signer at capture time remain unmeasured.

## Individual driver versions in saved ETLs

`tools/test-etl-driver-metadata.py` compares original loader and merge rows
in three pinned public ETLs with Windows TDH and Microsoft TraceEvent.
Four separately pinned driver files supply PE headers, RSDS records and
Windows fixed file versions. The test replays receipts, including partial
reports, and checks independently changed PE fields, conflicting resource
languages, missing rows and input/output file aliases. The
`etl-driver-metadata` workload also tests 32-bit and 64-bit loader layouts
and ambiguous merge records. All comparisons use saved files.
[Command and output](COMMAND_REFERENCE.md#read-a-driver-version-from-a-saved-etl)

On 2026-12-04 (KST), the x64 Release reader at `9f7513a` ran on Windows 11
build 28000.3501 and Windows Server 2025 build 26100. Both hosts produced
the same source evidence SHA-256 for each of the four comparisons below.
Windows TDH confirmed eight original v3 loader rows. Microsoft TraceEvent
confirmed the merge version on each rundown-start row. All eight loader
rows recorded signing level 0 and type 1. None of the four rundown-end rows
had a co-timed file version.
[Windows Server validation run](https://github.com/kernullist/kn-live-dbg/actions/runs/47154985210)

| ETL build | Driver | Recorded binary version | Reference fixed version | PE checksum, recorded / reference | Result |
| --- | --- | --- | --- | --- | --- |
| 18362 | `partmgr.sys` | 10.0.18362.145 | 10.0.18362.145 | 221439 / 221439 | All six fields agreed |
| 18362 | `disk.sys` | 10.0.18362.1 | 10.0.18362.2158 | 128598 / 143009 | Checksum and version differed |
| 22000 | `volmgr.sys` | 10.0.22000.348 | 10.0.22000.348 | 154519 / 154519 | All six fields agreed |
| 22000 | `disk.sys` | 10.0.22000.1 | 10.0.21390.1 | 123314 / 179562 | Checksum and version differed |

Both `disk.sys` references shared the recorded image size, COFF stamp and
RSDS GUID and age for their respective traces. The ETL from build 22623
had no qualifying loader rows and insufficient coverage. The four genuine
version resources had 4 to 16 trailing zero bytes beyond the declared root
length. Controlled copies exercised nonzero trailing data and conflicting
language versions. Both hosts passed 65 record checks, eight CPU pointer
width checks and 28 attempts to redirect output to an input file. The
32-bit and v2 loader cases used controlled rows. Capture-time file hashes
and signer identities remain unknown for these traces.

Windows 11 also replayed v1 through v6 reports byte for byte against the
preceding reader. A seven-file request preserved the existing boot, kernel
PE/PDB, processor, policy and WHQL evidence while adding the selected
driver comparison. PowerShell 5.1 and 7 reproduced the same receipt for
the documented `disk.sys` mismatch.

## Archived WHQL boot signing requirements

`tools/test-etl-whql.py` compares each selected CodeIntegrity/Operational
record with Get-WinEvent's typed fields and XML. Windows TDH supplies the
original ETL header times and computer row. The `etl-whql` workload runs the
same comparison against its own WPR trace on Windows Server. It also replays
the source receipt and checks malformed selections, conflicting saved reports,
incomplete enumeration and output handles that alias input files.
The public-content checks cover original Code Integrity XML and detached
record IDs in renamed UTF-8 and UTF-16 excerpts.
[Command and output](COMMAND_REFERENCE.md#read-the-whql-driver-signing-requirement-for-a-recorded-boot)

On 2026-12-04 (KST), the x64 Release reader at `9d0a55f` was checked on
Windows 11 build 28000.3501 and Windows Server 2025 build 26100. Each host's
archive supplied eight version-0 events, all 3085. The reported settings,
exemption and timestamp matched Get-WinEvent for all 16 selected records.
[Windows Server validation run](https://github.com/kernullist/kn-live-dbg/actions/runs/47143646970)

| Original trace | What the saved records established |
| --- | --- |
| Windows 11, private user-mode trace | Seven timestamps preceded the ETL's recorded boot. One fell between boot and trace start, 6.092 seconds after the start recorded by Kernel-General event 12. The trace had no computer row, so all eight boot settings remained unknown. |
| Windows Server, same-run WPR trace | One 3085 matched the computer and boot interval and yielded `false`. Two records fell outside the interval and five had a different computer name. All seven yielded `null`. |

Both hosts passed 35 computer, time, coverage and archive-history cases.
The reboot and Code Integrity parser suite passed all 333 checks on both.
Controlled records exercised
3084, agreement, contradictions in either order, ambiguous records and
incomplete enumeration. Windows 11 also replayed v1 through v5 reports
byte for byte against the preceding reader. A six-input request preserved
the matching kernel image and PDB evidence. All 24 output-alias checks
preserved their inputs. Windows PowerShell 5.1 and PowerShell 7 replayed
the documented example with the same receipt.

## Archived Code Integrity policy loads

`tools/test-etl-ci-policy.py` reads selected events from an archived
CodeIntegrity/Operational log using Get-WinEvent, compares their typed fields
with the native report, and checks the original ETL computer and three
FILETIMEs with Windows TDH. The `etl-ci-policy` Windows workload also records
an owned WPR trace on the same run. The XML controls cover event 3099 versions
0 through 2, invalid lengths, duplicate fields and conflicting templates.
[Command and output](COMMAND_REFERENCE.md#compare-an-archived-code-integrity-policy-load-with-a-saved-etl)

On 2026-12-04 (KST), the x64 Release reader at `443a4a6` was checked against
each host's own archive. Get-WinEvent and the native reader agreed on every
selected record. TDH independently supplied the original header times and
computer row when present. [Windows Server validation run](https://github.com/kernullist/kn-live-dbg/actions/runs/47133596710)

| Reader and trace | Archived records | Comparison with the trace |
| --- | --- | --- |
| Windows 11 28000.3501, user-mode ETL | 8 version-2 records, 3 policy GUIDs | All 8 retained their policy fields. The ETL had no computer row. Five timestamps preceded its recorded boot and three fell between boot and trace start. |
| Windows Server 2025 build 26100, same-run WPR trace | 8 version-2 records, 3 policy GUIDs | Three matched the recorded computer and time interval. Five fell outside the interval. |

All eight Windows 11 records had zero status, a 32-byte policy hash and the
high bit set in the first option word. A trace from a different computer
returned a computer mismatch. Both hosts passed 24 ETL boundary cases and
300 parser checks across policy and reboot records. Version 0 and 1 policy
layouts were exercised with controlled XML and typed properties. The
archived policy events available on both hosts were version 2.

On Windows 11, the previous reader produced byte-identical reports and
replays for v1 through v4. The five-input request preserved the matching
kernel image and PDB comparison. Twenty redirected-output checks protected
all five inputs. An open writer prevented EVTX verification, and the
original receipt replayed after the writer closed. PowerShell 5.1 and 7
both replayed the documented example.

## CPU vendor identifiers in saved ETLs

The `etl-cpu-vendor` workflow checks each original SystemConfig v2 processor
row against its Windows TDH index and payload hash. A separate Microsoft
TraceProcessor reader returns the recorded vendor identifiers. In the 428-byte
layout, the producer places the vendor in the final 16 UTF-16 code units. TDH
labels an earlier field `VendorIdentifier`. The regression compares copies of
a public ETL with changes at each location. The workflow also records an owned
trace and compares it with the same machine's per-processor registry values.
[Microsoft TraceProcessor vendor property](https://learn.microsoft.com/en-us/dotnet/api/microsoft.windows.eventtracing.metadata.iprocessor.vendor?view=trace-processor-dotnet-1.0)

On 2026-12-03 the x64 reader at `9107c0f` replayed the same source receipts on
Windows 11 build 28000.3501 and Windows Server 2025 build 26100. The first
and last row numbers below refer to the original ETL. Each reported identifier
matched Microsoft's processor metadata, and Windows TDH independently verified
each processor index and payload hash. [Windows Server processor validation](https://github.com/kernullist/kn-live-dbg/actions/runs/47125189831)

| Source ETL (Windows build) | Processor count in header | Processor rows | First / last row | Common vendor ID |
| --- | ---: | ---: | --- | --- |
| TaskbarLatency (18362) | 8 | 8 | 849109 / 849140 | `GenuineIntel` |
| SimpleAllocator (22000) | 12 | 12 | 130009 / 130020 | `GenuineIntel` |
| krabsetw (22623) | 32 | 0 | — | Unknown |

The Windows 11 reader's two logical processors reported `AuthenticAMD` in
the local registry. The Windows Server run also recorded its own ETL. All four
processor IDs were `GenuineIntel` in the ETL, Microsoft TraceProcessor and
the registry read before and after the recording.

Both hosts passed 30 layout and attribution cases, including a constructed
32-bit header, and four controlled ETL copies. Changing only the TDH-labelled
field kept the reported vendor unchanged. Changing one of twelve recorded
vendor IDs produced a per-index
difference and no common ID. Changing all twelve produced `AuthenticAMD`.
The fourth copy preserved a quoted, non-ASCII identifier. On Windows 11,
the four earlier option combinations and their receipt replays matched
`4764bf6` byte for byte for all three public traces.

A separate Windows 11 replay of the PerfView two-container trace (build
17763) found `GenuineIntel` in original rows 109023 and 109024. Both row
hashes matched TDH. The file lacked virtualization and boot configuration
records, so the platform report remained partial and its receipt replayed
with exit 1. [Original PerfView trace](https://github.com/microsoft/perfview/blob/ea4e78e0e363a0838c963338619221f3e211ddb5/src/TraceEvent/TraceEvent.Tests/inputs/netcore.3.1.x64.twocontainers.etl.zip)

Run the following command in a shell with the x64 native reader, the platform
TDH helper and the two locked Microsoft test projects built. `--corpus` can
select an existing directory of the three pinned ETLs. Add `--baseline-exe`
to compare earlier reports and replays byte for byte, or `--record-system`
from an elevated shell for the same-run capture.

```powershell
python -I -B tools/test-etl-cpu-vendor.py --exe x64/Release/KnLiveDbg.exe --oracle .build/etl-platform-rows.exe --typed .build/traceprocessor-ready-test/bin/TraceProcessorReadyTest.exe --merge-dll .build/traceevent-switch-test/bin/amd64/KernelTraceControl.dll --download
```

## Kernel builds and symbol files in saved ETLs

The `etl-kernel-build` workflow builds the x64 reader and a separate reader
using Microsoft's TraceEvent library. It compares their original loader,
ImageID and RSDS observations in the pinned TaskbarLatency and SimpleAllocator
traces, then checks the corresponding PE and PDB files from Microsoft's public
symbol server. The test fixes the lengths and SHA-256 digests of all four
reference files. The third trace, from krabsetw, provides the missing-record
control. [Original ETL inputs](#platform-evidence-in-three-saved-etls)

On 2026-12-03 the x64 reader at `f1fb70f` produced the same receipt for
each PE/PDB pair on Windows 11 build 28000.3501 and Windows Server 2025 build 26100.
Microsoft TraceEvent independently read the same loader, ImageID, RSDS,
system-directory and volume-mapping payloads. The table gives the original
record numbers in each ETL. [Windows Server kernel build replay](https://github.com/kernullist/kn-live-dbg/actions/runs/47116458241)

| Trace (Windows build) | Loader records | ImageID records | RSDS records | System directory / volume mapping |
| --- | --- | --- | --- | --- |
| TaskbarLatency (18362) | 299, 849195 | 295, 849191 | 296, 849192 | 5 / 9 |
| SimpleAllocator (22000) | 367, 130062 | 363, 130058 | 364, 130059 | 5 / 10 |

SimpleAllocator also recorded two mappings of `ntoskrnl.exe` in a user
process. The reader excluded both from the kernel match. The PDB Info age
was 2 for TaskbarLatency and 5 for SimpleAllocator. In both cases the DBI
age, the PE CodeView age and the ETL RSDS age were 1. Microsoft DIA
confirmed each PDB's GUID and link age. Windows `symchk` accepted both
PE/PDB pairs locally. The krabsetw trace (build 22623) contained no kernel
loader record and yielded no kernel identity.

Both hosts passed 30 kernel record selection cases and eight PDB file
controls. On Windows 11, adding bytes to a copy of the PE preserved its
recorded build identifiers and changed its supplied-file SHA-256 and receipt.
The exact image and PDB bytes present at capture time remain unknown. For
all three ETLs, both the single-file and boot-event reports and their receipt
replays matched `8372d5b` byte for byte.

With the native and TraceEvent readers built, run the comparison from the
repository root. Supply `--corpus` and `--artifacts` to read existing local
copies. With `--baseline-exe`, the test also compares the previous single-file
and boot-event outputs byte for byte.

```powershell
python -I -B tools/test-etl-kernel-build.py --exe x64/Release/KnLiveDbg.exe --oracle .build/traceevent-switch-test/bin/TraceEventSwitchTest.exe --download
```

## Windows boot versions from a saved System event

The `etl-boot-revision` workflow builds the x64 reader, an independent TDH
reader and a recorder for an owned user-mode ETL. It exports the original
Kernel-General boot records from the runner's System log. The test checks
the source header's boot FILETIME and the CPU row's computer name against
the selected event with TDH. It also reads the archive with PowerShell.

The private-session control has a real boot timestamp and no CPU computer
row. The kernel control uses a named WPR session with process/thread
events and system configuration. It requires a match against the original
boot record and its QFE. The suite exercises one-tick differences,
different computers on the same build, mixed loggers, missing rows,
conflicts, loss, invalid pins and output aliases. Each run keeps its ETL
and event archive in a temporary directory.

On 2026-12-03 the x64 reader at `1ed40d8` matched a Windows Server 2025
kernel ETL to the boot event for build 26100. The original header's boot
FILETIME and the CPU row's computer name agreed with the archive. The event
supplied QFE 33828. Selecting an earlier boot on build 26100 returned
`recorded_boot_time_mismatch` and failed to replay the current boot's
receipt. The run also passed 18 controlled cases, including a synthetic
32-bit header and CPU row. [Windows Server boot comparison](https://github.com/kernullist/kn-live-dbg/actions/runs/47107050541)

On Windows 11, three archived boot events all reported 28000.3501 with
three different start times. An owned user-mode ETL matched the latest
boot time and build. It contained no CPU computer row, so
`servicing_revision_at_boot` was null. Selecting the previous boot
produced a time mismatch. Windows PowerShell 5.1 and PowerShell 7 returned
the same partial receipt using alternate paths to both inputs. The receipt
also replayed through the original paths.
For the public ETLs from builds 18362, 22000 and 22623, each single-file
platform report and its replay output matched `f1f3f80` byte for byte.

From an x64 Visual Studio developer shell, build the TDH helper as shown
under [saved ETL platform validation](#platform-evidence-in-three-saved-etls).
The following commands exercise the private-session path. Add
`--with-kernel` in an elevated shell for the WPR comparison.

```powershell
cl /nologo /EHsc /std:c++17 /O2 /DNOMINMAX /DUNICODE /D_UNICODE tools\etl-statement-capture.cpp /Fo.build\etl-boot-capture.obj /Fe.build\etl-boot-capture.exe
python -I -B tools/test-etl-boot-revision.py --exe x64/Release/KnLiveDbg.exe --oracle .build/etl-platform-rows.exe --capture-exe .build/etl-boot-capture.exe
```

[Saved boot event command](COMMAND_REFERENCE.md#match-a-saved-etl-to-a-windows-boot-event)

## Platform evidence in three saved ETLs

The x64 Release reader on Windows 11 build 28000.3501 read three pinned
public captures on 2026-12-03. A separate Windows TDH reader looked up the
named properties in the original events and checked the record positions,
payload lengths and hashes from the product report.

| Capture | Recorded Windows build | Processors in header | Original records | Platform observations |
| --- | ---: | ---: | ---: | --- |
| TaskbarLatency | 18362 | 8 | 1,093,447 | AMD64, eight feature masks, Secure Boot on, VBS and HVCI off |
| PerfView SimpleAllocator | 22000 | 12 | 418,378 | AMD64, twelve feature masks, Secure Boot and VBS on, HVCI off |
| krabsetw PowerShell | 22623 | 32 | 114 | Header only, rotating file. CPU architecture and security configuration unobserved |

The previous reader built from `bd76ce6a` produced byte-identical compiled
capabilities and v1 saved-file reports on this PC. All three v2 reports
replayed with their own source receipts. Thirteen layout controls exercised
short and unsupported rows, conflicting observations, mixed logger IDs,
processor indices, incomplete coverage and a 32-bit header. The servicing
revision of each source remains unknown. These tests exercise saved-file
reading. Live hardware and driver behavior on the originating builds still
require their own validation.

Windows Server 2025 build 26100.33828 reproduced all three source evidence
digests from Windows 11 build 28000.3501. Both readers reported complete
platform rows for TaskbarLatency and SimpleAllocator and a partial result for
the PowerShell file. The hosted build used the same compiler inputs and tests
as `534f1df3`. [Windows Server replay](https://github.com/kernullist/kn-live-dbg/actions/runs/47098620131)

On Windows 11, `tracerpt` independently counted four hard faults, 1,717 disk
I/O events, 5,496 CPU samples and zero context switches in the SimpleAllocator
file. All four counts agreed with the existing v1 probe. The documented
PowerShell example reproduced the source receipt in Windows PowerShell and
PowerShell 7. The compiled matrix check and both restricted-mode named-file
checks also passed.

The manual `etl-platform` workflow builds the native reader and its TDH
comparison and downloads the same content-pinned captures. For a local run,
use an x64 Visual Studio developer shell. The test downloads its inputs into
a temporary directory and deletes them at the end.

```powershell
$null = New-Item -ItemType Directory -Force .build
cl /nologo /EHsc /std:c++17 /O2 /W4 /WX /DNOMINMAX /DUNICODE /D_UNICODE tools\test-etl-platform-rows.cpp user\EtlPlatform.cpp /Fo.build\ /Fe.build\etl-platform-rows.exe
python -I -B tools/test-etl-platform.py --exe x64/Release/KnLiveDbg.exe --oracle .build/etl-platform-rows.exe --download
```

[Saved ETL platform command](COMMAND_REFERENCE.md#read-platform-evidence-from-a-saved-etl)

## Kernel pool lifetimes across repeated file work

Build the Release pool reader as shown in the command reference. From an
elevated Windows shell, the following test records one private WPR trace.
Use a new directory with `--keep` to retain the ETL and reports for replay.

```powershell
python -I -B tools/test-pool-lifetimes.py --adapter .build/traceprocessor-pool/TraceProcessorPool.zip
```

The file work reads twelve logical inputs during warmup and each of four
steady rounds. It exercises immediate close, a warmup cache, deferred
close and retention through the end of tracing. The test also reverses the
inputs in one steady round, moves a marker to another thread, records work
from a process that predates the trace, omits an end marker and requests a
followup longer than the trace. The interval controls independently specify the
bytes expected at each cutoff and the frees observed after that cutoff.
[Operator procedure](COMMAND_REFERENCE.md#compare-kernel-pool-lifetimes-across-repeated-work) · [Test](../tools/test-pool-lifetimes.py)

On 2026-12-03, Windows Server 2025 build 26100 recorded 88,146 pool
intervals and 3,629 process and thread lifecycle events. The reader
excluded 1,944 intervals without an allocation timestamp. Each eligible
worker completed the same file reads. The test required at least 100 ms
across its four steady rounds and 75 ms of followup after cleanup.

| File handle lifetime | Pool allocations selected | Freed after followup but before trace end | No free observed by trace end |
| --- | ---: | ---: | ---: |
| Close after each read | 761 | 49 | 24 |
| Keep the warmup handles until cleanup | 735 | 13 | 10 |
| Close all held handles after followup | 769 | 250 | 34 |
| Hold handles through trace end | 787 | 0 | 302 |

All selected allocation timestamps were trace-relative. A separate query
against the same TraceProcessor table reproduced the converted marker
times, every per-round count and byte total, and all five free outcomes.
The four ineligible workloads produced no pool groups. Asking for a
longer followup suppressed the findings. A separately hashed copy of the
ETL with one declared lost event returned `partial` with `trace_loss`
and no pool groups. WPR returned to its initial idle state after recording.
[Windows Server run](https://github.com/kernullist/kn-live-dbg/actions/runs/47086452597)

Only the worker that held handles through trace end had a tag meeting
the repeated-retention criteria in this recording. In an earlier run,
the worker that closed its handles after followup also had a qualifying
tag. Assigning a pool allocation to a particular handle or driver, or
establishing that the allocation became unreachable, requires evidence
beyond the thread and time interval. [Earlier Windows Server run](https://github.com/kernullist/kn-live-dbg/actions/runs/47085249992)

On 2026-12-03 (KST), Windows 11 build 28000 denied the non-elevated WPR
start with HRESULT 0x80070005. The local check exercised the file
workloads and the interval controls. A pinned invalid ETL produced a
reproducible unavailable-reader receipt.

## Competing explanations for kernel pool lifetimes

The controlled intervals include two groups with identical per-round
allocation totals, outstanding bytes and free totals. Swapping the frees
of two equally sized birth cohorts changes which steady round supplies
the observed late releases. The checks also cover coincident intervals,
different enumeration orders, warmup-only allocations and steady
allocations without a recorded free. On Windows 11 build 28000 the
non-elevated test exercised these controls and reproduced an archived
unavailable-reader report with the original adapter.
[Diagnosis procedure](COMMAND_REFERENCE.md#compare-explanations-for-a-kernel-pool-allocation-group) · [Interval controls](../tools/test_pool_diagnosis.py)

On 2026-12-03, Windows Server 2025 build 26100 recorded 91,747 pool
intervals during the file workload. The table shows one selected tag and
pool type per activity. Group indices are zero-based within each activity.
The last two columns count allocations born during the steady rounds and
exclude warmup births.

| File handle lifetime | Allocations across all groups on the worker | Group index / group count | Freed after followup | No free observed by trace end |
| --- | ---: | ---: | ---: | ---: |
| Close after each read | 726 | 3 / 9 | 0 | 0 |
| Keep the warmup handles until cleanup | 735 | 0 / 9 | 0 | 0 |
| Close all held handles after followup | 820 | 1 / 11 | 48 | 0 |
| Hold handles through trace end | 782 | 1 / 10 | 0 | 48 |

The selected cache group's warmup allocations accounted for the bytes at
every cutoff. The group in the delayed-close activity had steady births
with observed later frees. The group in the held-handle activity met the
repeated-retention criteria and its eventual release remained unresolved.
The immediate-close group met none of the three observed patterns. All
four diagnoses left reachability and deliberate resource exhaustion open.

A separate query of the same SDK table checked every count and byte total
in the 100 cells across four groups, five birth rounds and five free
outcomes. For each nonempty cell it also reproduced the representative
interval and the number of rows matching its times and size. Declared
event loss, a short followup, an absent group and a marker from another
thread each yielded a partial diagnosis with no hypotheses. PowerShell
5.1 and 7 reproduced the documented procedure on the measured ETL.

With the published v1 adapter, the original and current commands produced
byte-identical reports and write and replay receipts for the held-handle
activity, an incomplete activity and an invalid ETL. The new adapter
also reproduced the v1 projections in those cases.
[Windows Server run](https://github.com/kernullist/kn-live-dbg/actions/runs/47091863990)

## Mutex ownership changes on Windows

On Windows build 28000 the x64 Release controller observed one named
mutex and one inherited unnamed mutex across five WCT rounds. A parent
and a separate child exercised the following sequence. The test changed
state only after receiving a complete round from the collector.

| Round | Owner or state reported for both objects | Independent application evidence |
| --- | --- | --- |
| 1 | Parent thread | Parent created both mutexes with initial ownership |
| 2 | Same parent thread | Between rounds the child acquired and released both objects and the parent reacquired both |
| 3 | Child thread | Both child wait calls returned success |
| 4 | Abandoned, no current owner | The child exited while holding both mutexes |
| 5 | Parent thread | Both parent waits returned `WAIT_ABANDONED` |

The ten before/after samples produced 20 slot observations. Sixteen
identified an owner generation. The six reported state changes each
have an outer time interval bounded by original samples. The handoff
between rounds 1 and 2 was visible only to the applications.

In a separate two-process wait, the WCT owner agreed with the PSS
samples on both sides of each of three queries. A single-root capture
preserved the unknown WCT owner alongside the independently observed
PSS owner. A shared owner did not associate an inherited unnamed mutex
with the named wait. A synchronization-only inherited handle, an event
and a missing handle exercised unavailable type and identity evidence.
When the test allowed only synchronization access on a live named mutex,
the PSS open returned Win32 error 5. Both ordinary and augmented WCT
returned just the waiting thread. Before the access change the ordinary
capture identified the mutex. At the command limit, 16 threads held
16 inherited mutexes across eight rounds. Replay verified all 256 owner
observations. Closing the output pipe after the first complete round
released the collector's named handles. The previous and current readers
produced 123 byte-identical reports for 41 archived receipts across five schemas.
[Windows regression](../tools/test-mutex-owner-history.py) · [Capture and replay](COMMAND_REFERENCE.md#sample-mutex-owners-around-a-wait-query)

## Observing an existing named mutex on Windows

On 2026-12-02 the x64 Release controller ran on Windows build 28000.
The operator supplied the name of an existing mutex. The applications
gave the controller no wait journal or handle. Each fixture independently
checked that a zero-time wait timed out before starting its blocking wait.
The two-process fixture also reported its eventual timeout or acquisition.

| Observed wait | Qualified mutex sightings | Verified owner generations |
| --- | ---: | ---: |
| One process waiting on a mutex in an unselected process, single root | 1 | 0 |
| Same wait with both processes selected, three rounds | 3 | 3 |
| Same wait with only a different mutex selected, two rounds | 0 | 0 |
| Two processes waiting on each other's mutex, three rounds | 6 | 6 |
| Two threads in one process, two rounds, complete 126-code-unit native name | 2 | 2 |

An unprefixed name and its `Local\` spelling identified the same selected
mutex. Replay counted each query once. With a stale peer creation time,
both queries identified the waiter and left the owner unknown. An unnamed
wait, a name at the 127-unit
boundary and a longer name sharing a selected 126-unit prefix yielded no
attribution. Opening a missing name returned Win32 error 2. Opening a
named event as a mutex returned error 6. With both name-recording options
enabled, replay rejected conflicting names for the same original WCT node.

In a separate capture the application closed its last handle after the
first complete round. An independent `OpenMutexW` still succeeded while
the collector held the mutex. After collection it returned error 2 and
the test created a new mutex with the same spelling. Closing the output
pipe mid-capture also released the object. These observations bound the
lifetime of the object held by this collector. Its creation time and the
owner between samples remain unknown. [Windows test](../tools/test-retained-mutex-waits.py)

The previous and current readers returned byte-identical assessments,
diagnoses and investigations for 39 archived captures across four WCT
schemas (117 reports). The two CLIs also agreed on the output bytes for
all three modes on an example of each schema. [Capture and replay](COMMAND_REFERENCE.md#observe-a-wait-on-an-existing-named-mutex)

## Simultaneous Waiting in a recorded kernel trace

On 2026-12-02 the x64 Release reader measured two threads from different
processes in the public TaskbarLatency ETL. Windows TDH decoded the source
records independently. One thread had nine qualified Waiting-to-Ready spans
and the other had thirteen. Their ten intersections totaled at least
8,594 ms. All ten pairs matched the independent calculation in both QPC
endpoints and all six switch/ready/dispatch record numbers. Changing the
native page size preserved all results. TDH also reproduced the command
hashes of four process-start records. [Original TaskbarLatency recording](https://github.com/randomascii/blogstuff/blob/138aae8b20e78183894612a1a7e98e2c8f293b29/TaskbarLatency/2019-09-08_22-34-56%20explorer%20jumplist%20delays.etl) · [Regression](../tools/test-scheduler-waits.py)

Two live mutex participants and their coordinator independently matched
the Windows launch commands. This Windows token received access denied
(Win32 5) when it tried to start a kernel scheduler session. The retry
journal was retained, the session query returned 4201 (instance absent),
and comparing the unrelated archived ETL produced no mutex attribution.
Recovery left a running private logger with the same name, path and GUID
intact after checking its mode. The previous reader and the new reader
returned byte-identical results for 18 existing native ETL pages and 20
mutex journal comparisons.
Data-only tests exercised matching and conflicting launch evidence, reused
TIDs, retried calls and uncertain clock offsets. [Collector and replay](COMMAND_REFERENCE.md#measure-simultaneous-scheduler-waits)

### Named mutex waits in a live kernel trace

On 2026-12-02, two fresh Windows Server 2025 build 26100 jobs ran commit
`20dd429`. Each captured a timed mutex retry between two owned processes.
A named intersection required both WCT queries to identify the expected mutex and owner within
the respective thread's Waiting-to-Ready interval. In each capture the two
witnessed pairs of wait calls belonged to separate attempts.

| Windows run | ETL buffers | CSwitch v5 records | Scheduler intersections | Intersections with both mutexes witnessed | Foreign matches |
|---|---:|---:|---:|---:|---:|
| [First capture](https://github.com/kernullist/kn-live-dbg/actions/runs/46781201496) | 36 | 8,454 | 11 | 2 | 0 |
| [Repeat capture](https://github.com/kernullist/kn-live-dbg/actions/runs/46782233553) | 35 | 7,301 | 11 | 2 | 0 |

The manually dispatched **Live Windows mutex comparison** builds the x64
Release reader, a TDH test reader and a locked Microsoft TraceEvent test
reader. It captures a fresh mutex retry on a Windows runner. The test
rechecks both launches, lifetime boundaries, clock offsets, scheduler events
and WCT names against their original records. A second mutex workload tests whether a different run
can be attributed to the first trace. The test also checks zero lost events
and buffers, retirement of the six participant and collector processes from
the two workloads, and a final session query of 4201 (instance absent).
Only counts and test status go to the job log. The ETL and journals stay
in the temporary test directory through replay.
[Workflow](../.github/workflows/live-mutex-scheduler.yml) · [Live comparison test](../tools/test-live-mutex-scheduler.py)

On Windows Server 2025 the system logger opened and closed cleanly. The first
two runs found 6,542 and 8,034 unsupported switches. The second capture contained
only CSwitch v5 with 28-byte payloads. TDH returned none of the twelve named
properties for its eight samples. The v5 check joins typed TraceEvent rows to
original callbacks by QPC, CPU and descriptor version, compares the first 64
native switch rows, and verifies their complete payload bytes. TDH supplies
ReadyThread and lifetime properties. Across two archived v4 ETLs the typed
reader and TDH independently agreed on 62,025 and 168,474 switches, including
the outgoing state and wait reason. Twenty earlier native ETL pages replayed
byte-for-byte. [Observed v5 descriptors](https://github.com/kernullist/kn-live-dbg/actions/runs/46777365284)

## Cooperative mutex waits on Windows

On 2026-12-02 the x64 Release controller and two owned Windows processes
recorded five cases. An independent calculation read the original WCT
query times and mutex-name bytes, the participants' wait calls and
returns, and the owner's release or final marker. It reproduced every
reported intersection after the processes exited.

| Workload | Participant observations | Common intervals |
| --- | --- | --- |
| One-way wait | Owner released and waiter acquired | 0 |
| Reciprocal waits | One wait timed out, then the other acquired | 1 |
| Timeout and retry on the same handle | Both sides timed out once and the new attempt acquired | 2, separated by the return and retry |
| Owner exited while holding the mutex | Waiter returned `WAIT_ABANDONED` and obtained ownership | 0 |
| Owner process interrupted during its own wait | Peer obtained abandoned ownership, interrupted call had no recorded return | 0, partial report |

The reciprocal waits overlapped for at least 1,257 ms in this run. The
retry produced separate lower bounds of 867 ms and 1,304 ms. In an earlier
capture WCT saw the first attempt only once. Replay retained its timeout
and reported an interval only for the second attempt. Cutting the final
run's journal during the retry preserved the completed first interval.

Two live controls checked the owner attribution. When one thread owned
two mutexes, the waiter stayed on the second after the first was released.
The WCT name comparison excluded the first mutex on both sides of its
release. In another
run the selected owner released its mutex, a third thread acquired it and
exited, and the waiter received `WAIT_ABANDONED`. WCT recorded that third
thread. Replay preserved the return and left the last owner's identity
unassigned. Different boots, wrong generations, foreign namespaces, a
changed native name and contradictory returns were also tested. These
measurements bound outstanding application calls on retained objects.
Kernel scheduler transitions and permanent deadlock remain open.
[Windows regression](../tools/test-mutex-waits.py) · [Capture and replay](COMMAND_REFERENCE.md#measure-overlapping-mutex-waits-and-their-outcomes)

For 34 earlier WCT inputs, 136 comparisons with the previous reader
produced identical output and exit status. The documented PowerShell
commands reproduced the retry, extracted both original streams and
replayed them separately. All 15 captured participant and collector
process generations had exited when checked.

## Waits between two Windows processes

On 2026-12-02 the x64 Release controller captured ten WCT series from
owned processes. Each participant supplied its own process and thread
creation times. A blocked mutex waiter acquired the peer's mutex after
release. In the reciprocal case, one finite wait timed out and released
its mutex, allowing the other waiter to acquire it. A second reciprocal
case passed through a local worker thread before reaching the peer. Both
paths replayed after the processes exited. A thread-handle wait completed
when its peer exited, and a synchronous window query returned the receiver's
expected text length. [Two-process regression](../tools/test-wait-processes.py)

The collector also recorded stale process and thread creation times, an
unselected mutex owner, exit during capture and a new capture after exit.
Replay preserved the gaps. Altered copies exercised access failures,
partial chains, contradictory thread ownership, a running endpoint,
alternating one-way paths and ambiguous or disjoint reader intervals.
The test compared wait outcomes in the applications with the recorded
dependencies. Those WCT-only recordings do not include an independent
resource lifetime or application wait interval. The cooperative mutex
measurements above supply both for named mutexes with participant records.
[Command and replay](COMMAND_REFERENCE.md#trace-a-wait-between-two-processes)

For 24 single-root and same-process receipts, the previous reader and this
revision produced 96 byte-identical outputs across assessment, diagnosis
and the two earlier investigation policies. The previous reader rejected the
new two-process schema. The documented PowerShell capture and investigation
also reproduced a one-way wait using the participants' reported identities.

## Windows signing evidence from archived image loads

On 2026-12-02 a Windows x64 NTFS fixture mapped two PE files with `SEC_IMAGE_NO_EXECUTE`. After the capture and packing directories were removed, the reader verified six retained `version.dll` references against an explicitly pinned Microsoft catalog and four `python.exe` references against the Python Software Foundation's embedded signature. Only the original stream and its hard link in each cohort acquired signer-backed edges. Windows SDK SignTool also verified both signatures. The hash of every byte in the tested Python executable matched the member in the 3.12.10 x64 embeddable distribution. GnuPG verified the distribution's detached signature with Python's listed Windows builder key. [Windows regression](../tools/test-timeline-windows-signature.py) · [Python release files](https://www.python.org/downloads/release/python-31210/) · [Builder key](https://www.python.org/downloads/metadata/pgp/)

The replay distinguished a different verified leaf from an untrusted catalog member, a wrong catalog pin and an unavailable catalog. An ordinary text reference yielded an unresolved PE verification. The ACL-only and EFS tests each stopped the actual verification process while it held the complete temporary image. A second reader could not open it, the encryption attribute matched the store, and process termination removed the file. Concurrent readers preserved the archive and catalog. The observations cover the replay host's trust cache and a controlled user-mode fixture. Trust at load time, live driver callback delivery and executed memory remain unverified by this study. [Command and result semantics](TIMELINE_COMMAND_USAGE.md#verify-the-windows-signer-of-an-archived-image)

## Deployment policy coverage at the recorded image-load time

On 2026-12-02 a Windows x64 NTFS fixture registered the host's `version.dll` with two separately generated, two-signer authorities before starting the observation. It retained six native-backed or controlled event records and removed the capture directories before assessment. All six references fell in the signed group and time interval. Only the original stream and its hard link produced policy-covered edges. A byte-identical copy, a named NTFS stream, an invalid stream-comparison time and an evicted callback reference retained their respective stream results. Windows also verified the system DLL against its Microsoft catalog. The two TUF registrations for this DLL were test authorities. [Deployment test](../tools/test-timeline-deployment.py)

Separate signed rules exercised both sides of the same event tick, including a one-tick interval. Controls covered a different group or publisher, the wrong raw length or second digest, a changed signed rule, delegation precedence, expiry of an earlier searched sibling, the minimum epoch and a pinned prior checkpoint. A descriptor that expired before the event yielded an unresolved decision even when its signed file digest differed. The same held for a missing rule or an epoch below the requested floor, including when the publisher or deployment file differed. Four release-only CLI runs reproduced the preceding reader's JSON and exit codes byte for byte. The host clock and the group selected by the operator establish the scope of these comparisons. [Rule format and result codes](TIMELINE_COMMAND_USAGE.md#check-the-deployment-rule-at-the-recorded-load-time)

A second study paired the Sigstore `trusted_root.json` target at revision `188ced154f5b` with a separately signed test deployment policy. The independent root came from the Sigstore 4.6.0 wheel. Both EFS archives qualified for the selected group using release metadata evaluated at 2026-12-02 00:00 UTC. Their stream states were `different_stream` and `reference_not_retained`, so both policy-covered edges were empty. Actual host enrollment, installation and publication of a policy before an arbitrary historical load remain unverified. [Signed release targets](https://github.com/sigstore/root-signing/blob/188ced154f5b943facbd09638b58b927be9c88c5/metadata/targets.json) · [Signed timestamp](https://github.com/sigstore/root-signing/blob/188ced154f5b943facbd09638b58b927be9c88c5/metadata/timestamp.json)

## Publisher provenance of an archived image-load reference

On 2026-12-02 the Windows x64 NTFS fixture used the Release archive reader (`688f1857c20c`) after deleting the acquisition directory, capture store and packing store. A two-signer test publisher registered the machine's `version.dll` bytes under a selected target path. All six retained references matched. The original image and its hard link kept their native stream edges. A byte-identical copy, a named NTFS stream, an invalid comparison time and an evicted callback reference each produced a null signed-target edge. Independent Ed25519 checks verified the generated target signatures. The comparison rejected disagreement in either signed digest or the signed length and reproduced both SHA-256-only and SHA-512-only matches. The controls also exercised root pins, expiry at its boundary, signer threshold, delegated lookup, missing metadata, root floor and a previous history checkpoint. [Windows publisher assessment fixture](../tools/test-timeline-publisher.py)

A second run used the actual Sigstore target `trusted_root.json` and an independent root from the Sigstore 4.6.0 wheel. At the historical metadata evaluation time of 2026-11-23 02:00 UTC, its bytes matched in two EFS archives. One image view belonged to a different file and the other record had lost its callback reference. Both results had a null signed-target edge. The same signed target differed from the archived Windows DLL. The timestamp expired before the 2026-12-02 evaluation. A copy of the EFS case in an ACL-only store was rejected before the companion reported any reference. This verifies a published data target and a Windows image under a test publisher. A real vendor-approved PE observed through a loaded driver, historical deployment approval and mapped executable pages remain outside this run. [Signed Sigstore targets](https://github.com/sigstore/root-signing/blob/c09d62f9397fcff8b98b5bcd2dc9044a4f853cd4/metadata/targets.json) · [Sigstore wheel](https://pypi.org/project/sigstore/4.6.0/)

A 64 MiB archived reference matched a SHA-512-only descriptor. Changing just the final byte used to form the signed digest produced a difference. Hard links from stdout or stderr to the archive, its implicit store marker, the publisher envelope or the debugger were rejected across a valid invocation, help and malformed arguments. The previous reader could not attest the package. Both language guides ran against the public target in Windows PowerShell 5.1 and PowerShell 7. [Assessment procedure](TIMELINE_COMMAND_USAGE.md#compare-the-archived-reference-with-a-publisher-release)

## Replay of a single image load after the capture store was removed

On 2026-12-02 a Windows x64 NTFS fixture produced four native comparisons of non-executable image views and additional controlled callback records. Under each of the current-principal ACL and EFS policies, 11 events had eligible retained references. The x64 Release reader (`688f1857c20c`) packed each into a separate file. After the entire capture directory, original private store and packing store were removed, all 11 replayed from a third private store. Three retained a stream match, two a measured difference and six an unresolved comparison. The direct reader output matched the preceding reader byte for byte. The archive test compared the selected raw row, original receipt, origin policy and reference with their source bytes, and checked the protection statements with Windows CNG. A marker of over 70,000 bytes from another event stayed out of each package. [Native archive and relocation test](../tools/test-timeline-image-archive.py)

Two publishers requested different events at one destination. Exactly one won. Repeating an identical pack preserved the winner's file ID and modification time. Another trial terminated the writer of a 64 MiB reference after Windows signaled creation of the pending file and before the final rename. A retry published a complete case, replayed it after source removal and preserved the interrupted file. On the same host, an ACL-policy directory carrying the EFS attribute exposed a publication bug. Checking the new handle before writing prevented the rejected file from reaching the final name. Redirecting a usage diagnostic to a displaced destination's policy file also exposed an append on invalid syntax. The final reader preserved the policy bytes. [Operator procedure](TIMELINE_COMMAND_USAGE.md#archive-one-image-load-for-replay)

These checks cover process interruption and replay on the issuing Windows account and machine. Full JSONL membership was checked during packing. Only the selected original row is available inside the package. Power-loss durability, live driver callback delivery and attribution of later memory pages remain unverified.

## Retaining an image-load reference in a private store

On 2026-12-02 the Windows x64 Release reader (`bae6f9c5e551`) replayed 17 event receipts under each of two NTFS store policies, current-principal ACL and EFS. The capture fixture supplied four native non-executable image/data comparisons and controlled failure records. After the source DLL and its links were removed, each store verified the retained bytes for 11 receipts. Five reproduced a measured stream result. Six verified the reference with an unresolved comparison, including a lost callback pin, reversed comparison times and an invalid sample. The other six receipts lacked complete retention or reference evidence. The previous stream reader reproduced its original results for a match, a difference and an evicted callback reference. [Retention regression](../tools/test-timeline-retained-reference.py)

Three concurrent processes attempted to publish the same bytes. Reuse preserved the saved file's ID and modification time. The verified blob survived termination of a process holding it. A conflicting blob stayed intact, a private pending fragment could not satisfy replay, and a new complete publication restored replay. A different private root, a hard-linked artifact, changed policy evidence in the JSONL and decryption of an EFS blob each prevented retained verification. Both output streams rejected hard-link aliases to the JSONL, receipt, blob and policy file. An encrypted source was refused before publication in an ACL-only store. [Native fixture](../tools/timeline-image-backing-fixture.cpp)

The default JSONL and both graph exports matched the preceding writer byte for byte. The English and Korean PowerShell examples each reproduced a match, a difference and an evicted callback reference in Windows PowerShell 5.1 and PowerShell 7. The capture and file checks ran in user mode. Delivery through a live driver, cleanup during a drain and later mapping continuity still need separate evidence. [Capture and replay commands](TIMELINE_COMMAND_USAGE.md#retain-the-compared-file-during-capture)

## Image loads compared with a retained file stream

On 2026-12-02 a Windows x64 fixture compared four non-executable `MEM_IMAGE` views against one read-only data view on NTFS. Windows reported the same stream for the original DLL and a hard link. A byte-identical file copy and a named data stream of the original both compared different. The named stream shared the original's volume and file ID. While the reference handle was open, writes through either name and delete access through the selected name failed with a sharing violation. Removing another hard link preserved the held reference bytes. [Native fixture](../tools/timeline-image-backing-fixture.cpp)

The fixture passed the four native measurements through the production record decoder, then submitted the decoded records and controlled failure cases to the graph and receipt writer. After the writer exited and the source files were removed, the x64 Release reader (`d7037d8cf434`) checked 14 receipts against an independently saved copy. It reproduced three matches, including a case with a failed numeric file ID query, and two differences. Nine cases retained the callback edge with an unresolved stream comparison. The tests also covered a reference read ending after the load, changed archive bytes, a different copy and six redirected-output aliases. The previous file-ID reader returned the same file-object or file-ID destination for all 14 receipts. The default JSONL and both default graph exports matched the earlier fixture byte for byte. Windows PowerShell 5.1 and PowerShell 7 ran the documented offline command for a match, a difference and an unresolved result. [Offline regression](../tools/test-timeline-image-backing.py)

The private unsigned x64 driver built with WDK 10.0.26100.0. The four native comparisons used Windows user-mode mappings. The callback records were fixture inputs. Delivery through the installed driver, cleanup concurrent with a drain and unload under load still need live kernel verification. [Operator procedure](TIMELINE_COMMAND_USAGE.md#verify-an-image-load-against-its-original)

## Image-load file IDs across pathname replacement

On 2026-12-02, an x64 Windows fixture mapped a private DLL copy with `SEC_IMAGE_NO_EXECUTE` and verified that its view was `MEM_IMAGE`. It kept a handle to the original object, renamed the file on NTFS, and put a byte-identical copy at the first path. A native `FileIdInformation` query on the retained handle identified the original. A query on the reopened path identified the replacement. A separate reader checked both IDs with `GetFileInformationByHandleEx`. The fixture also forced eviction at 33 references, detached one reference across a reset, reused its slot and sequence, and checked that the process handle count returned to its starting value. [Windows fixture](../tools/timeline-image-backing-fixture.cpp)

The writer supplied 15 timeline rows to the production ingestion and graph code. Three yielded event-scoped file IDs, ten retained a file-object edge, and two had no qualifying edge. After the writer exited and both DLL copies were removed, the x64 Release reader (`357424096c21`) replayed all 13 edges. The previous reader (`82b7b13` source) returned its file-object edge for the same 13 receipts. Swapping just the original ID in the archive caused a digest mismatch. The existing 13-row fixture passed all 32 archive reads and 16 redirected-output checks. [Archive regression](../tools/test-timeline-image-backing.py)

The unsigned x64 driver built with WDK 10.0.26100.0. Kernel callback delivery, filesystem cleanup during the query, and driver unload under live load remain unverified. The native file queries above used user-mode handles and the callback rows were test inputs. [Capture and replay](TIMELINE_COMMAND_USAGE.md#verify-an-image-load-against-its-original)

## KMON page reads across immediate address reuse

On 2026-12-02 an owned Windows x64 process read a 4 KiB page, released its reservation, then recommitted the same address under a different allocation base. The page bytes matched before and after reuse. The collector code from `32c1fbe` attributed the later query's base to a read with an unknown base and split the generation at that read. The updated collector retained the original generation through the read, closed it on the changed query, and assigned a new generation to the following read. The fixture recorded the Windows base before each read and the begin and end ticks of each later query. [Native fixture](../tools/temporal-mapping-fixture.cpp)

Six native reads produced 18 original and receipt files. The x64 Release reader with SHA-256 prefix `e6270d908b6e` replayed them. Two protected references that claimed different bases for the same catalog key produced a conflict with both allocation receipts present, with either one missing, and with both missing. A query touching a read's verification tick and a later capture starting on the query's end tick supplied no timing evidence for a conflict. Two parents with different start ticks for the same capture were flagged. All original hashes matched after replay. [Offline regression](../tools/test-evidence-allocation-order.py)

Six assignments from the previous collector kept their original generation numbers. Default, mapping-only and page-content output for those cases matched byte for byte. The allocation query rejected cursors from the previous policy in both directions. Windows PowerShell 5.1 and PowerShell 7 ran the examples in both language editions. [Operator example](TIMELINE_COMMAND_USAGE.md#compare-observed-allocation-bases)

A capacity-one catalog received two conflicting queries out of order. The retirement record was evicted by an observation of the adjacent page. Reads at or before the latest query's end remained withheld, and the next tick admitted a fresh read. A run with the previous cutoff logic admitted a stale read after eviction. This exercise covers an owned user-mode process and controlled delivery orders. Continuous mapping lifetime, backing-file identity and a fresh live-driver capture remain unverified. [Catalog regression](../tools/kmon-region-generation-selftest.h)

## Historical KMON read failures

On 2026-12-02 the Windows x64 reader with SHA-256 prefix `2bd537522a3c` compared an owned process image and KMON inputs after the process exited. In one control, a sharing violation on the mapping receipt produced Win32 error 32. Default packing rejected the comparison when the same receipt was absent from the replay workspace. The explicit historical mode retained the original stdout, image case and preceding bundle. An independent invocation observed file-not-found error 2. Its stdout hash matched the fresh replay digest. [Windows regression](../tools/test-kmon-query-read-gap.py)

After removal of the original files, 15 cases replayed as `partially_reproduced` under each of the ACL-only and EFS policies. Sharing violations, byte-range locks, directories and size limits were exercised for all three KMON roles. The size tests included a 4,294,967,333-byte sparse bundle. Two cases used a missing parent. One combined a failed image acquisition with an unreadable KMON input and retained only the two source reports. The cases with an image recipe also checked a named IAT lookup. These observations cover one NTFS host and issuing profile. The historical lock and the unread contents cannot be independently recovered from the archive. [Operator procedure](COMMAND_REFERENCE.md#preserve-a-historical-kmon-read-failure)

Three interrupted archive layouts recovered the original archive bytes under each policy. A stopped reader's workspace rejected an unexpected file in the omitted role before removing any copies. Altered image output, input counts, error fields, archive flags, invented members and changed native formatting prevented publication or replay. Exact v2 output matched the preceding companion byte for byte. The new archive required its selected role and rejected an encryption downgrade. Windows PowerShell 5.1 and PowerShell 7 both executed the documented pack and replay example.

## KMON input file read receipts

On 2026-12-02 the Windows x64 test captured one owned process and ran the detailed KMON comparison after that process exited. The preceding reader produced identical output for a missing, empty and over-limit input in each of the three roles. With `/kmon-query-inputs`, the current reader reported each role's actual size, transferred bytes, complete-file hash when available, and Win32 error. An exclusive handle prevented opening with error 32. An independently held byte-range lock allowed the size query and caused the subsequent read to fail with error 33. A directory, a missing parent and a truncated file produced separate observations. A sparse file of 4,294,967,333 bytes retained its full size with zero bytes read. Across 27 comparisons, the current and preceding readers gave byte-identical output for the original `/kmon-query` command. [Native file and archive test](../tools/test-kmon-query-inputs.py)

After the source directory was removed, 15 archives reproduced their original comparisons. These included a v1 archive from the preceding Python companion and an EFS archive containing a measured empty input. The current companion produced identical v1 bytes with the same reader. The preceding companion rejected a v2 archive. Three partial publications resumed inside an oversized member. Each rejected a changed prefix before completing with the original bytes. A file above the archive retention cap remained unarchived. Changing an empty member into an absent one or relabeling the format also prevented replay. Six redirected-output checks preserved the original input files. This run covered one local NTFS volume and an issuing Windows profile. [Inspect file reads](COMMAND_REFERENCE.md#check-which-kmon-input-files-the-reader-could-read)

The x64 Release reader used for the publication checks had SHA-256 prefix `2bd537522a3c`. Windows PowerShell 5.1 and PowerShell 7 both ran the documented input check and raw capture, pack and replay sequence with an ordinary allocation receipt and one that exceeded the reader's limit. Each saved stdout file matched a direct native invocation byte for byte.

## Private KMON comparison archives

On 2026-12-02 the Windows x64 archive test used the published `dd8750d` reader (SHA-256 prefix `fb9612fd8f05`). After two owned processes exited and both source trees were deleted, the reader reproduced eight original outputs byte for byte. These included committed and free memory in the matching process, a different process, a byte-identical reference copy, a failed image open, and absent KMON case, mapping or allocation evidence. One original included a named IAT comparison. An independent parser compared every retained member with its source. A closed managed image archive and the standalone originals produced identical archive bytes. [Native archive test](../tools/test-kmon-query-archive.py)

Recovery completed three partial prefixes and one publisher terminated after flushing its final member. The last case recovered with all standalone files removed. A mismatched partial input kept its previous bytes. Controls rejected a substituted complete KMON set for the same process, a changed physical recipe with its original whole-file pin, an altered verdict and a resealed member. Sixteen redirected-output checks covered input hard links and the private store marker. EFS packing and replay succeeded, and both encryption downgrade controls were rejected. The run covered one issuing Windows profile and process interruption. Power-loss durability and reuse on another issuing host remain unverified. [Command examples](COMMAND_REFERENCE.md#archive-and-replay-a-kmon-process-comparison)

Two publishers were held before rename with different verified outcomes and the same destination. Exactly one published. A separate writer was killed after its six private copies were opened for native replay. Verified cleanup removed those copies after rejecting a live writer, another comparison, an unrelated file, a named directory stream, a hard link and modified bytes. Two more redirected-output checks protected the stopped workspace. The preceding `1178cf7` reader returned exit 2 for the later query command. The archive reported the original status and the unavailable current result. Both Windows PowerShell and PowerShell 7 executed the documented capture, pack and replay commands with byte-identical native stdout.

## KMON allocation query and process creation image

On 2026-12-02 the x64 Release reader with SHA-256 prefix `fb9612fd8f05` replayed image reports and KMON allocation queries from two Windows processes started from the same executable. The native queries covered committed, reserved and free memory. Each image report matched the three queries from its own process. Swapping the reports produced six process-generation conflicts despite the identical executable. A byte-identical copy of the executable supplied as the image reference produced no cross-source edge. One original image report came from the preceding `1178cf7` executable. Default replay of both reports matched that reader byte for byte. [Native comparison and compatibility test](../tools/test-kmon-process-image-context.py)

After both processes exited, the test completed 123 checks. Controls covered the same PID with a different recorded creation time, missing and conflicting boot IDs, a receipt with a different protection policy, substituted originals, an incorrect image report hash and changed KMON file bytes. Twelve redirected-output checks protected the evidence files and their hard links. All 129 original files retained their SHA-256 values. The comparison also reproduced from a closed image archive after the direct report and case were moved. This run exercised the user-mode KMON fixture on one x64 Windows host. File attribution for the queried page and continuity between the two captures remain open. [Comparison procedure](COMMAND_REFERENCE.md#identify-the-process-behind-a-kmon-allocation-query)

To repeat from the repository root, build the fixture with `tools/validate-temporal-facts.ps1`, then run `python -B tools/test-kmon-process-image-context.py --exe <current-exe> --fixture .build/temporal-facts/Release/temporal-facts-selftest.exe --previous <1178cf7-exe>`. The x64 Release link emitted 21 C4744 warnings for `KmonHuntIndex::NextQueryEpoch`. The affected source-file pairs matched the preceding build.

## Process creation image file identity

On 2026-12-01 the development x64 Release executable with SHA-256 prefix `e9f2cc0c8bf8` made five comparisons against the creation image of one owned Windows process. Both the original name and its hard link identified the executable by the independently measured volume serial and 128-bit file ID. Selecting a range in another loaded module still identified the process executable. Replacing the candidate at the same pathname with a byte-identical copy yielded `STATUS_UNSUCCESSFUL` and an empty edge. Denying execute access on a readable copy yielded Win32 error 5 at reopen and preserved the original byte comparison. [Native and post-exit checks](../tools/test-process-primary-image-file.py)

After the process exited and the candidate names were removed, the test ran 16 replays, including one from a closed archive after moving the direct source report and case. It checked the raw status, boot and process identity, recipe and reference hashes and report pointer. It also exercised a report from the preceding `2d0bd54` build, substituted real receipts, altered fields and a different local protection policy. All 18 original report and case files kept their digests. The existing source suite passed 127 checks and its archive suite passed 541 across six acquisitions. [Source replay](../tools/test-image-source-receipts.py) · [Archive replay](../tools/test-image-source-archive.py)

Run `python -B tools/test-process-primary-image-file.py --exe <current-exe> --previous <preceding-exe>` on Windows to include the older report format. This run covered one x64 Windows host and its local protection policy. File attribution for arbitrary DLL loads and continuity from a callback to a later KMON page remain open. [Process creation image file identity](ARCHITECTURE.md#process-creation-image-file-identity)

## Image load backing in the timeline

On 2026-12-01 a test-only writer passed twelve controlled records to the production kernel-ring ingestion API and resubmitted one row through the supplied-record API. Three image loads qualified. Two used the same path, image base and file-object value. Each had its own edge and only the second had the partial-view flag. The third was a system image with PID zero and no name. Missing extended information, a missing object, invalid geometry or clock fields and the resubmitted row produced no edge. The x64 Release executable used for replay had SHA-256 prefix `1335776c3d1a`.

After the writer exited, an independent Python check compared the product's offline edges with the graph and the exact exported UTF-8 bytes. It checked the original row, archive and receipt digests, the physical line number and the source-field pointers. Tests covered changed and missing rows, repeated IDs, stale selections after clear, wrong protection policy, swapped receipts and lines crossing 64 KiB read boundaries. The redirected-output checks included writable hard links to either input and rejection by the restricted launch parser. The previous `4383054` executable returned usage for the new offline command. [Replay checks](../tools/test-timeline-image-backing.py)

To repeat from an x64 Visual Studio developer prompt, run `python -B tools/test-timeline-image-backing.py <path-to-KnLiveDbg.exe>`. The test builds the isolated writer in a temporary directory. This run exercised user-mode provenance and replay under one Windows account. A fresh live driver capture, persistent filesystem identity and a join to a later KMON page remain unverified. [Test writer](../tools/timeline-image-backing-fixture.cpp)

## KMON mapping queries between retained page reads

On 2026-12-01 the development x64 Release executable with SHA-256 prefix
`ccba69547c7b` replayed two sequences from owned Windows processes. The
`eedb44e` reader displayed both endpoint assignments and the separate middle
observation. The new reader also cited the intervening `MEM_RESERVE` and
`MEM_FREE` receipts on the endpoint pair. Each covered the same 4 KiB page.
The older sequence kept equal generation labels and bases. The newer sequence
kept different generation labels and equal bases. All 102 original and receipt
file hashes matched before and after replay. [Inspect the intermediate originals](TIMELINE_COMMAND_USAGE.md#find-mapping-observations-between-two-page-reads)

On both sequences, default, mapping-only and page-content output matched the
previous executable byte for byte. The allocation query rejected a cursor
issued by the previous reader. Both language editions of the PowerShell example
resolved the free query to its original. [Korean command example](TIMELINE_COMMAND_USAGE.ko.md#두-페이지-읽기-사이의-매핑-관측-찾기)

The fixture produced 22 native cases. An independent check compared all 210 pairs
from 21 of them against original page geometry, raw query intervals and receipt
hashes. The remaining case supplied a deliberate catalog-key collision. A free
query on the first page covered the adjacent page. A decommit query covering
only the first page did not qualify for the adjacent page. Locally protected
test variants exercised touching intervals, mismatched process creation times,
conflicting capture IDs, sparse identity assertions and valid hops sharing a
capture ID. The materialized report also matched the CLI with the originals
and receipts exclusively locked. [Mapping history checks](../tools/test-intervening-mappings.py)

With 32 selected originals, four result pages returned all 496 pairs and
4,960 intermediate citations in the expected order. The temporal suite passed
147 core checks and its native clock, delivery, publication and mapping tests.
The native fixtures queried their own user-mode processes. They establish the
state during individual calls. The exact instant of release, subsequent writes
and execution remain unknown. [Maximum input checks](../tools/test-evidence-allocation.py)

The Release executable passed 3,105 command checks and 571 console checks.
The owned-fixture cleanup check passed and the target process exited. The
MSVC linker repeated the existing C4744 warning for `KmonHuntIndex::NextQueryEpoch`.

## KMON page generations across decommit, release and reuse

On 2026-12-01 the x64 Release executable with SHA-256 prefix
`24c442f59858` replayed two sets of captures from owned Windows processes.
The four originals collected with `51a65ff` retained generation labels
`2, 2, 2, 2`. Fresh captures recorded `2, 2, 4, 5` for the initial page,
the read immediately before decommit, the read immediately before release,
and the read after reallocation. All four contained the same 4 KiB of bytes.
Windows returned `MEM_RESERVE` after decommit and `MEM_FREE` after release.
Both of those queries began on a strictly later tick than the page read.
[Native capture fixture](../tools/temporal-mapping-fixture.cpp)

Two other captures kept an earlier allocation base while the later query
found a different reservation at the same address, once reserved and once
committed. The earlier reader reported conflicting catalog records on those
inputs. The current reader recovered the original page assignments and
reported the different query bases. The independent checks covered 21 native
cases, 190 pair decisions and 496 additional paginated pairs. Replaying the
two sets preserved all 102 original and receipt file hashes. The default,
mapping and page-content queries matched the previous executable byte for
byte on both sets. A cursor from the older allocation-base policy was rejected.
[Independent allocation checks](../tools/test-evidence-allocation.py)

The catalog regression covered a delayed query, an ambiguous boundary tick,
partial overlaps, conflicting process assertions and retention pressure. With
capacity one, an initial implementation admitted a read older than a known
interruption after evicting its range. The final implementation withheld that
read and accepted a fresh read beyond the cutoff.
[Catalog regression](../tools/kmon-region-generation-selftest.h)

The temporal suite passed 147 checks and the native receipt suites. The
Release KMON core suite, 3,105 command checks and 571 console checks passed,
including owned-fixture cleanup. The MSVC linker repeated the existing C4744
warning for `KmonHuntIndex::NextQueryEpoch`. On this host the default MSVC
AddressSanitizer runtime stopped before the tests while installing an
interceptor, on both the new core binary and an earlier catalog binary. The
instrumented core tests ran to completion with the runtime's per-process
`ASAN_WIN_CONTINUE_ON_INTERCEPTION_FAILURE=1` setting. Coverage excludes the
failed interception. Native mapping tests used owned user-mode processes.

## KMON allocation bases at the time of each query

On 2026-12-01 the development x64 Release executable with SHA-256 prefix
`a06fc3929bc0` replayed an owned Windows process's same-address remap.
The two pages had identical bytes but different allocation bases and catalog
generations. The PowerShell example reported both bases. A second sequence
recorded a committed page, a free region, and a new committed page at the
same address. The first and last bases, page contents and catalog generation
labels matched. The middle query ended before the final query began.
[Query example](TIMELINE_COMMAND_USAGE.md#compare-observed-allocation-bases)

The initial writer dropped the free observation when the reference retained
the earlier allocation base. The final writer preserved both. The independent
reader checked 17 original cases and 120 pair decisions against the native
measurements, including a decommitted reservation. It verified the Windows
protection and both file hashes. A further 32 observations produced all 496
pairs across reordered result pages. Tests covered conflicting assignments
across pages, swapped and reprotected receipts, independent publication
budgets, hard-linked output and an unavailable optional file during a
mapping-only query. The tested default, mapping and page-content queries
matched `bed060a` byte for byte. [Fixture](../tools/temporal-mapping-fixture.cpp) · [Independent checks](../tools/test-evidence-allocation.py)

The production writer published its retained query after the owned page had
been released. The command suite passed 3,105 checks. During a concurrent
console run, `ai-process-capture-bounds-and-timeout` failed. The same binary
passed all 571 console checks when run separately. MSVC repeated warning C4744 for
`KmonHuntIndex::NextQueryEpoch`. Validation used user-mode targets. The
query intervals leave the exact times of release and reuse unresolved.

## Byte differences between retained KMON page observations

On 2026-12-01 the development x64 Release binary with SHA-256 prefix
`dad535e53b60` compared two saved observations from the same catalog
generation. It reported one differing byte at offset 127 and two at offset
2333. The PowerShell example returned both runs from those originals.
[Query example](TIMELINE_COMMAND_USAGE.md#compare-the-recorded-page-bytes)

An owned Windows process supplied 32 further observations at one page address.
An independent reader resolved both JSON Pointers for each of the 496 pairs,
hashed the original file and page bytes, and recomputed every differing run.
The cases included a full 4,096-byte difference and 2,048 isolated
differences on a page. Separate controls yielded equal bytes in different
generations. The native query
returned the same result while exclusive handles held the originals and
receipts closed to new readers. Missing or contradictory receipts produced
no byte comparison. The previous build from `aa8a7e9` and this binary gave
byte-identical paginated output for the tested default, mapping and combined
mapping/arrival queries. [Native fixture](../tools/temporal-mapping-fixture.cpp) · [Independent checks](../tools/test-temporal-page-content.py)

The signed private ETL image tests still reported zero differing bytes for
the identical DLL reload and 48 for the same-address replacement. The command
and console suites passed 3,105 and 571 checks. MSVC repeated the existing
C4744 warning for `KmonHuntIndex::NextQueryEpoch`. This run covered retained
evidence and owned user-mode targets. Writes, execution and mapping continuity
between two reads remain unverified.

## Executable page generations across KMON starts

On 2026-12-01 the x64 Release build with SHA-256 prefix `9c56113515a0`
compared 11 original cases produced by an owned Windows process. The process
released a reservation and obtained another at the same page address.
`VirtualQueryEx` reported a different allocation base. The bytes and page
protection matched. One catalog issued generations 1 and 2. A second catalog
issued generation 1 at the same address. The CLI reported
`different_observed_generations` for the first pair and `different_catalogs`
for the two generation-1 observations.

The independent reader checked the Windows protection descriptor, sealed
statement, page SHA-256 and whole-file SHA-256. A protected receipt for an
original containing contradictory reads of the same byte initially qualified.
The final reader returned `mapping_fields_mismatch` and retained the original
observation. Further cases covered missing and swapped receipts, a changed
source connection, a legacy address contract, conflict propagation across
result pages, stale cursors and hard-linked output handles. The default
paginated query matched the executable from `a6c64df` byte for byte.
[Native fixture](../tools/temporal-mapping-fixture.cpp) · [Independent checks](../tools/test-evidence-mapping.py)

The production writer test released its owned page before publishing the
case and receipt. It also requeued the recovered case in another collection.
Only the original capture received a mapping receipt. The console suite
passed 571 checks with the companion process present, and command dispatch
passed 3,105 checks. These tests cover local observation assignments in
user-mode memory. Kernel PFNs and continuous mapping lifetime remain
unverified. [Offline query](TIMELINE_COMMAND_USAGE.md#compare-executable-page-generations)

The MSVC Release link emitted C4744 for the alignment metadata of
`KmonHuntIndex::NextQueryEpoch` in 20 translation units. The parent build
reported the same diagnostic in 19. The new mapping receipt implementation
accounts for the additional instance.

## Sparse executable region mapping observations

On 2026-12-01 the x64 catalog was tested with one process and the same virtual
range sampled three times. The PFN was 120, absent and then 140. The parent at
`7c200f1` assigned generations 1, 1 and 1. The updated catalog assigned 1, 1
and 2 and published the missing PFN from the same source. In the page
scheduler, a change of allocation base after a missing base restarted the
range at its first page (`0x10000`). The parent had advanced to `0x12000`.

An independent model checked 30,000 samples at capacities 1, 4 and 16,
including 14,620 generation changes. In a separate Windows test an owned
process released a reservation and obtained a new allocation at the same
sampled page. Across 16 trials, `VirtualQueryEx` reported matching page
address, size and protection but different allocation bases. Each pair split
at the second query after an intermediate sample omitted the base.

The catalog regression covers a known PFN of zero, all combinations of
conflicting fields, source refresh and capacity, and delayed references at
both ends of a link. The catalog rejected another overlapping observation
on the split tick even when insertion evicted the prior row. A fresh
containing observation preserved its own generation after a page split.
An earlier reference at that address could not acquire the containing generation.
[Catalog regression cases](../tools/kmon-region-generation-selftest.h)

The x64 Release executable (SHA-256 prefix `6d3049923b10`) passed 571 console
checks and 3,105 command checks. The KMON pipeline checked the fields of the
published `coverage.region` events, including separate timestamps for the
earlier samples. The console suite skipped its optional cross-process
copy-on-write check because the companion executable was absent. MSVC repeated
the parent's C4744 linker warning for `KmonHuntIndex::NextQueryEpoch`.

The AddressSanitizer executable passed the model, native allocation and
overlap checks with `ASAN_WIN_CONTINUE_ON_INTERCEPTION_FAILURE=1`. The
default ASan runtime stopped during interceptor initialization on this host.
The PFNs and backing objects were fixture inputs. The native allocation test
measured the mapping of its own process. Kernel object lifetime and mapping
continuity between observations remain unresolved.

## Intervening image mapping observations

On 2026-12-01 the x64 Release executable with SHA-256 prefix `796fdfa305af`
compared captures from one Windows host. An owned process unloaded a fixed-base
DLL, reserved its address, committed private pages there and reloaded the DLL.
Separate collectors saved image recipes and private ETW read markers at each
stage. Independent queries on the held process handle checked the state and
range before and after each intermediate capture. Replay ran after the process
exited and the source DLL was removed.

One endpoint pair had 64 identical bytes. Two revisions of the fixture DLL
differed at 48 of the 64 positions. In both cases the intermediate free range
contradicted continuous reservation of the original addresses. Reserved and
committed private pages contradicted the committed image state. An earlier
sample of the loaded image left continuity unresolved, even though the target
subsequently unloaded the DLL. Reversing the endpoints preserved each mapping
decision. A signed sample taken after the second read was rejected in both
orders. The direct and archived free observations produced identical output.
A separate run loaded the second image at another address and reproduced the
range rejection with the parent and current executables.

Each reported query resolved to the original claim and its exact overlap.
The native controls covered split regions, incomplete queries, a missing
allocation base, conflicting target identity and QPC boundaries. The parent
at `7c374c0` and this executable agreed byte for byte on six older loader
reports, twelve signed replays and eight two-endpoint comparisons. The
operator example ran under Windows PowerShell and PowerShell 7.

The image recipe suite passed 148 native mapping checks and 653 independent
checks across 16 cases. Both publication formats completed their six
interruption trials. The instrumented reader passed the native controls and
reproduced six signed comparisons with
`ASAN_WIN_CONTINUE_ON_INTERCEPTION_FAILURE=1`. With its default settings,
MSVC AddressSanitizer stopped during Windows interceptor initialization.

This stage used private collector markers and user-mode mapping queries.
It records the state seen by each successful call. Establishing the identity
of an allocation throughout an unsampled interval, or attributing an unload
to a particular actor, still requires separate evidence. [Compare an intervening mapping](TRACE_IMPORT.md#check-an-intervening-mapping-observation)

## Retained ETW ring deliveries

On 2026-11-29 the Release x64 executable with SHA-256 prefix `e0f17e6a5062`
read retained references from one Windows host. An owned provider wrote three
events with distinct descriptor IDs to a private ETL. Windows `tracerpt`
independently decoded their headers. The fixture processed the same ETL five
times with the production header decoder and ring sequence assignment. The
passes exercised repeated delivery of identical input, independent ring
instances, a second subscription generation and a sequence rollover.

The fixture retained 32 references. Of these, 26 carried delivery receipts.
All 496 decisions across four pages agreed with the expected subscriber,
generation, sequence and marker. References from one ring admission shared
an identity. Reading the very same ETL event a second time yielded a distinct
admission with the same native header. Missing and re-protected clock files,
swapped originals, a second recorder and a weaker CNG policy lost their
delivery binding. A conflicting header for one key flagged all five affected
observations across the selected input. A subset without the contradictory
member could verify the original pair again.

The TI callback integration separately exercised two subscriber instances,
clear, subscription restart, generation rollover, sequence rollover and a
preassigned input. The KMON
reference scheduler retained one delivery key on two stack addresses. The
writer integration recovered that identity from two saved captures of owned
process memory. A budget allowing only the clock receipt and a collision at
the delivery destination both preserved the verified clock receipt.

The parent binary at `c23cb1c` and this binary returned identical bytes for
the tested default, event-clock and combined timing queries without the new
option. This held for six originals saved by the parent binary. With the new
option, all 15 pairs reported that their delivery identity was unestablished.
The English and Korean examples ran under Windows PowerShell and
PowerShell 7. The reference scheduler passed 22 checks and the console suite
passed 571. Default MSVC AddressSanitizer initialization stopped on this host.
With `ASAN_WIN_CONTINUE_ON_INTERCEPTION_FAILURE=1`, the instrumented native
fixture wrote 32 references and read 15 pairs, including a corrupt companion
control. This run used a private ETW provider and in-memory TI callback
controls. It covers collector delivery identity on this host. Matching a raw
provider occurrence across different collectors and establishing physical
target-event order need separate evidence. [Compare ETW ring deliveries](TIMELINE_COMMAND_USAGE.md#find-references-from-one-etw-delivery)

## KMON execution reference clocks

On 2026-11-29 the Release x64 executable with SHA-256 prefix `5ecd28d2142d`
read two private Windows ETW traces. Each trace contained one event emitted
by an owned test provider. Windows `tracerpt` independently decoded the
event's timestamp, provider, PID/TID, processor, event ID and version.
The recovered header fields matched, including the FILETIME in 100 ns units.
The fixture supplied its own subscriber generation and ring sequence.
Production routing was checked separately with an owned process, a qualified
address range and a duplicate stack reference. An independent scan of the
test process enclosed the recorded scan-start clock in outer QPC reads.

The fixture queued 32 references with the same role name, then verified them
in reverse order. Their four possible clock origins and all 496 pair
decisions matched the independently sampled QPC intervals across four pages.
Only the two native headers supplied source-event bounds. Windows CNG verified
the local protection policy and statement. Independent reads checked the boot,
frequency and original byte digests. Controls covered a second recorder on
the same boot, a UTC backstep, missing QPC, touching and maximum QPC values,
altered headers, wrong originals, a weaker policy, stale cursors and output
handles aliased to receipt files.

The KMON writer integration recovered all three local timing receipts for
two observations of memory in its own process. Requeuing the original alone
left its clock provenance unavailable. Exhausting the receipt allowance still
produced the originals and recorded their exact sizes in the collection
ledger. Default queries, arrival-only, publication-only and combined
arrival/publication queries returned identical bytes to the parent development
binary at `be7aaaf` for the tested originals. Both guide examples ran under
Windows PowerShell and PowerShell 7. The reference scheduler passed 21 checks.
An initial console run failed the composite KMON classification check without
a subtest diagnosis. Two runs of the final binary passed all 571 console
checks. The protected TI provider,
cross-VM clock conversion and physical order between originating events were
outside this run.

Run the dedicated temporal suite with
`tools/validate-temporal-facts.ps1 -Cli $exe -OpenSsl $openssl`.
The default MSVC AddressSanitizer stopped during startup
on this host. With `ASAN_WIN_CONTINUE_ON_INTERCEPTION_FAILURE=1`, the
instrumented native writer and reader completed 32 records, 15 pair decisions
and a corrupt receipt control.
[Check reference and verifier times](TIMELINE_COMMAND_USAGE.md#check-when-a-reference-was-observed-and-verified)

## KMON hunt index arrival time

On 2026-11-29 the Release x64 executable with SHA-256 prefix `3a936f13e2db`
was exercised on one Windows host. The arrival fixture used synthetic
references and called the production hunt index and clock sampler. Separate
QPC reads enclosed its recorded intervals. A Windows CNG reader checked the
protection rule and statement, and Python checked each original's byte
digest, native frequency and boot ID. All 496 pairs from 32 admissions
agreed with the independently recorded sequence, including after paging in
reverse input order. Starting a fresh index in the same collection produced
another sequence 1 and a distinct epoch.

Two fixture processes each issued 34 native arrival samples. Receipts from
the two recorders kept distinct namespaces on the same boot. An independent
signed capture witness still ordered two of three capture pairs when their
arrival samples were absent. With the arrival option omitted, the CLI and
the previous development binary at `7181e53` returned identical bytes for
the tested originals. The English and Korean PowerShell examples ran under
both Windows PowerShell and PowerShell 7.

The KMON writer integration used two observations of memory owned by its test
process. It recovered both admission and publication receipts. Requeuing an
original without an issued sample left the arrival time unavailable. With its
arrival receipt budget exhausted, the writer reported the failure and counted
the saved originals and their exact sizes in the collection ledger. The
console suite passed 571 checks. The separate evidence suite passed 539
checks and recovered valid originals after interrupted publications.

The opt-in report distinguishes caller-supplied ticks, index fallback values
and native samples. Controls exercised overlapping QPC intervals, duplicate
sequences, contradictory clocks, weaker local protection, altered or copied
bytes, stale cursors and output handles aliased to receipt files. The default
toolchain's AddressSanitizer stopped before the test entry point on this
host. With `ASAN_WIN_CONTINUE_ON_INTERCEPTION_FAILURE=1`, the instrumented
writer and reader passed a 34-admission run, a 15-pair query and a corrupt
receipt check. The scope is local index delivery. Cross-VM event time and
target causality need separate evidence.

`tools/validate-temporal-facts.ps1 -Cli $exe -OpenSsl $openssl` runs the
arrival, publication and signed capture-clock controls. [Inspect arrival times](TIMELINE_COMMAND_USAGE.md#check-when-observations-reached-the-kmon-index)

## Original bundle publication time

On 2026-11-29, the Release x64 binary with SHA-256 prefix `31ee59ba95ee`
read three original files published on one Windows host. The test writer
assigned the final file names in reverse order of their recorded capture
intervals. All three pair decisions reported both orders correctly.
Independent QPC readings around each save enclosed its rename interval.
A separate handle returned the recorded volume serial and file ID, and Python
reproduced the SHA-256 of every original. An independent Windows CNG call
decrypted each receipt and checked its protection descriptor and statement.
The default query returned byte-identical output to `0c56e4f` on the same files.

The production KMON writer test recovered two ordered publications. When its
receipt budget was exhausted, the writer reported that outcome and preserved
the original file, successful save count and exact byte count in the closure
ledger. Negative controls covered byte-identical copies, junctions, changed
bytes, altered statements, weaker local protection, missing or colliding
receipts, stale cursors and output handles aliased to receipts. Moving the
file's last-write time left its publication result unchanged.

`tools/validate-temporal-facts.ps1 -Cli $exe -OpenSsl $openssl` runs the
publication controls and the existing capture-clock tests. Three separate
publisher processes produced three bound receipts. Their publication clocks
stayed separate while the signed capture witness still yielded two ordered
pairs and one unresolved pair. The temporal suite passed 147 checks, the
evidence-bundle suite passed 539, and fresh-process recovery succeeded after
eight interrupted-save trials. The tests exercised one Windows installation.
Cross-host publication order and power-loss recovery require separate evidence.
[Publication receipt contract](ARCHITECTURE.md#original-bundle-publication-time)

The default MSVC AddressSanitizer runtime stopped during Windows interceptor
initialization before the fixture ran. A pre-existing harness reproduced the
same startup error. With `ASAN_WIN_CONTINUE_ON_INTERCEPTION_FAILURE=1` and
`ASAN_OPTIONS=halt_on_error=1`, the instrumented publication writer and reader
passed the dedicated publication controls. The runtime still wrote its
interceptor warning to stderr, which the broader temporal test rejects.
The 147-check result above is from Release. The Release linker also emitted
the existing C4744 warning for `KmonHuntIndex::NextQueryEpoch`.

## Witnessed order across capture clocks

On 2026-11-29 the Release x64 binary (SHA-256 prefix `9d4ec592c693`)
replayed three original v2 `.kncase` bundles. Three separate processes on one
Windows host each read 32 marker bytes from their own address space. For each
capture, the controller sampled QPC around two `--capture-clock-sample`
requests and signed the bundle payload digest and exchanges with an ephemeral
ES256 key. The test separately sampled QPC around the memory reads. Those
independent measurements fell within every reported capture interval.

Two of the three pairs had disjoint bounds. The reported direction and gap
bounds agreed with the measured reads. The other two reads also ran in
sequence, but their exchange windows overlapped and the reader reported
`unresolved`. The local target policy kept all three collector namespaces
separate. Without the witness, the original report was byte-identical to
the result from `30016e2`.

A separate model gave 32 sources different boot IDs and reversed the raw
source ticks relative to the controller clock. An independent integer oracle
checked all 496 pairs across four query pages. Touching bounds, one- and
two-tick separations before widening, and the upper end of the signed QPC
range were exercised. Reused request IDs, wrong keys, mismatched membership,
a different boot or source epoch, and anchors equal to a capture endpoint
withheld decisions.
The English and Korean examples ran under Windows PowerShell and PowerShell 7.
Physical multi-host transport and VM clock behavior remain unverified.
[Witness procedure](ARCHITECTURE.md#witnessed-capture-order)

`tools/validate-temporal-facts.ps1 -Cli $exe -OpenSsl $openssl` runs the
local relation checks and the signed clock tests. The ETW signature regression
also passed with a new in-process recording. Starting a new rotating ETW
session returned Win32 error 5 on this host. The rotation inventory reader
passed its signature and membership checks on three retained files.

## Owned ETW producer loss by processor

On 2026-11-29 the Release x64 canary (executable SHA-256 prefix
`3cdaaf4f4a64`) ran on group 0 processors 0 and 1, the two processors
available to the test process. Five writes per processor succeeded and all ten
markers appeared in the closed ETL. With the loss probe enabled, Windows
returned `ERROR_MORE_DATA` once on processor 0 and twice on processor 1.
The remaining four and three writes respectively appeared in the ETL.
The private controller's event loss rose from zero to three. Its log-buffer
and real-time-buffer loss counts stayed at zero. An explicit selection of both
processors reproduced the seven deliveries and three rejections.

Windows `tracerpt` independently decoded the writer TID, processor field,
descriptor ID and raw marker bytes. The SHA-256-pinned `--etl-profile`
reader recovered the same file-level loss counts and zero CPU samples.
Two concurrent invocations used distinct files and providers. A run
requesting both an unavailable processor group and a valid processor
preserved the affinity error alongside five delivered writes. The final
query found each stopped session absent. In a separate replay check, Windows
rejected a 34-byte plain-text file with error 1392. The reader retained its
verified SHA-256 and size, reported incomplete replay and left delivery counts
null. The host exposed one processor group. Placement across groups and
upstream loss in the protected TI provider remain unverified.
[Canary procedure](TRACE_IMPORT.md#measure-delivery-from-an-owned-etw-provider)

## TI reader gaps by processor

On 2026-11-29 a Windows file reader passed the delivered headers from two
private-provider ETLs to the subscriber's ring writer. With capacity three,
four readers consumed the same records at different points. Windows
`tracerpt` provided the processor of each delivered row. The 14 status
snapshots retained the counts from `2789bfa`. The new gap fields matched
the processors of the specific sequences each reader missed.

| Reader observation | File with 10 deliveries | File with 7 deliveries |
| --- | --- | --- |
| Read after each write | 0 missed | 0 missed |
| Read after three writes and again at the end | 2 on CPU 0 and 2 on CPU 1 | 1 on CPU 0 |
| First poll empty, next poll after all writes | 5 on CPU 0 and 2 on CPU 1 | 4 on CPU 0 |
| Same reader after consuming one retained row and clearing the ring | 2 cleared on CPU 1 | 2 cleared on CPU 1 |
| Established the baseline after all writes | 0 prior misses counted | 0 prior misses counted |

Repeating the read after clear preserved the last gap and the total.
The replay exercised processors on delivered fixture events and local
removal causes. The three upstream losses reported by the second ETW
session have no measured CPU assignment. Protected TI live delivery is
still unverified on this host.

In a concurrent fixture, two readers sampled a five-row ring during
4,096 writes and repeated clears. An independent FIFO model matched the
cause and CPU context of every covered sequence and the count outside
the 256-removal window in every sampled gap. A separate KMON check put
two missing sequences on either side of a shutdown fence. The collector
reported each pair once, including when its starting cursor was zero.
Edge rendered six dashboard states covering readers with and without gaps,
older status data and a gap spanning more than eight processor contexts.

## Retained TI event headers

On 2026-11-29 Windows `tracerpt` and the header reader agreed on the
provider, event ID, version and processor for all 17 surviving writes in
two private-provider ETLs. The control recorded five writes on each of
CPUs 0 and 1. The second file recorded four on CPU 0 and three on CPU 1.
These are counts of delivered rows. The session counters have no CPU field.
[Windows ETW buffer context](https://learn.microsoft.com/en-us/windows/win32/api/evntrace/ns-evntrace-etw_buffer_context)

Three in-memory TI callback records shared a timestamp, task and payload.
At `337109c` their automatic log lines were identical, as were their
manual export lines. The updated automatic log, manual export and timeline
distinguished descriptor IDs 65520 and 65521, legacy processor number 0,
processor index 257, and logger IDs 19 and 20. A fourth row had no source
header. The original fields compared equal across both builds after
removing the new header. The private ETLs measured Windows delivery from
the test provider. The in-memory cases exercised retention of TI records.

## TI provider admission

On 2026-11-29 two Windows private-provider ETLs were replayed through the
subscriber callback. Each file contained two trace metadata records.
The first file also held ten writes from the test provider, the second
held seven. Windows `tracerpt` and an independent `OpenTraceW` reader
identified zero TI-provider records in both files. At `f148bdf` the
subscriber counted, logged and assigned TI ring sequences to all 12 and
9 callbacks. With the provider check both replays left the TI counters,
ring sequence and last-event tick at zero. The excluded totals were 12
and 9. Neither file delivered a real-time loss notification, including the
file whose controller had reported three lost events.

The Release x64 `--self-test ti-ownership` created a fresh private file
session. One provider write fit in the buffer and one exceeded it.
After stop, the subscriber replayed the file and excluded all three
callbacks. A separate reader identified one provider write and two trace
metadata records. The timeline received zero TI rows.

The Windows WMI class definition identified the classic loss class and
opcodes 32, 33 and 34. In-memory callback tests exercised those three
types, a different GUID, classic and WPP headers, and the TI self-PID
filter. Starting a separate real-time logger returned Win32 5 on this host.
Windows returned 87 for the in-process real-time configuration. Live
loss-notification delivery and traffic from the protected TI provider remain
unverified. [Windows callback contract](https://learn.microsoft.com/en-us/windows/win32/api/evntrace/nc-evntrace-pevent_record_callback)
[Real-time loss classes](https://learn.microsoft.com/en-us/windows/win32/etw/rt-lostevent)

The timeline suite passed 63 checks, the console suite 570 and the MCP
tools, observe and HTTP suites 154, 98 and 29. The command suite passed
3,104 checks in each of five stream configurations and 12 offline output
checks. Headless Edge rendered 15 dashboard states, including separate
event, buffer and file notifications and a retained earlier generation.

## TI session loss in snapshot reconciliation

On 2026-11-29 a local comparison searched for a snapshot PID absent from
one kernel image row and one TI header row. Seven inputs covered no sample,
a measured zero, three lost events, two lost log buffers, one lost real-time
buffer, a truncated query after zero, and a session identity mismatch after
three lost events. Each input ran against five source and domain filters.
The kernel counter was zero throughout.

At `0d4d1f7` all seven inputs produced identical reports within each filter.
The updated TI searches reported `loss-limited` for either kind of buffer
loss and for lost events. A failed latest query preserved the last measurement.
A query failure after zero and a missing sample yielded `coverage-unknown`.
Kernel-only and image-only searches kept their original findings. All 35
comparisons preserved the original event identities, counts and positive
findings. The inputs describe whole sessions. [Reading the results](TIMELINE_COMMAND_USAGE.md#read-ti-session-loss)

The private Windows provider test took its initial zero through the
production recent reader and read the one-event loss again after stop.
Headless Microsoft Edge rendered ten local dashboard states. Those included
an earlier generation's loss, an unavailable sample, and data from the
previous status format. The rendered warning text distinguished event
loss from both kinds of buffer loss.

## TI session loss on a private Windows ETW provider

On 2026-11-29 an in-process provider issued five numbered writes on each of
two processors to a private file session with 4 KiB buffers. The control
delivered all ten writes. In a second session, one 16 KiB write on CPU 0 and
two on CPU 1 returned `ERROR_MORE_DATA`. The live query and successful stop
both reported three lost events and zero lost file or real-time buffers.
The saved file header reported three lost events. Windows `tracerpt` and an
independent `OpenTraceW` reader agreed on the seven surviving IDs and their
processor values. The consumer buffer callback field used at `9eb0097` stayed
zero in both sessions. Microsoft designates that field as unused.
[Consumer buffer structure](https://learn.microsoft.com/en-us/windows/win32/api/evntrace/ns-evntrace-event_trace_logfilew)

The CPU breakdown came from binding the writer thread and recording each
write result. The controller returned session totals. These file and
in-process cases do not measure delivery from the protected TI provider.
[Interpreting TI session loss](TIMELINE_COMMAND_USAGE.md#read-ti-session-loss)

The Release x64 subscriber also read zero before a private provider wrote
one oversized event and one small event. Its next query and final stop each
reported one lost event. Scripted controller responses checked truncated
returns, a mismatched session GUID and removal of the previous sample
when a new start failed. KMON used six as its first measured count, added
two at eight, and started a new baseline in the next generation. The console suite passed
570 checks, the timeline suite 55 and the MCP tools, observe and HTTP suites
154, 98 and 29. Each of five stream configurations passed 3,102 command
checks, including the unmeasured TI status, and 12 offline output checks passed.

## Kernel ring loss status in snapshot reconciliation

On 2026-11-29 a local comparison supplied one kernel image row and one
TI header row to the production timeline store. It searched for a PID
absent from both rows. Five source and domain filters each received five
counter inputs. These covered an omitted sample, a closed device, a short
response, a measured zero and seven reported drops.

At `efb2b50` the first four inputs produced identical reports under each
filter. Seven kernel drops qualified the TI-only search as `loss-limited`.
In the updated reader the two supplied errors survived with a null count,
and measured zero remained numeric. With seven reported drops the kernel
search was loss-limited and the TI-only searches retained their own
confidence. Across all 25 pairs, event identities, comparison counts and
finding fields outside the loss assessment matched the previous reader.
[Interpreting the kernel ring counter](TIMELINE_COMMAND_USAGE.md#read-the-kernel-ring-loss-count)

The reviewed x64 Release binary passed 55 timeline checks, 154 MCP tool
checks and 3,101 command checks with each of five standard-stream setups.
The command dispatcher reported an unopened device and an unknown count.
The short response and nonzero counts came from controlled inputs.
Coverage over a live callback interval needs a separate observation.

## Command transcripts with file-backed output

`python tools/test-command-output-guards.py --exe <KnLiveDbg.exe>` exercises the
command suite with two pipes, one file on either stream, distinct files
and one shared file. For each of the three artifact commands it checks
both streams against a hard link to an input and verifies the original
bytes. A pipe and a separate diagnostic file exercise permitted writes.
[Guarded command diagnostics](COMMAND_REFERENCE.md#redirected-diagnostics-for-saved-artifacts)

On 2026-11-29 the reader at `3a8d49d` passed 3,097 command checks with
stderr on a pipe, including when stdout was a file. With stderr directly
attached to a regular file, five checks lost their usage diagnostic.
All twelve one-shot artifact output controls passed on that revision.

The updated x64 Release binary passed all 3,100 command checks in each of
the five configurations and all twelve one-shot controls. Seven saved image
source reports and four import queries against two owned minidumps produced
the same output bytes, diagnostics and exit codes as `3a8d49d` with either a
pipe or a separate output file. In both configurations a new private store
archived and indexed an image source report, kept the same journal head on
a repeated request and replayed the original report bytes successfully.

## TI ring coverage between timeline reads

The timeline self-test uses a private subscriber with a three-record ring.
It writes controlled events through the subscriber's normal ring writer
and reads them through the same entry point as the CLI and dashboard.
It checks the first read of an empty or populated ring, a limited rescan
followed by a recent read, eviction, clearing the source, overlapping
readers, a generation change, a cursor ahead of the source and clearing
the timeline. A separate live-only query checks how TI loss affects
confidence under a source filter. The fixture measures the consumer's
assigned sequence range. Provider delivery, ETW buffer loss by CPU and
cross-host clocks require separate evidence.

On 2026-11-29 the x64 Release binary passed 51 timeline checks. A separate
reader comparison started with an empty ring, wrote six events and rescanned
the newest one. At `4aa06e1` the subsequent recent read kept the cursor
at 6 and the timeline held only event 6. The new reader consumed event 4,
retained events 4 and 6, and reported three unavailable sequences. In 194
write, read, clear and generation-change steps, an independent list of
pending record IDs predicted the cursor, missing count, negative finding
confidence and retained events after every step.

## Timeline reconciliation on one Windows boot

The development regression runs with `KnLiveDbg.exe --self-test timeline`.
Its fixture reads the test process's creation FILETIME and the local boot
GUID, writes a snapshot, and runs the production reader on the saved file,
an edited copy and an unsigned copy. It passes controlled kernel-ring rows
and ETW header records to the same ingestion paths as the interactive
command. It checks PID reuse, the recorded exit boundary, ambiguous or
missing generation data, source and target image roles, a repeated ETW
timestamp, the finding limit and eviction from a 1,024-row store.

The self-ingestion control imports the snapshot and its diff before
reconciliation. A separate control resubmits a projected target row through
generic ingestion. The report counts derived and supplied rows separately
and retains the original risk record when comparison lacks evidence. The
tests cover local replay and synthetic provider records. Collecting live
kernel callbacks, measuring per-CPU loss and corresponding targets across
hosts require separate validation. [Timeline reconciliation](ARCHITECTURE.md#timeline-reconciliation)

On 2026-11-25 a separate writer recorded its own process and exited. The
reader at `367212f` reported a missing event for the record in an empty
timeline. Importing the same snapshot suppressed that finding and reported
its two identity labels as missing images. The development reader kept one
unassessed record and counted zero comparable events in all nine combinations
of original, edited or unsigned files with empty, self-imported or resubmitted
rows. The original retained its local receipt. The edited and unsigned files
reported separate receipt states.

The x64 Release binary passed all 42 timeline checks. The command suite
passed all 3,097 checks with output captured through pipes. With output sent
directly to regular files, five assertions about usage text in command
transcripts failed on both `367212f` and the development binary.
The [file-backed output comparison](#command-transcripts-with-file-backed-output)
records the later diagnosis.

One concurrent run of `--self-test mcp-observe` failed four checks after
the loopback listener restarted. Three isolated runs and a second concurrent
run each passed all 98 checks on the same binary. The cause of the first
restart failure remains open.

## Boot evidence in saved snapshot diffs

On 2026-11-25, two fixture processes ran on one Windows installation under
the same user. Each recorded its own PID and creation time, the Windows boot
GUID and three fixed rows for testing transitions. A third process read their
saved snapshots after both writers exited. A separate Windows CNG client
decrypted the receipt, checked the user-and-machine descriptor, and reproduced
the protected SHA-256 from the original document. It independently queried
Windows for the boot GUID.

The previous comparison from `3f4060f` reported all three transitions for
four pairs. The current reader reproduced the three transitions for the
originals. It withheld them for files without receipts, the same files with
an identical legacy boot-time label, and a file with an edited label and its original
receipt. Renaming a file preserved the comparison. Copying another file's
receipt, changing the formatting, and using user-only, machine-only or
alternative-recipient protection all withheld the comparison.

The file suite passed 32 native comparisons and 21 checks through the
product's offline command. A 64 MiB snapshot remained readable. Adding one
byte exceeded the input limit. A conflicting write handle withheld the
comparison, and closing it restored the original result. The command
self-test passed 3,097 checks, the timeline passed 28, and the restricted
launcher passed 100 checks with zero remote accepts.

The fixture used the native snapshot writer and reader without loading the
driver. Different boot GUIDs and a disabled comparison policy were exercised
as controls. A physical reboot, an independently administered second host,
VM cloning and the full live driver capture remain outside this run.
[Run the saved comparison](COMMAND_REFERENCE.md#baselines-diffs-and-dumps)

## Two-process Windows file read comparison

On 2026-11-25, a collector and a separately keyed observer ran with ordinary
user permissions on one Windows host. In nine cases using three Sigstore
targets from timestamp 842, all 16 sampled reads agreed on cursor movement,
process I/O counts and the bytes returned by the independent native reread.
The observer requested 3,076 bytes and received 2,662. The file comparison
covered 2,662 bytes.
OpenSSL verified both signatures for each case. After removal of the working
inputs and keys, the retained package reproduced two whole-file matches,
two differences and five unknowns. In the partial difference, 31 of 57 bytes
differed, starting at offset 63. [Source files and signed targets](https://github.com/sigstore/root-signing/tree/c09d62f9397fcff8b98b5bcd2dc9044a4f853cd4/metadata)

A locked range returned Win32 error 33 and native `STATUS_FILE_LOCK_CONFLICT`.
A read starting past EOF returned Win32 success with zero bytes while the
observer recorded `STATUS_END_OF_FILE`. In a separate control, an extra read
from an unrelated file increased the process operation count to two. Replay
retained the matching repeated bytes and marked that attempt inconclusive.
Another control confirmed the observer exited after the collector terminated
inside a sampling interval. Starting a system ETW session on this host returned
access denied. An independent kernel event for the original call remains
unverified.
[Acquisition and replay](BENCHMARK_CORPUS.md#corroborate-a-capture-from-a-second-windows-process)

A separate capacity run observed all 2,048 requests on a sparse NTFS file
of 4,294,967,354 logical bytes. The last data range began above 4 GiB.
The capture returned exactly 2,067 bytes and preserved the gap between the
two populated regions.

## Signed Windows file read receipts

On 2026-11-25 a Windows collector made 12 read calls across seven cases using
local copies of three public files from Sigstore timestamp 842. OpenSSL verified
each controller signature. A separate comparison used the original bytes and
the ranges held by another process to predict every returned byte and file
offset. All seven acquisition receipts verified. One case matched the whole
publisher file, one disproved equality and five lacked enough bytes to decide.
[Signed public targets](https://github.com/sigstore/root-signing/blob/c09d62f9397fcff8b98b5bcd2dc9044a4f853cd4/metadata/targets.json)
[Delegated npm target](https://github.com/sigstore/root-signing/blob/c09d62f9397fcff8b98b5bcd2dc9044a4f853cd4/metadata/registry.npmjs.org.json)

The differing capture contained 57 bytes from two reads and differed at 31
offsets, starting at 63. A short read from the delegated npm file returned
13 of 24 requested bytes. A locked 16-byte range returned Win32 error 33,
while an unlocked read starting past EOF succeeded with zero bytes. The two
cases with zero observed bytes retained all 177 missing bytes. The package
reproduced the same report twice after the working inputs and private signing
key were removed. Missing trust, a different key and a different challenge
each left all seven cases undecided. The earlier 14-case unsigned study also
reproduced its saved report. These observations cover one Windows host, one
controller and one historical publisher release.
[Acquisition and replay](BENCHMARK_CORPUS.md#record-the-file-offsets-windows-actually-read)

## Partial publisher file comparisons

On 2026-11-25 the evaluator replayed 14 registered cases from one saved
Sigstore release. Python-TUF verified the full `artifact.pub`, `ctfe.pub`
and delegated npm key file against timestamp 842 and their signed target
descriptors. GitHub supplied the three complete files. Sigstore's distribution
server supplied eight distinct HTTP 206 responses with the requested byte
interval and total length. A separate byte-by-byte comparison at the original
file offsets supplied the expected results.
[Signed top-level targets](https://github.com/sigstore/root-signing/blob/c09d62f9397fcff8b98b5bcd2dc9044a4f853cd4/metadata/targets.json)
[Signed npm targets](https://github.com/sigstore/root-signing/blob/c09d62f9397fcff8b98b5bcd2dc9044a4f853cd4/metadata/registry.npmjs.org.json)

In the wrong-file control, 90 bytes read from `ctfe.pub` were compared with
the 177-byte `artifact.pub`. Both capture layouts found 30 differing bytes,
the first at offset 63. Reading only their 35 shared header and trailer bytes
left the other 142 unknown. The npm case matched all 69 observed bytes and
left 2,052 missing. Supplying the wrong complete reference withheld the
comparison. The 14 cases yielded two whole-file matches, four confirmed
differences and eight unknowns, including one repeated comparison. One
registered truth label contradicted the observed bytes. Replay reproduced the
same report after the original registration directory was removed.
These cases share one release and measure file evidence. Acquisition
provenance, independent sample counts and detection performance remain open.
[Registration and replay](BENCHMARK_CORPUS.md#compare-observed-file-ranges)

A separate synthetic capacity run opened a v2 archive with 4,096 cases and
20,482 distinct original files. Recovery returned the exact reference file
for the last case. An archive header declaring one extra member was rejected.

## Publisher observation history

On 2026-11-25 the offline verifier followed four retained Sigstore timestamps
in order, 801, 802, 841 and 842. Snapshot 165 advanced to 166 and the terminal
root advanced from 15 to 16. Each previous release was rechecked at its
recorded UTC instant. Before using a predecessor checkpoint, both 842 and
841 passed individually at the same instant. Supplying the checkpoint from
842 rejected the return to 841. Repeating 842 yielded an unchanged release.
Python-TUF independently agreed on both forward timestamp comparisons,
the reversal and the equal-version case.

Snapshot 165 named version 8 of the npm role. The unversioned file at that
Git revision already contained version 9. Both verifiers rejected that file
against snapshot 165. The retained version 8 passed, and snapshot 166
authorized version 9. [Snapshot 165](https://github.com/sigstore/root-signing/blob/952ec3f76d39337a6b7e793c6d4918b889780446/metadata/snapshot.json)
[Snapshot 166](https://github.com/sigstore/root-signing/blob/61b14aea66e14c98560845304cb3c2d421adcce2/metadata/snapshot.json)

The ten registered file cases yielded two matches, one different file and
seven unknowns. Replaying the pinned corpus after removing its source
directory reproduced all ten outcomes. Separately, an owned native image
approval using a delegated policy reproduced its provisioning decision and
assessment from the portable archive. The archive rejected a changed
predecessor time and removal of the history from its publisher reference.
The observations establish ordering relative to the supplied checkpoint.
Latest repository state and publication time require independent evidence.
[Publisher checkpoint commands](BENCHMARK_CORPUS.md#check-a-publisher-update-against-a-previous-observation)

## Symbol and type validation fixtures

On 2026-11-25 the x64 Release validators rebuilt both fixtures for the
symbol index, schema broker and live type layout with `/NOIMPLIB /NOEXP`.
These linker options suppress the unused import library and export file.
All six executables matched their final PDB by CodeView GUID and age. Their
export names, ordinals and relative virtual addresses matched earlier builds.
The three suites passed 69, 73 and 116 checks respectively. After the
compiler objects were removed, the independent symbol-index reader still
matched four PE exports and two private symbols from the linker MAP.
[Symbol-index verification script](../tools/symbol-index-oracle.py)

## Delegated publisher targets

On 2026-11-25 the offline verifier evaluated ten registered file cases
from one Sigstore release and its controls. It followed eleven signed root
updates to root 16. The top-level targets role delegated the npm path to a
terminating role. Version 9 of that role signed the length and digest of
the 2,121-byte `registry.npmjs.org/keys.json`. Python-TUF's updater resolved
the same target from a local copy of the release. A separate OpenSSL check
verified the delegated signature and rejected a changed signed payload.
[Sigstore's retained delegated metadata](https://github.com/sigstore/root-signing/blob/c09d62f9397fcff8b98b5bcd2dc9044a4f853cd4/metadata/registry.npmjs.org.json)

Three cases matched the publisher and one complete file differed. Six
remained unknown, including a missing delegate, a changed signed descriptor
and a lookup outside the authorized path. The snapshot linked this role by
version alone. Adding whitespace outside its signed payload preserved the
match and changed the observed metadata digest. The top-level target still
matched when the delegated file was absent. All ten outcomes reproduced
from the pinned corpus archive.

In a separate owned image case, a delegated policy authorized the original
native assessment after the source collection was removed. The portable
archive reproduced the provisioning receipt and assessment. An earlier
applicable sibling with a shorter lifetime capped the approval window in
the expiry control. These runs cover one release and the test authority.
The [publisher history study](#publisher-observation-history) covers successive observations.
[Publisher verification and report fields](BENCHMARK_CORPUS.md#verify-a-file-against-a-publishers-release)

## Cross-channel bugcheck reports

On 2026-11-25 the development x64 Release reader compared one saved
System WER record with all 87 BlueScreen records in a saved Application
export. Get-WinEvent independently decoded the original provider
properties. Forty-six Application records agreed on the report GUID,
computer label, stop code and four parameters. The remaining 41 had a
different GUID and stop tuple. Of the 46 matches, 45 had recorded
submission times later than a subsequent OS start in the System log.
There were two distinct report GUIDs in the Application export.

The corroborating Event 41 and the System WER record were 15 record IDs
apart. All 16 inclusive records passed the same-label System check.
Removing one interior record kept the matching stop and the cross-channel
report comparison and withheld reboot corroboration. The Event 41 used
for an earlier boot-window control came 780 record IDs after this WER
report and contained a different stop tuple. A wrong Application archive
pin preserved the System observations. Independent controls covered lookup failures and
redirected output to a hard link of either input.

The new native parser and comparison tests passed 32 checks, and the
existing reboot parser passed 241. The default MSVC AddressSanitizer
stopped during Windows interception startup. With continuation enabled
the 32 checks ran with partial interception. All 63 historical v1 through
v6 crash-diagnosis invocations matched the previous executable's stdout,
stderr and exit status. The selected System report's dump was unavailable.
These results corroborate recorded reports. Establishing a crash cause
requires incident-specific dump and provenance evidence.
[Run the saved WER comparison](COMMAND_REFERENCE.md#compare-windows-error-reporting-records-across-saved-logs)

## Saved boot window comparison

On 2026-11-25 the development x64 Release executable compared controlled
AMD64 triage dumps with two distinct Kernel-Power Event 41 records from
saved Windows System logs. The last two Kernel-General starts and the
restart record spanned 585 record IDs for one restart and 614 for the other.
Get-WinEvent independently read each start's named XML field and native
property. The receiving OS had already started 11.36 and 11.91 seconds
before the corresponding Event 41 write.

For each restart a controlled dump with all five matching stop fields
and a timestamp three seconds after the receiving start still preceded
Event 41. The boot-window report retained the stop match and cited the
contrary start records. A dump three seconds before the receiving start
with uptime measured from the older start supported both observations.
Changing just its uptime kept the wall-time support and added contrary
boot-time evidence. A separate SDK debugger session read the wall clock
and uptime of each retained control to the displayed millisecond.

Two overlapping exports of the first restart contained 44 and 48 in-scope
start records. Both gave the same 585-ID suffix, including when earlier
computer labels differed. Removing one interior ID from an export retained
both starts and suspended placement. Omitting only the ID immediately
before the older start preserved placement. Single-start, mismatched-pin,
live-dump and redirected-output controls also passed. In 45 v1 through v5
invocations, exit status, stdout and stderr matched the previous executable
byte for byte. The native parser passed 241 checks. On this host, the MSVC
AddressSanitizer stopped during interception at startup. With continuation
enabled, the instrumented parser ran the same 241 checks with partial
interception. Attribution of the original incident requires its own dump
and independent host and boot provenance.
[Run the boot window comparison](COMMAND_REFERENCE.md#compare-a-dump-with-the-previous-boot-window)

## Saved reboot clock history

On 2026-11-25 the development x64 Release reader examined two saved
Windows System log intervals. The first contained 4,815 consecutive
record IDs and one forward adjustment. A controlled dump matched all
five stop fields and recorded a time 30 seconds after the restart event.
Adding the clock history preserved both the match and the contrary order.

The second interval contained 6,120 consecutive IDs. Only 5,460 carried
the endpoint's channel and computer label. The report marked the window
partial and retained three forward steps and one backward step from those
records. Windows PowerShell independently read the EVTX and converted
the XML endpoints to UTC ticks. Its record counts and all signed
differences agreed with the native reader.

Filtering each export to one change and the endpoint preserved that change
and exposed the missing IDs. Selecting only the endpoint yielded a complete
one-record window with no adjustment. Other controls covered the wrong
provider, an absent record, a bad archive hash, invalid ranges and output
redirected to an input hard link. The documented example ran in PowerShell
5.1 and 7. Across 29 invocations, report versions 1 through 4 matched the
previous executable's stdout, stderr and exit status.

The native parser passed 205 checks, including single-tick backward steps,
equal endpoints, duplicate or missing fields, conflicting readers and
future template versions. The host ASan runtime stopped at interception
startup under its default setting. With continuation enabled it passed the
same checks with reduced interception coverage. The exports establish
recorded clock changes. The incident dump, its host and boot association,
and clock behavior outside the saved records remain open.
[Run the saved-window comparison](COMMAND_REFERENCE.md#read-clock-changes-preceding-a-reboot-event)

## Saved dump and reboot event times on 2026-11-25

The development x64 Release binary read four records from a saved Windows
System log. Two Kernel-Power 41 records had a nonzero stop code and four
parameters. One had a zero code and the fourth belonged to another provider.
For each nonzero stop, controlled dumps placed the saved target time before,
within and after the selected event's second. Windows Event Log returned the
same 100 ns timestamp through its typed property and its XML rendering.
All six comparisons produced the expected signed bounds and evidence links.

One further dump reproduced all five stop fields and recorded a time 30
seconds after the startup event. The report preserved the matching fields
and the contrary ordering. A separate Windows SDK debugger session read the
dump time and uptime to the displayed millisecond. A copy with a different
NTFS write time produced the identical report. These were controlled dumps.
Attribution of the original restarts still requires an incident-matched dump,
host and boot provenance, and evidence of clock changes.

The saved-event suite passed 11 tests, including source and output alias
checks. The native parser passed 164 checks covering leap-day conversion,
fractional precision, exact second boundaries and conflicting readers. The
default MSVC AddressSanitizer stopped during runtime interception on this
host. With its documented continuation setting the same 164 checks passed
with reduced interception coverage. Crash, WHEA record and WHEA event suites
passed 11, 9 and 10 tests respectively.

Across 19 invocations the previous reader and the new one returned identical
exit codes, stdout and stderr for report versions 1 through 3. Windows
PowerShell 5.1 and PowerShell 7 both ran the documented success and
digest-failure examples. The command self-test passed 3,097 checks and
the restricted launch suite checked 94 results with zero remote accepts.
[Command example](COMMAND_REFERENCE.md#compare-dump-and-reboot-times)

## Interrupted minidump publication

On 2026-11-25 a Windows x64 publisher exited after flushing a 28,095,212-byte
archive but before renaming it. The destination was absent. Recovery used
the existing file and the original report pin to verify the native result
and publish it under the selected name.

The regression harness interrupts the real publisher at specific byte
offsets in the header, report, reference PE and dump. It removes the original
files for complete members. An independent frame reader compares the entire
published file with the expected bytes and checks that the Windows file ID
survived publication. A second interruption during the append left a longer
prefix that required a fresh digest. If another writer created the destination
first, its bytes and the fully assembled pending file both survived.

On ACL-only and EFS private stores, the harness also interrupted verification
while copying a retained PE and a retained dump. A retry verified the surviving
prefixes and removed both copies after native replay. A changed copy stayed
in place. Extra NTFS streams, hard links, a widened DACL, redirected output
and a repinned false native verdict all prevented publication. The suite
passed 246 recovery checks and 158 ordinary archive checks, including replay
of eight original native reports. Both store policies also reproduced archives
started by the previous publisher under a separately pinned compatible reader.

A sparse 64 MiB dump retained its final zero-filled block. With a
2,155,872,256-byte dump, the publisher stopped at 2,147,484,425 archive
bytes. Recovery appended 8,395,513 bytes. After removing the three input
files, replay reproduced the report and the final archive digest matched
the independently assembled frame. An 8 GiB plus one byte input was rejected
before publication.

A larger run flushed 4,294,968,073 bytes before interruption. With about
7.9 GiB available at the start, this host reported insufficient disk space
when reading the sparse checkpoint for its digest. End-to-end recovery at
that size was subsequently exercised in the trials below.
[Recovery command](COMMAND_REFERENCE.md#recover-an-interrupted-minidump-archive)

### Sparse minidump recovery at 8 GiB

On 2026-11-25 an ordinary buffered SHA-256 read failed with insufficient
space on an 8,581,546,465-byte checkpoint even though the NTFS volume
started with 16,049,340,416 bytes free. With the allocated-range reader,
the publisher resumed at that offset and appended 8,395,809 bytes to the
same file. The finished 8,589,942,274-byte archive occupied 32,768,000
bytes on NTFS. After all three separate inputs were removed, replay
reproduced the original native report.

A second run stopped at 4,294,968,073 archive bytes. Changing the last
retained byte invalidated the checkpoint digest. Supplying a digest of
the altered file still failed the comparison with the original dump.
After restoring the byte, recovery appended 4,294,974,201 bytes and the
archive reproduced the report after source removal.

The control included the original minidump bytes, distinct markers across
the 2 and 4 GiB offsets and a nonzero final byte. An independent SHA-256
calculation used those known bytes and the intervening zeros to check both
the checkpoint and the complete archive. The native reader separately
hashed the dump through ordinary file reads. A 40 MiB file with 160
allocated ranges exceeded the reader's 128-row query capacity. The
fallback matched a conventional SHA-256 of the entire file.

With the existing owned fixtures, 155 archive checks and 246 interrupted
recovery checks passed. The two earlier ACL and EFS archives reproduced
their original reports, and all four publisher approval archives retained
their exact bytes. Windows PowerShell 5.1 and PowerShell 7 ran the recovery
example with a valid checkpoint and with the checkpoint already removed.

Run `tools/test-minidump-iat-archive.py` from an x64 Native Tools prompt
with `--exe`, `--require-efs` and `--large-recovery` to repeat the archive
and NTFS size trials. The maximum-size runs used sparse inputs on ACL-only
stores. The EFS tests used smaller files. The native verifier retains its
30-second budget per hash pass. The interruption was a publisher process
exit on a running host. Physical power loss remains untested.

## Portable user-minidump observations

On 2026-11-25 the Windows x64 archive test used an owned DLL and DbgHelp's
regular and full-memory dumps. After deleting the standalone dump, PE and
stdout files, it reproduced the native reports for an observed slot, complete
and partial declarations, a one-byte contradiction and an unavailable export.
An empty dump also reproduced its original failure. The test independently
checked the three lengths and SHA-256 digests against the archived bytes.
The ACL-only and EFS cases used private NTFS stores. The archive suite passed
158 checks and reproduced eight original reports. The native minidump suite
passed all 520 checks after the process that supplied the test dumps exited.

Changing the report's declaration verdict and recomputing both its digest
and the archive digest still failed native replay. Substituted members,
trailing bytes, length overflows and an EFS downgrade were rejected.
Competing writers published one file. Closing the publisher's stdout before
delivery left a complete archive that a second process could verify.
The previous reader rejected a valid report while a sibling publisher held
write access to the parent directory. The new reader reproduced it from the
same files under that condition. A write handle on the PE or dump itself
still prevented verification. The saved ETL probe retained its stricter
directory sharing for the Windows APIs that reopen the trace by name.
Across eight saved dumps, the previous and current readers returned identical
stdout, stderr and exit codes for 48 requests. The current reader also
reproduced both the ACL-only and EFS archives sealed with its predecessor.

A separate trial extended the regular dump to 4,294,971,392 bytes, placing
a marker beyond the 32-bit file-offset boundary. The archive retained that
last byte and the original native report reproduced after removing the three
inputs. The publication scan rejected the renamed archive by its signature
and counted all 4,294,979,074 bytes. NTFS compression kept the zero-filled
test data small on disk.
That trial covered ordinary publication and replay. The interruption and
size-limit results are recorded in [interrupted publication](#interrupted-minidump-publication).

From an x64 Native Tools prompt, run the following command on an NTFS volume
with EFS available.

```powershell
python -B tools/test-minidump-iat-archive.py --exe x64/Release/KnLiveDbg.exe --require-efs
```

[Archive a user-minidump import observation](COMMAND_REFERENCE.md#archive-a-user-minidump-import-observation)

## Import declaration bytes in user minidumps

On 2026-11-25 the x64 Release reader compared three import declarations from
an owned test DLL with two DbgHelp dumps after the child exited. The full dump
retained all 58 and 63 bytes of the two named declarations and all 45 bytes
of the ordinal declaration. The regular dump retained only the 20-byte
descriptor for each. All six loaded slots remained observable.

In edited copies of the full dump, changing one byte in a DLL name, hint,
function name or terminator contradicted the declaration while the slot still
matched the child's observation. A sparse copy retained a complete declaration while
missing a slot byte. Other controls covered a contradictory byte beside a gap,
discontiguous file ranges, pooled names and a lookup cell shared with the
loaded IAT. An independent reader checked field lengths, exact file spans,
digests and byte counts against both original files. In a separate native
file-read test, a locked range returned Win32 error 33. A second range in the
same file remained readable, and unlocking restored the original contents.

The minidump suite passed 520 checks. Across eight retained dumps, the 24
default slot reports matched the preceding build at `4662917` byte for byte.
With `/declaration`, 12 full-dump checks returned `supported` and 12
regular-dump checks returned `unfulfilled`. These observations cover the
saved declaration bytes. Actual calls, writers and uninterrupted module
lifetime require separate evidence. Run the test from an x64 Native Tools
command prompt with `python -B tools/test-minidump-iat.py --exe <release-exe>`.
The command and completion suite accepts `-OutputDirectory` to keep compiled
helpers in a chosen directory.
[User-minidump command](COMMAND_REFERENCE.md#read-a-loaded-import-slot-from-a-user-minidump)

```powershell
tools/validate-command-audit.ps1 -Executable $exe -OutputDirectory .build/command-tests
```

## Loaded import slots in user minidumps

On 2026-11-25 the x64 Release build replayed two Windows user-mode dumps of
one test child after it exited. Its MSVC-built DLL had two named imports and
one ordinal import in the ordinary IAT. Before exit, the child compared its
three slots with the Windows loader's resolved addresses and recorded each
owning module and slot digest. All six offline observations matched. An
independent reader recovered the original instruction and slot bytes at the
reported file offsets and checked the corresponding module-list entries.

The full-memory dump retained all eight bytes of each separate lookup entry.
The regular dump retained the loaded slots and import descriptors while omitting
the lookup entries. Edited copies exercised partially retained and contradictory
lookup bytes, a shared lookup/IAT, a slot split across discontiguous file
extents, a one-byte gap, a null slot and a destination outside the module list.
Other controls covered conflicting directories, ambiguous module identity,
overlapping memory, 64-bit bounds, digest substitution and output hard links.
The 141-check test uses DbgHelp and an x64 MSVC toolchain. Run
`python -B tools/test-minidump-iat.py --exe <release-exe>` from an x64 Native
Tools command prompt. The product reads the two supplied files offline.

Eight archived source reports and 17 named-export requests produced
byte-identical output with the previous build at `3710f8d`. Publication
checks rejected four renamed original dumps and the reports and selected
fields in UTF-8, UTF-16LE and UTF-16BE. These cases establish saved slot
contents and module extent membership. Read ordering, the exact destination
function and module lifetime remain open.

## Retained IAT references on 2026-11-25

The x64 Release reader recovered two export-to-IAT references from a previously
archived `version.dll` capture. For `GetFileVersionInfoSizeW` and
`VerQueryValueW`, the instruction bytes and their signed displacements agreed
with the original read receipt and the import slot in the retained PE.
The ordinary source replay output matched `52dbe5e` byte for byte on all seven
archived reports, including four failed acquisitions.

The x64 Microsoft linker produced an owned DLL with two named imports and an
ordinal import. The child reported its own export addresses and bytes before
exit. All three references reproduced from the managed archive after removal
of the direct files. The 65-check integration test also exercised forwarding,
a regular exported function, name case, partial instruction ranges, a mismatched
capture, digest substitution and output redirected to evidence files. Run it
from an x64 Native Tools command prompt with
`python -B tools/test-image-iat-reference.py --exe <release-exe>`.

A relocation-free fixture produced a qualified reference with zero compared
bytes at the observed base. The reader withheld the relation. Twenty native
in-memory controls covered missing terminators, table bounds, conflicting
descriptors, duplicate export names, unbound fallback and ordinal encodings.
The native source and archive regressions passed 127 and 541 checks. The live
image suite passed 266 checks and released all three children. Two private
loader captures also replayed after target exit.

Each positive case contained one complete read of the instruction. The
before/after mapping observations and the original claim reproduced. The
loaded slot value, instruction execution, writer and uninterrupted mapping
lifetime remain unknown.

## Retention of native acquisition copies on 2026-11-25

At `0126c2d`, the retention inventory put all seven closed source collections
in one unclassified category. On the same files, the updated x64 Release CLI
protected four failed acquisitions and two distinct completed comparisons.
The seventh collection contained the same report, claim file and PE as
collection 5. It accounted for 40,218 exclusive routine bytes. The PE
stayed protected across all active owners. The ordinary catalog and
artifact digests matched the preceding binary. A separate archived
Ctrl+C acquisition received observation-gap protection.

In a disposable store, a budget plan selected a duplicate. Explicitly
retiring its protected peer invalidated the plan, and the surviving copy
took over protection. A fresh plan after another copy arrived allowed
retirement of the duplicate. Separate GC operations removed its report
and claim file. The remaining original reproduced the claim and the
retired ledger still recorded the attempt. Two acquisitions of the same
range with different reports remained protected. A control also kept
distinct outer claim files with the same inner recipe. An open source
transaction withheld the global budget until its closure succeeded.

The archive suite passed 541 checks and its native acquisition fixture
passed 127. The live suite passed 266 checks, including complete, changed,
unreadable and interrupted ranges. The existing 17-collection image/IRP
budget suite passed 112 CLI checks with its pre-v2 reader. The budget
measures active named bytes on a stopped local store. Physical disk
allocation and recovery after power loss were outside these trials.
[Cross-collection routine budget](ARCHITECTURE.md#cross-collection-routine-budget)

## Archived process image acquisitions on 2026-11-25

At `f6c2121`, `journal-image` retained the image case and reference PE.
Removing the standalone capture report made the handle history unavailable.
An attempt denied at process open had no case to archive.

The x64 Release `journal-image-source` command archived six acquisitions
from the owned DLL test. Two captured the same bytes in separate operations.
Four recorded failures from access denial (Win32 5), a nonexistent PID
(87), a different process generation, and a missing reference after the
source was ready. Each journal retained the exact report bytes.
The two successful acquisitions also retained their original claims and
shared one PE. After the child exited and the input reports and cases were
removed, all six replays matched the results obtained from the inputs.

Blocking creation of the closure ledger left one verified transaction.
A fresh process closed it on retry and preserved that transaction's bytes
and modification time. When delivery of stdout failed after publication,
the journal still exposed the closed result. On a retired copy, the
report protected its claim and PE until explicit, ordered reclamation.
The small ledger still recorded the outcome and the count of one supplied
attempt. Changing a report's operation ID and recomputing every physical
digest produced a closed journal in the first implementation. The final
build rejected the first transaction and independently rejected source replay.

The archive test passed 226 checks and its native source test passed 127.
The live suite passed 251, including Ctrl+C and Ctrl+Break. An earlier
parallel run missed an expected interrupt. In a separate controlled run,
an inherited Ctrl+C-ignore setting allowed capture to finish. After the
test controller enabled Ctrl+C and waited for the new case directory, the
same control returned exit 1 and retained the interrupted claim. Six
prior source reports, one journal recovery and two claim replays matched
the preceding binary byte for byte. These runs used owned processes.
System-provider loader events and power-loss durability remain unverified.
[Windows console control handler](https://learn.microsoft.com/en-us/windows/console/setconsolectrlhandler)

```powershell
python -B tools/test-image-source-archive.py --exe x64/Release/KnLiveDbg.exe
```

[Archive a process image acquisition](COMMAND_REFERENCE.md#archive-a-process-image-acquisition)

## Native process image source receipts on 2026-11-25

At `cb35c1d`, a normal capture and a request with the wrong creation
FILETIME both returned Win32 open status 0. The mismatched request failed
before creating a case. A nonexistent PID returned 87. The previous
capture reports omitted the action sequence and the generation observed
on the opened process. The control used a child that loaded a disposable
copy of Windows `version.dll`.

The x64 Release collector recorded the same target before and after the
test denied `PROCESS_VM_READ` on that process. Before denial the 64
selected bytes matched the child's own read from a committed image mapping.
After denial the original open returned 5, with zero acquisitions.
The nonexistent PID returned 87. An independent Win32 open reproduced both
errors. On a request for the wrong creation FILETIME, both acquired handles
reported the child's actual generation and both closed. Removing the
reference from a request left a ready source and a failed image capture.

After target exit and reference removal, offline replay returned the recorded
handle actions. Two captures of the same bytes both succeeded. Pairing the
first report with the second case failed the operation match. The managed
case reproduced the direct result after the direct files were removed. The
source suite passed 127 checks. The parent independently verified each
collector's creation time. Replay rejected a report with a zero collector
creation time even when its source ID and external digest agreed with the
edit. Redirecting output to hard links of the protected inputs preserved
their contents and modification times.

The live suite passed 247 checks, including source replay for Ctrl+C and
Ctrl+Break. The mapping suite passed 653 checks across 16 cases, command
regression passed 3,091 and restricted launch passed 90. Six original-policy
and current-policy reports from three earlier cases remained byte-identical.
Run the owned DLL trial from the repository root. Its optional `--root`
retains the reports and journal in a new private directory.

```powershell
python -B tools/test-image-source-receipts.py --exe x64/Release/KnLiveDbg.exe
```

[Replay a process image source receipt](COMMAND_REFERENCE.md#replay-a-process-image-source-receipt)

## Interrupted native image captures on 2026-11-24

At `515ec42`, sending Ctrl+C or Ctrl+Break after the collector created the
new case directory terminated it with Windows status `0xc000013a`. Neither
run returned a report or published `recipe.knverify`. Each trial used a
separate console containing only the test controller and its collector.

The x64 Release collector read a 64-byte range from Windows `edgehtml.dll`
loaded by an owned child. In the uninterrupted capture, all seven source
reads ran and the selected bytes matched the child's own read. In the two
interrupt trials the first attempted read recorded cancellation before calling
the source. Ctrl+C and Ctrl+Break each returned exit 1, published the original
claim and left the range unverified. After the child exited and the disposable
reference and direct cases were removed, the journal reproduced all six
original-policy and current-policy reports byte for byte from three records
sharing one reference.

The native mapping harness stopped acquisition before a read, while a
completed read returned to the recorder, before its mapping recheck and at
the final mapping queries. The recorder retained the bytes and native
status returned by completed calls. The missing mapping observations left
the requested range unverified. A stop after the last completed observation
preserved the original result. The independent mapping and archive checks
passed 653 assertions across 16 cases. They also covered a saved operation
with only its cancellation flag changed and the embedded report format
used for existing approvals.

The product passed 241 live capture checks, 653 mapping and archive checks,
3,088 command checks and 90 restricted-launch checks. Six historical replay
reports also matched the previous binary byte for byte. Run
`tools/validate-image-recipe.ps1` to generate the fixtures, then pass that
directory with `--fixtures` and the Release CLI with `--exe` to
`tools/test-live-image-recipe.py` and `tools/test-process-image-mappings.py`
(add `--product` for the latter). A cooperative stop can finish an in-flight
native call. Recovery after forced termination requires a published case.
[Direct image capture and replay](ARCHITECTURE.md#exact-image-reference-replay)

## Live image capture output and original evidence on 2026-11-24

At `3f71da0`, a failed capture appended 372 bytes to a disposable copy of
Windows `version.dll` when stdout was a hard link to the copy. A usage error
on stderr appended 158 bytes and a restricted launch on stdout appended 175.
With the x64 Release fix, all three wrote zero bytes. The SHA-256 and last
write time stayed the same. The exit codes were 2, 2 and 5 respectively.
The test opened each output for append before starting the executable.

The live image suite passed 224 checks with three owned child processes.
These covered the reference PE, the saved recipe, its blob and a nested file
in an existing case, including output opened through an outside hard link or
a directory junction. A separate report with three hard links received the
capture result, and a published case replayed after delivery to a read-only
handle failed. All three children exited.

The type layout suite passed 116 checks. Windows continued to deny delete
access to a held directory after the list of handles grew and released it
when the final owner went out of scope. The command suite passed 3,088 checks
and the restricted-launch suite checked 90 results. Two existing signed trials
replayed their original reports and reproduced 0 and 48 differing bytes.
To repeat the live checks, use `tools/validate-image-recipe.ps1` to generate
`owned-image.exe`. Pass its directory to `tools/test-live-image-recipe.py`
with `--fixtures` and the Release CLI with `--exe`.
[Direct image capture and replay](ARCHITECTURE.md#exact-image-reference-replay)

## Cross-collector native image comparison on 2026-11-24

Two standard-user x64 Release trials each recorded two independent collectors
reading 64 bytes at the same address in one process. The target also read its
own bytes. Between the captures it unloaded the DLL and used `VirtualQuery`
to confirm `MEM_FREE` at that address before loading the DLL again. Reloading
the same Windows `version.dll` produced zero differences. Loading a second
build of the test DLL at the original path produced 48 differing bytes in
three runs of 1, 19 and 28 bytes. Every reported offset matched the target's
independent reads. Reversing the inputs reversed the reported order. A
managed copy of the first capture reproduced the direct result.

All four original loader reports still returned `process_generation_unavailable`.
The controller signatures bound the target and boot across each pair, and
the gap between its supporting reads contained the independently observed
unload. Execution, writer identity and a kernel-provider load/unload interval
remain unverified. Ten earlier reports and eight signed receipts replayed
byte for byte. The two older signed pairs lacked target and boot claims and
returned a null edge. The temporal facts suite passed 147 checks and the
command suite passed 3,088.

Use `tools/validate-image-loader-window.ps1` with matching x64 Release objects
and `-OpenSsl <openssl.exe>` to repeat both trials.
[Comparison command and evidence requirements](TRACE_IMPORT.md#compare-two-retained-native-image-observations)

## Signed replay of retained loader reports on 2026-11-24

Two standard-user trials each recorded the same DLL loading twice at one
address. The x64 Release reader reproduced all four saved loader reports.
Each private recording contained one collector marker and seven timed reads.
Separate test keys signed the recording as capture controller and archive
witness. Both roles bound the exact ETL to the matching report. Only the
controller signature authenticated the recording assertion.

The reports still returned `process_generation_unavailable` and exit 1.
Pairing a signed trace with the other capture reproduced `capture_marker_missing`
and left `read_window_in_attested_etl` false. Crossing signatures between
traces, choosing the wrong key or role, and changing the report's final LF
also withheld the read-window claim. A positive kernel load/unload interval
remains unverified on this account. The tests used 15 in-memory event and
clock controls per recording.

Six reports from three earlier trials reproduced byte for byte. After
removal of the build intermediates, a new signed capture-only trial replayed
with all 27 stored files and their modification times intact. In 64 paired
publications, two simultaneous writers preserved the first complete report.
Windows PowerShell 5.1 and PowerShell 7.6 each ran the documented signed
example on two direct captures and one managed archive. The command suite
passed 3,088 checks. The shared ETL verifier also passed its private
controller, public archive and truncated-recording cases.

Run `tools/validate-image-loader-window.ps1` with matching Release objects
and `-OpenSsl <openssl.exe>` to repeat the signed private trial.
[Command and receipt fields](TRACE_IMPORT.md#verify-a-retained-loader-report)

## Native loader windows for image captures on 2026-11-24

On current main, a standard-user child loaded the same copy of Windows
`version.dll` twice at the same base, with an explicit unload between the two
captures. Separate collectors each recorded seven original reads and one
marker in a private sequential ETL. After the child exited and the temporary
DLL was removed, Windows `tracerpt` independently reproduced the marker
ordinal, collector PID, digest, raw timestamp, frequency and all 14 read
endpoints in each recording. The direct case and its managed archive returned
byte-identical reports.

Both recordings returned `process_generation_unavailable` and reproduced the
original byte claim. A separate saved ETL with 168,298 records returned
`capture_marker_missing`. Wrong pins failed and a writable stdout hard link
to the ETL, claim or retained PE received zero bytes. The existing live recipe
suite passed 181 checks and the mapping and archive suite passed 526.
With the collector provider disabled, the optional capture returned Win32 21
before creating a case. Windows PowerShell 5.1 and PowerShell 7.6 each ran
the documented offline command against both captures.
The runner removes its temporary compiler inputs, copied DLL and decoded XML.
Both retained recordings replayed after removal of the isolated build objects.

The system-wide trial used the current Windows account. Windows rejected
session creation with `0x80070005` before the workload started. The private
recordings validate capture and post-exit timing replay. The load/unload join
and transition dispositions were exercised with 14 in-memory controls per
capture, including a private log containing apparent system boundaries and
cross-thread timestamps one tick apart. A positive join from the Windows
kernel provider remains unverified.
Run `tools/validate-image-loader-window.ps1` with matching x64 Release
objects for the private trial. Its `-SystemTrace` option runs the two-load
trial on a host with session-control access.
[Command and expected evidence](TRACE_IMPORT.md#native-loader-intervals-for-image-captures)

## Portable publisher approval archives on 2026-11-24

Four existing closed collections were copied into disposable private stores.
After each archive was created, an independent frame reader compared the
session, both journal segments, every named member and all publisher records
byte for byte with the source. The trial then removed its source store and
working publisher files. A fresh process reproduced the complete original
assessment from the archive, independently supplied pins and an empty private
workspace. Each retained publisher chain ended at root version 3 after two
rotations. The x64 Release executable was the same for issuance and replay.

| Retained case | Archive bytes | Journal members including closure | Original assessment | Authorized changed bytes |
| --- | ---: | ---: | --- | ---: |
| CPython DLL with embedded signature | 7,018,617 | 6 | `no_observed_change` | 0 |
| Windows DLL with retained catalog | 661,741 | 6 | `no_observed_change` | 0 |
| Direct capture with a comparison gap | 137,931 | 6 | `incomplete_comparison` | 1 |
| Temporal sweep across a slice boundary | 207,146 | 10 | `all_observed_changes_authorized` | 2 |

Both Windows-signed cases preserved the original host result and passed a
fresh cached signature check on this host. A simulated unavailable provider
left the pinned original result available. A conflicting catalog member
digest or a recorded Windows check later than the native evaluation caused
rejection. Changing the source policy, closure dependencies, evidence bytes,
receipt types, archive extent or operator pins also prevented reproduction.
The four cases in the table used ACL-only stores. A separate direct case
used NTFS EFS for source, publication and recovery. The published file and
all 15 files present during extraction carried the Windows encrypted
attribute. Both publication and replay rejected a downgrade to an ACL-only
store. The provisioning suite accepts `--archive-efs` with a native case
to repeat the encrypted round trip. Another host's trust store and physical
power loss were outside this run.

A competing writer received a Windows sharing violation while the temporary
archive was open. When a different writer created the final name first, its
bytes survived the publication attempt. Terminating the writer before rename
left one private pending file and no final archive. The native privacy audit
also checked the extracted evidence while replay was in progress.

All 24 provisioning tests passed with the two Windows references, the direct
and sweep cases, and individual direct and secondary-view slices. All 13
publisher tests, 53 public-content tests and 3,083 native command checks
passed. Both Windows PowerShell 5.1 and PowerShell 7.6 ran the documented
issuance, pack and replay commands on all four cases in the table and each
passed 280 release privacy checks. These observations concern retained
evidence on current main. They establish neither collector authenticity nor
the present state of the captured process.
[Archive commands](COMMAND_REFERENCE.md#portable-publisher-approval-archives)
and [archive format](ARCHITECTURE.md#portable-publisher-approval-archives).

## Replaying image recipes after fixture cleanup on 2026-11-24

Each image publication trial runs its child in a fresh directory. After a
successful publication or a scheduled interruption, the validator removes
the working `input.exe` before replaying a committed case. An interrupted
child may have written only part of the input. A child that reports success
must have published a recipe. An unexpected child failure preserves any
working input for inspection.
[Image recipe validator](../tools/validate-image-recipe.ps1)

In earlier runs, 91 temporary inputs matched the same retained 8 MiB image
byte for byte. The public offline command `!kmon replay-image` reproduced all
54 committed cases before and after removal of those copies. Its JSON output
matched byte for byte for every case. The other 102 trial directories had no
committed recipe in either observation.

On Windows PowerShell 5.1 and PowerShell 7.6, each set of 12 new interruption
trials left no working input. The public command replayed completed cases
from both recipe formats. Separate checks on both shells covered early exit,
partial writes, process failure, missing or malformed recipes and redirected
directories. The default AddressSanitizer runtime stopped during interceptor
initialization on this host. With
`ASAN_WIN_CONTINUE_ON_INTERCEPTION_FAILURE=1` and `ASAN_OPTIONS=halt_on_error=1`,
the instrumented harness completed the suite and all 12 interruption trials.
The unsupported interceptor limits sanitizer coverage.

## Retained publisher root history on 2026-11-24

The Sigstore 3.0.0 Python wheel supplied the initial production root, version
5. The wheel matched its PyPI SHA-256. The verifier followed 11 consecutive
signed roots from one recorded Sigstore repository revision to version 16. The
terminal bytes also matched the root in the Sigstore 4.6.0 wheel. A separate
canonical encoder and OpenSSL 3.5.9 checked the ECDSA signatures against both
key sets at every transition. Versions 9, 10 and 13 changed the root key set.
[Sigstore 3.0.0 wheel](https://pypi.org/project/sigstore/3.0.0/#files) and
[published root history](https://github.com/sigstore/root-signing/tree/c09d62f9397fcff8b98b5bcd2dc9044a4f853cd4/metadata/root_history).

At the selected verification time, 2026-11-24 00:00 UTC, the retained corpus
reproduced four positive and two negative file comparisons, with four unknowns
across ten planned cases. Dropping version 9 rejected the first skipped transition.
Withholding the terminal root left an expired version 15. Requiring version
17 rejected the complete history. Each rejection preserved all ten cases with
unknown publisher truth. See the [original file comparisons](#publisher-file-comparisons-on-2026-11-24).

A separate test approval authority used two key replacements and the same four
retained native captures used in the preceding approval studies. All four
derived policies matched their earlier bytes. The direct capture authorized
one changed byte and remained incomplete. The temporal sweep authorized two.
The two distributor-signed DLLs reproduced their unchanged observations. All
four private archives reproduced their recorded assessments after removal of
the working manifest and policy copies. The public Sigstore history validates
release-file comparisons. Image change approvals in this study came from the
test authority. Replay establishes trust in the retained revision at the
chosen time. Newer online revisions and delegated targets require additional
evidence. The documented preparation and replay commands ran under Windows
PowerShell 5.1 and PowerShell 7.6 with both the single-root and rotated inputs.

## Windows publisher verification for retained PE files on 2026-11-24

On Windows build 28000.3501, the native verifier captured a 64-byte executable
range from each of two unmodified DLLs in an owned Python process. After the
process exited, an offline test authority published one TUF policy naming
both full-file hashes, exact change manifests and Windows signers. The signer
certificate pins came from different, independently verified files. The
Windows SDK 10.0.26100.0 SignTool checked the captured reference blobs.

| Captured reference | Original size | Windows signature evidence | Independent signer source |
| --- | ---: | --- | --- |
| CPython 3.12.10 `python312.dll` | 6,945,272 bytes | Embedded signature from the Python Software Foundation | Installed `python.exe` |
| Windows `version.dll` | 65,888 bytes | SHA-256 member of an explicitly retained 522,301-byte Microsoft Windows catalog | Installed `powershell.exe` |

The host accepted both signer chains with cached revocation checks. Specifying
the wrong signing certificate or catalog digest, omitting the catalog, and
presenting a different signed PE as a catalog member each prevented issuance.
The fixture also tested a nonzero WinTrust return and an offline revocation
error, checking that verification closed the provider state after the failure.
Readers held the file and directory leases during the actual Windows operation.

Both native assessments returned `no_observed_change` and marked the proposed
range `not_applied`. Each archived assessment reproduced after the input
manifest and policy used for archival were removed. The earlier v1 source
produced byte-identical policy and receipt files. All 23 provisioning tests
passed. The documented commands reproduced all three examples under both
Windows PowerShell 5.1 and PowerShell 7.6. The Windows distributors
signed the PE or catalog. Approval of the test change manifests came from the
test authority. Cache contents, OS trust settings and verification time are
host-specific. SHA-1 catalog membership, selection of additional embedded
signatures, and other Windows builds remain outside these observations.

## Publisher-provisioned native image approvals on 2026-11-24

On development `main`, a test approval authority signed a two-row policy
covering two owned PE fixtures. The publisher's top-level target carried
both SHA-256 and SHA-512. Its timestamp role expired first. Each invocation
emitted one row with that expiration as the exclusive native cutoff.
The Windows `assess-image` command reopened the original capture with the
selected manifest, derived policy and returned SHA-256.

| Retained fixture | Authorized changed bytes | Unexplained changed bytes | Native outcome |
| --- | ---: | ---: | --- |
| Managed direct capture, 13,312-byte PE | 1 | 0 | Incomplete comparison |
| Temporal sweep across a boundary, 10,240-byte PE | 2 | 0 | All observed changes authorized |

Using either derived policy for the other fixture returned
`manifest_not_approved`. The native reports kept the original comparison
coverage and reported `issuer_signature_verified=false`. The approved issuer
labels came from the test authority.

A separate negative control verified the publicly signed Sigstore
`trusted_root.json` target against the production root retained from the
Sigstore 4.6.0 wheel. The exact target bytes passed publisher verification and
failed the native policy schema. Supplying the test authority's native policy
under that same signed target name failed the file hash check. Both attempts
returned a rejection receipt and created zero policies. This study used one
pinned root. The [root history study](#retained-publisher-root-history-on-2026-11-24)
covers rotation. Public vendor approval of Windows image changes and delegated
policy updates remain unverified. See the [public publisher revision](https://github.com/sigstore/root-signing/tree/c09d62f9397fcff8b98b5bcd2dc9044a4f853cd4).

OpenSSL independently verified two root signatures, one timestamp signature,
one snapshot signature and two targets signatures from the test authority.
The documented PowerShell example produced the same native policy digest in
Windows PowerShell 5.1 and PowerShell 7.6. The 13 provisioning tests included
all four expiration boundaries, exact input limits, malformed unselected rows,
competing outputs and receipt-delivery failure. The existing publisher and
corpus suites passed 9 and 21 tests. The public-content suite passed 50 tests
and both PowerShell editions passed 276 release privacy checks each.

## Publisher file comparisons on 2026-11-24

Ten development cases compared retained bytes against two direct targets in
the Sigstore public TUF repository, `trusted_root.json` and
`signing_config.json`. The corpus pin was recorded before running Windows
`fc.exe /b`. For that separate byte comparison, the first reference file
came from the released Sigstore 4.6.0 Python wheel and the second from the
publisher's content-addressed CDN target. The package retained 19 of 20
referenced originals. One candidate was deliberately withheld.
[Publisher revision](https://github.com/sigstore/root-signing/tree/c09d62f9397fcff8b98b5bcd2dc9044a4f853cd4)
[Sigstore 4.6.0 release files](https://pypi.org/project/sigstore/4.6.0/#files)

The production trust root in the wheel matched the repository's root bytes.
The CDN and the dated Git revision supplied identical timestamp, snapshot
and targets metadata. At 00:00 UTC on November 24, root version 16 and
targets version 14 each had five valid key IDs against a threshold of three.
Timestamp 842 and snapshot 166 each had one valid key ID against a threshold
of one. The two metadata links carried version numbers. The signed target
entries carried file lengths and SHA-256 digests. A second check using
OpenSSL and a separate canonical JSON encoder reproduced all four signature
counts from the retained publisher files.

| Observation | Result |
| --- | ---: |
| Independently adjudicated file comparisons / planned | 6/10 |
| Matching files / different complete files / unknown | 4 / 2 / 4 |
| Registered labels confirmed / contradicted among adjudicated cases | 5 / 1 |
| Imported assessments with original evidence / planned | 7/10 |
| Positive findings / independently known positives | 3/4 |
| Negative findings on independently known different files | 2/2 |

One genuine file was registered as different. The publisher comparison
corrected that label in scoring and retained it in the case record.
Another genuine file had no assessment. The two known differences were a
one-byte change and one published file compared against the other file's
descriptor. A declared hole, a withheld candidate, an unlisted target and
a truncated acquisition each left one case unknown. Substituting a different
trust pin or replaying at the timestamp's exact expiry returned ten cases
and zero adjudications.

Signed regression fixtures exercised separate role keys, duplicate and
insufficient signatures, version-only and hash-bound links, wrong lengths
and hashes, and explicit null link fields. An empty file and contradictory
SHA-256 and SHA-512 values exercised target comparison. The study used one
publisher revision and correlated cases in one development group. Detection
precision on a heldout security corpus, host overhead and game latency remain
open. [Reproduce the offline check](BENCHMARK_CORPUS.md#verify-a-file-against-a-publishers-release)

A capacity run reported all 4,096 registered families with 512-byte UTF-8
target names. The preceding evaluator and the current one emitted identical
bytes for plain import and for the complete and incomplete WCT archives below.
The documented preparation and replay commands ran under Windows PowerShell
5.1 and PowerShell 7.6.

## Retained corpus originals on 2026-11-24

Six sender traversals from five owned Windows workloads exercised the generic
corpus packer and evaluator. The fixture's window procedure and sender recorded
entry, reply, timeout and return separately from WCT. Those observations
placed three query windows inside a synchronous wait and three after the
sender had returned. All six belonged to one development group on one host.
The plan and its exact byte hash were recorded before running the assessment.
[Windows message-wait controls](#synchronous-window-message-waits-on-2026-11-24)

| Retained inputs | Assessments with originals / planned | Positive findings / registered positives | Abstentions | Missing from scored results |
| --- | --- | --- | --- | --- |
| All 20 distinct originals | 6/6 | 3/3 | 3 | 0 |
| 18 originals after omitting one truth reference and another case's assessment evidence | 4/6 | 1/3 | 3 | 2 |

The complete package held six native receipts, five fixture records, the
hole map, six investigation outputs, the tested collector executable and
the replay policy source. A separate reader compared every member with its
input. After all target processes exited, the recovery command returned each
of the six native receipts and offline investigation reproduced all six
saved outputs byte for byte. On the three negative controls the replayer
abstained. The three observations supply no true-negative verdict.

Regression checks covered missing tool and configuration inputs, empty and
shared originals, concurrent publication to one filename, output aliases,
wrong plan and package pins, and altered or truncated packages. Recovery
also rejected damage after the selected member and preserved an occupied
destination. A separately encoded boundary package held 4,096 synthetic
cases and 16,386 distinct originals. A 620-entry file list recreated the
20-object Windows package with the same SHA-256. The existing import,
module and ETL evaluation paths returned byte-identical output on ten inputs
compared with `475ebf0`. Terminating a writer after 70,977 bytes reached its
temporary file left that file available for inspection. The destination was
absent, the source hash matched and a retry published successfully.
These checks cover byte retention and replay of the owned workload.
Other imported assessments retain the trust level of their original labels.
[Retain and recover originals](BENCHMARK_CORPUS.md#retain-and-recover-imported-originals)

## Synchronous window-message waits on 2026-11-24

The x64 Release collector with SHA-256 prefix `46924bf4a363` captured two
threads in an owned process with a message-only window. Five workloads
produced 11 WCT receipts. Each workload supplied one sender traversal and a
two-round series from both roots. A sixth single traversal sampled the sender
after its send timed out. All reports were replayed after the fixture exited.

| Workload | Independent Win32 observation | WCT result |
| --- | --- | --- |
| Synchronous send | The window procedure entered before capture. The sender received its result after release. | A message wait linked the sender and receiver generations. |
| Posted message | The post had returned when the handler was sampled. `InSendMessageEx` returned zero. | The sender had no reported message wait. |
| Early reply | The handler called `ReplyMessage` and stayed active. The sender received the early reply value. | The sender had no reported message wait. |
| Send while holding a mutex | The receiver's zero-time wait on the sender's mutex timed out. Both threads finished after release. | Both root traversals reported the same directed message/mutex cycle. |
| Send timeout | The send returned `ERROR_TIMEOUT` while the handler remained active. | The message edge was present before the timeout and absent in the later traversal. |

The fixture recorded handler entry, handler exit and sender return ticks.
These supplied an independent time window for every WCT query. The five
message regression tests ran with optimized and runtime-checked x64 fixture
builds. The 21 existing WCT tests passed. Explicit v1 replay produced
byte-identical investigation output for 29 retained single or paired receipts
compared with `3596913`. Twelve v1 proposals also produced identical
verification output. Detached message records and receipts were checked by
the publication scanner. The tests cover these process-local workloads on
one Windows host. WCT alone supplies neither a message identifier nor a
sender return value. [Windows WCT](https://learn.microsoft.com/en-us/windows/win32/debug/wait-chain-traversal)

To repeat the test from an x64 Visual Studio developer PowerShell with a built
collector, run these commands from the source checkout.

```powershell
$out = Join-Path '.build' ('wait-message-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $out | Out-Null
cl.exe /nologo /std:c++17 /EHsc /W4 /WX /O2 "/Fo:$out\fixture.obj" "/Fe:$out\fixture.exe" tools\wait-message-fixture.cpp /link user32.lib
if ($LASTEXITCODE -ne 0) { throw 'Window-message fixture build failed' }
python -I -B tools/test-wait-messages.py --exe .\x64\Release\KnLiveDbg.exe --fixture "$out\fixture.exe"
```

## Release privacy fixture cleanup on 2026-11-24

At `70443b6`, a successful run of the packaging regression left 152 files
after reporting 276 passing checks. On the same Windows host, Windows
PowerShell 5.1 and PowerShell 7.6 completed the 276 checks and left no new
fixture directory with default options. The test ran from a source checkout.

The lifecycle tests synchronized two runs after each had written its ZIP.
One retained its fixtures on request and the other cleaned up. A prior
inspection report kept its original bytes. Python independently compared every
retained ZIP member with the corresponding package file. A final scanner error
preserved the diagnostic, and the partial ZIP remained available when the
caller requested it. Separate tests covered an unregistered nested file, an
occupied output name, simultaneous validation and cleanup errors, and a
pre-existing directory junction. The checks exercise normal script completion
and handled errors. [Packaging regression](BUILD_AND_RELEASE.md#packaging-regression)

## Saved reboot events and crash dumps on 2026-11-24

The x64 Release CLI with SHA-256 prefix `46924bf4a363` read a 69,632-byte
System EVTX export containing four original Windows records. Two Kernel-Power
41 records had nonzero stop codes, one had a zero code and one record came
from another provider. Windows PowerShell read the provider properties from
the saved archive. The CLI recovered the same two nonzero codes, all eight
parameter values, record IDs and timestamps from Windows-rendered event XML.
Each comparison used a constructed AMD64 dump with known header and debugger
values. Changing the code or any one of the four parameters in that dump
produced a conflict. The zero-code event, unrelated provider, absent record
and live-dump controls each left the tuple comparison unresolved.

The eight archive CLI tests also exercised pins, file size, writer and junction
conflicts, redirected output aliases and combined WHEA input. One regression
used option names as ordinary filenames and wrote the report to a distinct
file. The command refused redirected output through a hard link to an input.
The installed Kernel-Power manifest confirmed the stop fields for versions
0 through 10. The example ran in Windows PowerShell 5.1 and PowerShell 7.6.
The archive, one-record example and example dump retained their hashes. Nine
v1 diagnoses and two v2 diagnoses were byte-identical to `aa0831c`, including
the WHEA XML comparison. The test setup supplied no incident-matched dump.
These controls validate stop-field comparison. Host, boot and cause attribution
remain open. [Run the comparison](COMMAND_REFERENCE.md#compare-a-reboot-event-with-a-saved-dump)

The native XML parser passed 131 checks, including missing and duplicate
fields, valid and overflowing integers, unsupported templates and DTD
rejection. The Windows AddressSanitizer build passed the same checks with
`ASAN_OPTIONS=halt_on_error=1` and `ASAN_WIN_CONTINUE_ON_INTERCEPTION_FAILURE=1`.
Its default runtime stopped during interceptor initialization on this host,
which limits sanitizer coverage. The Release linker reported the existing
C4744 warning for `KmonHuntIndex::NextQueryEpoch`.

The crash, WHEA record and WHEA event suites passed 11, 9 and 10 tests.
The external SDK debugger exceeded its 30-second timeout during a concurrent
run. The crash and WHEA record suites passed with that same debugger and
timeout when run sequentially.
Command and console self-tests passed 3,088 and 570 checks. Restricted
launch checked 90 CLI results with zero remote accepts. The 69 capability
contracts, 261 command routes and generated support matrix agreed. The
privacy suite passed 46 tests and release packaging passed 276 checks in
each PowerShell edition. The archive, an extracted EVTX chunk and an actual
comparison report were all recognized as private under generic filenames.

To repeat the archive tests, pass a small private export containing all
three event controls to the test runner.

```text
python -B tools/test-reboot-event.py --exe <controller> --archive <test-export.evtx>
```

The field-level tests are in
[reboot-event-parser-selftest.cpp](../tools/reboot-event-parser-selftest.cpp).

## Global publication closure for legacy inventories on 2026-11-24

On `c8526ef`, 70 names for the same synthetic bundle and a separate ledger
occupied two ordinary query windows. They reported 62 and 6 duplicate cases.
Both windows reported `publication_closure_evaluated` as false. Across the snapshot there were
69 duplicate cases.

The x64 Release executable with SHA-256 prefix `47e9ed018eca` read a v1
index created by the preceding CLI. Its three members were an attributed
bundle, a copy with a UTF-8 BOM and the collection ledger. The global query
read 2,110,805 payload bytes. It reconciled one publication of 1,055,300
canonical bytes and preserved the ledger's two failed and four dropped
attempts. Windows PowerShell 5.1 and PowerShell 7.6 produced identical
reports. The three source files, chunk and manifest kept their SHA-256 values.

A preceding executable (`f2eb6acd7097`) published a 4,104-member v1 snapshot.
The global query read 4,103 distinct ledgers and one BOM-prefixed duplicate.
Three ledgers each reported UINT64_MAX admissions, failures and drops. The
three aggregate fields each matched Python's integer sum of
55,340,232,221,128,654,845. A ledger added after indexing stayed outside
the totals. A byte budget exactly equal to the indexed source bytes admitted
the report. One byte less, an expired deadline, a missing chunk and a
repeated name across chunks all returned a null assessment.

With an explicit byte budget, one global pass read 8,590,936,788 logical
bytes from 8,141 hard-linked synthetic case names. It counted one unique
unattributed bundle and 8,140 duplicates, with publication closure unknown.
The 20 direct CLI tests included conflicting ledgers, a changed original,
an open writer and a collection with the right file count but the wrong
published byte count. In a further 260-name run, the reader process was
terminated after its I/O counters advanced by 64 MiB. It emitted no
report. A fresh process reconciled the collection, and every index file
retained its digest and write time. Removing the ledger then reported one
named collection without a ledger. These runs measure logical reads on
the test filesystem. Each retry starts at the beginning. [Windows process I/O counters](https://learn.microsoft.com/en-us/windows/win32/api/winnt/ns-winnt-io_counters)

The native suite passed 539 checks and reopened a case in a fresh process.
It exercised a v2 bundle beside a v1 publication, an extra publication,
an unattributed bundle and cancellation before reading.
The ordinary offline CLI suite passed 99 checks and skipped one symbolic-link
control on this host. Separate junctions in either the source or index path
were refused with zero original bytes read. Command and console self-tests passed 3,088 and 570
checks. Restricted launch exercised 88 CLI results with zero remote accepts.
The executable reported 69 capability contracts and 261 command routes, and
the generated support matrix matched. The 45 source privacy tests passed.
Release packaging passed 272 checks in each PowerShell edition. The Release
link reported the existing MSVC C4744 alignment warning for
`KmonHuntIndex::NextQueryEpoch`.

The Windows AddressSanitizer build passed the same 539 checks and reopened
the case in a new process with `ASAN_OPTIONS=halt_on_error=1` and
`ASAN_WIN_CONTINUE_ON_INTERCEPTION_FAILURE=1`. The default runtime stopped
during interceptor startup. The continuation run reported the unsupported
interception, which limits its coverage.

## Bounded verification of legacy inventory originals on 2026-11-24

The x64 Release CLI with SHA-256 prefix `d2a1db98d0f1` signed the first 17
of 129 rows. A second executable (`189091008170`) under the same Windows
profile returned `invalid_verification_checkpoint` before reading any
source payloads. The original executable read the remaining 112 members
and published the v1 manifest. Before this stage the builder could
repeatedly exhaust a 32 KiB test budget before completing its first
128-row verification window.

The native case suite set a byte budget equal to two original files and
observed exactly two more reads. A budget one byte smaller than the next file
returned `budget_exhausted` with zero bytes read and the same acknowledged
offset. Restoring the budget produced the same manifest as the original full
pass. The current-user Windows key reported `ECDSA_P256`, signing-only use
and an export policy of `None`.

A separate native API probe used 513 originals. With a 250 ms cooperative
deadline, one process advanced the signed prefix from 1 to 2 and read one
1,055,268-byte case. Wall time including process startup was 1,469 ms. A fresh process then read the
remaining 511 cases (539,241,948 bytes) and published the manifest. A single
read, parse or checkpoint write can extend elapsed time past the deadline.

The scale fixture used 8,141 names for a valid 1,055,268-byte case. Hard links
kept its physical footprint small. Over 31 CLI processes, the builder read
8,590,936,788 source bytes during construction and the same number during
verification. The test checked every invocation's byte count, each canonical
v1 chunk and the final manifest against an independent reconstruction. The
total measures logical file reads through the Windows cache.

In a mixed 270-member directory, four verification windows ended at 37, 107,
162 and 270. The test rebuilt the signed frames from the executable, the
construction record and individual raw source hashes, then verified them with
Windows CNG. The earlier v1 reader (`ff4a73ee3b27`) opened the resulting
manifest. An identical replacement after a signed 128-row window in a
1,536-member directory returned `source_changed` at the final catalog check.
The terminal receipt from that run also failed admission in the changed
directory. No manifest was published.

Terminating a writer after a verification record appeared left the last
signed offset reusable. The next process read exactly the remaining original
bytes and preserved the earlier records' hashes and write times. Negative
controls covered a damaged signature, an edited count or witness prefix, a
record copied from another output and an altered raw-witness digest with
recomputed construction links. A pre-existing conflicting manifest retained
its original bytes.

The native suite passed 531 checks when run alone, including reopening a
case in a fresh process. Two existing large-case checks had failed during a
concurrent whole-program link. The preceding CLI successfully read those same
three original files. The Release link reported MSVC C4744 alignment warnings
for `KmonHuntIndex::NextQueryEpoch` in other translation units.

The Windows AddressSanitizer suite also passed 531 checks and reopened a case
after process exit. Its default runtime stopped during interceptor startup.
With `ASAN_WIN_CONTINUE_ON_INTERCEPTION_FAILURE=1` and
`ASAN_OPTIONS=halt_on_error=1`, the runtime reported the unsupported
instruction and completed the suite. Coverage is limited by that interceptor.

All 15 direct CLI tests passed on the final image. Windows PowerShell and
PowerShell 7 each ran the documented four-chunk, 64-original example on
513 ledgers in ten calls and produced identical manifests. Command and
console self-tests passed 3,086 and 570 checks. Restricted launches passed
86 checks with zero remote accepts. The compiled capability contract
identified signed verification and its key, executable and catalog limits
across the 69-contract, 261-route suite. The generated support matrix matched.
All 45 public-content tests passed, including private records under other
filenames. The release packaging fixture passed 272 checks in each shell.

These runs used a stopped local source. Full catalog and construction-chain
validation must fit each call. Physical-media power interruption and a
changing producer remain open. See the [CLI oracle](../tools/test-evidence-inventory-resume.py)
and [native budget controls](../tools/evidence-inventory-selftest.h).

## Restartable legacy evidence inventories on 2026-11-24

The preceding x64 Release CLI (`ff4a73ee3b27`) wrote a chunk for a directory
of 1,536 valid session ledgers. After process termination, a retry in the same
output returned `output_exists_or_unavailable`. A fresh output accepted all
1,536 originals.

With `/resume`, the x64 Release CLI (`1cc0333124db`) resumed a build of 4,225
ledgers after the test observed a committed window and terminated the writer.
The test verified the hashes and write times of the existing checkpoints. The
final v1 manifest matched an uninterrupted build byte for byte. The preceding
CLI read it in pages of 4,096 and 129 members. On a separate seven-file input,
the ordinary create-new command produced identical output JSON, chunks and
manifest with both binaries.

An independent reader reconstructed the three chunks of a 303-member
inventory from the filesystem. It matched each original byte witness, v1 row,
checkpoint link and the manifest digest, including a UTF-8 BOM, a Unicode
filename, an empty file and malformed bytes. The second call reused 128
members and read only the next 128 source payloads. The final call reused 256
members and verified all 303 rows. When a test replaced a file with an
identical copy after observing the last checkpoint of a 1,536-member build,
the final catalog check returned `source_changed` and left the manifest absent.

Other controls covered an incomplete first marker, a valid and a damaged
orphan chunk, copied workspaces, another source directory, a resealed invalid
row, an occupied manifest, writer exclusion and directory junctions. The
initial directory-based writer lock also blocked Windows' own publication
rename with sharing violation 32. A no-share handle to a separate file
allowed publication and continued to exclude the competing writer. Windows
PowerShell and PowerShell 7 ran the four-chunk example against the same 513
ledgers, advancing from 512 acknowledged entries to a verified manifest.

The native and AddressSanitizer evidence suites each passed 527 checks and
reopened a published case in a fresh process. The default Windows sanitizer
stopped during interceptor startup. The completed run used
`ASAN_WIN_CONTINUE_ON_INTERCEPTION_FAILURE=1` and
`ASAN_OPTIONS=halt_on_error=1`. The runtime reported the skipped interceptor.
Command and console suites passed 3,085 and 570 checks.
Restricted launches passed 84 checks, compiled capabilities passed 69
contracts across 261 command routes, and the generated support matrix
matched. All 45 public-content tests passed. The release packaging fixture
passed 272 checks in each PowerShell edition using its standard modules.

These runs used synthetic local files and process termination. Media power
loss, an atomic snapshot of a live producer, and terminal verification beyond
the per-invocation limits remain unverified. See the
[CLI regression](../tools/test-evidence-inventory-resume.py) and the
[native case controls](../tools/evidence-inventory-selftest.h).

## Retention with terminal scan receipts on 2026-11-23

The preceding Release CLI (`f2eb6acd7097`) returned exit 2 when either
retention command received a scan receipt. On a store of 1,025 closed native
collections, its ordinary retirement and GC preflights stopped at 1,024.
The clean x64 Release build (`ff4a73ee3b27`) rechecked the complete catalog
and physical-file receipts and applied both policies. The test read the original transaction members,
recounted exclusive, shared and failure-ledger bytes, and matched the
retirement record and per-file outcome against their on-disk SHA-256 values.
Only the selected retired sweep disappeared.

A separate store held 513 named links to one 2 MiB failure ledger. After a
native image collection was added, the ordinary preflights exhausted the
loose-file read budget. With a fresh file receipt, retirement published its
record and GC removed the selected sweep. All 513 links to the ledger remained.
The routine-budget test also applied a receipt-checked policy across 17 image
and IRP collections and checked the before and after byte totals.

During review, a collection created at the end of the physical scan initially
produced a successful retirement plan. Repeating the case after moving the
catalog check returned `store_scan_namespace_changed`. A managed file added
at the same boundary stopped GC before it wrote an intent. The interruption
test stopped the process after the selected name disappeared and before the
outcome was published. Retry preserved a replacement with the original bytes.
When the name was subsequently absent, the audit recorded `absent_after_intent`
and attributed zero deletions to the retry.

The Release CLI passed 106 small-store and 67 large-catalog retention checks,
201 physical-file checks including the large-file case, 168 catalog checks,
110 routine-budget checks, 219 retirement checks and 898 GC checks. Journal,
IRP journal and store regressions passed 2,152, 400 and 553 checks respectively.
The command tests passed 3,083 checks across 261 routes. The console tests
passed 570 checks with the owned process fixture. The generated support
matrix matched all 68 compiled contracts.

The native journal harness (`389130724175`) and ASan harness (`1f3fca2e3fbe`)
each passed 107 small-store retention checks. The default Windows ASan
interceptor stopped at startup. The instrumented run used
`ASAN_WIN_CONTINUE_ON_INTERCEPTION_FAILURE=1` and `halt_on_error=1`.
The failed interceptor remains outside that coverage.

One actual GC preflight report encoded as UTF-16BE without a BOM initially
passed the public-content scanner. The corrected scanner classified all six
UTF-8, UTF-16LE and UTF-16BE exports of retirement and GC preflights as
private. It accepted the Release executable and passed all 44 scanner tests.

The results cover stopped local stores and cooperating publishers. The full
inspection retains its 8 GiB aggregate read limit, path and reference limits
and cooperative deadline. Power-loss durability and concurrent changes by
nonparticipating writers after the final checks remain unverified.
[Retention receipt tests](../tools/test-store-retention-receipts.py)

## Resumable physical file reads on 2026-11-23

In a stopped test store, 513 ledger paths were hard links to one 2 MiB file.
The preceding x64 Release CLI (`ac1a6b4fd321`) enumerated all the paths,
read 1,073,741,824 bytes, left one path unverified
and returned a partial inventory. The updated CLI (`f2eb6acd7097`)
resumed inside files across processes. Using its terminal file receipt,
the full inventory read 1,075,838,976 bytes, verified all 513 paths and
reported the same total in verified unattributed bytes. These are named
bytes. The fixture used a single file allocation.

An independent Python oracle read the native file identities, original byte
ranges and gap entries. It reconstructed each namespace, block digest, cursor
and terminal receipt. A lock on an earlier block allowed the next block of
the same file to be read. Full verification failed until the lock was
released. An in-place, same-size rewrite passed the namespace check after
its timestamps were restored and failed the final byte comparison. Other controls
covered an interrupted reader after a confirmed block read, replaced files, reparse points, unknown
formats, malformed receipts, combined catalog and file receipts, retention
and artifact detail pagination.

One review case restored a retired original after the full inventory had
counted its path as absent. The initial implementation returned a partial
inventory with an absence count of one. The corrected CLI reported zero
absent and moved the path to the unobserved count when the namespace changed.

The product CLI passed 193 file scan checks. The ASan harness
(`18474d0ff8c4`) passed 115 checks on the smaller cases. Its default
Windows interceptor failed at startup on this host. The instrumented run
used `ASAN_WIN_CONTINUE_ON_INTERCEPTION_FAILURE=1` and `halt_on_error=1`.
Coverage excludes the failed intercept. The 8 GiB aggregate budget, path
and reference limits, per-journal limits and cooperative deadline still
apply. The large test uses `--large --cli` with separate product and
producer executables. [File scan oracle](../tools/test-store-file-scan.py)

The same Release CLI passed 168 collection-catalog checks, 2,152 journal,
553 store, 400 IRP journal, 898 GC, 219 retirement and 104 retention-budget
checks. The native journal self-test passed 77 checks. The public-content
scanner passed 43 tests. It accepted the product binary and flagged 12
exports of actual pages, detached ranges, cursors and receipts across UTF-8
and both UTF-16 byte orders. The generated support matrix matched 67 compiled
contracts and 261 command routes. The console suite passed all 570 checks
with its owned process fixture. The separately linked image recipe harness
passed 121 recipe checks and 103 mapping checks.

## Resumable collection catalog verification on 2026-11-23

The preceding x64 Release CLI (`f73c7a2c6b97`) returned
`store_catalog_budget_exhausted` at 1,024 of 1,025 catalog entries, emitted
zero collection rows and returned usage exit 2 for `/scan-catalog`.
The updated Release CLI (`ac1a6b4fd321`) resumes journal recovery from a
cursor in a fresh process.
A terminal receipt enables a separate full inspection under the store lease.

The native writer produced 1,025 closed collections and 1,031 committed
segments, with shared reference content in the first two collections.
The independent oracle read each session and ordered segment, validated the
payload and previous hashes, then hashed the original member bytes. It
reconstructed the recovery rows, the progress and terminal receipts and the
global logical, unique-path and unique-content byte counts.

Holding an earlier ledger exclusively allowed the next window to finish.
Rechecking the whole store failed until the original became readable again.
Controls also covered a changed earlier ledger, a new loose artifact, an
open prefix, a retired collection, a same-name directory replacement,
a copied store and a nonnumeric collection name containing a Korean character.
After a process was terminated following an observed journal read, the next
process resumed from the preceding cursor. Changing the namespace during
that read withheld the next cursor. The name scan
accepted 16,384 entries and refused the 16,385th.

The Release CLI passed 168 catalog checks, including the large case. The
ASan harness (`891e445bdfcd`) passed 135 checks on the small cases with
`halt_on_error=1`. Its default Windows interceptor stopped at startup on
this host. The instrumented run used `ASAN_WIN_CONTINUE_ON_INTERCEPTION_FAILURE=1`,
which leaves the failed intercept uncovered. The journal self-test passed
77 checks. The CLI also passed 2,152 journal, 553 store, 400 IRP journal,
898 GC, 219 retirement and 104 retention-budget checks. The public-content
scanner passed 42 tests, including detached cursors and UTF-16 exports.
The generated matrix matched 66 compiled contracts and 261 command routes.
The image recipe harness linked the new catalog reader and passed 121
recipe checks and 103 process mapping checks.

The first incremental build still contained an older receipt-mismatch
diagnostic. After recompilation, the product checks above used the updated
binary. With the owned target fixture present, one console run during
compilation passed 569 checks and failed `kmon-classification`. An isolated
run of the same binary and fixture passed all 570 checks. The cause of the
earlier failure remains unconfirmed.

These observations cover local stopped stores and cooperating publishers.
The full inventory still has independent path, reference, byte and time
budgets. Run the large case with `--large` and supply `--cli` with the
product executable and `--producer` with the journal test executable.
[Catalog oracle](../tools/test-store-catalog-scan.py)

## Release package path checks on 2026-11-23

On `2bbb96c`, eight synthetic evidence filenames entered release staging
through both copy functions. A ninth file in an ETL working directory entered
through the relative copy. A separate direct-copy control retained the public
basenames of files from two private directories. Of the 39 earlier checks,
15 relative-copy negatives returned an empty-manifest binding error before
reaching the intended privacy rule.

The updated release functions check the scanner's filename rules before the
copy and accept an empty manifest for a first relative file. The regression
verified the specific rejection and checked the destination, copied-name set
and manifest. It passed 272 checks each on Windows PowerShell 5.1 and
PowerShell 7.6. The cases included all 53 registered extensions, pending
forms for 45 evidence extensions, scoped symbol opt-in and public certificate
handling. Both runs matched the lengths and SHA-256 digests of all 12 files
inside their synthetic ZIP. A separate file with a public name and synthetic
credential was rejected during final content inspection.

The public-content scanner passed 41 tests. A comparison with the preceding
Windows scanner preserved 1,242 prior rejections across 2,517 names and
accepted all 883 tracked paths. This validation used synthetic packages.

## Offline AI transport policy

On 2026-12-07 KST, Windows Server 2025 x64 ran the Release console and
the provider runtime with a local HTTP receiver and a disposable CLI.
Under `offline`, the receiver recorded zero requests and the CLI recorded
zero starts. With transmission permitted, the receiver recorded one
completion each from the OpenRouter, DeepSeek and Codex OAuth routes and
one catalog GET. The OAuth route used a fixture access token. The CLI ran
three times across the `local-only`, environment override and default-policy
controls. In a separate run with the same operator text and disposable
CLI, the preceding runtime at `82679d7` started it once under `offline`.
The updated runtime recorded zero starts. Both started the CLI once under
`local-only`. [Windows transport tests](https://github.com/kernullist/kn-live-dbg/actions/runs/47776759126), [previous and updated runtimes](https://github.com/kernullist/kn-live-dbg/actions/runs/47778358094)

The test saved `offline`, reopened it in a new process and checked an
unrelated setting. It also read UTF-8 and both byte orders of BOM-marked
UTF-16, including duplicate policy keys with different casing. Empty and
unknown values in the environment and file selected `offline`. A locked
file, an oversized file and malformed text blocked sending and saving.
Independent reads found the original bytes in each case. A policy change
after disclosure approval produced a local `not_dispatched` outcome.
[Configure the AI policy](AI_ASSISTED_WORKFLOWS.md#configure-a-provider)

On Windows 11, replacing an owned EFS-encrypted settings file with the
previous `MoveFileExW` sequence lost its protected DACL and encryption.
With `ReplaceFileW`, the same user's ordered access rules, DACL protection,
EFS attribute and named stream survived the replacement. Windows can mark
the descriptor as auto-inherited during the merge. A reader that held the
original without delete sharing produced Windows error 32, and a retry
after the reader closed preserved the original file ID in the backup.
[Windows file replacement semantics](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-replacefilew)

The Windows Server 2025 Release runtime created empty staging files with
only the operator and SYSTEM granted access. Encrypted staging had the
EFS attribute before the first settings write. A fresh save and a
protected encrypted replacement both reopened in a separate process.
The existing file retained its access rules, EFS and named stream. The
tests also checked overlapping saves, retry after a sharing conflict, a
missing settings name with a retained recovery copy, and an output that
would exceed the 1 MiB read limit. The neighboring `.tmp` file kept its
original bytes. [Release runtime, storage and disclosure checks](https://github.com/kernullist/kn-live-dbg/actions/runs/47782768108)

## External CLI operator input

The external Codex CLI receives UTF-8 operator requests through standard
input. A Windows file-name notification registered before dispatch watches
the fixture's private temporary directory. The child records its actual
arguments and hashes the bytes it reads after writing 128 KiB to its
output pipe. Separate cases close the input early or leave it unread. A
process handle bound to the child's PID and creation time checks that the
timeout ends the child. [Operator input test](../tools/test-ai-cli-input.py)

On 2026-12-07 KST, Windows Server 2025 compared the same fixture against
the transport at `7285f9c` and its replacement. With the preceding
transport, the short request appeared in the child's command line and
the long request created one prompt file visible to the child. The new
transport delivered both through standard input. The fixture recovered
the expected hashes, including 262,144 Korean characters, quotes and
line endings. Neither request created a prompt file with the new
transport. A local executable stood in for the provider. With an explicit
model, the child received the selected model and the standard-input
argument. An unpaired UTF-16 surrogate failed before a child started.
[Comparison using both transports](https://github.com/kernullist/kn-live-dbg/actions/runs/47788119927)

The same tests passed on Windows 11 build 28000.3501. A separate case
terminated the test parent while its child held the input pipe open
without reading a long request. A handle opened before termination
confirmed the same child exited. No file name changed in the watched
temporary directory.

## HTTPS for AI provider requests

On 2026-12-07 KST, a Windows Server 2025 x64 receiver compared an
OpenRouter completion and catalog refresh from two Release runtimes.
With `965ffa0`, it received both requests over HTTP at `localhost` and
both at `127.0.0.1`. With the updated runtime it received zero at
`localhost` and both at the numeric address. An IPv6 receiver at
`[::1]` also received the POST and GET. The OpenRouter, DeepSeek and
Codex subscription tests rejected plaintext host names. The subscription
rejected that destination even when it had no access token. The tests
used synthetic input and credentials. [Provider tests](../tools/test-ai-offline-policy.py)

The TLS receiver got four requests across an explicit HTTPS URL and a
host name with the scheme omitted. An untrusted CA, a certificate for
another host and removal of the temporary CA each produced zero HTTP
messages. With a static WinHTTP proxy pointing at a second local
receiver, the preceding runtime sent both requests for a reserved test
name to the proxy. The updated runtime rejected that name and delivered
both numeric-loopback requests directly to the first receiver. After
cleanup, WinHTTP reported the original proxy configuration and the
temporary CA was absent. The disclosure suite passed 586 checks and
the private-store suite passed 787. The Release console SHA-256 was
`15fd0b45b0ceb2978ac11fb226d5bbe5bfd329ecfa27ccd65bf76cd35c2292dd`.
[Windows certificate, proxy and provider tests](https://github.com/kernullist/kn-live-dbg/actions/runs/47797777478)

Windows 11 build 28000.3501 repeated the HTTP comparison with synthetic
credentials. The receiver at `127.0.0.1` saw both the completion and the
catalog refresh from each build. Using `localhost`, it saw both requests
from the preceding build and zero from the updated one. The updated build
also delivered both requests to `[::1]` and rejected URLs containing a
user name and password before sending a request. Status and preview both
showed the default HTTPS address and model for `cloud`, `cheap`,
`deepseek` and `chatgpt`. The local test executable SHA-256 values were
`7c7aef069366900ce807758e178fe22bb0be68cb01704923e82326de22000a91`
(preceding) and `d5dc0175428e7b362b0930f7a5865d968e34a3c4e2ffe847f74fa8ec71b0e09f` (updated).

## Minimized IRP disclosure on 2026-11-23

The preceding x64 Release CLI (`7d3fd43cffdf`) replayed an owned pending IRP
capture but returned exit 2 for `redact-irp`. The updated size-optimized x64
Release CLI (`f73c7a2c6b97`) and Release harness (`7f09cf5616c0`) processed
21 native fixture captures in both raw v2 and claim-publication form. The
oracle derived all expected public fields from the independently saved raw
captures and capture-time reports. It verified the private hashes of the
original file, semantic publication, embedded capture and report, replay
result and exact derivative bytes. All raw derivatives carried a null
original-claim field. One recorded case preserved 196 possible, 92 emitted
and 104 omitted claims.

The combined image and IRP suite passed 1,113 checks and observed 19 requests
at its owned loopback receiver. It exercised the ordinary CLI, EFS file
attributes, the exact payload on the wire, durable intent, one-use
confirmation and cancellation. The closing check found zero child processes.
Known answers included an empty result, unstable observations, missing
references, substituted source bytes, a mismatched recorded policy and
rehashed cross-family packages. The original stayed pinned through replay.
Interruption after publishing the facts left an incomplete package. Once
the manifest was present, the verifier could reopen it. The previous CLI
read new v1 image packages and denied v2 IRP packages. The current loader
also read an image package created by the preceding CLI.

The MSVC ASan harness (`d6ad3681885b`) passed 1,000 checks with 10 loopback
requests and zero child processes. Its default startup stopped on an unhandled
instruction in the Windows interceptor. The completed run used
`ASAN_WIN_CONTINUE_ON_INTERCEPTION_FAILURE=1` and `halt_on_error=1`. The
failed intercept limits sanitizer coverage on this host.

The independent IRP publication and replay regression passed 830 checks
across 21 cases. The KMON writer passed 35 IRP publication checks and the
console suite passed 570 checks. The compiled support matrix matched 65
contracts and 261 command routes. The public-content scanner passed 40
tests, including renamed UTF-16 files and incomplete claim-report names.
The generated private file names and their pending forms were also checked
against the repository's Git ignore rules. The original release copy guard
accepted four sampled private file names. The initial regression reported 39
passes. Later inspection found that 15 relative-path cases stopped at argument
binding. The corrected results cover both copy paths.
[Release package path checks](#release-package-path-checks-on-2026-11-23)

Coverage here is limited to historical captures, a controlled Windows host
and local HTTP fixtures. Recipient handling, live driver lifecycle and
redaction of other evidence families remain outside these observations.
To run the combined oracle, pass the native fixture directories with
`--slices`, `--recipes` and `--irps`. Supply the disclosure harness with
`--exe`, the test publisher with `--irp-publisher`, and the current and
preceding product executables with `--cli` and `--previous-cli`. The
`--output` directory holds the private test packages.
[Disclosure oracle](../tools/test-evidence-disclosure.py)

## Cross-collection routine retention on 2026-11-23

The preceding x64 Release CLI (`11da8a1dea86`) accepted the ordinary stopped
store inventory and returned exit 2 for `/retention`. The updated
size-optimized x64 Release CLI (`7d3fd43cffdf`) and Release journal harness
(`05c63eaef776`) read 17 closed image/IRP collections in a disposable store.
The test derived path owners directly from the segment files and measured the
files independently. The 76 active paths included 26 failure ledgers. Both
interfaces charged 4,138 bytes to routine originals. Withdrawing the oldest
eligible root released 752 exclusive named bytes, leaving 3,386 under active
routine ownership. All original files remained present after that withdrawal.
In a separate two-root case, the last routine owner inherited the shared PE's
bytes. Exact-member GC subsequently removed only a nominated retired capture
in the mixed store. [Independent budget checks](../tools/test-collection-retention-budget.py)

Controls covered first-state attempts, conflicting or missing image tickets,
an interrupted sweep, skipped ranges, missing references and recipes,
malformed or overflowing counters and legacy closure formats. Policies that
named a protected root, exceeded the byte ceiling, reached the requested
target, or pinned stale inventory data were rejected. Reordering closure
times changed the eligible candidate even with unchanged catalog and artifact
digests. Tests terminated a child after observed preflight and receipt
publication and retried the same policy. A separately rehashed receipt with
an impossible byte delta made the store partial. The preceding reader also
reported incomplete membership when it encountered a v2 receipt.

The product's driver-free integration tests used the KMON writer to publish
a clean image sweep, an interrupted image sweep and first-state IRP captures.
The budget classified the clean image as routine and protected the interrupted
sweep and IRP first states, including when an original claim or reference
could not be published. The CLI and Release harness each passed 106
budget checks. The normal CLI also passed 553 store, 898 GC, 386
retirement, 400 IRP journal and 570 console checks. Its routed-image
integration passed 123 checks and IRP publication passed 35. The private
content scanner passed all 39 test cases.

On this host the MSVC AddressSanitizer journal build (`5f5bfeba2e1a`)
stopped during default runtime interception before the program entered its
test. With `ASAN_WIN_CONTINUE_ON_INTERCEPTION_FAILURE=1` it passed the 106
budget checks with halt-on-error enabled. Instrumentation coverage is
limited by that interception failure. These tests cover locally controlled files and inputs.
Other-family quotas, continuation beyond the scan bounds, media power loss
and the native driver lifecycle remain separate gates.

## Inventory artifact pagination on 2026-11-23

A disposable store held 24,576 synthetic image capture declarations that
all named the same test blob in the PE reference directory. The preceding x64 Release CLI
(`c396d34f4f67`) verified the store and reported one omitted artifact row.
Its detail output ended before the reference row. On the same files the updated CLI
(`11da8a1dea86`) returned the 24,576 capture rows and a cursor. The next
page returned that row and all 24,576 referrers. Joining the two artifact
arrays reproduced the complete SHA-256 over 17,203,562 ASCII code units.
The CLI store suite passed 561 checks including the preceding-binary
comparison. To repeat it, run
`python tools/test-evidence-store.py --cli --exe <current-cli> --producer <journal-selftest> --fixtures <scratch-directory> --large-detail --previous-cli <preceding-cli>`.
[Store validation](../tools/test-evidence-store.py)

Smaller native stores exercised row limits, changing the limit between
requests, terminal and edited offsets, partial scans and Unicode file names.
Adding a pending segment changed only the catalog digest. Adding a loose
file changed only the artifact digest. Both changes caused the CLI to reject
the old cursor. A valid later page supplied an orphan selection to the
ordinary GC policy helper and native preflight. Rejected pages could supply
neither a GC policy nor a retirement policy.

The native serializer also exercised 65,536 constructed rows and one
indivisible row larger than the output budget. The oversized row returned
`row_exceeds_budget` and an empty cursor. Each CLI page still needs one
complete stopped-store scan within the existing bounds. These tests measure
detail delivery and continuity for that scan.
The Release and MSVC AddressSanitizer harnesses each passed 77 native and
530 store checks. The instrumented runs used the host interceptor workaround
described in the retirement checkpoint below.

## Closed collection retirement on 2026-11-23

Two closed image collections shared a PE in a disposable store. The preceding
x64 Release CLI (`dc6ee701b80f`) protected the selected sweep and returned
exit 2 for `retire-collection`. The updated size-optimized x64 Release CLI
(`c396d34f4f67`) passed 386 retirement checks. The journal harness
(`bc4818ab1125`) passed 359. The tests independently hashed the original
sessions, segments and members, counted paths owned by one or both collections,
and compared those results with the inventory, retirement receipt and files
remaining after GC. [Retirement tests](../tools/test-evidence-retirement.py)

Retirement alone preserved every original. Releasing the first sweep made its
reads and slices selectable. The PE stayed protected while another journal or
archive still referred to it. A new capture appearing after a durable GC intent
blocked deletion on retry. When both collections' eligible originals had been
released, both failure ledgers, sessions, segments and indexes still matched
their original bytes. Changing owners between preflight and apply enforced the
exclusive-byte limit against the new ownership counts.

The oracle also exercised typed IRP, IRP claim publication, direct image
capture, direct approval and scoped approval journals. Standalone replay of
the four original publication fixtures succeeded after retirement while their
files remained available. After physical release the preceding CLI reported
incomplete or unavailable recovery. The updated reader could still verify
the historical manifest and ledgers. A corrupt receipt, segment or ledger
blocked GC. An interrupted writer, a broken output pipe, a Korean reason,
a replaced file and incomplete enumeration all had separate controls.
Retry on a damaged retired collection preserved the missing session and lock
as evidence of damage.

CLI regressions passed 2,152 journal, 492 store, 898 GC and 400 IRP journal
checks. The image dependency suite passed 128 and the IRP claim publication
suite passed 830 over 21 original captures. The console suite passed 570
checks with the owned target fixture present. The MSVC AddressSanitizer
harness passed the same 359 retirement checks with
`ASAN_WIN_CONTINUE_ON_INTERCEPTION_FAILURE=1`. With its default settings
one Windows interceptor failed at startup, before the first fixture ran.

These checks used local disposable stores, coordinated publishers and
observed process interruption. Cross-collection retention priorities,
large-store continuation and recovery after storage power loss remain open.

## IRP replay reference retention on 2026-11-23

In a disposable store the preceding x64 Release CLI (`924a715fd2a7`)
verified the same PE for a raw IRP capture and a claim publication. GC then
allowed deletion of that PE. Raw replay reported `missing_or_unreadable`.
The publication reported `original_claim_inputs_unavailable` when asked to
reproduce its recorded assessment. Both capture files remained intact.

The updated size-optimized x64 Release CLI (`dc6ee701b80f`) passed 830
checks over 21 original captures and their claim publications. The harness
run passed 816. The oracle checked the three original type-schema packages
against the PE bytes, both physical capture hashes against the inventory
referrers and the GC result against the surviving files. It covered missing
and mismatched references, inconsistent schema identities, a broken
publication seal, explicit zero captured bytes and legacy captures. An IRP
file published after a durable GC intent protected the PE on retry.
[IRP retention controls](../tools/irp_retention_oracle.py) ·
[IRP claim and replay tests](../tools/test-irp-claim-publication.py)

Closed journals were tested with the PE present at commit and with the PE
added after closure. In both cases the inventory retained the PE and linked
it to the committed capture. Only the former PE had journal membership.
The image dependency suites still passed 128 CLI and 108 harness checks.
The native journal, independent journal, store, GC and IRP journal suites
passed 74, 2,152, 476, 892 and 400 checks respectively. These offline
controls cover designated files and participating publishers. Exact
dependencies for legacy captures, committed-root retirement and recovery
after media power loss remain open.

## Image archive input retention on 2026-11-23

The preceding x64 Release CLI (`39a54b6df4d2`) planned deletion of the PE
from a loose direct capture and from a loose sweep. In the disposable sweep
store, offline replay succeeded before GC. After GC deleted the PE, replay
reported `sweep_reference_or_schedule_mismatch` although both read archives,
both slice recipes and the sweep manifest were still present.

The updated size-optimized x64 Release CLI (`924a715fd2a7`) denied the same
deletion before creating an intent. The bare and claim-wrapped sweeps still
replayed. The dependency tests derived expected paths and hashes from original
producer files, then compared them to every referring row in the native
inventory. Cases included a producer-declared missing raw, a missing shared
PE, a resealed read with an incorrect PE length, an unreadable publication,
a sweep under the wrong collection name, and loose roots over committed
children. A sweep published after a durable deletion intent also protected
the selected read on retry. The suite passed 128 product checks and 108
harness checks. [Image dependency controls](../tools/test-image-archive-dependencies.py)

Commit and recovery controls omitted or added a sweep dependency, changed
the original payload digest in a resealed sweep and substituted a separately
hashed PE in a direct capture transaction. Recovery stopped at the preceding
verified segment in each case. The previous and updated journal writers each
published bare, wrapped and raw-loss sweeps that the other product recovered
as four-segment closed collections. Both products replayed the complete
bare and wrapped examples. [Journal controls](../tools/test-evidence-journal.py) ·
[Direct capture controls](../tools/test-image-capture-journal.py)

The native journal checks passed 74 cases. The independent journal, store, GC
and IRP suites passed 2,152, 476, 892 and 400 checks respectively. The
product console suite passed 570 checks, including the mixed image/IRP
writer. Verification used offline user-mode tools and disposable stores.
Loose IRP dependencies, committed-root retirement, large-store continuation
and recovery from physical media loss remain open.

## Approval input retention on 2026-11-23

At `6dba4df`, the x64 offline product accepted a GC preflight for all four
inputs of a loose direct approval and all eight physical inputs of a loose
sweep approval. In a separate copy of a closed direct journal, the approval
named a different capture digest. After resealing the publication and journal
segments, recovery still accepted both segments. These controls used copies
of locally generated archive fixtures.

The regression oracle takes two archived approvals with a shared reference.
It checks the input hashes against the original files, the referring root
hashes against the detailed inventory, and the native GC result against the
files and receipts left on disk. It also stops a native GC process after its
durable intent, publishes a referring approval, and retries the same operation.
The direct journal controls substitute each of the four declared inputs
individually. Historical assessment reproduction is tested through the
separate replay command. [Retention oracle](../tools/approval_retention_oracle.py) ·
[Direct journal tests](../tools/test-image-approval-journal.py) ·
[Scoped journal tests](../tools/test-image-scope-approval-journal.py)

The size-optimized x64 Release CLI (`39a54b6df4d2`) passed 683 direct and
1,804 scoped approval checks. The corresponding harness runs passed 669 and
1,793 checks. The scoped suites exercised 11 interruption points. In the
loose-store controls the preflight and apply paths both denied removal of the
four direct inputs and eight sweep inputs. The shared reference survived
withdrawal of one approval and an interrupted deletion retry. The detached
referrer export controls ran in the 39-test public-content suite.

Both the previous and updated product recovered two journal segments and
reproduced the recorded assessment from direct and scoped archives written by
the other version. The native journal harness passed 71 checks. The independent
journal, store, GC and IRP journal suites passed 1,952, 476, 892 and 400 checks
respectively, including nine interrupted GC cases.

The validation covers offline user-mode publication, journal recovery and GC
in disposable local stores. Cross-family dependency resolution, retirement of
committed roots and media power-loss recovery remain open.

## Hard faults and reads during marked waits on 2026-11-23

The public TaskbarLatency recording (`8a59fa63479e`, 10 MHz QPC) had 17
decoded hard faults. Six intersected disk reads in four tested marker
windows. The existing x64 reader (`2bda0417bff9`) and the packaged TDH
helper (`f5b02c59112d`) agreed on their original record numbers, faulting
threads, timestamps, offsets and byte counts. An independent source
reader decoded the fault payloads and replayed the switches and ReadyThread
events to calculate the intersections. [Source recording](#readythread-cpu-context-on-2026-11-22) · [Regression test](../tools/test-etl-fault-io.py)

| Marker records | Hard-fault records | Disk rows | Disk object and byte count | Fault and logical file range | Disk overlap while waiting before ready (ms) |
| --- | --- | --- | --- | --- | ---: |
| 339732, 374019 | 373241, 373299 | 42, 46 | Both differ | Disjoint | 0.8752 |
| 397312, 398477 | 398309, 398375 | 52, 53 | Both match | Equal | 3.8512 |
| 418372, 418976 | 418389 | 55 | Both match | Equal | 3.9345 |
| 451991, 452304 | 452145 | 56 | Both differ | Disjoint | 3.8509 |

All six reads fit inside their respective fault intervals. Of 13.7015 ms
of observed fault time across the four windows, 0.9834 ms fell outside
the marked thread's pending disk reads. The three disk
reads with matching fields overlapped the faults for 7.8750 ms in total,
including 7.7857 ms waiting before ready. The logical file reads reported
different file-object values from the faults in all six cases. A separate
marker window returned zero faults and zero disk reads. An intervening
marker withheld the measurement. The wait object and the effect on
application latency remain open.

On the two PerfView samples the TDH helper reproduced the recorded
thread, QPC endpoints, offset, byte count and pointer width for 394 and
153 faults respectively. Both selected marker windows lacked switch
records. Each retained its independently measured zero-fault window and
reported scheduler overlap as unavailable.

The v4 file report reproduced its previous SHA-256 using its original
adapter. With that older helper, requesting the new comparison preserved
the independently measured disk and file results. [File operation validation](#file-operations-enclosing-disk-requests-on-2026-11-23) · [Fault and I/O query](TRACE_IMPORT.md#hard-faults-and-reads-during-a-thread-activity)

## Storage completion stacks at six ReadyThread events

On 2026-12-02 the x64 Release reader (`7e4c85bce98f`) replayed the six TaskbarLatency file
reads previously paired with disk reads. In every case the issuing thread
switched out in Waiting state, a disk read completed, a DPC readied the
thread, and the scheduler dispatched it before the file operation ended.
In all six cases the surrounding switches placed the DPC on an idle CPU.
The ETL contained 1,093,447 records in 115 sequential buffers at 10 MHz
with zero reported loss. Its logger contained 112,367 inline stack records.
Each of the six trigger times identified one original event and one stack.
Windows TDH reproduced the file and disk packet pairs and the issuing TID.
Disk completion preceded ReadyThread by 1.7–9.0 µs. The target ran again
8.7–38.3 µs after ReadyThread.
The table uses one-based ordinals from that ETL. [Source recording](#readythread-cpu-context-on-2026-11-22) · [Independent file and disk endpoints](#file-operations-enclosing-disk-requests-on-2026-11-23)

| File read | Switch out | Disk completion | ReadyThread | StackWalk | Switch in | File completion |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 373168 | 373170 | 373206 | 373207 | 373208 | 373210 | 373213 |
| 373244 | 373251 | 373269 | 373271 | 373273 | 373277 | 373280 |
| 397441 | 397455 | 398296 | 398298 | 398302 | 398305 | 398307 |
| 398318 | 398326 | 398368 | 398369 | 398370 | 398372 | 398374 |
| 418377 | 418379 | 418382 | 418383 | 418384 | 418386 | 418388 |
| 452060 | 452079 | 452126 | 452127 | 452130 | 452132 | 452134 |

All six stacks had 22 frames. TraceEvent 3.2.6 independently reproduced
each StackWalk payload digest and compared its addresses in order against
the indexed ReadyThread call stack. All 132 native frame RVAs, module names,
PDB GUIDs and ages agreed after accounting for TraceEvent's `ntoskrnl`
spelling for `ntoskrnl.exe`. Six pairs of PID-zero image rundown records
covered the kernel, NTFS, ClassPnP, WDF, EhStorClass and Storport.
The independent reader opened the matching Microsoft public PDBs. Each
stack included `RaidpAdapterRedirectDpcRoutine`, `RaidUnitCompleteRequest`,
`RaidCompleteRequestEx`, `TransferPktComplete`,
`NtfsMasterIrpSyncCompletionRoutine` and `KeSetEvent`. This places a
storage completion routine and its event signal on the sampled call path.
The stack records carry no wait-object or IRP argument. Attribution to a
particular request remains open. Substituting a PDB from another image
under the expected name failed the independent identity check. [Independent reader](../tools/TraceEventSwitchTest/ReadyStackEvidence.cs) · [Microsoft public symbols](https://learn.microsoft.com/en-us/windows-hardware/drivers/debugger/microsoft-public-symbols)

Record 369897 had two inline fragments of 4 and 24 frames. Both were
retained separately with no frame attribution. A copy of the ETL declaring
one lost event preserved the observed frame positions and withheld all image
mappings. The six original ready-origin reports remained byte-identical to
the prior reader. Synthetic 32-bit and 64-bit fixtures exercised clock,
CPU, source ID, range overlap, frame limits and record collisions. The
AddressSanitizer run required the Windows interception continuation setting
for two host interceptor failures. Release produced the same 20 C4744
linker warnings as the preceding build. [Replay checks](../tools/test-etl-ready-stack.py) · [Boundary cases](../tools/test-etl-ready-stack.cpp)

## Opened file object lifetimes on 2026-12-02

On the public TaskbarLatency ETL, each native pass visited 1,093,447
records and all 115 sequential buffers at 10 MHz with zero reported losses.
For three selected reads, Windows TDH and a separate TraceEvent 3.2.6
reader agreed on the boundary events, both completion payloads, transfer
sizes and original Create spelling bytes. The six event columns below give
the one-based ordinals in the native source. Both completion statuses were
zero for each row. [Source recording](#readythread-cpu-context-on-2026-11-22) · [Independent comparison](../tools/test-etl-file-lifetime.py)

| Create | Create end | Read | Read end | Cleanup | Close | Bytes read | OpenPath bytes |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 127290 | 127291 | 127317 | 127318 | 127321 | 217547 | 934 | 230 |
| 239882 | 239883 | 239923 | 239924 | 257817 | 257819 | 512 | 282 |
| 321695 | 321696 | 321728 | 321729 | 337465 | 337467 | 512 | 282 |

The six file reads enclosing disk I/O in the marked thread activities all
had an independently reproduced OpEnd and zero matching object boundaries.
Read 176104 had two candidate creates between close events. Read 590633
had 194 matching boundaries, exceeding the 128-record retention limit.
Write 86029 had an observed Create and write completion with no closing
event for that generation. Flush 87737 had an OpEnd and no object
boundaries. None of these queries established a path at I/O or a cause
for the thread's wait. [Six marked reads](#file-operations-enclosing-disk-requests-on-2026-11-23) · [Name records](#recorded-file-names-on-2026-12-02)

The x64 Release command reproduced the exact output digest for a successful
bracket and for a read with missing boundaries. A modified input declaring
one lost event retained the original candidates and qualified neither
completion. Separate controls checked wrong source and page digests, a closed
output pipe and direct and hard-linked output aliases. Synthetic 32-bit and
64-bit classic events exercised pointer reuse, concurrent packets, failed
and pending results, malformed payloads, equal or reversed clocks and the
exact record and spelling limits. [Native controls](../tools/test-etl-file-lifetime.cpp) · [Private report and replay](COMMAND_REFERENCE.md#check-the-lifetime-of-an-opened-file-object)

The native controls passed in Release and with AddressSanitizer. The ASan
run used `ASAN_WIN_CONTINUE_ON_INTERCEPTION_FAILURE=1` on this host and
reported two Windows interception warnings. The pinned ETL exercised x64
records. Both pointer widths were exercised with synthetic records. To
repeat the source comparison, build the x64 Release application and the
TraceEvent test reader, then run the following command from the repository.

```powershell
python -B tools\test-etl-file-lifetime.py --exe x64\Release\KnLiveDbg.exe --etl .\TaskbarLatency.etl --traceevent .build\traceevent-switch-test\bin\TraceEventSwitchTest.exe
```

## Recorded file names on 2026-12-02

The public Windows SDK TaskbarLatency ETL contains 1,093,447 records in
115 buffers. Its 158,749 classic file name records include 79 FileCreate,
78 FileDelete and 158,592 FileRundown events. Six file reads enclosed
disk reads in four marked thread activities. The original file-start
`FileKey` equaled the corresponding disk completion's `FileObject` in
each pair. All four distinct matching name events came after the file
operations. [Source recording](#readythread-cpu-context-on-2026-11-22) · [File and disk endpoints](#file-operations-enclosing-disk-requests-on-2026-11-23)

| Disk table rows | Original name record | Event | Recorded UTF-16LE bytes, excluding the terminator |
| --- | ---: | --- | ---: |
| 42, 46 | 937671 | FileRundown | 236 |
| 52, 53 | 937889 | FileRundown | 156 |
| 55 | 936292 | FileRundown | 138 |
| 56 | 936264 | FileRundown | 156 |

Windows TDH and an independent TraceEvent 3.2.6 reader agreed on the
selected operands and name event times. They produced identical SHA-256
digests for each spelling, covering 686 bytes in total. The same trace contains a
write whose key appears in both an earlier FileCreate and a later
FileRundown. A disk flush had no reported object. These observations
leave the path at the instant of the six reads and their effect on the
thread's wait unresolved. [Independent comparison and replay](../tools/test-etl-file-names.py)

Controls covered time ties, conflicting record order, distinct keys
with identical spellings, missing name records and an older reader that
rejects the new option while preserving the original file comparison.
Synthetic classic events exercised both pointer widths, a missing
terminator, missing keys and the exact record and byte limits. The
Release fixture passed. The AddressSanitizer run passed with
`ASAN_WIN_CONTINUE_ON_INTERCEPTION_FAILURE=1` after the default runtime
stopped at a Windows interception failure. Two independent pages
preserved a common name under different local labels
and rejected conflicting bytes for the same original event. The first
marked window reproduced the archived v5 report digest using the
original adapter and reader pins.
[Native TDH bounds tests](../tools/TraceProcessorDisk/FileNameHistoryTest.cpp) ·
[Private report and command](COMMAND_REFERENCE.md#look-up-recorded-file-names)

## File operations enclosing disk requests on 2026-11-23

The x64 Release reader (`2bda0417bff9`), TraceProcessor Disk 1.12.10
and the packaged Windows TDH reader (`c167e60858fc`) processed the public TaskbarLatency ETL
(`8a59fa63479e`, 1,093,447 records, 10 MHz QPC). The SDK returned 229,701
file reads, 132 writes and seven flushes. In four marked windows, six file
reads enclosed six disk reads on the issuing thread. The independent TDH
test reader scanned the surrounding records, paired their packet values
within each layer and reproduced all four endpoint times for each pair.
[Source recording](#readythread-cpu-context-on-2026-11-22) · [Regression test](../tools/test-etl-file-operations.py)

| File read row | Disk row | File start → disk init → disk completion → file end (source ordinals) | Requested and completed bytes | Before / after disk (QPC ticks) |
| ---: | ---: | --- | ---: | ---: |
| 114825 | 42 | 373168 → 373169 → 373206 → 373213 | 12,288 | 89 / 238 |
| 114826 | 46 | 373244 → 373246 → 373269 → 373280 | 12,288 | 59 / 182 |
| 114827 | 52 | 397441 → 397446 → 398296 → 398307 | 16,384 | 127 / 235 |
| 114828 | 53 | 398318 → 398322 → 398368 → 398374 | 16,384 | 88 / 182 |
| 114829 | 55 | 418377 → 418378 → 418382 → 418388 | 16,384 | 181 / 344 |
| 114851 | 56 | 452060 → 452067 → 452126 → 452134 | 12,288 | 330 / 866 |

All six file reads completed with NTSTATUS zero. TDH returned `IoFlags`
of `0x60143` or `0x60043`. The SDK reported `0x143` or `0x43`.
Both representations set the paging and synchronous-paging bits.
Every cross-layer packet comparison and file-object comparison returned
`different`. The recording establishes the time ordering on the issuing
thread. The backing file, wait object and critical-path effect remain open.

Separate component queries on the same source reproduced a file write
enclosing two disk writes, two file writes enclosing one disk write, one
enclosing flush and a disk flush with no qualifying file row. The marked
query also exercised a measured zero, an intervening-marker rejection,
two-row pagination, combined CPU and disk options and digest replay.
For the first window, replay with the scripts at `137539d1` and the current
scripts produced byte-identical v1, v2 and v3 reports. The v3 check used
the 52-member disk package rebuilt from that earlier revision.
Synthetic histories exercised packet reuse across loggers and an
outstanding operation followed by an opaque record and a single completion.
[Packet history tests](../tools/test-etl-file-generations.ps1) · [File I/O query and bounds](TRACE_IMPORT.md#file-operations-enclosing-disk-requests)

## Disk requests during marked thread waits on 2026-11-23

The x64 Release reader (`2bda0417bff9`) and the disk adapter
(`f39772040c3d`, TraceProcessor Disk 1.12.10, Toolkit 1.11.0)
processed ten qualified marker windows in the public TaskbarLatency ETL
(`8a59fa63479e`, Windows `10.0.28000`, 10 MHz QPC). An independent
Windows TDH reader paired the original DiskIo records by the named
packet and issuing-thread fields. Its context switches and ReadyThread
records reproduced every reported request intersection and completion-to-ready
gap. Four windows had pending reads from the marked thread. The six
other windows returned a measured zero.
[Source recording](#readythread-cpu-context-on-2026-11-22) · [TDH and replay checks](../tools/test-etl-disk-waits.py)

| Start and Stop records | Reads | Pending (ms) | Pending while waiting before ready (ms) | Pending on CPU (ms) | Completion to ReadyThread (µs) |
| --- | ---: | ---: | ---: | ---: | ---: |
| 339732, 374019 | 2 | 0.9082 | 0.8752 | 0.0330 | 2.0, 1.7 |
| 397312, 398477 | 2 | 3.9082 | 3.8512 | 0.0570 | 3.2, 1.7 |
| 418372, 418976 | 1 | 3.9668 | 3.9345 | 0.0323 | 4.3 |
| 451991, 452304 | 1 | 3.9349 | 3.8509 | 0.0840 | 9.0 |

Across the recording, 241 disk events referenced 23 distinct packet
values. Some values served multiple issuers. All 120 SDK activities
matched TDH endpoint pairs across 19 issuing TIDs (17 reads, 95 writes
and eight flushes). Of these, 102
pairs also fell inside recorded issuer lifetimes. The remaining 18
completed after the issuer's final rundown record. The last write
initiation in the trace had no completion. Neither case supplied a
qualified request duration for the marked thread. A component check
clipped two concurrent requests inside their common interval and
counted that time once.

For the first read in the table, the two endpoint timestamps were 5,635
ticks apart and the storage stack reported 5,632 response ticks. The
report preserves both observations. The six short completion-to-ready
gaps establish ordering on this recording. The wait object and the
contribution to the application's critical path remain unknown.

Replay matched the v3 report digest. The disk result was identical in
two additional runs, one with two-interval paging and one with both
CPU and interrupt queries enabled. An intervening activity boundary,
recorded loss and a non-QPC clock each withheld the measurement. Native-only v1, CPU
v1 and interrupt v2 reports for the first window were byte-identical
to those from `b6a4eee`. [Measurement and replay](COMMAND_REFERENCE.md#measure-disk-requests-during-a-thread-activity)

## Interrupt overlap during thread residency on 2026-11-23

The x64 Release reader (SHA-256 prefix `2bda0417bff9`) and the CPU
adapter (`17d84e2325d4`, Microsoft TraceProcessor 1.12.10, Toolkit 1.11.0)
processed seven marked activities in the public TaskbarLatency ETL
(SHA-256 prefix `8a59fa63479e`) on Windows `10.0.28000`. A separate
Windows TDH reader decoded interrupt entry times by property name and
used event headers for completion times
and processor IDs. It reconstructed the target's scheduled intervals
from context switches. Both calculations used the recording's 10 MHz
clock. [Original ETL](#readythread-cpu-context-on-2026-11-22) · [TDH and replay checks](../tools/test-etl-interrupt-overlap.py)

| Start and Stop records | Target residency (ms) | Observed DPC (µs) | Observed ISR (µs) |
| --- | ---: | ---: | ---: |
| 339732, 374019 | 55.3563 | 5.4 | 0 |
| 738283, 741351 | 6.8381 | 16.5 | 2.4 |
| 87669, 105250 | 5.1738 | 0 | 0 |
| 87258, 87264 | 0.0065 | 0 | 0 |
| 811857, 812141 | 3.4110 | 0 | 0 |
| 191828, 247898 | 0.0341 | 0 | 0 |
| 117201, 117281 | 0.1130 | 0 | 0 |

All 92 native CPU slices matched the SDK's full switch endpoints.
The seven queries returned 198 interrupt fragments on selected CPUs
during the marker windows. Eight intersections fell within target
residency. In the third window all 49 fragments fell outside it.
The two positive measurements establish coincidence on the same CPU.
The contribution to end-to-end application latency remains open.

Across the source, TDH counted 3,814 ordinary DPCs, 470 timer DPCs,
2,123 message-signaled ISRs and 288 other ISRs. These counts reproduce
all 6,695 interrupt activities in the SDK. TDH also observed 72
threaded DPCs outside that table. Subtracting nested intervals from
their enclosing handlers yielded 6,804 exclusive fragments. Two
additional windows exercised nested execution in the SDK, but both
contained intervening application markers and produced no activity
overlap estimate. The full-span SDK query retained 2,048 of 6,804
matching fragments. The report calculation withheld totals for that
projection.

Replaying the first report reproduced its hash. Paging the native
reader two intervals at a time preserved the interrupt result. Tests
also covered capture loss, a non-QPC clock, conflicting CPU slices,
overlapping fragments and a missing interrupt family. With the preceding
adapter archive, exact replay of the v1 report passed both with and
without SDK evidence.
[Measurement and replay](COMMAND_REFERENCE.md#measure-interrupt-handling-during-a-thread-activity) · [Microsoft interrupt table](https://learn.microsoft.com/en-us/dotnet/api/microsoft.windows.eventtracing.cputracesourceextensions.useinterrupthandlingdata)

## Independent marker replay of the 2026-11-22 handoff studies

The x64 marker adapter (executable SHA-256 prefix `d88368b82e1e`,
deployment `1f0aa0ec2eee`) read each original ETL on Windows
`10.0.28000` with Microsoft TraceProcessor Events 1.12.10 and Toolkit
1.11.0. Each native record matched one SDK table row. Separate SDK
queries restricted to one task at a time reproduced the coordinates.
The SDK used its own clock metadata for all three phase durations and
the signed candidate-minus-baseline comparisons.
[Replay commands](COMMAND_REFERENCE.md#retain-independent-table-rows-for-a-thread-handoff) · [Independent checks](../tools/test-etl-handoff.py)

| Source | Runs | Paired comparisons | Matched marker rows | Checked phase intervals |
| --- | ---: | ---: | ---: | ---: |
| Scheduling, three Release studies | 40 | 20 | 914 | 120 |
| Scheduling, checked recorder | 4 | 2 | 100 | 12 |
| Earlier v2 join-probe study | 16 | 8 | 224 | 48 |
| Earlier v1 handoff study | 4 | 2 | 40 | 12 |

In one candidate run, original records 4 and 33 bounded the outer
activity. SDK rows 2 and 31 gave 1,910,458 QPC ticks at 10 MHz, or
191.0458 ms. The median paired activity increase across that eight-pair
study was 147.54375 ms. Exact replay reproduced all six enriched reports.
With the adapter omitted, the same inputs reproduced the native reports
of the preceding implementation.

In a rehashed control, one original ETL declared 7,000,003 Hz and its
recorder receipt still declared 10 MHz. Native replay withheld that
arm's timing. The SDK read the changed frequency, retained its matching
headers and computed the paired differences using each arm's own clock.
Another control removed the recorder receipt's usable content while
retaining the ETL. The independent phase durations survived, with native
correspondence unavailable. Removing the ETL itself kept the pair in
the denominator for planned work and withheld that pair's comparison.
Running the documented capture and SDK replay on a fresh four-pair
study checked another 200 marker coordinates and reproduced its report digest.

The public TaskbarLatency recording supplied 7,329 markers for one
activity in a provider table of 56,702 rows. The 128 returned rows
matched the Windows ETW oracle and extended to table row 1,710. A
second public recording returned rows 6 and 8. Duplicate headers,
uncertain clocks, source loss and reversed phase boundaries exercised
the correspondence and timing checks. The Windows ETW oracle covers
handoff payloads. An exact context-switch timeline requires separate
scheduler events. [Public fixture checks](../tools/test-traceprocessor-markers.py)

## Timer signal during a thread join on 2026-11-23

On Windows `10.0.28000`, the owned recorder completed 32 private ETW
captures in 16 preregistered pairs. An independent Windows reader
checked 1,110 original markers, including 211 zero-time timer probes.
The table reports the change in elapsed time for which the timer was
pending **after the caller reached its join**. Each row bounds the
median paired change. All times in the table are milliseconds.

| Worker timer, baseline → candidate | Caller pause | Pairs | Median change in timer pending time |
| --- | ---: | ---: | ---: |
| 2 → 180 | 30 | 4 | +136.48645 to +151.89150 |
| 2 → 20 | 110 | 4 | 0 to 0 |
| 85 → 85 | 0 | 4 | −20.13965 to +32.85670 |
| 0 → 135, checked recorder | 10 | 2 | +89.89130 to +118.07375 |
| 0 → 1000 | 0 | 2 | +959.81380 to +1009.22070 |

All four exposed pairs showed an increase. In the second row both
timers had signaled by caller arrival in every pair. With identical
settings, all four paired ranges included zero. The equal-timer and
checked runs also recorded per-thread dispatch counts and caller wait
chains. Microsoft TraceProcessor independently matched all 352 markers
in the equal-timer runs to table rows.

Release and runtime-checked x64 builds passed with MSVC warnings treated
as errors. Replay rejected a changed signal descriptor in the original
ETL while retaining the arm's join timing. An exhaustive four-tick
model checked ordered set, signal and exit bounds, including simultaneous
events. Replay reproduced the published report bytes from one archived
study of each earlier schema version, v1 through v4. These measurements
describe the instrumented caller and worker.
Exact dispatcher transitions and application-wide latency remain open.
[Reproduce the study](COMMAND_REFERENCE.md#measure-timer-pending-time-at-a-thread-join) · [Independent checks](../tools/etl_handoff_timer_checks.py)

## Scheduling during a thread join on 2026-11-22

On Windows `10.0.28000`, the x64 Release recorder (SHA-256 prefix
`341ef23fd175`) and reader (`2bda0417bff9`) measured 40 runs of the
owned caller and worker. The table gives bounds on the median paired
change in the caller's off-CPU time inside its final Windows wait.
Counts in the two middle columns are baseline / candidate. A direct
sighting is a wait-chain query inside that wait which observed the
caller blocked on the live worker.
[Acquisition and replay](COMMAND_REFERENCE.md#measure-scheduling-during-a-thread-join) · [Assumptions behind the bounds](TRACE_IMPORT.md#scheduler-evidence-at-a-thread-join)

| Worker timers, caller pause (ms) | Pairs | Caller switches per run | Direct sightings / total queries in each arm | Median off-CPU change (ms) |
| --- | ---: | --- | --- | ---: |
| 2 to 180, caller 30 | 8 | 0 / 1 | 0 of 8 / 48 of 59 | +89.75495 to +148.65195 |
| 2 to 20, caller 110 | 8 | 0 / 0 | 0 of 8 / 0 of 8 | 0 |
| 85 to 85, caller 0 | 4 | 1 / 1 | 22 of 27 / 23 of 27 | −37.12035 to +23.56690 |

In the first study all eight pairs showed an increase. In the second,
both workers in every pair had exited before the caller arrived. In the
equal-timer study the range included zero. The inference assumes that
the thread's 32-bit switch count did not make a full turn between its
own reads. Starting a system logger for context-switch and dispatcher
events under this Windows token returned Win32 error 5. Exact switch
times, ready delays and the impact on a product workload remain open.

An independent Windows ETW reader checked all 914 original marker headers
and the scheduling payloads. Microsoft TraceProcessor Events 1.12.10
with Toolkit 1.11.0 matched all 514 scheduling headers to rows in
`IGenericEventDataSource.Events` using the same ETLs, task and thread
filters and raw QPC timestamps. In one candidate ETL, records 14 and 15
for the first wait-chain query matched SDK rows 12 and 13. The generic
activity comparator returned `thread_bracket_unqualified` for both selected
arms because the private session supplied no system thread-lifetime events.
The handoff study uses the recorder's process and worker lifetime evidence.
Independent calculations checked the
paired bounds and exhaustively compared the possible partitions for up
to eight sightings. An MSVC `/RTC1` recorder added four runs with 100
original markers and 60 scheduling table rows. [Independent checks](../tools/etl_handoff_scheduling_checks.py)

Replacing a caller's successful profiling cleanup with Win32 error 5 in
one rehashed ETL preserved the complete wall-time summary and withheld
that pair's scheduling comparison. Replaying the partial report reproduced
its digest. Earlier v1 and v2 archives, signed capture statements, and
the documented four-pair scheduling example also passed. [Archive controls](../tools/test-etl-handoff.py) · [Signed page checks](../tools/test-etl-capture-statement.py)

## Critical path at a joined worker on 2026-11-22

On Windows `10.0.28000`, the x64 Release recorder (SHA-256 prefix
`8505d57164ba`) recorded 44 private ETLs across three paired studies.
Each run emitted 14 activity markers. The Release reader
(`e83dfa97dacf`) and a separate Windows ETW reader agreed on all 616
original headers, including the outcome of each thread-handle probe.
Independent calculations reproduced the signal bounds, the partition of
each complete activity and the paired differences. The table shows
candidate minus baseline in milliseconds. [ETW and interval checks](../tools/test-etl-handoff.py)

| Worker timers, caller pause (ms) | Pairs | Last prerequisite, baseline / candidate | Median activity change | Median change in worker time after caller arrival |
| --- | ---: | --- | ---: | ---: |
| 2 to 80, caller 25 | 8 | caller / worker in all 8 | +53.2925 | +50.4889 to +50.7701 |
| 2 to 18, caller 90 | 8 | caller / caller in all 8 | −2.9512 | 0 |
| 35 to 35, caller 0 | 6 | worker / worker in all 6 | +3.1886 | +2.9466 to +5.1535 |

Starting the measurement immediately before the final Windows wait
excluded both probes. On that basis the median increase in outstanding
worker time in the first study was 50.4881 to 50.7694 ms.
In the second study the worker timer call grew by a median of 16.7615 ms,
but every worker had already terminated before the caller's join marker.
In the identical-settings study the exposed worker time increased in four
pairs and decreased in two. The measurements describe these acquisitions
of one caller and one joined worker. Scheduler residency and latency
effects in a product workload remain open.

The MSVC `/RTC1` recorder added two pairs and 56 independently checked
headers. Three previously retained v1 reports reproduced their digests.
The optional join analysis of an older eight-pair archive used all 160
original markers. Reversing a probe outcome in a rehashed recorder receipt
withheld that arm's comparison against the original ETL. A session-start
failure across 16 launches retained all eight missing pairs and returned
empty timing estimates. Exact replay, publication checks for private
report fragments and the signed capture-statement regression passed.
[Capture and replay](COMMAND_REFERENCE.md#identify-the-last-prerequisite-at-a-thread-join) · [Timing model](TRACE_IMPORT.md#critical-path-at-a-joined-worker)

## Whole-activity wait accounting on 2026-11-22

On Windows `10.0.28000`, the x64 Release reader (SHA-256 prefix
`e83dfa97dacf`) and the CPU adapter (`94d9da091a40`) processed seven
marked activities in the public TaskbarLatency ETL. An independent
Windows TDH reader reconstructed the marker windows, every target
switch interval, each dispatchable ready event and the source CPU
overlap. All six categories of off-CPU time reconciled to the original
switch intervals. The recording used a 10 MHz QPC clock.
[Recording and source counts](#readythread-cpu-context-on-2026-11-22)

| Start and Stop records | Off-CPU intervals | Off CPU (ms) | Waiting before a thread readied the target (ms) | Last source CPU slice overlapping that wait (ms) | Ready to dispatch (ms) |
| --- | ---: | ---: | ---: | ---: | ---: |
| 339732, 374019 | 5 | 60.8586 | 59.8932 | 0.0877 | 0.0865 |
| 738283, 741351 | 68 | 3.8478 | 3.1172 | 1.8480 | 0.7306 |
| 87669, 105250 | 4 | 111.9171 | 2.1420 | 0.3358 | 0.0704 |
| 87258, 87264 | 0 | 0 | 0 | 0 | 0 |
| 811857, 812141 | 2 | 0.2205 | 0.1566 | 0.0688 | 0.0639 |
| 191828, 247898 | 2 | 109.1727 | 109.1602 | 0.0496 | 0.0079 |
| 117201, 117281 | 4 | 0.1935 | 0.0772 | 0.0204 | 0.1119 |

In the first activity, 0.8789 ms of waiting ended in DPC ready events.
In the third, the source thread's lifetime could not be established for
109.7047 ms of pre-ready waiting. The last two activities retained 46
and 43 ticks of unclassified off-CPU time respectively. The last also
had one pre-ready tick on a thread switched out in a non-waiting state.
The source-overlap column is already included in the preceding column.

The locked Microsoft CPU 1.12.10 adapter corroborated 83 ready events
across the 85 off-CPU intervals. Its tables corroborated the target and
source CPU slice for 78 events and the target dispatch for five more.
Original event 369897 matched ReadyThread row 744, ThreadActivity row
11385 and CpuTimeSlices row 2094. The two remaining intervals had no
ready witness. Each SDK batch recorded the original input digest,
filter, loaded processing modules and table row counts. [Microsoft CPU tables](https://www.nuget.org/packages/Microsoft.Windows.EventTracing.Cpu/1.12.10) · [TDH and replay checks](../tools/test-etl-activity-waits.py)

A 137-interval activity required two native pages. Repeating the first
window with a two-interval page size preserved its totals, and exact
report replay passed with the pinned adapter. Capture loss and a
non-QPC clock withheld the activity summary. Signed batch replay,
shared switch endpoints, the 128-selector limit and prior single-event
queries were also exercised. These observations cover the selected
thread in one recording. The delay attributable to an application-wide
critical path remains open. [Command and replay](COMMAND_REFERENCE.md#account-for-waits-across-one-activity)

## ReadyThread CPU context on 2026-11-22

The x64 Release reader (SHA-256 prefix `232bcf3ffd0e`) was checked on
Windows `10.0.28000` against the public TaskbarLatency ETL. The native
reader and a separate Windows TDH reader counted 1,093,447 ETW records,
62,025 context switches, 33,493 ReadyThread events and 5,086 thread
boundaries. Microsoft TraceProcessor CPU 1.12.10 produced 33,491
ReadyThread rows and 62,017 ThreadActivity rows. The comparison joined
events by target TID, CPU and raw QPC timestamp and retained each table's
one-based row number. [Original recording](https://github.com/randomascii/blogstuff/blob/138aae8b20e78183894612a1a7e98e2c8f293b29/TaskbarLatency/2019-09-08_22-34-56%20explorer%20jumplist%20delays.etl) · [Microsoft CPU reader](https://www.nuget.org/packages/Microsoft.Windows.EventTracing.Cpu/1.12.10)

| Original ready records | Observed result |
| --- | --- |
| 369897, 373233, 373294, 738362, 738466 | The source switch pair and lifetime identified five readying contexts. Both Microsoft CPU tables agreed on source PID and TID. The last two events carried the direct-switch attempt flag. |
| 373207, 373271, 88389, 9013, 1065544, 1093290 | All six events carried the DPC flag. At record 88389 the CPU carried a non-idle thread. The first and last parts of the capture also exercised missing switch endpoints. The attributed source PID and TID were null in all six cases. |
| 104979, 105005 | The Microsoft table named a thread whose recorded exit preceded the ready event. TDH found the same exit and no following lifetime boundary. The reader retained target timing and withheld source attribution. |

Ten target waits had qualified timings. Their switch-out and switch-in
timestamps and destination CPU matched the Microsoft ThreadActivity
table. Original record 369897 matched ReadyThread row 744 and
ThreadActivity row 11385. It fell between switches of TID 24036 on CPU 0.
Target TID 39452 spent 598,311 ticks off CPU before the ready event and
resumed on CPU 5 another 84 ticks later, on a 10 MHz clock.
[Record checks](../tools/test-etl-ready-origin.py) · [Query example](COMMAND_REFERENCE.md#find-the-cpu-context-of-a-readythread-event)

Changing the trace clock or introducing reported loss withheld attribution.
Exact page replay and archive-witness signature checks passed for complete
and partial sources. Eleven earlier query pages, their eleven replay
receipts and one signed v4 receipt matched the preceding Release binary
byte for byte. The activity regression covered 157 switch intervals in
three windows. The hard-fault regression checked all 17 original faults.
The execution-trace suite, V8 controls and MSVC `/RTC1` record checks
passed. This validation covers one saved Windows recording and the
named regression fixtures.

To repeat the comparison from an x64 Visual Studio Developer PowerShell,
set `$etl` to the recording above. The test checks its published digest.
Pass `--openssl` with a local OpenSSL executable to include the archive
witness signature checks.

```powershell
New-Item -ItemType Directory -Force .\.build\ready-origin-test | Out-Null
cl /nologo /EHsc /std:c++17 /O2 /W4 /WX tools\etl-hard-fault-oracle.cpp /Fo".\.build\ready-origin-test\oracle.obj" /Fe:".\.build\ready-origin-test\oracle.exe"
MSBuild tools\TraceProcessorReadyTest\TraceProcessorReadyTest.csproj /restore /t:Build /p:Configuration=Release
python -B tools\test-etl-ready-origin.py --exe .\x64\Release\KnLiveDbg.exe --etl $etl --oracle .\.build\ready-origin-test\oracle.exe --sdk .\.build\traceprocessor-ready-test\bin\TraceProcessorReadyTest.exe
```

## Application activity scheduling on 2026-11-22

On Windows `10.0.28000`, the Release x64 reader (SHA-256 prefix
`a09586e448e0`) measured five marked thread activities in the public
TaskbarLatency ETL. A separate Windows ETW/TDH reader checked both
activity headers, the thread lifetime, every original switch endpoint,
the ready records and the clipped durations. The source contained
1,093,447 records, 62,025 context switches and 33,493 ReadyThread events
on a 10 MHz QPC clock. [Recording and source checks](#scheduling-during-hard-page-faults-on-2026-11-22)

| Start and Stop records | Switch intervals | On CPU (ms) | Off CPU (ms) | Observed ready to switch-in (ms) | Off CPU with unclassified readiness (ms) |
| --- | ---: | ---: | ---: | ---: | ---: |
| 339732, 374019 | 11 | 55.3563 | 60.8586 | 0.0865 | 0 |
| 738283, 741351 | 137 | 6.8381 | 3.8478 | 0.0853 | 2.7715 |
| 87258, 87264 | 1 | 0.0065 | 0 | 0 | 0 |
| 87669, 105250 | 9 | 5.1738 | 111.9171 | 0.0649 | 0.2090 |
| 811857, 812141 | 5 | 3.4110 | 0.2205 | 0.0639 | 0 |

On-CPU and off-CPU time added up to the marker duration in every case.
For the 116.2149 ms activity, all five off-CPU intervals had a dispatchable
ready witness. The captured thread spent 60.7721 ms before those events
after switching out in the Waiting state. The 137-interval activity had
68 off-CPU intervals and seven qualified readiness sequences. Replaying
different page sizes preserved both totals and the original interval order.
The two PerfView CPU recordings retained their measured marker durations
and reported unavailable scheduler totals because neither contained context
switches.

Signed archive-witness replay matched the complete source and a controlled
copy declaring loss. Clock, marker, pagination and late scheduler-conflict
controls passed. Seven existing CPU, disk, fault, marker and switch pages
matched the previous reader byte for byte. The regular record suite and the
MSVC `/RTC1` record checks passed. MSVC AddressSanitizer stopped during
runtime interception before the tests, including in a separate minimal
program. These measurements describe the emitting thread. Cross-thread
dependencies and the cause of an application-wide delay remain open.
[TDH checks](../tools/test-etl-activity-schedule.py) · [Query and pagination](COMMAND_REFERENCE.md#measure-scheduling-inside-an-activity)

## Repeated caller and worker timing on 2026-11-22

On Windows `10.0.28000`, the x64 Release recorder (SHA-256 prefix
`aca9ce50443d`) and native reader (`0218aec46253`) measured two
preregistered studies. Each pair ran both conditions with the same seed
and 20,000 iterations per thread. Consecutive pairs alternated which
condition ran first. Each of the 28 runs used a fresh process and a private
ETW session with system profiling privilege disabled. All 28 ETLs had
12 records, two processed buffers, a 10 MHz QPC clock and zero reported
loss. A separate Windows ETW/TDH reader matched all 280 workload markers
by source record and event header. Independent calculations matched both
thread checksums, all seven timing metrics and the paired medians.

| Worker timer, baseline / candidate | Pairs measured / planned | Activity longer / shorter | Median activity change | Median change in overlapping waits |
| --- | ---: | ---: | ---: | ---: |
| 0 / 25 ms | 8 / 8 | 8 / 0 | +26.03035 ms | +25.74765 ms |
| 0 / 0 ms | 6 / 6 | 4 / 2 | +1.18105 ms | −1.10740 ms |

Both median columns use candidate minus baseline within each pair. With
the 25 ms timer, all eight overlap differences were positive. Activity
increased in both orders, with medians of 25.1210 ms for the four
baseline-first pairs and 32.6334 ms for the four candidate-first pairs.
With identical settings, activity differences ranged from −8.3870 to
+13.0328 ms. These observations quantify variation on this host and one
known dependency on the joined worker. Product regression and kernel
scheduler residency remain open.

Two replays per study reproduced the report digest. The MSVC runtime-check
build also completed two pairs and matched 40 original markers. Additional
tests repeated the same plan with fresh activity IDs, rejected mixed
acquisitions, retained a surviving mate when its pair was incomplete and
reported zero measurable pairs after four real process launch failures.
Other controls covered inconsistent waits, image and source identities,
source ordering, loss, concurrent publication and private output detection.
[Integration checks](../tools/test-etl-handoff.py) · [Build, capture and replay](COMMAND_REFERENCE.md#measure-a-caller-waiting-for-a-worker)

## Microsoft TraceProcessor marker rows on 2026-11-22

On Windows `10.0.28000`, the Release x64 adapter built with Visual Studio
2022 MSBuild and locked NuGet packages. The optional comparison read three
ETLs through both the native reader (SHA-256 prefix `0218aec46253`) and
Microsoft TraceProcessor. All six selected endpoint headers agreed on raw
QPC time, descriptor and recorded identities. Table positions below are
one-based within the SDK's provider-filtered result. [PerfView measurements](#activity-duration-across-two-recordings-on-2026-11-22) · [TaskbarLatency source and independent TDH checks](#hard-fault-time-inside-activity-markers-on-2026-11-22)

| Recording | Native Start, Stop records | SDK provider rows | SDK Start, Stop rows |
| --- | --- | ---: | --- |
| PerfView x64 | 135036, 135051 | 8 | 6, 8 |
| PerfView x86 | 122133, 122302 | 8 | 6, 8 |
| TaskbarLatency | 339732, 374019 | 56,702 | 5,413, 7,465 |

The TaskbarLatency provider contained 7,329 activity markers with the
selected activity ID. The process, thread, task and channel selected 902
markers, and two remained in the time interval. Both SDK endpoints matched
even when the native cross-recording comparison reported incompatible
descriptors. Tests also cover ambiguous matches, unknown clocks, reversed
row order, the 128-row limit, a missing source qualification and package
substitution. The SDK check reads generic event headers. The native reader and TDH
supply the separate hard-fault and scheduler evidence. [Integration checks](../tools/test-traceprocessor-markers.py) · [Build and query](COMMAND_REFERENCE.md#check-the-same-markers-with-microsoft-traceprocessor)

## Activity duration across two recordings on 2026-11-22

On Windows `10.0.28000`, the Release x64 reader (SHA-256 prefix
`0218aec46253`) measured one matching marker pair in each of two public
PerfView ETLs. A separate Windows ETW/TDH program read the original
markers, thread boundaries, hard-fault properties and QPC frequency.
Both readers found task 3, channel 0, Start event 8 version 0 and Stop
event 9 version 1 from the same provider. The activity and thread IDs
differed between the files. [Fixture revision and SHA-256 values](#saved-etl-cpu-profile-validation-on-2026-11-22)

| Recording | Start and Stop record | Elapsed | Observed hard-fault overlap |
| --- | --- | ---: | ---: |
| PerfView x64 | 135036, 135051 | 0.3458 ms | 0 ms |
| PerfView x86 | 122133, 122302 | 2.7762 ms | 0 ms |

The selected x86 window took 2.4304 ms longer. Reversing the inputs
reversed the sign. The evidence covers two individual windows. Repeated
equivalent workloads and the cause of the difference remain unverified.

A separate TaskbarLatency window covered 116.2149 ms with 1.2926 ms of
observed hard faults. A controlled copy with a 7,000,003 Hz header tested
conversion between different clock frequencies. TDH and the comparison
agreed on both exact fractions. The checks also covered large signed
timestamps, loss, missing records and sources, a wrong source pin,
incompatible event descriptors, identical input bytes through a hard link,
concurrent publication and replay of complete and limited reports.
Run the check with `--exe`, `--oracle`, `--x64`, `--x86` and `--taskbar`.
[Comparison checks](../tools/test-etl-activity-comparison.py) · [TDH reader build and TaskbarLatency source](#saved-hard-page-fault-timing-on-2026-11-22)

## Hard fault time inside activity markers on 2026-11-22

On Windows `10.0.28000`, the Release x64 reader (SHA-256 prefix
`0218aec46253`) and a separate Windows event reader agreed on all 7,329
keyed activity markers in the TaskbarLatency recording. The eligibility
check excluded another 720 nonclassic Start and Stop headers. The
comparison checked every paged marker's original ordinal,
header identities, descriptor, logger and raw timestamp. Filtering by the
seventh fault's payload thread returned the same 906 markers in both
readers. Windows `tracerpt` counted 1,093,447 records and 17 hard faults.
[Pinned recording](https://github.com/randomascii/blogstuff/blob/138aae8b20e78183894612a1a7e98e2c8f293b29/TaskbarLatency/2019-09-08_22-34-56%20explorer%20jumplist%20delays.etl)

Four same-thread Win32k marker windows contained six fault intersections.
All four unions and two windows with zero observed overlap matched a
separate calculation using Windows event headers and named TDH properties.
For example, original records 339732 and 374019 enclosed 1,162,149 QPC
ticks. Two faults covered 12,926 ticks, or 1.2926 ms at 10 MHz. The trace
establishes overlap on the reported thread. Its effect on user-visible
response time remains unverified.

Tests covered intervening boundaries, wrong keys, invalid or absent
selectors, paging to the end, system-time and CPU-cycle clocks, zero QPC
frequency, declared buffer loss, a hard-linked output and signed replay of
complete and partial pages. Owned record tests covered nested faults,
clipped endpoints, ambiguous IDs, forwarded and legacy event headers, a fault spanning a lifetime boundary,
missing fault-family evidence, 129 candidates and near-maximum clock
values. The regular checks and MSVC `/RTC1` passed. MSVC AddressSanitizer
stopped during runtime interception before its first test. Six older ETL
pages reproduced their original bytes.

Compile the TDH reader as described under saved hard page fault timing.
Pass `--exe`, `--oracle`, `--etl`, the fixture's `--sha256` and
`--check-controls` to the comparison. Supply `--openssl` to include signed
replay. [Activity window and marker checks](../tools/test-etl-activity-window.py) · [CLI examples](COMMAND_REFERENCE.md#measure-hard-faults-during-a-recorded-activity)

## Scheduling during hard page faults on 2026-11-22

On Windows `10.0.28000`, the Release x64 reader (SHA-256 prefix
`eaa1f2102659`) and a separate Windows TDH reader agreed on all 17 hard
faults in the public TaskbarLatency recording (ETL SHA-256 prefix
`8a59fa63479e`). Windows `tracerpt` counted 1,093,447 records and
62,025 context switches. TDH read the scheduler properties by name and
found 33,493 ReadyThread records and 5,086 thread boundary records.
[Pinned recording](https://github.com/randomascii/blogstuff/blob/138aae8b20e78183894612a1a7e98e2c8f293b29/TaskbarLatency/2019-09-08_22-34-56%20explorer%20jumplist%20delays.etl)

The 17 faults named 10 payload thread IDs. Every header named a different
thread from its payload. All selected windows lay inside matching rundown
brackets. The comparison checked the QPC endpoints and original ordinals
of each switch, the recorded CPU and the outgoing state and wait reason.
Across those windows it found 56 on-CPU and 39 off-CPU intervals. Of the
latter, 23 had a dispatchable ReadyThread witness and 16 had no readiness
record. Each pair of residency totals equaled the corresponding fault
duration. Application critical-path impact remains unverified.

Copies with system time, CPU-cycle time, zero QPC frequency or declared
buffer loss withheld the scheduling totals. A trace with faults and no
switches returned `no_switch_records`. Selecting an absent fault retained
the source's full or partial read status. Owned record tests exercised
TID reuse, conflicting processor history, a switch outside the lifetime,
readiness on either side of the clipped window, and 129 intervals at the
128-interval limit. The regular tests and the MSVC `/RTC1` record checks
passed. The MSVC AddressSanitizer build stopped in runtime interception
before the first record test.

Signed archive-witness replay matched both a complete file and a
one-byte-short file with a partial read. Six previously saved pages across
the hard-fault, switch, disk and CPU readers reproduced their original
bytes. Compile the TDH reader as described below and run the comparison
with `--exe`, `--oracle`, `--etl`, `--sha256` and `--check-controls`.
[Comparison and clock controls](../tools/test-etl-fault-schedule.py) · [Windows TDH reader](../tools/etl-hard-fault-oracle.cpp)

## Saved hard page fault timing on 2026-11-22

On Windows `10.0.28000`, the Release x64 reader (SHA-256 prefix
`ed1d81a44e0c`) and a separate Windows TDH reader agreed on every one of
551 recorded hard page faults. TDH resolved all six MOF properties by name
and reconstructed the first payload hash in each positive trace. Windows
`tracerpt` confirmed the record and descriptor counts. All three readers
use Windows ETW. [Hard page fault fields](https://learn.microsoft.com/en-us/windows/win32/etw/pagefault-hardfault)

| Saved ETL | Records seen | Hard faults | Reported read bytes | Longest measured interval in QPC ticks |
| --- | ---: | ---: | ---: | ---: |
| x64 CPU workload | 179,474 | 153 | 2,722,816 | 1,391,582 |
| x86 CPU workload | 168,298 | 394 | 6,873,088 | 1,803,293 |
| Allocator workload | 418,378 | 4 | 28,672 | 2,047 |
| Scheduler workload | 877,318 | 0 | 0 | — |
| Small control | 23 | 0 | 0 | — |
| One rotating file, partial session | 114 | 0 | 0 | — |

All 551 records used 64-bit pointer fields, including those in the x86
workload. The x86 and x64 builds of the TDH reader returned identical
property rows. The payload TID differed from the header TID in every row. The
three positive files used a 10 MHz performance counter. Pages retained the
first longest fault and its original ordinal across pagination. None of
these captures establishes that the fault delayed a particular application task.

Copies of the x64 workload with system-time or CPU-cycle clocks or zero QPC
frequency preserved the fault and byte counts and withheld every duration.
A copy declaring two lost buffers returned `partial` and retained the
available timings. Owned record tests covered both pointer widths, short
and overlong layouts, equal and reversed timestamps, ties, and byte sums
above 4 GiB. The MSVC AddressSanitizer executable compiled but stopped in
runtime interception before the first test. The regular record tests passed.

The page and capability probe checks used the original file pins. Signed
page replay, partial coverage, hard-link output protection, a sharing
violation and a directory junction were checked separately. A missing file
or parent directory produced the same Windows error in a pipe and a file.
Four earlier CPU, scheduling and disk pages reproduced their prior bytes.
[TDH reader](../tools/etl-hard-fault-oracle.cpp) · [Page and clock checks](../tools/test-etl-hard-faults.py)

To repeat the comparison, compile the TDH reader in a scratch directory
from an MSVC Native Tools prompt with `cl /EHsc /std:c++17 /W4 /WX`
and the path to `tools/etl-hard-fault-oracle.cpp`. Run
`tools/test-etl-hard-faults.py` with `--exe` for KnLiveDbg,
`--oracle` for the compiled test reader, and the ETL's `--etl` path and
`--sha256` pin. Add `--partial` for a rotating member or
`--check-header-controls` for a complete QPC recording containing timed faults.

## Signed ETL rotation inventory on 2026-11-22

On Windows `10.0.28000`, the Release x64 reader (SHA-256 prefix
`c4431364362e`) verified an OpenSSL-signed three-member inventory in signed order when given the paths in order 3, 1,
2. It matched Windows `tracerpt` on 114, 179,474 and 23 records in the
respective files. The first was the public KrabsETW recording. The other
two were copies of saved traces with the rotation header flag set. This
was a test grouping of existing files. The signer supplied the shared
session ID, final ordinal and loss counters. [Public KrabsETW trace](https://github.com/microsoft/krabsetw/blob/43864e67d592779f05cd982b637ca660923e0e09/examples/NativeExamples/powershell.etl)

An archive signature verified order with an unknown end. A failed
controller stop retained Win32 error 5. The reader reported missing
identities, unsupplied positions, a missing directory, substituted bytes,
an unexpected input and a sequential file. It rejected a cross-role
signature, a single-file statement type, repeated identities and a
tampered signature. While a report was blocked on a pipe, Windows rejected
writable opens of the verified member and signed inventory with sharing
violation 32. Both writable opens succeeded after publication. A redirected
report preserved the missing member and its original Windows open error.

MSVC built the owned recorder with warnings as errors. Its in-process
single-file controller test passed. Starting a named three-file rotation
returned Win32 error 5 from
`StartTraceW` on this host. A live three-member capture with independently
counted provider markers and controller stop statistics remains unverified.
[Signed inventory checks](../tools/test-etl-rotation-set.py)

## Rotating ETL member read on 2026-11-22

On Windows `10.0.28000`, the Release x64 user reader and system `tracerpt`
each read 114 records and 26 buffers from the 212,992-byte KrabsETW
`powershell.etl`. Both counted zero CPU samples, context switches and disk
I/O descriptors in the supported layouts. The header mode was `0x9`.
All three KnLiveDbg pages reported `partial`. The new development
comparison retained both readers and three `coverage_limited` verdicts,
with zero comparable families. Replaying the earlier eight-slot study and
ten-slot cohort reproduced their archived report bytes, including the
original heldout result of 0/9 planned and 0/0 comparable families.
[Microsoft KrabsETW fixture](https://github.com/microsoft/krabsetw/blob/43864e67d592779f05cd982b637ca660923e0e09/examples/NativeExamples/powershell.etl)

Two additional controls used copies of recorded traces with the rotation
flag set in the header. KnLiveDbg and `tracerpt` counted 79,528 CPU samples
and 2,462 disk records in the first. In the second they counted 18,556 CPU
samples, 168,474 context switches and 2,307 disk records. The scheduler
page retained its switch records and withheld elapsed intervals.
The member tests covered unrelated numbered neighbors, a literal `%d`
filename, a missing file, a substituted file, page replay and normalized
import. Import rejected a rotating CPU page relabeled `read`.

An attempt to capture a new three-file recording on this host stopped at
`StartTraceW` with Win32 error 5. This run establishes per-file reading.
A controller-confirmed file sequence and session closure still need
independent evidence. [Saved ETL reader](TRACE_IMPORT.md#saved-windows-cpu-samples)

## Partitioned ETL reader study on 2026-11-22

On Windows `10.0.28000`, a corpus registered seven source hashes in two
partitions. Before either reader examined the heldout file, the plan fixed
the corpus hash, both reader hashes, eight ordered slots and three event
families. The native x64 Release reader was built from `ab0d56e`. The
descriptor comparison code matched `c0473ac`.

The development partition selected four of six eligible cases. The two CPU
workloads (x64 and x86) shared one group. The control, its repeat and its
one-byte-short variant shared another. Allocator and scheduler remained in
the corpus as unselected cases. The heldout partition used the 212,992-byte
PowerShell example from Microsoft KrabsETW at revision `43864e6`. Its file
SHA-256 was `da682ce23ce8afe3d81e5a773d2f77ddfd3525e23a3a09178be02f4b29c48051`.
[Microsoft KrabsETW input at the tested revision](https://github.com/microsoft/krabsetw/blob/43864e67d592779f05cd982b637ca660923e0e09/examples/NativeExamples/powershell.etl)

| Partition | Planned slots | Declared groups in those slots | Observed / planned readers | Agreed / planned families | Agreed / comparable families | Fully agreed / planned groups |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Development | 5 | 2 | 10/10 | 12/15 | 12/12 | 1/2 |
| Heldout | 3 | 1 | 1/6 | 0/9 | 0/0, unavailable | 0/1 |

For the first heldout slot, Windows `tracerpt` reported 114 records in 26
buffers and zero matching descriptors for the three families. KnLiveDbg
opened the same file and returned `segmented_source` with exit 1. A separate
Windows SDK `OpenTraceW` check read log mode `0x00000009` and 26 declared
buffers. The rotating-file flag was set on the heldout file and clear on
the development control. That reader rejected the file pending segment
provenance. All three comparisons retained `reader_unavailable`.
For the second slot the harness deliberately supplied the development
control. Acquisition kept both hashes and replay identified the supplied
source as development. The third slot remained unissued.
[Single-file ETL acquisition](TRACE_IMPORT.md#saved-windows-cpu-samples)

Registration rejected partition leakage through an unselected case. Replay
kept a mismatched pair from an earlier plan outside the new study's score.
Regression tests also
checked zero denominators, disagreements on a repeat, an 8 MiB corpus with
32 damaged receipt pairs and replay after removal of the input corpus.
The prior ten-slot campaign reproduced its original report bytes.

The heldout result covers this declared workload and reader build. External
producer authentication, complete rotating-session coverage, detection
accuracy and host-wide overhead remain open.
[Study registration and report fields](BENCHMARK_CORPUS.md#evaluate-development-and-heldout-etls-separately)

## Registered ETL reader cohort on 2026-11-22

A development run on Windows `10.0.28000` registered ten slots before opening
the inputs. The plan pinned the x64 Release reader built from `ab0d56e`, the
installed `tracerpt`, the ETL hash for each slot and three event families.
The slots used six distinct source hashes. Several slots reused the control
hash to exercise different outcomes.

| Registered input or interruption | Slots | Verified pairs | Families agreed / planned |
| --- | ---: | ---: | ---: |
| Five intact ETLs from the [disk comparison](#disk-io-in-paired-etl-evaluations-on-2026-11-22) | 5 | 5 | 15/15 |
| Control with its last byte removed | 1 | 1 | 0/3 |
| Missing file | 1 | 0 | 0/3 |
| Different ETL supplied for the control hash | 1 | 0 | 0/3 |
| Slot left unused | 1 | 0 | 0/3 |
| Supervisor stopped after writing the package and before publishing its outcome | 1 | 0 | 0/3 |
| **Total** | **10** | **6** | **15/30** |

Both readers returned counts for the shortened ETL and reported 22 records.
Its buffer gap excluded all three families from the comparable set. Overall,
15 of 15 comparable families agreed, 12 of 20 planned reader attempts
returned usable counts, and all six acknowledged packages verified. The
missing file retained Windows error 2. The changed input retained the
expected and observed hashes. For the interrupted slot the harness confirmed
the package on disk before the supervisor exited. A second admission failed,
and replay left the slot unresolved. Two freezes of the same receipts gave
identical snapshots and evaluation bytes.

In a separate two-family control, Windows rejected a deliberately invalid
native reader. Direct launch and the retained attempt both reported error
216 on this host. The Windows reader completed. The report credited one of
two readers, zero of two planned families and zero comparable families.
Checks also exercised competing admissions, an outcome published during
snapshotting, malformed receipts, package substitution, missing packages
and replay after moving the evidence. Earlier single-file reports from nine
v1 and six v2 packages reproduced byte for byte.

These measurements cover descriptor counts in saved ETLs on one Windows
build. The registered files share sources and ETW infrastructure. Heldout
detection performance, external producer provenance, host-wide overhead and
persistence through power loss remain unmeasured here.
[Register and replay a cohort](BENCHMARK_CORPUS.md#register-a-cohort-of-saved-etls)

## Disk I/O in paired ETL evaluations on 2026-11-22

The v2 comparison ran the x64 Release reader from `ab0d56e` and the installed
Windows `tracerpt` on a pinned copy of each ETL. Acquisition pinned both
executables. Offline replay verified the archived inputs and tool outputs.
The three families agree when their qualified counts match, including observed
zero counts. The table gives agreement divided by the number of registered
families and the number that could be compared.

| Saved trace | Native disk events | Windows disk descriptors | Agreement / planned | Agreement / comparable |
| --- | ---: | ---: | ---: | ---: |
| Control | 0 | 0 | 3/3 | 3/3 |
| x64 CPU workload | 2,462 | 2,462 | 3/3 | 3/3 |
| x86 CPU workload | 4,786 | 4,786 | 3/3 | 3/3 |
| SimpleAllocator | 1,717 | 1,717 | 3/3 | 3/3 |
| Scheduler | 2,307 | 2,307 | 3/3 | 3/3 |
| Control with one byte removed | 0 | 0 | 0/3 | 0/0, unavailable |

Both readers reported 22 events in the shortened control. Its buffer gap
kept all three families outside the comparable denominator. A failed native
launch retained the Windows counts and the original process error. Synthetic
controls exercised a missing native disk row with a positive Windows count,
unknown names, unsupported versions and distinct provider GUIDs. Replay of
nine existing v1 packages reproduced the original evaluation bytes, including
the two-family denominator and failed-reader results.

The measurements establish agreement on descriptor counts for these files.
Both readers use Windows ETW. Hardware service time, producer authenticity
and independent detection accuracy require separate evidence.
[Acquisition and replay](BENCHMARK_CORPUS.md#compare-two-readers-on-a-saved-etl) · [Per-record response time validation](#saved-disk-io-response-times-on-2026-11-22)

## Saved disk I/O response times on 2026-11-22

An x64 Release build on top of `a4bc8da` read the five saved ETLs below.
The Windows `tracerpt` XML export supplied the original record order and
named fields for the control, CPU workloads and allocator. For the larger
scheduler trace, a compact raw-clock CSV export fit the available temporary
space. Its 877,318 rows and 2,307 supported disk records also matched the
independent Windows summary by provider GUID and version.

| Saved ETL | All records | Disk records | Reads, start / completion | Writes, start / completion | Flushes, start / completion |
| --- | ---: | ---: | ---: | ---: | ---: |
| Control | 23 | 0 | 0 / 0 | 0 / 0 | 0 / 0 |
| x64 CPU workload | 179,474 | 2,462 | 1,208 / 1,208 | 21 / 21 | 2 / 2 |
| x86 CPU workload | 168,298 | 4,786 | 2,339 / 2,339 | 50 / 50 | 4 / 4 |
| SimpleAllocator | 418,378 | 1,717 | 42 / 41 | 817 / 817 | 0 / 0 |
| Scheduler | 877,318 | 2,307 | 0 / 1,573 | 0 / 718 | 0 / 16 |

The readers agreed on the ordinal, timestamp, CPU, operation, phase,
issuing TID and available disk, byte and response fields for all 11,272
disk events. Paging preserved the whole-file byte totals, the first maximum
for each operation and its tie count. The x64 workload reported 19,564,544
bytes read and a longest read of 4,045,865 ticks at 10 MHz (404.5865 ms).
The scheduler's longest read was 188,874 ticks (18.8874 ms), with no read
initiations recorded. These captures establish recorded response intervals.
Device service time and request identity across providers remain open.

The x86 and x64 labels describe the workloads. The observed DiskIo records
in these captures used 64-bit envelopes. Synthetic controls exercised both
pointer widths, versions 2 and 3, all six opcodes, truncated and overlong
records, zero responses, ties and transfer totals above 4 GiB. The shortened
control ETL retained its partial buffer count. Exact-page replay, a mismatched
hash, signed capture statements and redirected output against owned hard
links were checked separately. The probe's first payload fingerprint was
checked against the Windows fields. [Disk I/O command and timing units](TRACE_IMPORT.md#read-saved-disk-io-response-times)

## Directory I/O completion-port packets on 2026-11-23

The x64 user project built on Windows `10.0.28000` with MSVC v143 and
Windows SDK `10.0.26100.0`. The tested executable (SHA-256 prefix
`30c79c662ca1`) used the Release configuration with size optimization and
debug information disabled. Its normal `--io-lifecycle --completion-port`
entry point ran with the caller's existing privileges.

| Workload | Dequeues | Observed outcome |
| --- | ---: | --- |
| Changes in two of three directories | 4 | Requests 2 and 1 each returned 32 bytes. A timeout removed no packet. The drain dequeued a failed packet for request 3 with Win32 error 995 and zero bytes. |
| Two handles watching one directory | 2 | One change produced two 32-byte packets. The directory IDs agreed and the keys, handles and operation pointers distinguished the requests. |
| Change after timeout and before cancellation | 2 | The drain returned a successful 44-byte packet after the cancellation attempt. |
| Missing directory | 0 | Replay retained the planned request and failed admission with partial coverage. |

All six matched packets agreed with a separate result query on the submitted
handle and operation. Independent `FindFirstChangeNotificationW` watches
observed each controlled change in the ordered and shared-directory runs.
The quiet directory stayed unsignaled throughout the ordered run. Closing
the journal reader while I/O was pending produced exit 1 and an exclusive
directory open succeeded after the collector exited.

Replay controls changed the port, file handle, key, operation pointer,
direct result and journal sequence. They retained conflicting inputs, kept
indeterminate fields empty and withheld joins after a gap. A drain without
a packet or quiescent event left the request outcome and release unconfirmed.
An eight-request run drained all eight cancelled operations through one port.
The nine completion-port tests, 15 existing directory I/O tests and four
issuing-thread workloads passed. Four earlier thread-state reports also
replayed to their original SHA-256. These runs cover the owned user-mode
requests. Kernel IRP allocation and packet enqueue time remain open.
[Capture example](COMMAND_REFERENCE.md#follow-requests-through-an-io-completion-port) · [Regression controls](../tools/test-io-completion-port.py)

## Thread I/O during completion-port dequeues on 2026-12-02

On Windows x64 build 28000, a non-elevated observer sampled the thread
that issued directory notifications and waited on its private completion
port. The harness waited for an actual Waiting sample before making each
change. For the second change in the ordered case, it also waited for
the collector to publish the first request release. The counts below are
from one run. Each counted sample saw Waiting strictly inside the call and
read a nonzero I/O pending flag before and after the state query.

| Workload | Packets in recorded call order | Waiting samples with pending I/O per call |
| --- | --- | --- |
| Three directories, change the second then the first | Success for request 2, success for request 1, timeout without a packet, then a cancelled packet for request 3 in the drain | 13, 9, 174, 0 |
| Two handles watching one directory, one change | Success for request 1, then success for request 2 on an immediate dequeue | 10, 0 |
| One quiet directory | Timeout without a packet, then a cancelled packet for request 1 | 30, 0 |
| A missing directory | Admission failed and no dequeue was issued. The report was partial. | No calls |

A separate .NET process read the same thread generation with
`ProcessThread.ThreadState` and queried `ThreadIsIoPending` before and after
each reading. Twelve of its 15 readings fell strictly inside the three
stimulated calls. All twelve reported Waiting and pending I/O at both
ends. On a separate thread waiting on an event, the independent reader
observed Waiting and a clear flag five times. The product sampler also
returned four zero bytes at both endpoints on this control. These queries
supply sampled thread state and pending I/O. Attribution to a kernel IRP
or a dispatcher wait object remains open. [Windows thread queries](https://learn.microsoft.com/en-us/windows/win32/api/winternl/nf-winternl-ntqueryinformationthread)

Replay reproduced each original packet assessment from the separately
pinned journal. Controls changed the key, final transfer size, sampler
identity, flag result and error, and the position of a query at a call
boundary. A journal cut after the dequeue kept the sampled wait and left
the request's final result unconfirmed. Tests also covered limited thread
access, partial sources, original CRLF byte ranges and output aliases.
The nine completion-port regressions, 18 request lifecycle tests and six
existing issuing-thread workloads passed. For 29 earlier wait-any and
wait-all captures, the replay output was byte-identical to the preceding
main revision (`974a481`).

To run the live regression with a current Release collector, build the
independent reader in a fresh private directory.

```powershell
$out = (New-Item -ItemType Directory -Path '.\.build\io-port-thread-test' -ErrorAction Stop).FullName
$src = (Resolve-Path .\tools\io-wait-state-oracle.cs).Path
$oracle = Join-Path $out 'witness.exe'
& "$env:WINDIR\Microsoft.NET\Framework64\v4.0.30319\csc.exe" /nologo /warnaserror+ /optimize+ /platform:x64 "/out:$oracle" $src
python -B tools/test-io-port-thread-waits.py --exe .\x64\Release\KnLiveDbg.exe --oracle $oracle
```

[Capture and replay commands](COMMAND_REFERENCE.md#observe-the-issuing-thread-during-a-completion-port-dequeue) · [Live regression and replay controls](../tools/test-io-port-thread-waits.py)

## Identifying completion events in directory waits

On 2026-12-02 the Windows build 28000 x64 Release collector recorded seven
native waits across six workloads. Before each stimulus, a separate process
observed the submitting thread in Waiting state and read synchronize-only
copies of the collector's actual event handles. In the ordered wait-all run it
observed request 1 signaled and request 2 clear before triggering request 2.
The collector independently sampled its own copies during the wait.

| Workload | Result in the captured call |
| --- | --- |
| Three directories, changes to 2 then 1 | The first two waits returned generations 2 and 1. Each was the sole signaled event at its return. The third wait timed out. |
| Two directories, wait-all, changes to 1 then 2 | Both requests satisfied the wait. A positive reading for 1 preceded an interior clear reading for 2, establishing 2 as the last signal. |
| Two directories, wait-all, change to 1 only | The call timed out. Post-wait probes found 1 signaled and 2 clear before cancellation. |
| Two requests on one directory, wait-all | Both events satisfied the wait. The retained intervals left the last signal unresolved in the recorded run. |
| Eight quiet directories | All eight events had distinct object matches. The call timed out and the requests were cancelled and released. |
| Missing directory | The collector recorded the failed admission and issued zero waits. The paired study reported partial coverage. |

Replay retained the native return when a comparison was unavailable, a handle
or `OVERLAPPED` changed, QPC order conflicted, or an incomplete journal cut off
the final result. The affected reports withheld the qualified selection or
ordering. Another control retained the selected request and dropped exclusivity
when a second event was already signaled at the post-wait probe. An independent
read of the original lines verified their byte offsets, lengths and hashes,
including a BOM, CRLF and a partial final row.

The existing request-lifetime and completion-port suites passed 18 and 9
tests. The existing thread-state and port-dequeue workloads also passed.
Replay of 43 saved wait-any, wait-all and completion-port captures produced
byte-identical reports with this reader and its predecessor. Four malformed
inputs produced the same rejections. The event study covers the collector's
own requests. The scheduler sample and the event probes do not identify the
kernel signaling actor or IRP in these runs or in the six historical SDK reads.

```powershell
python -B tools/test-io-event-witness.py --exe .\x64\Release\KnLiveDbg.exe
```

[Commands and report fields](COMMAND_REFERENCE.md#identify-the-request-events-in-a-directory-wait) · [Live regression and replay controls](../tools/test-io-event-witness.py)

## Directory renames observed in a waiting request

On 2026-12-02, Windows 11 Pro x64 build 28000 and local NTFS returned the
rename to request 1 in the first trial and request 2 in the second. In each
trial the issuing thread was sampled in Waiting inside the native wait.
The selected event had been clear before the rename and was the sole
signaled event at return. The subsequent wait on the other request timed
out. Its final I/O result reported cancellation (Win32 995).

Each selected request returned 312 bytes. Two 156-byte entries contained
the old and new names of the same file in the same parent. A separately
armed classic directory subscription reported the same actions and names.
Its process also obtained the matching file and parent indexes through
`GetFileInformationByHandle`. A C++ reader using the Windows SDK structures
independently decoded the offsets, IDs and name bytes in the original
extended buffer.

An existing destination caused the rename to fail and retained its original
contents. The source kept its original name and identity. A one-millisecond
run ended before the actor attempted a rename. Replay withheld attribution
for interrupted journals, malformed entries, a signal that preceded the
rename, a mismatched file or thread, and an actor from a different run.
Wait-all also returned both notifications when the test renamed a file in
each of two directories using distinct Unicode names.

During a concurrent workload the event observer initially missed the clear
state before a successful rename. Replay returned an unqualified selection.
Acquisition now waits for an acknowledgement from a complete clear sweep.
Withholding its final newline in a live control kept the actor idle even
though the observer had run and the sampler had collected thread states.

The Release collector passed the directory lifecycle, event-wait,
thread-state and completion-port regressions. Across 56 saved captures
from the earlier modes, the previous and current readers produced
byte-identical reports. Four additional saved inputs produced the same
rejections. This trial identifies the modifying user thread and the waited
request event. The kernel signaling context and IRP were unobserved.
[Commands and report](COMMAND_REFERENCE.md#identify-an-ntfs-rename-in-a-waiting-request) · [Live test](../tools/test-directory-rename.py) · [Independent Windows observer](../tools/ntfs-rename-oracle.cpp)

To repeat the live test with the current Release binary, run the following
from an x64 Visual Studio developer shell on a local NTFS volume.

```powershell
$out = '.\.build\ntfs-rename-test'
New-Item -ItemType Directory -Path $out -ErrorAction Stop | Out-Null
cl /nologo /EHsc /O2 /W4 /WX /std:c++17 /DUNICODE /D_UNICODE tools\ntfs-rename-oracle.cpp "/Fo$out\observer.obj" "/Fe$out\observer.exe"
python -B tools/test-directory-rename.py --exe .\x64\Release\KnLiveDbg.exe --oracle "$out\observer.exe"
```

## Kernel traces of controlled directory renames

On the Windows 11 build 28000 development host, starting a system ETW
session returned Win32 5. The local capture retained the rename, its two
file-open markers and the access error. Replay reported unavailable kernel
evidence and the final session query returned 4201 (instance absent).
In the previously pinned Windows scheduler ETL, native thread selection
identified five directory notifications and two opens for the recorded
issuer. The live comparison has a separate Windows Server workflow.
[Trace commands](COMMAND_REFERENCE.md#capture-a-kernel-trace-of-an-ntfs-rename) · [Live comparison test](../tools/test-live-directory-rename-trace.py)

On 2026-12-02 the first Windows Server 2025 run captured 28 buffers.
Both file opens occurred inside the corresponding application calls. Native
ETW and Microsoft TraceEvent matched all 440 selected classic file records.
The issuing thread switched out in Waiting, became ready after the rename
began and ran again before the event wait returned. Neither reader found
a classic notification for that issuer. The strict packet check failed.
[First hosted run](https://github.com/kernullist/kn-live-dbg/actions/runs/46892579206)

The next Windows Server 2025 run captured each directory slot separately.
Both captures retained a matching extended NTFS notification and event
wait in the application journal. In each ETL, the kernel rename and its
path event fell inside the modifying thread's rename call. The path matched
a name derived from the held directory and file. A switch-out in Waiting,
one ReadyThread and a switch-in fell inside the issuing thread's event wait.
Native ETW and Microsoft TraceEvent agreed on the following counts and the
payload and path digests. [Two-slot hosted run](https://github.com/kernullist/kn-live-dbg/actions/runs/46895770105)

| Measured in each capture | Slot 1 | Slot 2 |
| --- | ---: | ---: |
| ETL buffers written | 79 | 45 |
| Selected classic file records matched by both readers | 430 | 422 |
| Selected kernel file manifest records matched by both readers | 4 | 4 |
| Manifest rename records inside the actual rename call | 2 | 2 |
| Directory notifications in the entire ETL, classic / manifest | 0 / 0 | 0 / 0 |

Both sessions stopped with zero lost events or file buffers and a final
session query of 4201. Replay produced the same report digest. Replacing
the application capture with the other trial's capture prevented the
same-run match. The live report retained `kernel_evidence_partial`. The
notification IRP, the kernel dispatcher object and the code that signaled it
remain unknown. The six classic notifications in the archived scheduler
ETL belong to a different execution.

### Basic and extended directory notification APIs

On the local Windows 11 build 28000 host, both APIs captured the same
controlled rename in each directory slot. A separate process subscribed to
the same directory with the other API and independently queried file IDs
through held handles. The SDK decoder and the offline reader agreed on
the two action codes, UTF-16 names and byte offsets for each returned
buffer. The basic buffer was 168 bytes and the extended buffer was 312
bytes. Only the extended buffer contained file and parent IDs. Both
layouts also passed the Unicode wait-all and pinned replay checks.
[Capture options](COMMAND_REFERENCE.md#capture-a-kernel-trace-of-an-ntfs-rename) · [Independent observer](../tools/ntfs-rename-oracle.cpp)

On Windows Server 2025, the first comparison stopped after the second
extended capture failed trace qualification. The application had received
both notifications. The log did not record which qualification failed.
Subsequent comparisons recorded the stop result, buffers and loss counters
for each trial. [First comparison](https://github.com/kernullist/kn-live-dbg/actions/runs/46903546936)

The next four captures completed with zero lost events and file buffers.
The held rename path and the waiting thread's switch-out, ReadyThread and
dispatch matched the application in all four. Native ETW and Microsoft
TraceEvent agreed on the selected records and original payloads.
[Four captures on 2026-12-02 UTC](https://github.com/kernullist/kn-live-dbg/actions/runs/46905750628)

| API and selected directory | ETL buffers | Matched classic file records | Matched manifest records | Notifications in the whole ETL, classic / manifest |
| --- | ---: | ---: | ---: | ---: |
| Extended, first | 50 | 439 | 4 | 0 / 0 |
| Extended, second | 94 | 419 | 4 | 0 / 0 |
| Basic, first | 48 | 421 | 6 | 2 / 2 |
| Basic, second | 42 | 418 | 6 | 2 / 2 |

Each of the four basic submissions contained one classic DirNotify and
one manifest DirNotify on the issuing thread. The classic reader found
an OpEnd candidate with NTSTATUS 0 for each renamed directory and
`0xC0000120` for the other directory. Its packet check detected an
intervening file record and withheld completion. This run failed the
strict packet check in both basic trials.

In a further four captures, the typed classic reader validated eleven
path operations in the first basic ETL and nine in the second. All four
notification intervals still contained opcode 84, version 3, whose
layout was unavailable. Microsoft TraceEvent independently reproduced
both candidate status codes and payloads. The first and last file opens
allowed clock offsets under which the notification could fall outside its
submission. The classic packet and clock-only checks remained unqualified.
[Typed classic comparison](https://github.com/kernullist/kn-live-dbg/actions/runs/46909822950)

The final Windows Server 2025 run followed each basic request through
manifest DirNotify (25) and OperationEnd (24). At issue, the two providers
agreed on the IRP, file object, issuing thread, requested length and
information class. The manifest history had a single terminal record for
the selected generation. Microsoft TraceEvent independently reproduced
the original issue and end payload hashes, the terminal QPC and NTSTATUS
in all four cases. The successful end's extra information matched the
168 bytes returned by Windows in each trial.
[Passing four-capture comparison](https://github.com/kernullist/kn-live-dbg/actions/runs/46913244212)

| Basic API trial | First directory IRP | Second directory IRP | ETL buffers |
| --- | --- | --- | ---: |
| Rename in first directory | Success, 168 bytes | Canceled, `0xC0000120` | 42 |
| Rename in second directory | Canceled, `0xC0000120` | Success, 168 bytes | 43 |

The held path and the opposite application results distinguished the two
generations. Both classic histories still encountered opcode 84. The
extended trials returned 312 bytes each and recorded zero directory
notifications in 51 and 94 buffers. All four trials retained the kernel
rename path and a Waiting, ReadyThread and dispatch sequence inside the
native wait. They stopped with zero lost events or file buffers, reproduced
their pinned reports and returned 4201 on the final session query. Mixing
captures from different trials prevented a same-run match. The kernel
dispatcher object and the code that signaled it remain unknown.

The separate typed reader checked 27,307 file-name records and seven path
operations in the archived scheduler trace. The previously confirmed
directory requests at records 2371 and 549878 still reproduced. Record
550117 still had an unresolved opcode 84, version 3 between the request
and its candidate end. The saved application regression set reproduced
84 reports byte for byte, four rejected inputs and two pinned trace reports.
Fifteen native reader replies, including errors and exit codes, also
matched the previous binary. The local Windows 11 token returned Win32 5
at session start.

### ReadyThread stacks in controlled directory waits

On Windows Server 2025, two basic directory-notification trials selected
opposite directories. In each trial the renamed directory's request
completed with 168 bytes, the other request was canceled, and the issuing
thread switched from Waiting to ready and then ran again. The selected
ReadyThread was the only trigger at its QPC on the logger. Microsoft
TraceEvent independently reproduced the stack payload digest, CPU,
PID, TID, timestamp, byte length and frame count. The native reader
mapped all 24 frames in each trial to recorded image ranges.
[Windows Server run on 2026-12-02 UTC](https://github.com/kernullist/kn-live-dbg/actions/runs/46920663213)

| Renamed directory | Inline stacks in the trace | Stacks at selected ReadyThread | Frames | QPC ticks from successful manifest OperationEnd to ReadyThread | ETL buffers |
| --- | ---: | ---: | ---: | ---: | ---: |
| First | 5,180 | 1 | 24 | 16 | 101 |
| Second | 3,805 | 1 | 24 | 14 | 140 |

Both stacks carried the rename caller's PID and TID. Both sessions stopped
with zero lost events and file buffers, and the final queries returned
4201. Pinned replay reproduced the reports. Combining the ETL and capture
from different trials withheld the stack. These runs identify the
execution context at ReadyThread. The kernel event object and the exact
routine that signaled it remain open.

The final repeat captured one 24-frame stack in each slot. The successful
manifest completions preceded ReadyThread by 21 and 16 QPC ticks. In each
stack, 17 frames mapped to `ntoskrnl.exe` and five to `ntfs.sys`. All
24 frames had image mappings. None had a PDB identity verified against
build records at both image boundaries. The two traces wrote 97 and 141
buffers with zero loss and reproduced the rename caller's PID and TID at
ReadyThread. The ordering controls also exercised equal QPCs, a completion
after ReadyThread and a conflict between QPC and record order.
[Final Windows comparison](https://github.com/kernullist/kn-live-dbg/actions/runs/46922431625)

The archived TaskbarLatency comparison also reproduced a single stack
and two candidates of four and 24 frames at one trigger time. A different
target TID yielded no independent result. Locally, Windows denied the
kernel-session start with Win32 5 in both directory slots. Both application
notifications completed and the private reports contained no stack.
[Stack acquisition and replay](COMMAND_REFERENCE.md#capture-a-kernel-trace-of-an-ntfs-rename)

### Function names on the controlled directory wait stack

For each basic notification, the comparison starts from the original
ReadyThread and StackWalk. Its supplementary ETL was produced on the
capture host by merging that one recording with image identification
enabled. The replay checks both file markers, both request completions,
the scheduler interval and the stack bytes before using the supplementary
image records. The export or public symbol must begin at the start of the
containing x64 runtime function. The symbol check uses a pinned local PDB.
[Replay procedure](COMMAND_REFERENCE.md#identify-functions-on-the-recorded-directory-wait-stack)

In an initial Windows Server run the replay named 17 frames in the first
wait. Its independent comparison exited early. A separate check of the
revised reader on the archived TaskbarLatency recording compared six
ReadyThread stacks with the TraceEvent ETLX call stacks. All 78 kernel
and NTFS frames agreed on the module's PDB identity, the RVA and the
function name. The stacks contained 132 frames in total.
[Initial Windows Server run](https://github.com/kernullist/kn-live-dbg/actions/runs/46928182779) · [Archived read stacks](#storage-completion-stacks-at-six-readythread-events)

On 2026-12-03 KST the revised comparison passed for both directories on
Windows Server 2025. Each original ReadyThread had one stack with the
rename caller's PID and TID. The original stack had 17 kernel frames and
five NTFS frames, with zero paired build IDs. In each merge, the native
reader and Microsoft TraceEvent independently matched the kernel and NTFS
builds at both image boundaries. DbgHelp and DIA agreed on the names of
the same 17 frames in each trial.
[Windows Server comparison at 79c64b0](https://github.com/kernullist/kn-live-dbg/actions/runs/46930313811)

| Renamed directory | Original frames | Named kernel frames | Named NTFS frames | QPC ticks from successful OperationEnd to ReadyThread | Lost events / file buffers |
| --- | ---: | ---: | ---: | ---: | ---: |
| First | 24 | 13 | 4 | 17 | 0 / 0 |
| Second | 24 | 13 | 4 | 19 | 0 / 0 |

Both stacks included `IofCompleteRequest`, `NtfsCommonSetInformation`,
`NtfsFsdSetInformation` and `NtSetInformationFile`. Five kernel or NTFS
frames in each stack lacked a qualifying symbol at the function start.
The remaining two frames belonged to other images. In each trial the
selected notification completed with 168 bytes and the other was canceled.
Both private reports reproduced by digest. The test rejected a merge from
the other trial, the original ETL supplied as its own merge, a wrong merge
digest and a PDB from the other image. Both sessions stopped cleanly.
The recorded call stacks establish the completion and rename path. The
identity of the kernel event and the routine that signaled that particular
event remain open.
[Stack replay and interpretation](TRACE_IMPORT.md#recorded-stack-at-a-readythread-event)

### Driver dispatch for controlled directory notifications

On 2026-12-03 KST the Windows Server 2025 fixture watched two NTFS
directories with the same API, renamed a file in one, and canceled the
other request after the wait returned. It repeated each API with the
opposite directory selected. An initial trace recorded four driver calls
with minor function 3 per extended trial and four with minor function 2
per basic trial. Their event headers omitted the issuer and the driver
file-object field did not match the issuer's classic file opens. The
initial object-based attribution failed. [Initial Windows comparison](https://github.com/kernullist/kn-live-dbg/actions/runs/46933049815)

The next run measured both API submissions with QPC. The native reader
and Microsoft TraceEvent agreed on two IRPs and the 14 driver records for
those requests in each ETL. Each packet had two nested major-function calls (34), their
returns in reverse order (35), and a complete request, completion routine
and return (52, 37, 53). The dispatch payloads were version 2 and 36
bytes. For all 16 dispatches the recorded CPU switched into and out of the
issuing thread on either side of the call. For 15 dispatches an inline
stack also named that process and thread. [Timed Windows comparison at edfa9ca](https://github.com/kernullist/kn-live-dbg/actions/runs/46934552147)

| API | Renamed directory | Driver minor | IRPs | Dispatches with issuer stack | Native notification bytes | Lost events / file buffers |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| Extended | First | 3 | 2 | 3 of 4 | 312 | 0 / 0 |
| Extended | Second | 3 | 2 | 4 of 4 | 312 | 0 / 0 |
| Basic | First | 2 | 2 | 4 of 4 | 168 | 0 / 0 |
| Basic | Second | 2 | 2 | 4 of 4 | 168 | 0 / 0 |

The final four trials at `6f1c54d` matched all 16 dispatches to issuer
stacks and CPU switches. Both readers agreed on all 56 records for the
eight original requests. Each ETL included the issuer's wait and two
distinct packets. All four sessions reported zero lost events and buffers.
For every clock offset allowed by the file markers the canceled packet
entered completion after the wait returned. For the renamed directory,
the marker bounds were too wide to place completion between the rename
and the wait return for every offset. Its call and return remained
identified on the original packet by their match ID.
[Final Windows Server comparison](https://github.com/kernullist/kn-live-dbg/actions/runs/46935272809)

Replay rejected a reused packet assigned to both pending requests, an
overlapping submission, a different issuer or CPU, a missing dispatch
return, a competing packet, and an altered marker. Mixing two recorded
runs produced no driver assignment. A wrong ETL digest produced no report.
[Driver comparison and negative controls](../tools/test-directory-driver-notify.py)

The application recorded successful notification bytes on the renamed
directory and Win32 error 995 on its canceled sibling. The driver
completion events carry neither terminal NTSTATUS nor transfer count.
The kernel event that released the wait and the routine that signaled
that event remain unverified. [Microsoft completion event fields](https://learn.microsoft.com/en-us/windows/win32/etw/drivercompleterequest)

On the local Windows 11 host each kernel session start returned Win32 5.
All four application notifications and pinned replays completed, and the
final session queries returned 4201. Both readers found zero events of
these five driver types in the archived scheduler ETL. It retained seven independently
matched file records. Replaying 84 older reports and four rejected inputs
preserved their outcomes, and both original trace report digests matched.
[Replay commands](COMMAND_REFERENCE.md#capture-a-kernel-trace-of-an-ntfs-rename)

## Terminal results for controlled directory notifications

On 2026-12-03 the Windows 11 x64 build 28000 host ran eight private
directory renames. Each of the two directories won once for each API in
both completion modes. The collector observed two pending operations,
waited on their original events, and recorded the terminal result before
closing each handle. Four runs used only these events. Four additional
runs associated both watched directories with a private I/O completion
port and read all eight kernel-issued packets on a second thread.
[Capture and replay](COMMAND_REFERENCE.md#capture-a-kernel-trace-of-an-ntfs-rename)

| Request | Terminal NTSTATUS | Successful bytes | Completion packet information |
| --- | --- | ---: | ---: |
| Renamed directory, basic API | `STATUS_SUCCESS` | 168 | 168 |
| Renamed directory, extended API | `STATUS_SUCCESS` | 312 | 312 |
| Canceled sibling, either API | `STATUS_CANCELLED` (`0xc0000120`) | Unavailable | 0 |

The successful byte counts also matched the notification buffers.
`GetOverlappedResult` reported Win32 995 on cancellation. For a canceled
operation replay preserves the observed information word and leaves
transferred bytes unset. The completion-port trials checked the
association key, original operation, status and information of each
packet. The Windows 11 host returned Win32 5 when starting ETW. Its
native results are available without a driver-record assignment.
[Windows result words](https://learn.microsoft.com/en-us/windows/win32/api/minwinbase/ns-minwinbase-overlapped)
[Native completion status block](https://learn.microsoft.com/en-us/windows/win32/devnotes/ntremoveiocompletion)

In an earlier Windows Server 2025 run the native and Microsoft TraceEvent
readers counted 2,701, 10,913, 1,614 and 1,558 operation ends per file
provider in the four marker intervals. Neither reader found a file end
with the original driver packet identity. The strict file-terminal check
failed. One extended trial also left a nested dispatch unqualified.
All four captures reported zero event and buffer loss. The archived
scheduler ETL supplied five classic ends between its markers and zero
watched driver packets. [File-provider trial](https://github.com/kernullist/kn-live-dbg/actions/runs/46939794782)

A subsequent Server 2025 comparison obtained all 16 original result
blocks and all eight requested completion-port packets. Seven of its
eight traces also qualified both driver requests under the strict QPC
ordering check. In the remaining basic port trial, the two nested
dispatch returns on each packet had distinct match IDs and the same
QPC tick. The terminal-result replay now records a tie when it can pair
both calls independently and observe both returns in order on the
same CPU and logger. Reversed source order, a different CPU or logger,
or a repeated match ID leaves the tied pair unqualified.
[Comparison that exposed the clock tie](https://github.com/kernullist/kn-live-dbg/actions/runs/46943580807)

An eight-trial Server 2025 run qualified every request with strictly
increasing timestamps. The two independent ETL readers agreed on
32 dispatch calls, 32 dispatch returns and 16 sets of completion call,
routine and return. Across the eight traces each file provider recorded
13,361 operation ends in the marker intervals. None carried the driver
packet identity of either watched request. All 16 final result blocks
and eight requested port packets matched their own admissions.
[Event-only and completion-port trials](https://github.com/kernullist/kn-live-dbg/actions/runs/46944424285)

The final Server 2025 run on `23e646f` also passed all eight trials.
For each of the 16 watched requests, both readers identified two driver
dispatches in the issuer's context and the subsequent completion call,
routine and return. On three requests the inner and outer returns shared
a QPC tick. Both calls retained their own match ID and recorded return
on the same CPU. All 16 original result blocks matched their generation.
The four port trials matched all eight kernel-issued packets by key and
operation. Neither file provider recorded a terminal on a watched driver
packet among its 24,906 operation ends. For the basic API, the separately
qualified manifest request history had a different packet identifier.
All eight ETLs reported zero
lost events and buffers. Both completion modes rejected cross-run
assignments and incorrect ETL digests. The kernel dispatcher object that
released the wait and its signaling routine remain unverified.
[Final Windows Server validation](https://github.com/kernullist/kn-live-dbg/actions/runs/46945577496)

Local regressions covered missing directories, single admission,
timeouts, a disconnected output reader, 18 I/O lifecycle tests, and
seven tests for candidate terminal records and dispatch-return order.
The older 84 saved reports, four rejected inputs and two trace report
digests retained their recorded results.
[Terminal attribution tests](../tools/test-directory-driver-terminals.py)

## Retained events in controlled directory waits

On Windows 11 x64 build 28000, eight trials alternated the selected directory
across the basic and extended notification APIs and the event and port modes.
Windows identified two distinct manual-reset events per trial. Both were clear
before the rename. Only the chosen directory's event was signaled immediately
afterwards. Both were signaled after the sibling was canceled and the issuer
exited. All four retained handles closed successfully in each trial. The basic
and extended notifications returned 168 and 312 bytes respectively. The four
port trials also verified eight completion packets. This host returned Win32 5
from `StartTrace`. All eight reports preserved the direct observations and left
the scheduler link empty. Each capture passed 24 rejection checks covering the
original wait inputs, object comparisons, status, timing and cleanup.
[Live checks](../tools/test-directory-driver-notify.py) · [Replay rejection cases](../tools/directory_wait_object_checks.py)

On December 3, 2026 (KST), Windows Server 2025 ran the same eight cases at
`b6139b2`. Each loss-free ETL contained the issuing thread's switch-out,
ReadyThread and switch-in. Across all permitted clock offsets, both events
were observed clear while the issuer was blocked. In every case the event
selected by wait-any agreed with the original result and the driver's
completion return for that request. This verified 16 event identities and
eight selections. The four port cases also returned eight matching completion
packets. The native and TraceEvent readers each counted 22,977 terminal records
from each file provider across the eight cases. Zero matched the watched IRPs.
The signal routine and the object argument to that call remain open.
[Windows Server 2025 run](https://github.com/kernullist/kn-live-dbg/actions/runs/46952911851)

The server rejected 192 altered identity, state, timing or cleanup inputs and 48 invalid
scheduler links. Both terminal modes rejected another run's capture and a
wrong ETL digest. Locally, forcing the third handle copy to fail left two
successful copies, both of which closed. A 1 ms budget expired before the
rename and produced a partial result. Swapping the observer sources between
two genuine captures also withheld the selected object in both directions.

### Blocked and ready time for a retained directory event

The optional replay compares the selected directory wait with Microsoft
TraceProcessor 1.12.10. It retains the filter, original source digest,
table row numbers, raw QPC and both reader receipts. The timing check covers
the blocked interval, ready queue delay and remaining elapsed time in the
native wait call. The rename split uses both clock-marker bounds.
[Replay command](COMMAND_REFERENCE.md#measure-blocked-and-ready-time-for-a-retained-directory-event) · [Timing checks](../tools/directory_wait_latency_checks.py)

On Windows 11 x64 build 28000, all eight combinations of basic or extended
notifications, event or completion-port results, and the two target slots
preserved the observed event identity and both original results. Starting
the kernel trace returned Win32 5. Both replays returned 1 with an empty
interval. Neither the native scheduler reader nor the SDK ran on those
missing traces.

The first Windows Server capture had zero reported loss and identified the
selected event and scheduler wait. Its clock markers allowed a different
ordering across the ETL and native call, so the first timing replay stopped
before reading the CPU SDK. The revised replay checks the clear-event sample
inside both intervals for every allowed offset and evaluates call-boundary
overlap separately. A five-case check enumerates individual ticks across the
offset range, including a range that can clip either boundary.
[First timing run](https://github.com/kernullist/kn-live-dbg/actions/runs/46977948070)

In the second Windows Server run, the native interval qualified, but the
replay could not verify the SDK executable identity despite its successful
exit. On Windows 11 the pinned CPU executable reproduced that result when
launched through an 8.3 path. With the normalized path, Windows reported a
matching image and the same SDK output. The adapter now resolves its launch
path after retaining all deployment directories and still verifies the child
image against the held file. [Second timing run](https://github.com/kernullist/kn-live-dbg/actions/runs/46980370905) · [Windows final path names](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-getfinalpathnamebyhandlew)

In the pinned TaskbarLatency recording, the native reader and the CPU SDK
agreed on 5,477 blocked ticks and 100 ready ticks at 10 MHz for the same
thread activity. Two reads reproduced the same report bytes. This offline
check used controlled application timestamps to exercise the rename split.
Changed source digests, lifetime bounds, ready flags and SDK row identities
could not supply a measured interval. [Archived CPU comparison](#storage-completion-stacks-at-six-readythread-events)

On December 3, 2026 (KST), Windows Server 2025 ran both eight-case matrices at
`2179c1c`. Each combination succeeded on its first capture, with zero reported
ETW event or file-buffer loss. Microsoft TraceProcessor and the native reader
agreed on the issuer's ready event, previous switch-out and following switch-in
in all 16 original traces. Both matrices exercised an actual short directory
alias. [Windows Server timing run](https://github.com/kernullist/kn-live-dbg/actions/runs/46983303833)

| Capture | Original waits | Blocked time (ms) | Ready to switch-in (µs) |
| --- | ---: | ---: | ---: |
| Retained events | 8 | 37.5006–70.6144 | 11.3–26.9 |
| Retained events with ReadyThread stacks | 8 | 25.2078–51.3525 | 25.4–34.9 |

The 10 MHz traces supported a split at the rename start at every allowed
clock offset. In all 16 cases the call-boundary uncertainty required a range
for elapsed time outside the selected scheduler interval. Each of the eight
symbolized replays reproduced the original intervals and both reader-output hashes.
The independent symbol reader verified 16 kernel and four NTFS names per
stack. The signaling routine and its event argument remain unobserved.
Both matrices rejected mixed captures and incorrect ETL digests.

### Paired comparisons of retained directory waits

The paired replay independently reopens both session receipts, source
captures and ETLs. It retains each single-session replay digest, the native
and SDK output hashes, the SDK row selection and the original timing bounds.
The comparison checks the original hashes available from each arm. Reuse
of an identified acquisition anywhere in the list excludes every affected pair.
[Usage](COMMAND_REFERENCE.md#compare-paired-directory-waits-across-recordings)

The arithmetic checks cover different QPC frequencies, reversing the arms,
an uncertain time split, independent clock bounds and a median for two
pairs. Reusing the ETL, owner, rename capture, native journal or event source
separately excludes both affected pairs. Changed workload settings and
terminal results are also checked. [Comparison checks](../tools/test-directory-wait-comparison.py)

On 2026-12-03 KST, Windows 11 x64 build 28000 returned Win32 5 from
`StartTrace` for six independent captures. The report retained all three
planned pairs in their two workload groups, with zero measured differences.
An earlier local run stopped at the denial check before logging the start
code and file count. Its exact cause is unknown. The harness now records both.

The documented PowerShell example reproduced its report digest. At the CLI
limit, 32 pairs using the same recordings stayed in the denominator and
contributed zero measurements. The 33-pair request was rejected. A missing
ETL or native capture preserved the available peer. A damaged, declared ETL
returned exit 2 even when the native capture was absent. Four saved
single-session selections reproduced the prior report and both receipts
byte for byte. At report publication, a separate Win32 write-open check
returned sharing violation 32 for six input files copied from two denied
captures. All six reopened for writing after publication with unchanged hashes.

The first Windows Server comparison measured two original waits. The third
capture returned a partial receipt and the test stopped before reading its
reason. The test now reads that receipt, checks ETL loss and cleanup, and
records the single-session replay status. It retains the original 17 pairs
and may acquire one fresh pair per first-pass gap within the 32-pair limit.
The original and additional pairs share one digest-checked report. Reader,
ETL configuration, loss or cleanup failures stop the test. It requires a
measured comparison in all 16 settings and two in the repeated setting.
[Initial Windows Server run](https://github.com/kernullist/kn-live-dbg/actions/runs/46990208472)

The next Windows Server 2025 run measured 17 of 17 pairs from 34 independent,
loss-free captures across 16 conditions. The comparison at `82d1a13`
reproduced the two single-session reports per pair. The test independently
computed the differences from the native wait markers and the Microsoft
TraceProcessor 1.12.10 ReadyThreadEvents and ThreadActivity rows. For basic
event completion, slot 1, without ReadyThread stacks, both candidate waits
had shorter blocked and ready times. Their paired medians were −8.0035 ms
and −3.1 µs respectively. The median change outside the selected scheduler
span ranged from −296.10 to +195.05 µs. The range for each individual pair
also included zero. [Windows Server measurements](https://github.com/kernullist/kn-live-dbg/actions/runs/46991078542)

The final Windows Server 2025 run at `50832a6` measured all 17 pairs on
the first pass. It replayed 34 new, loss-free originals in 16 settings.
The full comparison digest matched on replay. Mixed settings, reused
acquisitions, missing members, wrong digests and output aliases all gave
their expected results. In the same repeated setting, the median candidate
change was −6.4127 ms blocked and +3.0 µs ready. The median outside-span
change ranged from −360.50 to +356.65 µs. The two server runs gave opposite
directions for ready time. Both runs measured variation between executions
of a single issuer build. [Final Windows Server run](https://github.com/kernullist/kn-live-dbg/actions/runs/46992202909)

### Comparing two live directory issuers

The comparison accepts ordered hashes for two different KnLiveDbg builds
running the same directory workload. One pinned native reader and one
TraceProcessor CPU adapter replay both captures. Each side retains the
issuing image's hash and the process lifetime that produced the wait journal.
The test derives the paired timings independently from the original native
journal and the Microsoft CPU rows across the two recordings.
[Operator commands](COMMAND_REFERENCE.md#compare-ntfs-waits-from-two-product-builds) · [Comparison harness](../tools/test-directory-wait-comparison.py)

The revised issuer samples the two terminal `OVERLAPPED` words and their
QPC before writing the result row. A native control delays the first
journal write after a real notification and after a cancelled request.
The reference issuer timestamped both samples after the delayed output
began. The revised issuer preserved both original words and timestamped
both samples before the first write. The control delayed that write by
30 ms in each case. [Result clock test](../tools/test-directory-result-clock.cpp)

On 2026-12-03 (KST), the Windows 11 build 28000 test used the existing
x64 Release issuer from `72a287a` as its reference. Its native sources
matched `be94ac9`. Both issuers recorded their directory requests, and
kernel trace startup returned Win32 error 5 in all six captures. The report
kept three planned pairs across two workload settings and left their timing
differences empty. Swapped issuer hashes, a reused capture and a missing
original each kept its own status. The operator example ran in Windows
PowerShell 5.1 and PowerShell 7.6. Its report also reproduced after both
original executable paths were removed and a retained copy of the pinned
reader was supplied.
Five ordinary and marked-delay comparisons also reproduced the parent
version's reports and receipts byte for byte.

The first Windows Server 2025 run built both revisions and passed the native
result-clock control. It measured 19 individual waits, then stopped when the
20th capture reported one lost ETW event. It produced no paired timing report.
The cross-build test now checks that an otherwise correctly stopped, pinned
trace with recorded event or buffer loss supplies neither SDK rows nor timing.
It keeps that pair in the report and schedules a fresh pair for its setting.
The test still requires a measured pair in all 16 settings and two in the
repeated setting. [First Windows Server run](https://github.com/kernullist/kn-live-dbg/actions/runs/47013823472)

On the next Windows Server 2025 runner, the reference at `be94ac9` and
the candidate at `166919c` used the same x64 Release toolchain. The first
pass measured 16 of 17 pairs. One basic event capture in slot 2 with stacks
enabled lost two ETW events. Its timing stayed empty. A fresh pair covered
that setting. In total, 35 of 36 independent captures supplied timing and
17 of 18 pairs qualified across the 16 settings. The native reader and
Microsoft TraceProcessor CPU 1.12.10 agreed on the original records used
for every reported difference. Separate event-loss and buffer-loss controls
each kept a clean companion pair measurable. The hosted test replayed its
private inputs before removing its temporary directory.
[Completed Windows Server run](https://github.com/kernullist/kn-live-dbg/actions/runs/47016685362)

In the repeated basic event setting, slot 1 with stacks disabled, the
median candidate-minus-reference blocked time was −7.24595 ms. One
candidate wait was longer and one shorter. Ready time increased in both
pairs, with a median change of +2.25 µs. The median change in time outside
the selected scheduler span lay between −363.25 and +361.55 µs. The source
change sampled the terminal result after the wait returned. The cause of
the observed wait differences remains undetermined.

### Registered live NTFS wait pairs

The campaign test starts two different KnLiveDbg builds in their registered
order, freezes the original receipt bytes and replays the acknowledged
captures with a common reader. It stops separate supervisors after the
first completion receipt, before the second receipt, and during a capture.
It compares the saved snapshot on each side of termination. A resumed
pair must keep its acknowledged first capture. Direct comparison of the
same original sessions checks each eligible arm and timing difference.
[Operator commands](COMMAND_REFERENCE.md#register-live-ntfs-wait-pairs-before-capture) · [Interruption test](../tools/test-directory-wait-campaign.py)

On 2026-12-03 (KST), Windows 11 build 28000 returned Win32 error 5 when
starting the kernel logger. The two Release issuers still produced native
directory journals. Of 14 registered roles, eight acknowledged a partial
capture, two had only an admission, three remained unissued and one
presented the wrong issuer image. All seven pairs remained in the report
with empty timing differences. A native session file written before its
completion receipt stayed outside the measurements. Restoring moved
originals reproduced the earlier report. Five ordinary capture-replay
and comparison cases matched the preceding version's reports and receipts
byte for byte. The published command block reproduced the two-pair
denominator in Windows PowerShell 5.1 and PowerShell 7.

Two further Windows 11 trials released competing supervisors at the same
first admission, once for each role order. One supervisor acquired each
pair. The four acknowledged sessions had distinct identities and each
completion receipt matched the original session file.

On the same date, Windows Server 2025 build 26100 ran issuers built from
`be94ac9` and `c0d5bab` with the same x64 Release toolchain. Three of
the seven registered pairs (1, 2 and 7) yielded comparable waits. Eight
roles acknowledged a capture. Two had only an admission, three remained
unissued and one failed the issuer image check. Recalculating the blocked
and ready-queue differences for pair 1 from the native journals and
Microsoft TraceProcessor CPU records reproduced both values.

When the test terminated the supervisor during a capture, the ETW logger
survived. Cleanup verified the session owner, stopped the logger and
confirmed its absence on a second invocation (Win32 4201). A separate
plan registered two pairs with a 25 ms rename delay. The one issued
pair yielded a comparison and the unissued pair stayed in the report.
[Windows Server run](https://github.com/kernullist/kn-live-dbg/actions/runs/47075315762)

### Controlled delay before a directory rename

The test varies the pause between sampling the two retained events and
renaming the file. It reads the original QPC samples, decodes the four
file opens with Microsoft TraceEvent and locates them against the issuer's
blocked interval in Microsoft TraceProcessor CPU. Each run's clock frequency
is used to check the paired differences and the remaining blocked time.
Controls include a changed delay declaration, mixed workload settings and
an owned wait that expires before the rename.
[Usage](COMMAND_REFERENCE.md#measure-a-controlled-delay-before-a-directory-rename)

On December 3, 2026 (KST), Windows 11 x64 build 28000 recorded a
191.4281 ms call for a requested 125 ms pause using the controller's clock.
Kernel trace startup returned Win32 5 and the issuer's blocked time remained
unmeasured. One local retest stopped when its second trace start returned
Win32 112. A subsequent run recorded Win32 5 on all six starts, produced
zero ETLs and retained all three unavailable pairs across two conditions.
In a separate timeout control, the original two-event wait returned 258
during the 1,800 ms requested pause, before the rename. Replay left the
attributed interval empty.

Windows Server 2025 compared 0 and 200 ms at `bc7dac3` on December 3,
2026 (KST). All 17 pairs across 16 configurations qualified on the first pass.
The 34 original ETLs reported zero loss. The independent TraceEvent reader
matched all four file opens in each original. In each case the two inner
opens and the controller's delay call fell inside the issuer's blocked
interval for every offset allowed by the markers. The independent CPU
reader confirmed the interval and the full paired report reproduced.
[Controlled-delay run](https://github.com/kernullist/kn-live-dbg/actions/runs/46999086758)

The basic API, event completion, slot 1 configuration ran twice with
ReadyThread stacks off and opposite acquisition orders. Each row gives
the median candidate-minus-baseline change for those two pairs.

| Measurement | Median change | Direction in the two pairs |
| --- | ---: | --- |
| Issuer blocked time | +173.66165 ms | Both longer |
| Delay call | +200.5182 ms | Both longer |
| Time between the two delay marker opens | +200.7162 ms | Both longer |
| Blocked time outside the delay call | −26.85655 ms | Both shorter |
| Time ready for CPU dispatch | −1.7 µs | One longer, one shorter |
| Time in the wait call outside the selected scheduler span | −382.95 to +363.55 µs | Both ranges included zero |

In the separate 1,200 ms wait / 1,800 ms delay control, the original wait
returned `WAIT_TIMEOUT` (258) between the two ETW file opens. Replay left
both the blocked interval and the attributed delay empty. Changing the delay
declaration also prevented attribution. The test rejected seven changes to
the marker evidence and two changes to the timing evidence in every measured
original. [Control checks](../tools/directory_rename_delay_checks.py)

An independent Windows Server run on the same commit exercised the existing
unmarked workload. It also measured all 17 pairs from 34 loss-free originals
in 16 configurations on the first pass. For its two basic/event/slot 1 pairs
with stacks off, the median blocked change was −14.4675 ms and the median
ready change was +0.75 µs. These runs measured a controlled pause and
ordinary variation on one product build. The two-issuer comparison keeps
the delay setting fixed. [Unmarked comparison](https://github.com/kernullist/kn-live-dbg/actions/runs/46999164292) · [Two live issuers](#comparing-two-live-directory-issuers)

### ReadyThread stacks for retained directory events

On Windows 11 x64 build 28000, the combined capture ran both directory
slots with both APIs and both terminal sources. All eight trials reproduced
the selected event and the original terminal results. `StartTrace` returned
Win32 5. Each replay returned 1 and withheld the scheduler link, stack and
readying thread. [Combined capture test](../tools/test-directory-driver-notify.py)

Local boundary checks confirmed that a single ETW configuration contains
both event IDs and preserves a setup failure. Six ordering cases covered
ReadyThread before, during and after driver completion, a tied clock, and
contradictions between ticks and record order. The independent CPU-switch
check rejected an intervening switch, two kinds of clock ambiguity and a
missing switch. The public-content tests also reject detached frame names
and driver-completion coordinates. [Attribution checks](../tools/directory_wait_object_checks.py)

On December 3, 2026 (KST), Windows Server 2025 ran the eight combinations
at `90bfca8`. All eight ETLs had zero reported loss. The stack, thread
lifetime and scheduler identified the rename caller as the thread that
readied the issuer in every trial. The ReadyThread record fell between the
completion call and its return on the selected request, and inside the
caller's rename interval for every offset permitted by the two clock markers.
[First combined run](https://github.com/kernullist/kn-live-dbg/actions/runs/46959756036)

Each selected stack contained 27 frames. The original stack bytes and both
driver packet histories reproduced in the image-ID merge. The native symbol
comparison and independent DIA reader agreed on 16 kernel names and four NTFS
names per stack, including `IofCompleteRequest`, `NtfsCommonSetInformation`,
`NtfsFsdSetInformation` and `NtSetInformationFile`. None of these verified
frame names was `KeSetEvent`. StackWalk records contain frame locations and
thread identity. The event argument of the signaling call remains unobserved.
The separate basic ReadyThread regression reproduced both 24-frame stacks
with 13 kernel names and four NTFS names apiece.
[Existing capture regression](https://github.com/kernullist/kn-live-dbg/actions/runs/46959763603)

In a second Windows Server run, the independent decoder confirmed the CPU
switches around seven wakes. For extended notifications on completion-port
slot 2, the dispatcher event and both driver results reproduced, but the
native reader found another record at the ReadyThread timestamp. It withheld
the stack, and the eight-case job failed. The log did not identify the other
record's event class. [Run with the ambiguous timestamp](https://github.com/kernullist/kn-live-dbg/actions/runs/46961658440)

The combined test now counts all non-StackWalk records at the selected
timestamp with Microsoft TraceEvent and reports how many were ReadyThread,
driver major-function calls or other events. When both readers confirm a
collision, the test checks the candidate bytes, the withheld attribution,
the partial replay exit code and session cleanup. It can then collect up to
two fresh traces for that combination. Each attempt has its own private
files. Other failures stop the test, and each of the eight combinations must
still produce a unique stack. [Combined test](../tools/test-directory-driver-notify.py)

In the pinned TaskbarLatency reference trace, one ReadyThread shared its
tick with a different event class and had three candidate stacks. At another
tick there were two ReadyThread events and two candidate stacks. Both readers
agreed on the counts and payloads. The native reader assigned no images to
frames in either collision. [Saved trace regression](../tools/test-etl-ready-stack.py)

The first hosted run with the independent timestamp counts verified five
wakes. Each had exactly one ReadyThread record at its tick. A later child
command exited 2, and the job stopped. The log did not record which command
failed. The directory test now reports the API, terminal source, slot,
attempt and failed operation. For rejected trace inputs and I/O errors the
CLI can also report a repository source filename, line number and Windows
error code. The regression exercises this path with an incorrect collector
digest. [Stopped run](https://github.com/kernullist/kn-live-dbg/actions/runs/46966553725)

The final Windows Server 2025 run at `9c3a663` obtained eight qualifying
captures in eight attempts, with zero reported loss. Each selected tick had
one ReadyThread and no other non-StackWalk record. The independent reader
matched both CPU switches around each wake. The rename caller readied the
issuer inside the selected request's driver completion and within the rename
interval for every allowed clock offset in all eight cases. Each original
27-frame stack reproduced in the image-ID merge. DIA confirmed 16 kernel and
four NTFS names per stack. No verified frame was named `KeSetEvent`, and the
signaling call's event argument remains unobserved. All eight pinned function
reports reproduced. The two terminal modes rejected foreign captures and
incorrect ETL digests. [Final eight-case run](https://github.com/kernullist/kn-live-dbg/actions/runs/46970036191)

The earlier exit 2 did not recur in the final run. Locally, six additional
extended completion-port slot 2 acquisitions reproduced the notification
and event with ETW access denied. The separate hosted basic-stack regression
at `2fa2aa5` reproduced both 24-frame stacks with 13 kernel and four NTFS
names each. [Basic-stack regression](https://github.com/kernullist/kn-live-dbg/actions/runs/46966562815)

## Directory requests and scheduler records on 2026-12-02

On Windows x64 build 28000, the offline reader and Microsoft TraceEvent
3.2.6 read six DirNotify and 1,040 DirEnum records from the pinned
ETWAnalyzer scheduler ETL. Windows delivered 877,318 records in 181
sequential buffers with zero reported loss. The clock ran at 10 MHz.
The comparison used all six notifications and two enumerations.
[Original archive and ETL hashes](#context-switch-trace-comparison)

| Start record | OpEnd candidate | Result |
| --- | --- | --- |
| 549878, notification | 550098 | One recorded packet generation completed with NTSTATUS 0 after 13,350 QPC ticks. The recording had no matching object boundaries. |
| 550117, 559161, 608669, notifications | 559150, 608643, 856463 respectively | Both readers found matching IRP values and payloads. An intervening FileIo event with an unavailable schema in each interval prevented attribution. |
| 460322 and 856501, notifications | None | Neither reader found a later OpEnd for the selected IRP. |
| 2371, enumeration | 2374 | Create 2369 completed at 2370. The enumeration returned NTSTATUS `0xC000000F` before Cleanup 2375 and Close 2378. |
| 1690, enumeration | 1693 | A competing file record prevented packet attribution. The 219 matching object boundaries exceeded the 128-row limit. |

For notification 549878, record 549894 switched the issuing TID out in
Waiting state. Twenty ticks (2.0 µs) after OpEnd, ReadyThread 550099
reported that TID. Switch 550103 dispatched it another 102 ticks (10.2 µs)
later. The completion header matched the thread scheduled on CPU 2. Switches
549977 and 550128 enclosed both OpEnd and ReadyThread, and thread start
478982 and end-rundown 783747 enclosed those CPU switches. The ReadyThread
header omitted its source PID and TID. For the issuing TID, the only lifetime
record was end-rundown 736137. The preserved records support the timing and
scheduled CPU context. The issuing generation, signaling actor and waited
kernel object remain unresolved. The collector's live event-wait experiment
used a different execution. [Live event waits](#identifying-completion-events-in-directory-waits)

TraceEvent independently compared request lengths, information classes,
file indexes, pattern bytes, file payload hashes, NTSTATUS, ExtraInfo,
switch and ready timestamps, and thread boundaries. The private page and
replay checks covered matching and mismatched hashes, a buffer removed from
the end of a copy, a loss indicator in the header, and an output handle
sharing the input or its hard link. In 23 comparisons, the previous
`--record` reader and this build produced identical bytes and exit codes.
Native controls exercised 32- and 64-bit directory payloads, overlong and malformed
patterns, IRP conflicts, TID reuse, equal timestamps, ReadyThread flags,
header and processor conflicts, and changed payloads across passes. The
Windows ASan runs used the host's interceptor-failure override and reported
two interception warnings per executable. To reproduce the comparison, build
the x64 Release application and the TraceEvent test reader, then save the
pinned ETL locally as `scheduler.etl`.

```powershell
python -B tools/test-etl-directory-requests.py --exe .\x64\Release\KnLiveDbg.exe --etl .\scheduler.etl --traceevent .build\traceevent-switch-test\bin\TraceEventSwitchTest.exe
```

[Command](COMMAND_REFERENCE.md#follow-a-directory-request-to-completion) · [Recorded comparison](../tools/test-etl-directory-requests.py) · [Scheduler controls](../tools/test-etl-directory-dispatch.cpp)

## Selected Windows event and semaphore waits

On 2026-12-02 the x64 Release controller on Windows build 28000 observed
named and explicitly inherited objects. The fixture checked the retained
objects directly with Win32 waits and the previous count returned by
`ReleaseSemaphore`. It kept the original collector journal for pinned replay.

| Operation | Observed result |
| --- | --- |
| Sample a semaphore twice through a name and an inherited alias | Both slots reported 3 of 7 permits. The fixture then acquired exactly 3. The sampled auto-reset and manual-reset events both remained signaled. |
| Wait-any on a ready semaphore and two signaled events | Windows selected slot 0. The semaphore went from 3 to 2. |
| Wait-all on that set | The semaphore went from 2 to 1, the auto-reset event cleared and the manual-reset event stayed signaled. |
| Wait-all with one clear event | The wait timed out. The fixture still acquired both original permits and the auto-reset signal. |
| Release 3 permits to a blocked wait-all | The collector acquired one permit and the fixture acquired the remaining 2. A separate .NET process reported Waiting in all 10 readings of the same thread generation. |

Eight passive snapshots of 16 separate semaphores returned all 128 counts
and 120 distinct-handle comparisons. Another run reported counts of 1, 3
and 3. The fixture consumed and restored a permit between the last two
snapshots. Replay reported the first difference and kept the intervening
operations unknown.

The 11 tests also exercised a journal cut after the wait intent, retiring
and recreating an object under the same name, wrong-type handles, missing
access, aliases and a closed output pipe. Repinned contradictory inputs
preserved the original handle comparisons and property observations while
marking the report partial. The PowerShell example replayed the expected
auto-reset and semaphore effects after both objects were closed.

The controller reported 72 capability contracts across 261 command routes.
The generated support matrix lists passive sampling and active waiting as
separate operations. Both report `not_probed` in the default inventory.
[Operator procedure](COMMAND_REFERENCE.md#observe-events-and-semaphore-counts) · [Windows fixture and replay controls](../tools/test-wait-objects.py)

### Checking an individual slot against the journal

On 2026-12-02, nine saved journals reproduced their previous full reports
byte for byte. Their 34 slot reports cited 327 record ranges and 272 handle
comparisons. Each range matched the original bytes and the SHA-256 computed
directly over them. All comparison pointers resolved to the recorded result.
The Windows tests also verified ranges after adding a UTF-8 byte order
mark, leading spaces and CRLF line endings to a journal and pinning it again.

A wait-any with two ready objects selected only the semaphore in slot 0.
With 15 clear events before the ready semaphore, Windows selected slot 15.
For a named semaphore also inherited by the collector, the slot report's
comparison pointer resolved to the original equality result.

A wait-all journal ending at the intent left both selection and effect unknown.
Cutting the same journal after the return preserved the observed
selection and effect. Changing a later maximum count suppressed the disputed
semaphore effect and preserved the manual-reset event's result. A saved
partial report matched on replay and retained its partial status. The
15-test suite rejected digests from another slot, a reserialized journal
and a report with an extra trailing space.
[Slot verification procedure](COMMAND_REFERENCE.md#verify-one-slot-in-a-saved-wait)

## Directory I/O wait-all on Windows

On 2026-12-02 the x64 Release collector on Windows build 28000 waited on two
outstanding directory notifications in each run. The fixture first observed
the issuing thread in Waiting state after the monitor started, then created
one file. The table counts state queries strictly inside the native call.

| Watched directories | Native wait return | Per-request probes before cancellation | Final I/O outcomes | Interior Waiting samples |
| --- | --- | --- | --- | ---: |
| Two directories, file created in the second | `WAIT_TIMEOUT` | First still pending with a clear event. Second complete with 42 bytes and a signaled event. | First aborted, second completed | 194 |
| Two submissions to the same directory | `WAIT_OBJECT_0` | Both complete with 44 bytes and signaled events | Both completed | 6 |

A separate .NET process observed the same issuing thread and its creation
time. Five of its five queries in the first run and four of five in the
second reported Waiting strictly inside the corresponding call. The second
run establishes that both private events signaled. Their order remains
unknown. These samples cover requests submitted by the collector.

The lifecycle suite passed 18 tests. It exercised eight concurrent requests,
an unavailable directory between valid requests, a disconnected reader and
a journal cut between two post-wait probes. An independent truth table
checked all eight initial signal patterns for three events against three
success-range returns and a timeout, for 32 combinations. A contradictory final event check after a
failed intermediate query kept both original lines and suppressed the
invalid time bounds. All nine completion-port tests passed. Thirty archived
inputs produced 48 byte-identical reports with this replay and the preceding
main. The PowerShell example reproduced a two-request timeout.
[Command example](COMMAND_REFERENCE.md#wait-for-all-directory-notifications) · [Lifecycle tests](../tools/test-io-lifecycle.py) · [Independent thread observations](../tools/test-io-thread-waits.py)

## Issuing thread state during directory I/O on 2026-11-23

On Windows `10.0.28000` x64, the paired collector sampled the issuing
thread of the existing directory notification executable (SHA-256 prefix
`2bda0417bff9`). In four captures it attempted 220 state queries. Of
these, 211 fell strictly inside one of seven wait-any calls and reported
Waiting. The table counts each query once, including calls that waited on
more than one request.

| Workload | Recorded waits | Waits with an interior sample | Waiting samples | Journal outcome |
| --- | ---: | ---: | ---: | --- |
| Changes in two of three directories | 3 | 3 | 169 | Request 2 selected, then request 1, then timeout and cancellation of request 3 |
| Two requests watching one directory | 2 | 1 | 10 | Both requests completed after one change. The second wait had no interior sample. |
| Three quiet directories | 1 | 1 | 32 | One shared timeout |
| One-sample limit with three quiet directories | 1 | 0 | 0 | The timeout and request results survived the sampling limit. |

The stimulus controller waited for a recorded monitor or release and a
live Waiting observation before creating each change. A separate .NET
process checked the PID, TID and both creation times. Of its 15 views,
13 fell strictly inside the corresponding wait and reported
`Wait / UserRequest`. These are observations at separate instants. The
Windows SDK x64 structures independently confirmed the offsets and sizes
used to extract the original native fields. In a separate run of the
command reference example, the uninstrumented controller observed 24
Waiting samples inside one quiet-directory wait and reproduced the
report digest.

Replay kept calls with no sample, rejected a foreign generation and
withheld links across a journal gap or contradictory thread exit. A
disputed wait selection preserved the native return and the independently
observed thread state. The 15 existing I/O lifecycle regressions passed.
Wait-object identity inside the scheduler, kernel IRP generations and
continuous time off CPU remain open.
[Command and replay](COMMAND_REFERENCE.md#observe-the-issuing-thread-during-an-io-wait) · [Independent checks](../tools/test-io-thread-waits.py)

## Directory notification timing on 2026-11-22

The x64 Release collector from `fd3b28f` recorded four runs against owned
temporary directories. The timing replay read the same retained bytes as
the lifecycle assessment. The table gives clock deltas for this run. A
zero means that the clock did not advance across the measured boundaries.

| Input | Native outcome | Ticks spent in shared wait calls | Latest signal candidates |
|---|---|---:|---|
| Two changed directories, one quiet directory, two unavailable paths | Three requests accepted. Generations 2 and 1 completed, and generation 3 returned `ERROR_OPERATION_ABORTED`. | 3,500 ms | 3 |
| Two requests on one quiet directory | Both returned `ERROR_OPERATION_ABORTED` after one shared timeout. | 63 ms | 1, 2 |
| Two requests on one directory, one file created | Both returned the notification length for the new name. | 0 ms | 1, 2 |
| One change after the timeout and before cancellation | The original result reported a successful completion. | 47 ms | 1 |

For the two separately triggered changes, the controller recorded ticks
before creating each file and after receiving its selection record. Both
independent intervals intersected the corresponding replay bounds. For
the ordered run, the later timeout on the quiet directory established
that its signal followed both completed notifications.

The 15-case lifecycle suite also checked failed and disputed waits, final
quiescence with an unknown result, hard-linked output and a mismatched
hash. An independent enumeration of feasible submission and signal ticks
checked elapsed bounds, including near the unsigned 64-bit limit. Equal
timestamp controls preserved event order when the journal contained
separate positive and clear observations. Replaying all 73 complete-line
prefixes and 65 single-line omissions across the four captures kept every
timing witness within the qualified prefix.

The default assessment matched the previous replayer byte for byte for
these four captures and three archived journals. The 34 public-content
checks passed. Separate checks recognized the actual timing reports,
detached wait and request rows and their bounds in UTF-8 and BOM-less
UTF-16. These tests cover this Windows collector and its observer clock.
Device service time, cross-provider IRP identity and worker scheduling
remain open. [Command and report fields](COMMAND_REFERENCE.md#measure-directory-notification-timing)

## Saved ETL reader comparison on 2026-11-22

The x64 Release executable from `fd3b28f` and the installed Windows
`tracerpt.exe` read five saved traces on reader build 10.0.28000. Each pair
used the same pinned ETL and retained both programs' original outputs.
The started process image paths matched the paths of the pinned executable
handles, and both executable hashes matched before and after each run. Offline
replay verified the archived bytes and recalculated both family counts.

| Saved trace | Records read by each tool | Buffers | CPU samples | Context switches |
|---|---:|---:|---:|---:|
| Control | 23 | 3 | 0 | 0 |
| x64 CPU profile | 179,474 | 360 | 79,528 | 0 |
| x86 CPU profile | 168,298 | 276 | 88,809 | 0 |
| SimpleAllocator | 418,378 | 1,300 | 5,496 | 0 |
| Scheduler | 877,318 | 181 | 18,556 | 168,474 |

All ten file/family comparisons agreed. Five had positive counts and five
had equal zeros. Four additional acquisitions exercised loss and failure.

| Control | Original evidence | Replay |
|---|---|---|
| Final byte removed | Both readers saw 22 records and two of the three declared buffers. Windows emitted an opcode table only. | Both families had limited coverage. |
| Invalid ETL | Native open returned Win32 1392. The Windows reader exited with `0x80070570`. | Both planned families remained in the report with zero comparable families. |
| Invalid collector image | Windows rejected the native launch with error 216 on this host. The external reader still read all 23 control records. | The report retained the launch error and the external counts. |
| One-millisecond deadline | Both attempts timed out on the x64 trace. | Both planned families remained and the comparable agreement value was null. |

The Windows regression removed its original ETL copy and moved the archive
before replay. It also checked wrong admission hashes, an open writer, a
destination collision and the actual OS error from launching the invalid
image. Offline controls covered conflicting counts, ambiguous coverage,
inconsistent summary tables, over-limit outputs, changed executable evidence,
tampered bytes, output hard links and two concurrent publishers. The existing
imported-corpus tests passed, and an earlier paired module campaign replayed
to its original report. Publication checks recognized renamed archives,
summary files and detached report rows in UTF-8 and UTF-16.

This comparison uses one Windows reader build and two classic event families.
Both programs use the Windows ETW infrastructure. Authenticated producer
provenance, heldout detection performance and host-wide safety or overhead
remain open. [Acquisition and replay commands](BENCHMARK_CORPUS.md#compare-two-readers-on-a-saved-etl)

## Two product builds reading the same ETL on 2026-12-03

On Windows 11 x64 build 28000, two clean source exports were compiled as
x64 Release with the same Visual Studio 2022 toolchain. The baseline predates
the disk I/O capability probe. The candidate used the native source from
`72a287a`. Each acquisition pinned both executable hashes, the installed
Windows reader and one original ETL. Every pair ran the same capability probe.
[Baseline source](https://github.com/kernullist/kn-live-dbg/commit/a4bc8dab2aa411d31a4622953841d45299135e9a) · [Candidate source](https://github.com/kernullist/kn-live-dbg/commit/72a287ad6f53e93f2c08a740c866661ed2512588)

Two series each measured all ten pairs on the three complete inputs. On the
CPU profile, both builds and Windows agreed on 179,474 records, including
79,528 samples. On the scheduler trace they agreed on 877,318 records,
18,556 samples and 168,474 context switches. The small control had 23
records and zero events in the two registered families. The table gives
median candidate-minus-baseline differences in milliseconds for each file.

| Input | Pairs per series | First elapsed | Final elapsed | Final user CPU | Final kernel CPU |
| --- | ---: | ---: | ---: | ---: | ---: |
| Small control | 2 | +154.91395 | −7.6893 | 0 | 0 |
| x64 CPU profile | 4 | +3.49795 | +14.3562 | −7.8125 | 0 |
| Scheduler | 4 | +7.58855 | −187.8331 | +15.625 | +7.8125 |

The candidate took longer in three of four scheduler pairs in the first
series and in one of four in the final series. These observations cover
complete process invocations on one host under its prevailing load and file
cache conditions. [Recorded ETL family counts](#saved-etl-reader-comparison-on-2026-11-22)

Each series retained eight further pairs without a timing difference. Two
required disk I/O on the CPU trace. The baseline lacked that family and the
candidate agreed with Windows on a positive count. Two used a clipped ETL
with incomplete traversal. Two used a 1 ms deadline. Two used an invalid
baseline executable that returned Windows launch error 216 while the candidate
and Windows reader completed. Every attempt and the original reader evidence
remained available on replay.

The first independent check of the Windows summary stopped on extra spacing
in its event-total label. Reading the label as separate words verified the
original control package. A separate trial with 8.3 executable paths
reproduced two image-name mismatches on valid binaries. Launching with the
normalized paths after locking the originals preserved the image check and
allowed both pairs to qualify. The Windows regression replayed those pairs
after removing the input ETL copy. A second call to `GetProcessTimes` on
each original process handle reproduced all four Windows time values for five
processes, including the independent reader. [Acquisition and replay commands](BENCHMARK_CORPUS.md#compare-two-knlivedbg-builds-on-the-same-etl)

Offline compatibility checks reproduced all 19 previously accepted reports
byte for byte across the three existing package schemas. Another 18 inputs
produced the same exit code and diagnostic as the prior evaluator.

## Interrupted registered build comparisons on 2026-12-03

On Windows 11 x64 build 28000, the same two Release builds were registered
with the installed Windows reader before opening a trace. The ten slots
specified two pairs each. The small control and the x64 profile each
supplied both pairs. The clipped trace retained both planned pairs with
incomplete coverage. Four of the twenty planned pairs supplied elapsed
differences. Each file kept its own timing results.

| Slot outcome | Slots | Planned pairs | Compared pairs |
| --- | ---: | ---: | ---: |
| Both builds agreed with Windows on complete ETLs | 2 | 4 | 4 |
| Published clipped ETL | 1 | 2 | 0 |
| Baseline, candidate or ETL hash mismatch | 3 | 6 | 0 |
| Missing input, Windows error 2 | 1 | 2 | 0 |
| Supervisor terminated after the first reader exited | 1 | 2 | 0 |
| Supervisor terminated after sealing the package, before the terminal receipt | 1 | 2 | 0 |
| Slot never issued | 1 | 2 | 0 |

The test waited for the baseline process to exit with its image identity
and Windows process times recorded, then terminated the owning supervisor
before the candidate launch. At the second interruption it first verified
the bytes of the sealed package. Each snapshot taken while the supervisor
waited was byte-identical to the snapshot taken after termination. Both
admissions remained unresolved. The frozen evidence alone cannot identify
the cause of an absent terminal receipt.

Four attempts to reuse issued slots left the snapshot unchanged. Replaying
a separate copy of the snapshot and its three acknowledged packages produced
the original report. Removing the clipped package changed its evidence status
to missing and kept the result at 4/20. Restoring its exact bytes reproduced
the full report. These tests cover process termination on a running host.
[Registered comparison commands](BENCHMARK_CORPUS.md#register-a-two-build-etl-comparison)

A separate plan used the control as a development case and the CPU profile
as a heldout case. Development supplied 2/2 pairs. Heldout supplied 2/6
because one repeat received the development ETL and one never started. Replay
identified the cross-partition hash mismatch after the original roster
was moved. In a further one-pair run that required disk I/O, the candidate
agreed with Windows and the baseline lacked that family. The pair remained
unmeasured.

An independent read of the retained bytes verified the 23 and 179,474
Windows record totals, the two product images, registration and receipt
hashes, and each elapsed and CPU difference on the complete inputs.
The previous evaluator and this revision emitted byte-identical output for
33 accepted packages or snapshots and the same errors for 20 rejected
inputs. The documented two-slot PowerShell example reproduced its report
after removing the input trace and both executable paths.
[Windows interruption harness](../tools/test-registered-etl-builds.py)

## Compiled probe catalog on 2026-11-22

The Release executable declared four probe contracts across 23 of its 61
selected operation rows. Nineteen native rows shared the connection-only
check. The other four bindings covered the collector's own memory range, a
saved dump range and the two saved ETL event families. The compiled inventory
retained all earlier fields and values. Both restricted launches returned the
same compiled catalog as the standalone command.

Four observed reports exercised the published scopes. The standalone live
probe checked the owned range and attempted the existing device connection.
The restricted observe probe reported the native branch blocked by policy.
The saved full dump supplied a qualified list head. The 23-record ETL control
reported a successful scan and zero decoded records in either event family.
The unsupported VTL1 operation carried no observed source-open stage. All
four observations kept target-environment validation unperformed. A separate
policy fixture supplied a successful native connection to the serializer.
Release and AddressSanitizer both marked the 19 native prerequisites partial
and left the VTL1 row unsupported with no source-open stage. The restricted
mode regression passed 82 CLI checks, including the launch-policy scope for
native rows when the device was never opened.

`tools/test-probe-matrix.py` compared these scopes with the catalog, rendered
a legacy inventory without inferred probe commands and rejected 23 inconsistent
inventories. Duplicate JSON fields, truncated input and a disguised runtime
report each preserved a pre-existing output file. On those paths the generator
issued only the compiled inventory command. The SimpleAllocator ETL report
matched the previous binary's output byte for byte.

```powershell
python tools/generate-support-matrix.py --exe x64/Release/KnLiveDbg.exe --check
python tools/test-probe-matrix.py --exe x64/Release/KnLiveDbg.exe --dump $ownedDump --etl $savedEtl
```

Use the `probed-4.dmp` fixture from the dump-source harness and a saved ETL
with complete buffer accounting for this regression. The catalog records
which checks are implemented. Physical LA57, protected targets and the
Windows build and security-configuration matrix still require environment
evidence.

## Saved dump capability probes on 2026-11-22

At `b7036d9` the x64 Release CLI completed 66 invocations on synthetic AMD64
full dumps.
Independent fixture bytes supplied the expected SHA-256 for every complete
sample, including a list head split across two pages. LA48 and LA57 fixtures
exercised 4 KiB, 2 MiB and 1 GiB mappings. An explicit range crossing into
a missing run retained eight observed bytes and eight missing bytes. A
nonpresent page-table entry, a noncanonical range and a Windows byte-range
lock produced distinct results. The locked read retained Win32 error 33.
Replacing payload bytes while keeping the same header changed the sample
digest. A wrong header digest stopped after exactly one read.

Default list checks covered matched reciprocal links, contradictory links
and missing neighbors. The last two had a complete sample and an independent
saved paging context. An explicit range at the same address qualified only
the bytes. Short headers, ambiguous depth, conflicting context, sharing
violations, a directory junction, a file marked offline and output hard links
also exercised the published CLI. The hard-link tests opened append handles
so the subprocess itself had to preserve each input.

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File tools/validate-dump-source.ps1
# Set $fixtures to the run directory printed by the harness.
python tools/test-dump-capabilities.py --exe x64/Release/KnLiveDbg.exe --fixtures $fixtures
```

The dump-source harness passed 166 checks each in Release and AddressSanitizer.
A focused build of the production dump probe passed 40 instrumented CLI calls.
MSVC ASan reported its known unsupported host interceptor and continued with
`ASAN_WIN_CONTINUE_ON_INTERCEPTION_FAILURE=1`. The existing dump CLI passed
227 checks. Its final-file symbolic-link case required a Windows privilege
unavailable to this run. The separate junction test ran. Initialization
receipt and runtime capability regressions passed. The Release link emitted
the existing C4744 warning for `KmonHuntIndex::NextQueryEpoch`.

The compiled inventory and the SimpleAllocator ETL capability report matched
their prechange outputs byte for byte. The 23-record ETL control agreed with
Windows `tracerpt`. Matrix generation matched all 61 compiled contracts and
261 command routes. The linked command and console self-tests passed 3,083
and 570 checks. All 32 public-content test groups passed, including detached
sparse ranges and their translations.

This evidence covers the offline file decoder and its selected ranges. A
header digest establishes the header bytes only. Independent capture
provenance, a real LA57 target, CPU permissions and regression on other
Windows builds or security configurations remain open.

## Evidence-checked wait claims on 2026-11-22

This P15 checkpoint used saved Windows Wait Chain Traversal receipts from
owned processes. The x64 Release collector had SHA-256
`273106753f4137e69a5bbe9046ec83e42ecb9ef0b3c67b71513af255d7c7d839`.
Run `python -I -B tools/test-wait-chain.py --exe x64/Release/KnLiveDbg.exe`
for the native acquisition and offline verification suite. The 21 tests
covered two- and three-thread mutexes, thread termination waits, mixed cycles,
transitions, generation mismatches and post-exit replay.

On 24 original files, the default assessment and diagnosis outputs matched
the replayer from commit `8919023` byte-for-byte in all 48 comparisons. Its
original facts supplied an independent expectation for each of the six typed
claims. Of the 144 verdicts, 29 were supported, 13 refuted and 102 inconclusive.
All 42 decisive results passed proposal verification with citations derived
from those original facts. These counts describe this set of receipts.

A signaled member alone and a closed cycle alone both failed to refute
persistence. Together their witnesses verified the refutation. A different cycle
without an observed reference exit supplied counterevidence and kept persistence
inconclusive. Other controls used IDs from a byte-different encoding of the same
capture, an unrelated authentic fact, a forged ID, a wrong target or policy,
duplicate claims, extra command fields, invalid encodings and exhausted
budgets. A deferred plan issued zero graph evaluations. Proposal verification
ran in an isolated Python process with audit hooks that rejected socket,
subprocess and native-library loading operations.

Redirecting output to a writable hard link of the input previously appended to
the original receipt on assessment and diagnosis, including when the caller
requested only a read. Regression tests check those routes, investigation,
malformed arguments and proposal-input aliases. A read-only output handle
returned exit 3 for the typed report. The documented proposal example passed
in Windows PowerShell and PowerShell 7. All 31 public-content scanner tests
passed, including truncated and detached UTF-8 and UTF-16 evidence.

The replay evaluates a bounded saved capture. Wait completion, object lifetime,
the cause of a hang, authentic collection and general AI provider egress
remain separate validation gates.
[Operator example](COMMAND_REFERENCE.md#check-a-proposed-wait-claim)

## Thread termination in Windows wait chains, 2026-11-22

The Windows x64 Release controller had SHA-256
`5f78c78e831508324da0ae29547c34f69d7c5a2b52f3068d7d8c25ae430f7ae7`.
Two owned threads used Win32 thread handles in a one-way wait, a mutual
wait and a mixed cycle. In the mixed case the first thread held a mutex
while waiting for the second to terminate. In both cycles the first
wait returned `WAIT_TIMEOUT` and the peer's wait returned success. Both
thread handles then signaled. Only the fixture observed these results. The replay retained the original WCT
observations and left the eventual wake reason unknown.

| Paired capture | Successful traversals | Views with a potential cycle | Corroborated rounds |
| --- | ---: | ---: | ---: |
| One-way termination wait | 6/6 | 0 | 0/3 |
| Mutual termination waits | 6/6 | 6 | 3/3 |
| Thread termination and mutex | 6/6 | 6 | 2/3 |

The remaining mixed round lacked a qualifying measured overlap. The
single-root assessments cited the two thread generations, the middle
object and the handle witnesses. Tests removed a pin, changed the object
type or status, supplied a foreign or self target and gave the two roots
different dependency types. The wait suite passed all 18 tests. The 18
previously retained receipts reproduced both their assessments and
diagnoses byte for byte. All 25 publication tests passed, including
detached termination edges, directed relations and diagnosis facts.
[Traverse thread termination waits](ARCHITECTURE.md#windows-thread-termination-waits)

## Cooperative kernel I/O trace, 2026-11-22

The x64 Release solution and Debug minifilter fixture built with WDK
10.0.26100.0. The Release fixture had SHA-256
`e96cdf2e32e4e3b056266a95555bf5960461d274840b14a4a9de71e34b502b52`. Review covered request and instance generation, disconnect
during publication, logical and worker references, output copying and the
draining callback. A nonblocking pool reservation bounds the number of
trace rings through disconnect. The legacy status request and reply still
measure 32 and 528 bytes.

Twelve user-mode tests exercised the production ring and READ byte-count
code, the capture client and the offline decoder. An MSVC x64 host program
produced 18 interleaved events for two request generations in three pages
(1,944 bytes). Python independently checked the wire layout, byte offsets,
opposite completion order and layer intervals. Other cases covered stale
epochs, overwritten pages, integer exhaustion, conflicting identities,
incomplete retirement, a broken pin and interrupted output. The documented
offline replay produced the same assessment in both Windows PowerShell and
PowerShell 7. Nine existing directory I/O tests and all 24 publication
tests passed. [Run the capture or replay](COMMAND_REFERENCE.md#capture-a-cooperative-kernel-io-trace)

The default MSVC AddressSanitizer runtime stopped before `main` at
`interception_win.cpp:193`. Allowing it to skip the unsupported Windows
interception let the instrumented program produce the identical pages
and pass the host suite. Full interceptor coverage remains unverified.

The live runner exited 2 at its elevation check before creating the output
directory. Filter Manager enumeration returned access denied, and the
fixture service was absent. Actual callback delivery, upper detach during
the lower pending interval, and the trace allocation and message ledgers
after unload still require an elevated test host. [Live acceptance checks](MANUAL_TEST_CHECKLIST.md#pending-io-and-runner-failure-validation)

### Preserving kernel I/O pages during replay

On 2026-12-02 the previous CLI appended 258 bytes of help text and 54 bytes
of digest-error text to separate disposable controls through a hard link.
The updated CLI preserved the original bytes in all 20 combinations of
source name or hard link, stdout or stderr, and five argument forms.
A separate test changed which file the open returned after the pathname
check. Another changed the resolution of a relative operand after decoding.
The opened-handle and pre-output checks caught both collisions.

The MSVC host fixture produced 1,944 bytes for two request generations.
Its 8,506-byte report matched the previous CLI output exactly. Help output,
usage errors and pin errors also matched when sent to separate destinations.
When the output pipe closed, both report sizes returned exit 1. Help and
usage on a closed pipe returned the same write failure. All 17 tests passed
with the Release and AddressSanitizer user-mode fixtures. The sanitizer run
used `ASAN_WIN_CONTINUE_ON_INTERCEPTION_FAILURE=1`. The live Filter Manager
runner exited 2 at its elevation check before creating its output directory.
Callback delivery and unload remain pending on an elevated test host.
[Replay procedure](COMMAND_REFERENCE.md#capture-a-cooperative-kernel-io-trace)

## WHEA event XML comparison, 2026-11-22

The x64 Release controller had SHA-256
`9029964e6b3ee1d3899bbd4cfd53ddee66b4c4906048ddc40e6171558177e012`. A separately rendered
UTF-16 event contained the 2,199 bytes previously extracted from a small
dump by Windows SDK `kd.exe`. Independent .NET XML and SHA-256 operations
in Windows PowerShell and PowerShell 7 reproduced the digest from the
native comparison. Reading the two inputs twice returned byte-identical
JSON. Nine previously retained v1 reports and the retained WHEA v2 report
also matched their original bytes when the event option was omitted.
[Run the comparison](COMMAND_REFERENCE.md#compare-a-saved-whea-event-with-the-dump)

Ten event tests exercised complete and partial CPERs, a padding-only
difference, wrong pins, named fields and namespaces, invalid or duplicate
fields, UTF-8 and both UTF-16 byte orders, file and parser limits, a
reparse directory, a concurrent writer and hard-link redirection. A
1 MiB CPER matched a UTF-16 export at the payload limit. The external
DTD test recorded zero loopback connections. The installed WHEA-Logger
manifest supplied the provider GUID and both payload fields for all 25
version-zero event IDs supported here. A real System event exported by
another provider produced `different_event_source`. Every positive event
comparison used synthetic incident data.

The final controller passed nine WHEA record tests, 11 crash tests,
227 dump CLI checks with one file-symlink control skipped, 15 wait tests,
nine I/O tests, 82 restricted launches, 57 source contracts and 3,081
command checks. The compiled support matrix matched. All three documented
examples ran in both PowerShell editions. The publication tests passed
all 23 cases and the scanner recognized 32 variants of the XML and
private comparison data. From 01:45 to 01:56 KST the host kept the same
boot, with zero new reboot events, bugchecks or crash dumps and no
remaining fixture process, temporary directory or running test driver.
Incident attribution and independent boot or capture provenance remain
open. [Comparison boundaries](ARCHITECTURE.md#saved-whea-event-comparison)

## Stop-linked WHEA records, 2026-11-22

The x64 Release controller had SHA-256
`11f257ec5def58ba01e1033d49b3352e284ae49c299af879d61918274387a72d`.
The production client used DbgEng 10.0.26100.2454. Windows SDK `kd.exe`
10.0.26100.6584 extracted the same 2,199 bytes from an owned small dump
at bugcheck parameter 2. The five section payloads appeared in reverse
descriptor order with gaps and spare capacity. The bytes matched the
original fixture, and their SHA-256 matched the report. Two runs produced
identical v2 output. All nine retained v1 reports matched the output from
the preceding controller byte for byte. [Run the WHEA query](COMMAND_REFERENCE.md#read-the-whea-record-from-a-saved-bugcheck)

Nine WHEA tests covered short reads in the header and body, the 1 MiB
and 128-section limits, invalid and overlapping extents, unsupported
revisions, field validity and opaque sections. Machine-check controls
compared versions 2, 3 and 4, including a match in an extra bank, a
different status, an invalid bank and a matched status with the uncorrected
bit clear. Missing evidence and contradictory evidence resolved to
separate fields. The suite also exercised unsupported stops, dump attributes,
unavailable initial state, input redirection through a hard link and a
wrong digest. Both documented examples ran in Windows PowerShell and
PowerShell 7.

The same controller passed 11 crash diagnosis tests, 227 dump-source CLI
checks, 15 wait-chain tests, nine directory I/O tests, 80 restricted-launch
checks, 57 source contracts and 3,081 command checks. The support matrix
matched. One dump-source file-symlink check was skipped on this host.
All 22 publication tests passed. The scanner flagged 27 original,
renamed, detached or re-encoded variants of the WHEA evidence.

From 01:14 to 01:34 KST the host kept the same boot and recorded zero new
bugcheck or reboot events or crash dumps. No fixture process, temporary
test directory or running test driver remained. All positive WHEA inputs
were synthetic. The host had no saved crash dump or matching System
WHEA-Logger event for an independent incident comparison.
[Evidence limits](ARCHITECTURE.md#stop-linked-whea-records)

## Saved kernel crash diagnosis, 2026-11-22

The x64 Release controller had SHA-256
`ade9aa42412322f635ed3cebf1c069ce2fba6cf45734d7f1f705ec8e6bb08987`.
The typed client loaded DbgEng 10.0.26100.2454. Tests generated small AMD64
kernel dumps with known stop parameters, stack bytes and two module ranges.
A separate Windows SDK `kd.exe` 10.0.26100.6584 session read the same
retained inputs. Across a two-frame and a capped 32-frame stack, all
34 instruction offsets, stack pointers, return offsets and module names
agreed. The SDK and the typed client also returned the four original
64-bit stop parameters. The fixture module containing the first instruction
was reported as a location. Causal attribution stayed unknown.
[Run the diagnosis](COMMAND_REFERENCE.md#diagnose-a-saved-kernel-dump)

Nine retained dumps gave byte-identical JSON on two fresh reads each.
All 26 supporting and contrary references resolved. Live-generated,
offline-generated and unavailable-initial-stop cases retained their
stored WHEA code with limited evidence. A rejected dump body still yielded
the header tuple. A changed file failed the old digest. The boundary
tests covered missing control registers, the exclusive end of a module
range, the frame cap, a reparse ancestor, an existing writer, output
failure and redirects to the source and its hard link. A loopback listener
in the inherited symbol path accepted zero connections.

All 143 native dump controls passed, including a contradicting register
with its peer unavailable and a successful zero register return. All 11
crash tests, 227 dump-source CLI checks, 15 wait-chain tests,
nine directory I/O tests, 78 restricted-launch checks, 57 source contracts,
3,081 command checks and 33 runtime policy checks passed. The existing
dump-source suite skipped its file-symlink control on this host. The
crash suite exercised a real directory junction. The documented example
ran in Windows PowerShell and PowerShell 7. The support matrix matched
the controller. All 21 publication tests passed, and 18 variants of the
original dump, report and detached frame were flagged.

Between 00:36 and 01:04 KST the host recorded zero new reboot or bugcheck
events and zero new crash dumps. No fixture process, temporary test directory
or running test driver remained. The dump corpus was synthetic. Actual host
crash attribution, independently verified unwind and module bytes,
allocation history and WHEA error-record decoding remain open.
[Typed source and evidence limits](ARCHITECTURE.md#typed-crash-dump-diagnosis)

## Overlapped directory I/O lifetimes, 2026-11-22

The Windows x64 Release controller had SHA-256
`b4bc32d8f1067d71e32fa3c7fd9ee9c039dfc5f9f1fcc8429c6c8ae11103e2a9`.
The fixture issued real directory notifications and waited for the collector
to report its outstanding requests before creating files. It created a
file for generation 2 first, then waited for that generation's release
before creating a file for generation 1. The two directory identities
matched the fixture's independent filesystem IDs. Their reported byte
counts matched the lengths of the corresponding notification entries.

| Owned run | Planned / queued | Successful / aborted | Unknown outcomes |
| --- | ---: | ---: | ---: |
| Reverse-order changes, quiet directory, two unavailable paths | 5 / 3 | 2 / 1 | 2 |
| Two requests for the same quiet directory | 2 / 2 | 0 / 2 | 0 |
| Change after the observer's timeout | 1 / 1 | 1 / 0 | 0 |

In the last run a one-byte output pipe held the collector inside its
timeout record while the fixture created the file. `CancelIoEx` then
returned `ERROR_NOT_FOUND` (1168). The final result on the retained
operation reported success and 44 bytes. In the quiet-directory run both
cancellation calls succeeded and both final results were
`ERROR_OPERATION_ABORTED` (995). The three original journals reproduced
their assessments twice after process exit. All 66 state evidence links
resolved to physical lines in the corresponding journal.
[Capture and replay a request](COMMAND_REFERENCE.md#trace-an-io-request-through-completion)

Nine I/O regressions passed, including eight simultaneous generations,
a reader disconnect, exclusive reopening of a rejected file while other
requests were pending, interrupted publication and contradictory result
witnesses. Repinned controls covered missing sequences, generation reuse,
failed submission, notification overflow and unconfirmed handle release.
The same controller passed 15 wait-chain regressions, 76 restricted launch
checks, 56 source contracts, 3,081 command checks and its runtime probe.
The runtime policy suite passed 33 checks. The documented PowerShell example
ran and the support matrix matched the binary. All 20 publication tests
passed. Twelve private variants of the actual journal and assessment were
flagged, including detached lines, reordered JSON fields and UTF-16 logs.

From 23:58 KST on November 21 to 00:19 KST on November 22 the host recorded
zero new reboot or bugcheck events and zero new crash dumps. The final
check found zero remaining fixture processes, temporary fixture directories
or running test drivers. These observations cover the controller's own
Windows I/O. Matching a kernel IRP allocation to its driver dispatch and
completion still requires an independent lifetime source.

## Offline comparison of wait explanations, 2026-11-21

After the owned mutex fixtures exited, the Python replayer diagnosed 18
original single-root and paired WCT captures. Each produced identical
diagnosis bytes on two runs. All 634 evidence pointers resolved in the
corresponding SHA-256-pinned input. The default command reproduced 23
archived assessments byte for byte, including single-root captures from
before paired acquisition was available.

In the one-way capture the primary thread waited on a mutex held by a
different thread. The reciprocal capture supplied evidence of a potential
cycle. In both topology-change captures the diagnostic cited one observed
owned wait and three cycle views involving the primary thread. The exit
series retained eight issued queries out of 16 planned. Round 5 contained a
signaled wait on the same process generation, which ruled out continued
membership at that point. A new request after exit and a request with the
wrong primary thread creation time each yielded insufficient evidence for
both candidates. The observations left the cause of the releases unknown.
[Compare explanations for a recorded wait](COMMAND_REFERENCE.md#compare-explanations-for-a-recorded-wait)

All 15 wait-chain tests and 19 publication tests passed. Repinned inputs
covered a different directed cycle, a cycle excluding the primary thread,
a repeated thread with the native cycle flag clear, an unsupported tail,
a failed handle wait and termination of an unrelated thread or another
generation with the same thread ID. The documented PowerShell invocation
ran against the saved exit series. The scanner flagged six renamed,
truncated or UTF-16 variants of the actual diagnosis. The run used the
x64 Release controller identified in the paired-capture section below.
Between 23:38 and 23:43 KST the host recorded zero new reboot or bugcheck
events and zero new crash dumps. The final check found zero remaining
WCT fixture processes, temporary fixture directories or running test drivers.

## Paired Windows wait-chain observations, 2026-11-21

The Windows x64 Release controller had SHA-256
`14ddd54d49d194e791ac3533d7bec542c0c058aa047b46eb3b1a849b93898dee`.
Two owned fixtures each formed a ring of unnamed Windows mutexes. In each
fixture every worker held one mutex. The last worker entered its timed
wait only after the collector flushed the first one-way round. The parent
checked that the timed wait expired, all other workers acquired their next
mutex, and both processes exited normally.

| Final capture | Issued / planned queries | Individual cycle views | Overlapping query brackets / planned rounds | Rounds meeting both-root test | Consecutive rounds |
| --- | ---: | ---: | ---: | ---: | --- |
| Two threads, one-way wait | 6 / 6 | 0 | 2 / 3 | 0 | None |
| Three threads, one-way chain | 6 / 6 | 0 | 3 / 3 | 0 | None |
| Two-thread cycle | 16 / 16 | 16 | 8 / 8 | 8 | 1–8 |
| Three-thread cycle | 16 / 16 | 16 | 6 / 8 | 6 | 1–4 |

An earlier four-round two-thread run returned a cycle from both roots in
every round. Only rounds 2 and 4 had overlapping query brackets. Replay
kept the finding at `potential_wait_cycle`. In both topology-change runs,
the peer's original discovery lacked a thread that later closed the ring.
Each run retained all eight queries and three individual cycle views, with
zero corroborated rounds.

A wrong peer creation time yielded two issued queries out of four planned.
As the two-thread fixture retired, a longer series recorded five of eight
rounds and eight of 16 planned queries. Rounds 1–3 formed a repeated
group. The fifth round preserved both unavailable roots. A new request
after exit recorded one of four rounds
and zero of eight planned queries. Offline replay reproduced every original
report in this run twice and matched five archived single-root reports byte
for byte. Altered inputs exercised QPC ordering, serial fallback, different
cycle membership or direction, and a timeout after observed termination.
The live tests used mutexes. A frozen wait graph, lock lifetimes and a
persistent deadlock remain unverified.
[Paired capture and replay](COMMAND_REFERENCE.md#repeat-a-wait-chain-from-two-threads)

All 12 wait-chain tests, 74 restricted launch checks, 55 source contracts,
3,081 command checks and 19 public-content tests passed. Both documented
PowerShell examples ran, the runtime capability probe passed, and the support
matrix matched the binary. The scanner flagged all 12 private variants
of the actual output, including detached rounds, truncated logs and UTF-16
text. From 23:03 to 23:26 KST the host recorded zero new reboot or bugcheck
events and zero new crash dumps. The final check found zero remaining WCT
fixture processes, temporary fixture directories or running test drivers.

## Windows user-mode wait chains, 2026-11-21

The Windows x64 Release controller had SHA-256
`979a981bf0fba9a02744ffedf319007aa882bd653118550b592bb9fe1748bd03`.
Two threads in an owned process each acquired a Windows mutex. The controller
first observed one thread waiting on the other's mutex. After the second
thread entered its reciprocal wait, Windows reported a cycle. The second
wait timed out and the first thread acquired the released mutex. The parent
verified both return values and the fixture's normal exit.

| Final Windows traversal | Raw nodes | Replayed edges | Assessment |
| --- | ---: | ---: | --- |
| One-way contention | 3 | 2 | Inconclusive |
| Reciprocal mutex waits | 5 | 4 | Potential wait cycle |

After process exit, the same receipts reproduced both reports byte for byte.
Changed process and thread creation times and a new request for the retired
target produced zero graph edges. Repinned copies exercised an incomplete
traversal, unsupported ownership, terminated or missing thread witnesses,
an apparent recursive self-wait and a closed suffix beyond a foreign thread.
Critical-section rows were tested in replay. The native fixture used mutexes.
These live traversals leave persistent deadlock and kernel wait graphs open.
[Capture and replay a wait chain](COMMAND_REFERENCE.md#capture-a-windows-wait-chain)

The six wait-chain regression tests, 72 restricted launch checks, 54 source
contracts and 3,081 command checks passed. The generated support matrix
matched the binary. All 17 public-content tests passed. The scanner also
recognized renamed, truncated and UTF-16 copies of the actual private
receipt and assessment. Between 22:23 and 22:42 KST the host recorded zero new
reboot or bugcheck events and zero new crash dumps. The final check found
zero remaining wait-chain fixture processes, temporary fixture directories
or running test drivers.

## Paired module collection costs, 2026-11-21

The Windows x64 Release validation core had SHA-256
`43ca5d7c057aa8ff97b0ee1f20c784566e03921fccb1746dc91c8f19e5280f81`.
One of two registered campaign slots ran. Its collector served each real
request and its paired idle request over the same pipes while 12 owned
target processes waited. Each request type ran equally often in both orders.

| Operation | Pairs | Collector time over idle, total (ms) | Supervisor round trip over idle, total (ms) |
| --- | ---: | ---: | ---: |
| Job process census | 16 | 7.2252 | 8.8101 |
| Module visit | 128 | 75.6941 | 78.4712 |

The values are sums of paired differences in one development run. All
128 module visits observed the selected target. After the processes exited,
offline replay reproduced the campaign report byte for byte and retained
the unrun slot in the denominator. The fixture provides no estimate of
game-frame latency or host-wide overhead.
[Measurement procedure and counter definitions](BENCHMARK_CORPUS.md#measure-paired-collector-costs)

The Release core gate passed, including 11 replay tests and six campaign
tests. Altered packages covered a missing idle reply, conflicting collector
identities and clocks, partial counter availability, and an unpaired run
submitted for a paired slot. All 13 imported-corpus evaluator tests also
passed. Between 21:46 and 22:07 KST the host recorded zero new reboot or
bugcheck events and zero new crash dumps. The final check found no remaining
fixture process or running test driver.

The public-content check was also exercised on extracted data from this run.
It flagged all 16 private files, including complete, interrupted and UTF-16
records, the renamed package, database and snapshot, and a SQLite recovery
page containing the registered plan. A format description and an unrelated
JSON document passed. All 19 publication-check regressions passed.

## KMON watched handle scans, 2026-11-21

On `main` at `2f6742f`, the file snapshot probes and the handle graph owner
pin called `OpenProcess` outside the observer journal. The graph scanner
also saved its cursor by PID and creation time after the scan returned, even
if the operator had removed the watch in the meantime.

The Windows x64 Release controller tested here has SHA-256
`eaa2f697d8d4147581a12f9a517f911f6e8ed16afd254d0dd2f7fb3000b072d9`.
Three controllers each ran 12 cases. The parent checked their access masks
and creation times independently. Each also sampled a separate owned process
while it was running. The parent waited for the graph pin, released that
process and confirmed its exit before allowing the scan to finish.

| Access to the fixture controller | Observer rows | File lifecycle rows in the three-pass case |
| --- | ---: | ---: |
| Limited query and synchronize allowed | 58 | 130 |
| Limited query denied | 29 | 0 |
| Synchronize denied | 50 | 130 |

The 129th file in a baseline crossed the 128-record pass limit and retained
the original snapshot's two receipt IDs. The next complete snapshot recorded
its closure. For a pinned owner, failed, partial and complete graph results
carried the owner's identity. The fixture also checked that owner exit, a changed
promotion and removal followed by re-registration could not advance the new
watch cursor. Repeated acquisition IDs across controllers resolved to
distinct controller PIDs and creation times. A second observer ingest added
zero rows. [Reading handle scan receipts](TIMELINE_COMMAND_USAGE.md#trace-a-watched-handle-scan)

Run `python tools/test-process-handle-observer.py --exe x64/Release/KnLiveDbg.exe`
from the repository. Windows supplied the process handles, access denials and
exit signals. The file and graph publication paths consumed fixed records.
The standalone core test located its own open file in a native snapshot.
Live device-backed graph traversal, PDB-based object reads and the kernel
fallback for creation time remain unverified by this run.

The same controller passed the integrated CLI suite and the timeline, MCP
observer, scheduler and source-contract regressions. Between 21:09 and 21:33
KST the host recorded zero new bugchecks, unexpected reboots or dump files.
The final check found no fixture process or running KnLiveDbg test driver.

## KMON process logging results, 2026-11-21

On the previous `main` controller (`4ca32e2`), an owned-process fixture
produced 36 handle rows, including five denied control opens. Observer ingest
produced zero process logging rows. Those handle rows alone could not identify
the logging operation or the backend result. [Reading logging request evidence](TIMELINE_COMMAND_USAGE.md#inspect-kmon-process-logging-requests)

The Windows fixture uses its own controller as the logging subject. For the
access-denial cases the parent independently checks the process creation time
and access masks before releasing the child. Two private local named pipes
exercise transport failure and handle replacement. The fixture checks the
client PID on both pipes. A separate controller exercises the existing native
enable path on itself. Fixed response buffers cover cases that the native
calls and the pipe cannot produce.

The final Windows x64 Release controller had SHA-256
`dbe6cee972614a9bb82302f5cd66bc71feacf95d01f55deea2960fbda4037ec7`.
The parent ran 27 watch cases in each access configuration and compared every
row returned by the interactive observer query with the ingested rows.

| Windows access to the fixture process | Handle rows | Logging rows | Observed result |
| --- | ---: | ---: | --- |
| Limited query allowed, set-information denied | 54 | 11 | Nine user-mode attempts stopped at the control open with Win32 error 5. Two explicitly opened watches each submitted one request to the private pipe. Windows returned error 1 with zero reply bytes. |
| Limited query and set-information denied | 24 | 0 | Identity qualification stopped each request before control. |

Within each of the two watches, a second call to the watch enable path submitted no further control request.
Removing the watch produced no cleanup request. Re-adding the same PID produced
a new acquisition ID and a new retry diagnostic. Replacing the pipe connection
rejected the old epoch before transport. In the separate native run the
control handle opened, and both information classes returned `0xC0000022`.
KMON recorded both results and acquired no cleanup ownership.

Sixteen additional disposable controllers repeated the watch cases under the
two access profiles. Each run checked the two independent watch admissions,
the overlapping manual removal and shutdown, and the observer query output.

Eighteen data-only driver replies and five native status samples covered the
legacy mask, wrong subject, inconsistent lengths or flags, pending status
and other unconfirmed results. An isolated journal retained 64 rows after an
overflow, reported six rows lost between ingests and did not replay an older
snapshot. Actual logging success on a kernel device, final target settings,
ETW delivery and coordination with other logging clients remain unverified.
Run `python tools/test-process-handle-observer.py --exe x64/Release/KnLiveDbg.exe`
with 64-bit Python to reproduce these cases.

On this Release build, the analysis and discovery scheduling oracles passed
6,742 and 70,170 checks. The console passed 570 checks and the command suite
passed 3,081 checks across 261 routes. From 20:47 to 21:01 KST on November 21,
the host logged no new reboot, bugcheck or crash dump. The final check found
zero remaining test processes, test drivers or fixture listeners.

## Watched process identity and logging cleanup, 2026-11-19

The Windows x64 Release controller had SHA-256
`24fb0b9e49ea20ef3b08fa8d542d2e319c070d9fa57bd8b5e98e6f50778de94e`.
A parent ran 23 watch cases per access configuration. It independently
checked the child controller's creation time and Windows access results.
The parent retained a query handle to a second, already-exited process.
The control cases used only the controller itself, with set-information
access denied and an unopened driver device.
[Watch handle sites and cleanup evidence](TIMELINE_COMMAND_USAGE.md#inspect-process-handle-ownership)

| Access to the controller | Timeline and KMON observations |
| --- | --- |
| Limited query allowed | 36 handle rows. Overlapping name, child and logging entries shared one open and close. The original generation qualified for a control attempt. Windows denied the control handle with error 5 and the cleanup event recorded `unconfirmed`. |
| Limited query denied | 17 handle rows. The wildcard watch kept its uncertain entry. A requested release for a known generation reported `open_failed` and `not_attempted`. |

Before the guard, pruning a watch with no successful logging request,
including one with only a failed request, attempted a control open. A
creation-time mismatch and shutdown with an unknown generation did the same.
Windows denied each of those opens in the reproducer. On the final binary,
all four cases made zero control opens. The exited process lost its promoted
membership while its explicit PID watch remained. For a missing PID,
Windows and the handle journal both reported error 87. A successful logging
record for the current generation survived pruning when a failed record for
the same PID named a different generation.

In the event-withdrawal case, the test waited for the monitor to record a
process-create event, withdrew the name watch, then let promotion continue.
The PID stayed outside the watch. Two callers also started manual removal
and shutdown at the same barrier. They consumed one earlier successful
request and produced one cleanup receipt. Sixteen more disposable controllers
repeated both overlap cases across the two access configurations. The fixture
supplied the earlier logging records and synthetic create events. Actual target settings,
driver acknowledgments and independent logging clients remain unverified.

Run `python tools/test-process-handle-observer.py --exe x64/Release/KnLiveDbg.exe`
with 64-bit Python to reproduce the watch cases.

The analysis and discovery scheduling oracles passed 6,742 and 70,170 checks
with the Release controller and a freshly built standalone core. The controller
passed 3,081 command checks across 261 routes and 570 console checks. From
01:43 to 02:20 KST, the host recorded no new reboot or bugcheck events or
crash dumps. The final check found zero remaining test processes, running test
drivers or fixture listeners.

## Process handles during verification and capture, 2026-11-19

The Windows x64 Release controller had SHA-256
`5bd91d5d64d6c31459513fb65a0f214a537c0db37322226c1e1c21f8f07a963c`.
A parent process measured the PID and creation time of each disposable
controller and independently tried both access masks. The controller used its
own process, one ordinary data byte and an unopened driver device.
[Observer handle sites](TIMELINE_COMMAND_USAGE.md#inspect-process-handle-ownership)

| Windows open results for `0x410` and `0x1000` | Timeline rows | Capture of the owned byte |
| --- | ---: | --- |
| Both allowed | 16 | The matching generation returned the original byte. The stale request skipped the region query. |
| VM read denied, limited query allowed | 22 | The matching request attempted the region query and returned zero bytes. The stale request skipped the query. |
| Both denied with Win32 error 5 | 13 | Both requests skipped the region query and returned zero bytes. Both failed opens kept their original errors. |

The totals include the PID-only diagnostic lookup. The parent checked the
access masks, outcomes, acquisition IDs and close order. A matching image
source linked its duplicate to the original open. A mismatched creation time
or two denied opens produced zero duplicates. In the reference verifier,
only a matching process with a usable handle reached the expected-PEB query.

Before the fix, recording two expired and two future-dated references made
eight handle calls. The same diagnostic for two submitted creation times
collapsed into one event with creation time zero. The final binary recorded
four separate time-rejection diagnostics with zero handle calls in each
access case. Two additional identity failures retained their respective
creation times. An explicit identity with an unknown creation time stayed
unknown on repeated submission.

The image, reference and capture scheduling oracles passed 968, 13,039 and
23 checks respectively. The separate handle fixture exercised the production
image-source binding with a declared four-level address space. Driver-delivered image
sweeps, native fallback and effects on other processes remain unverified.
To repeat the access cases, run
`python tools/test-process-handle-observer.py --exe x64/Release/KnLiveDbg.exe`.

The same binary passed 3,081 command checks across 261 routes, 570 console
checks and 28 timeline checks. From 01:01 to 01:29 KST the host recorded no
new reboot or bugcheck events or crash dumps. The post-run check found zero
remaining test processes, running test drivers or fixture listeners.

## Layout collection and verification handles, 2026-11-19

Windows x64 build 28000.3501 ran the Release controller with SHA-256
`8129c33f10c6fc51f50e96285d632d7e9badcc9cd765adac537796ea2167232b`.
The parent supervised a fresh controller for each case, independently tried
both Windows access masks and compared the exported handle rows with the PID
and creation time from its own handle to the child.
[Layout handle sites](TIMELINE_COMMAND_USAGE.md#inspect-process-handle-ownership)

| Access to the controller's own process | Observed collection |
| --- | --- |
| Query and VM read allowed | Two slices completed one sweep. Each opened the process with `0x410` and closed it. |
| VM read denied | Both `0x410` opens returned Win32 error 5. Both `0x400` retries succeeded and closed. The sweep completed. |
| Query denied | Both opens in the first slice returned Win32 error 5. The collector reported `process_query_unavailable` with zero stored regions or closes. |

In each run the parent queried one private guard page before the sweep and
after the collector returned. Its mapping, size and protection matched. The
child then explicitly cleared the guard and the parent observed the change on
the same page. These samples cover the guard flag on that page. The handle
receipts retain `effect_verified=false`.

The verification queue dispatched four candidates. Before the expiry fix,
all four opened and closed the process. With the fix, two current mappings
qualified, one creation-time mismatch was rejected after opening the process,
and one expired candidate made zero handle calls. The standalone test passed
an existing PID entry and an empty PID-only watch to the collector's next
slice. It reported `process_outside_scope` with zero new handle calls.
Boundary checks included the final valid millisecond, the next millisecond
and a future observation.

The Release standalone layout fixture passed 105,120 core checks and 1,017
queue checks. The combined scheduling oracle passed 7,835 checks. The
optional MSVC AddressSanitizer fixture compiled, but its Windows runtime
stopped at `interception_win.cpp:193` before the test body. Instrumented
execution and live driver delivery remain unverified.

The same Release controller passed 3,081 command checks across 261 routes
and 570 console checks. From 00:31 to 00:50 KST the host recorded no new
reboot or bugcheck events or crash dumps. The post-run check found zero
remaining test processes, running test drivers or fixture listeners.

To reproduce the access and guard cases, run
`python tools/test-process-handle-observer.py --exe x64/Release/KnLiveDbg.exe`
with 64-bit Python. The scheduling counts and serialized handle results also
come from `KnLiveDbg.exe --self-test layout-scheduler`.

## Process metadata collector handles, 2026-11-19

Windows x64 build 28000.3501 ran the Release controller with SHA-256
`4dcf5bb5ae31f02ede05e4239b9a59cb7abeddfb8a904b25004565875ec2584e`.
A parent process kept a handle to each test child and read its PID and
creation time. It read the controller's identity separately. The exported
rows identified the controller as the actor and the child as the requested
process.
[Collector sites and access masks](TIMELINE_COMMAND_USAGE.md#inspect-process-handle-ownership)

| Child state and permissions | Observed results |
| --- | --- |
| Running | All eight opens and eight closes succeeded across the TI, KMON and hunt lookups. A hunt request with a different creation time retained both generations in its handle evidence and published no image, session or package. |
| Exited with a reference held by the parent | All eight opens and closes still succeeded for the same child generation. TI returned no image name. Hunt returned no live image, session or package. KMON retained the generation obtained from the handle. |
| Synchronize access denied | The two TI opens and two package opens returned Win32 error 5. KMON and the three public hunt requests opened and closed their limited-query handles. |
| Limited query access denied | All eight opens returned Win32 error 5. Ingest produced eight failed-open rows with zero acquisition IDs, observed target identities or close rows. |

The session timing regression reproduced a PID-based lookup before the
process handle was opened. After the fix, the test observed the qualified
handle still open at each session lookup and compared the session ID with
Windows. The generation-mismatch and access-denial cases made zero session
queries. Actual PID reuse was outside this test.

Forty consecutive lookups of the same live TI image produced 80 open and
close calls. Ingest copied sequences 17 through 80, reported 16 evictions
once, and added zero rows on the second ingest. The target had no registered
package identity. The package lookup's positive result on a packaged target
remains unverified.

The same Release controller passed 3,081 command checks across 261 routes
and 570 console checks. After testing, Windows reported no new reboot or
bugcheck events or crash dumps. The post-run check found no remaining test
processes, running test drivers, fixture directories or fixture listener.

Run `tools/validate-runtime-capabilities.ps1` to build the policy fixture,
then use a standard Windows token to run
`python tools/test-process-handle-observer.py --exe x64/Release/KnLiveDbg.exe --policy-exe .build/runtime-capabilities/Release/runtime-capabilities-selftest.exe`.
The access restrictions applied only to a test child. TI checks exercised its
image resolver without enabling a trace provider. Other direct process
opens, independent target-effect measurements and a loaded driver remain
outside this evidence.

## Process handle ownership, 2026-11-18

Windows x64 build 28000.3501 ran the Release controller with SHA-256
`8eb21accfd421df3938b180f16835fdf7682baaa442193a7d0d49a68641cee7f`.
The checks exercised the restricted self-read, the shared identity lookup and
the handle-backed source. [Reading the handle timeline](TIMELINE_COMMAND_USAGE.md#inspect-process-handle-ownership)

| Check | Observed result |
| --- | --- |
| Consented self-read | The parent obtained the controller PID and creation time from its Windows process handle. Both matched the four timeline rows. The open requested `0x1010`, the duplicate inherited access, and the two successful closes identified their respective acquisitions. The read receipt contained the expected 32 bytes. |
| Access denied | A separate launch gave the child process a security descriptor that denied memory-read opens. The child exited 1. The report contained one failed open with Win32 error 5 and the requested process identity. It recorded zero acquired handles, reads, duplicates or closes. |
| Identity and close failures | A duplicate with the wrong requested creation time and a duplicate of an event object both failed to qualify as a process source. A different requested PID retained the observed PID and skipped its creation-time query. A disposable handle protected against close produced a failed close with the original acquisition ID. The test removed the protection and closed its handle. Borrowing a process handle for an identity lookup produced zero ownership rows. |
| Overlap and retention | Four workers held four observed references at the same time. Across 168 calls, 84 acquisitions and 84 closes succeeded. Ingest retained the latest 64 rows and reported the preceding 104 as evicted. Repeating ingest added zero rows. |
| Timeline interpretation | With an empty snapshot, controller rows produced zero missing-process findings. Adding a target process-create event produced one. A high-risk snapshot record with the controller PID still reported missing target evidence. Reimported rows carried `supplied_record`. A thread with the same PID inherited its image from the target process event even when an intervening observer row supplied another image. |

The independent checker can be run with
`python tools/test-process-handle-observer.py --exe x64/Release/KnLiveDbg.exe`.
To repeat the access-denied case with a standard Windows token, build the
fixture with `tools/validate-runtime-capabilities.ps1` and add
`--policy-exe .build/runtime-capabilities/Release/runtime-capabilities-selftest.exe`.
The command suite passed 3,081 checks across 261 commands, the console suite
passed 570 and the restricted launch suite passed 70. The process-source suite
also checked Windows handle counts before and after successful and rejected
sources. The managed callback close harness compiled. Post-run inspection
found no new reboot or bugcheck events or crash dumps. It found zero running
test drivers, test processes, fixture listeners or temporary test directories.
Other collectors that
open process handles directly, behavior with a loaded driver and independent
measurement of effects on a target remain outside this validation.

## Automatic live timeline startup, 2026-11-18

Windows x64 build 28000.3501 ran the Release controller with SHA-256
`f27afff1dc6dae80fdde5bc1676e6079f87aae7cb1d35c728d6ef5e6fd456088`.
This controller uses the existing timeline status and control requests.
The driver source and wire layout are those from `e338097`.
[Automatic and explicit startup](TIMELINE_COMMAND_USAGE.md#inspect-live-callback-control-results)

| Check | Observed result |
| --- | --- |
| Status before start | An independent hosted check compared 276,480 combinations of status-read success, wire size, flags, capacity, queue count, next sequence, dropped count and activation mode. Three inputs could submit a start. Another 138 could adopt an active collection. Every other input left the send count at zero for that attempt. |
| Two concurrent callers | The first caller read the idle flags and paused before returning them. A second caller requested activation on another device connection in the same controller. Together they issued one start and produced one control receipt. The second caller reused the collection. A separate test confirmed that adopting an active collection revoked the original caller's automatic stop. |
| Retained history and compatibility | The packaged test checked a stopped collection with pending events, a drained collection with a prior sequence, dropped events, and residual registrations. Each kept its history during the automatic start check. An idle collection with initial counters accepted both the legacy acknowledgment and the detailed response. |
| Windows I/O | A private named pipe rejected the status query. The controller returned the Windows error and recorded zero start requests. A subsequent explicit clear reached the pipe and produced its own error receipt. |

The command suite passed 3,081 checks across 261 commands, and the packaged
callback receipt check passed eight consecutive runs. The standalone
native-read and JSON checks passed 139 and 14 cases respectively. Post-run
inspection found zero new bugcheck events, reboot events or crash dumps,
and zero resident test processes, drivers or test listeners. The hosted
matrix uses a scripted device. The named pipe exercises Windows I/O. Running
with a loaded KnLiveDbg driver and tracing independent raw-device clients are
outside this evidence. The optional MSVC AddressSanitizer matrix stopped at
Windows interceptor initialization before evaluating a case.

## Live timeline callback control, 2026-11-18

Windows build 28000.3501 produced the following x64 Release artifacts.

| Artifact | SHA-256 |
| --- | --- |
| `KnLiveDbg.exe` | `5be46fc6139f3a469ed155fa6d22dff777b1290e844b151d0ac2a0a6798cef19` |
| `KnLiveDbg.sys` (WDK) | `65909d3a7dd057cf64b4ab08c14d8b632915626803e6440af5993857a4e9b213` |

The packaged controller and a user-mode fixture exercised the existing
ABI 17 timeline start, stop and clear requests. The extended response
records the driver's own callback registration state. Target process effects
require independent measurement. [Interpreting a control result](TIMELINE_COMMAND_USAGE.md#inspect-live-callback-control-results)

| Check | Observed result |
| --- | --- |
| Registration and cleanup | A scripted start made eight calls. Thread registration failed, then process removal failed during rollback. The exported row preserved both native errors, the call order, each pair of kernel timestamps supplied by the fixture, and the residual process registration. A later stop retried the remaining registration. |
| In-flight delivery | A hosted callback announced entry and held completion. Stop disabled delivery before attempting removal. The removal waited for the held callback, then the test observed the final ownership mask reach zero. |
| State transitions | A separate Release-hosted check exercised 1,179,648 combinations of initial state, requested action and scripted DDI results. It compared the fixture's owned registrations at each transition with the published flags and validated the resulting detailed response. The longest path used eight calls. |
| Caller compatibility | The tests exercised a short buffer, missing acknowledgment, malformed or stale details, legacy acknowledgment, and device close and reopen. Automatic KMON rollback required a verified fresh start on the same device connection. Another live control submitted by the controller invalidated that authority. |
| Windows I/O and CLI | A private local named pipe rejected the controller's clear request with Win32 error 1. Two invocations of `!timeline ingest observer` produced one event with that code and zero returned bytes. Reopening the same pipe path gave the client a new device epoch. A stop submitted with the old epoch produced no additional I/O or receipt. |

Run `KnLiveDbg.exe --self-test callback-ownership` to exercise the packaged
controller. Eight consecutive runs of the JSON check matched the scripted
calls and native failure, and found each temporary directory empty.
[JSON receipt check](../tools/test-timeline-callback-receipts.py)

The command suite passed 3,081 checks across 261 commands. The console passed
569 checks, and the compiled capability contract covered 53 sources.
The standalone native-read regression passed 139 checks and its JSON test
passed 14 observations. The MCP catalog, observe HTTP, legacy HTTP and
timeline suites passed 154, 98, 29 and 28 checks respectively. Restricted
launch checked 70 CLI results. The post-run inspection found zero new
bugcheck or reboot events, crash dumps, resident test processes and test
drivers during this validation window.

The host ran without a loaded KnLiveDbg driver. Live process, thread and
image notification delivery, last-handle cleanup and kernel unload under
load still need a provisioned driver test host. Repeated removal failures
can keep unload pending while the driver owns a registration. Both optional
MSVC AddressSanitizer runs stopped during Windows interceptor initialization
before the first test case.

## Native HTTPS and MCP receipt recovery

On 2026-12-07 KST, a disposable Windows Server 2025 x64 machine ran
the Release console built from `965ffa0`. HTTP.sys had an exact binding
for `127.0.0.1` with legacy TLS disabled. An independent client
negotiated TLS 1.3 and compared the peer certificate byte for byte with
the one issued for that address. With the binding absent, or with legacy
TLS allowed on the exact binding, the listener exited before creating
its journal. The console SHA-256 was
`09a8b90c9fb63df88ce5800a435246636566f0155f553ec3b9a589498785d6ca`.
[Windows native TLS run](https://github.com/kernullist/kn-live-dbg/actions/runs/47801949935)

Two clients initialized separate sessions with their assigned bearers.
The first queried synthetic retained timeline data and read its
`succeeded` receipt with scope `https_observe_source`. The second
received `not_retained` for the same operation ID. After a graceful
restart under the same Windows account and journal unlock, both clients
opened fresh sessions. The first saw `recovered: true` and the second
again received `not_retained`. An unknown bearer, plain HTTP, an
unexpected Host and a browser Origin were rejected.
[Native listener test](../tools/test-mcp-observe-tls.py)

The clients trusted the fixture CA through a separate certificate file.
Cleanup verified removal of the HTTP.sys binding, the two test
certificates from the machine's personal store, the test directory and
the console process. The fixture CA was absent from trusted roots.
The client, journal and server all ran on one VM. Cross-host access and
recovery remain unverified. [HTTPS client setup](MCP_SETUP.md#connect-a-retained-evidence-client-over-https)

A subsequent Windows Server 2025 run exercised three HTTPS clients. A
client with `evidence` received retained rows without an operation ID.
The test obtained the ID from the local dispatch queue. The listener
denied the client's lookup of its own receipt. After restart with
`operations`, that same client recovered the receipt by ID,
could not start a new query, and received `not_retained` for a different
client's operation under the same source. The console parser also
accepted the documented evidence-only and journal commands, including
the quoted directory name. [HTTPS permission tests](https://github.com/kernullist/kn-live-dbg/actions/runs/47807845790)

## Separate MCP evidence and operation access, 2026-11-18

Windows x64 build 28000.3501 ran Release binary SHA-256
`2a81097202345c1af0d50fb4b2f46abcdd8d53ca675271eaf5e0cbd3fe53107d`.
The locally built Release executable for the preceding `main` commit,
`eda1d46`, created a source-scoped receipt in a private journal. The new
binary reopened that journal and ran the following checks through a loopback
HTTP listener with synthetic retained rows.
[Client setup](MCP_SETUP.md#choose-evidence-or-operation-access)

| Check | Observed result |
| --- | --- |
| Three clients | The evidence-only client saw the timeline query, the operation-only client saw the receipt lookup, and the default client saw both. The two evidence readers received 64 calls each. The operation reader received no evidence allocation or source label. |
| Query responses | Target and source evidence readers received the authorized rows. The test checked structured content, text entries and MCP metadata for receipt exposure. Success, a dispatched read past the real HTTP timeout, and a forced journal replacement failure all withheld the operation ID. |
| Recovery | The operation reader recovered its complete pre-upgrade receipt. An independent DPAPI decryptor confirmed the historical record survived subsequent writes. When the operator later granted operation access to the original evidence reader, that client recovered its own completed and unknown-outcome records with a fresh target handle. Access checks rejected another owner, a changed target grant and the previous listener's handle. |
| Local records | The audit retained its correlation ID. New scoped journal entries recorded the access at admission. The audit and decrypted journal checks searched for the original bearer values, fingerprints and target handle. |

The full command suite passed 3,080 checks across 261 commands. The standalone
Release ledger passed 40 checks and the independent JSON oracle passed 12 state
records. The optional MSVC AddressSanitizer runtime stopped in Windows
interceptor initialization before the ledger checks. The integration fixture
used the existing controller's retained store and exercised volatile and
private-journal listeners on loopback.

## Expiring TI process-lifetime grants, 2026-11-18

Windows x64 build 28000.3501 ran Release binary SHA-256
`2fb0933502133884cc9c7fd9124d5f447fd3c5021d1de7513419ba4fb6b40981`.
The fixture used synthetic TI records with the production timeline, HTTP.sys
loopback listener and DPAPI journal. Live TI collection and a loaded debugger
driver were outside this run. [Client setup](MCP_SETUP.md#grant-access-to-one-process-lifetime)

The subscriber test exercised the TI provider GUID, a different provider GUID,
creation-time equality and records with missing or invalid times. The
production decoder grants lifetime provenance only for a matching provider
and a validated creation time at or before the event timestamp.

| Boundary | Observed result |
| --- | --- |
| Evidence identity | The client authorized for the first lifetime received two header rows. A second client with the same PID and a different creation time received one. A different boot, a payload peer, incomplete identities, a predating event and a matching imported label contributed zero rows to the first client's count and scan cost. Eviction and clear removed its entries. |
| Operator discovery | The command dispatcher listed 65 retained lifetimes in pages of 64 and one. It rejected a malformed continuation and returned an empty list after clear. |
| Expiry and renewal | The fixture observed the lease expire while queued, after dequeue and after an actual read. Each caller received `target_session_unavailable` without an operation ID or payload. The first two receipts charged zero examined rows, the last charged one, and all three charged zero payload bytes. Reinitialization rotated both handles and preserved the allowance. |
| Receipt ownership | An independent decryptor reproduced the owner, target-generation and request HMACs. Recovery worked under a new controller generation for the same grant. Changing the boot, PID, creation time or bearer, or reopening with a source-only grant, returned `not_retained`. Audit and journal checks searched for the fixture's original bearer, fingerprints, boot ID and handles. |

The complete command suite passed 3,074 checks across 261 registered commands.
The compiled capability contract covered 53 sources and the support matrix matched.
The standalone Release ledger passed 40 checks and its JSON oracle passed 12
state records. The optional MSVC AddressSanitizer runtime stopped in Windows
interceptor initialization before the ledger tests ran.

## Source-scoped MCP observation, 2026-11-18

The Windows x64 Release checks used an HTTP.sys listener on loopback and a
controller fixture with interleaved retained rows. The fixture exercised the
product's listener configuration, queue, dispatch, timeline store and optional
private journal. It did not open a debugger device or load a driver.
[Client setup](MCP_SETUP.md#give-each-client-one-retained-source)

Windows build 28000.3501 ran Release binary SHA-256
`36a4c9d1f626c6f20062a9877cf459bd3f4cb6dd0454bfca5d059908aba21681`.
The complete suite passed 3,057 command checks across 261 commands. The MCP
catalog, shared observe HTTP, legacy HTTP and timeline suites passed 150,
98, 29 and 28 checks respectively. Restricted launch checked 70 CLI results.

| Boundary | Observed result |
| --- | --- |
| Authentication and discovery | Separate client bearers received distinct protocol sessions. The operator unlock password, a fingerprint presented as a bearer, an unknown bearer and a foreign session failed. Reinitializing one client preserved the other's session and both balances. Discovery exposed two tools and one resource. |
| Evidence and cost | Of five rows across four source labels, the two authorized clients saw two rows and one row respectively. Case and prefix variants were excluded. Scan charges counted only the granted source. Raw evidence, summaries and global event IDs were absent. Capacity shrink, subsequent eviction, duplicate ingestion and clear produced the expected counts. Oversized labels appeared as `null`. |
| Per-client ownership | A valid foreign operation ID returned the same fields as an unknown ID. This held for live and recovered records, including a changed source or replacement credential. Clients sharing one source had independent receipt access. Sixteen grants were accepted and a seventeenth was rejected. Exhausting one client's requested-event budget left the other able to query. |
| Recovery | An independent Python reader decrypted the owned fixture and reproduced each keyed owner ID and request hash. After controlled process termination, only the owner could read the cancelled-before-dispatch or unknown-after-dispatch record. Reordering grants preserved access. Shared and source-scoped journals refused cross-mode opens. The shared-mode regression also recovered 256 of 257 admissions. |

For pre-response interruptions the fixture captured the operation ID at the
queue checkpoint. A client that loses its ID cannot look it up by request ID.
The Windows PowerShell provisioning example generated separate credentials
and printed only their fingerprints. The bridge test used a substitute
`npx` to inspect its argument boundary and rejection paths. The external
package's pinned header substitution example was checked separately.

During validation the existing process-output fixture reached its five-second
deadline before its short lines filled the 64 KiB allowance. A diagnostic
built from the same capture functions distinguished this from the one-second
silent-child timeout. The fixture now emits 2,048-character lines. It keeps
the original limits and assertions. The standalone operation ledger passed
40 Release checks and the independent JSON oracle checked 12 records. The
MSVC AddressSanitizer build stopped during Windows interceptor initialization
before running the ledger tests.

## Private MCP operation recovery, 2026-11-18

The Windows **28000.3501 x64** Release executable had SHA-256
`3df699bc09d9d071b5ccc097e299f82d0c438ac81eca9cccf4197758eaad90d2`.
The process fixture ran the product's authenticated loopback HTTP listener,
queue, journal and retained timeline reader. The test created private
directories under its temporary directory and reopened them across processes.
[Private operation recovery](MCP_SERVER_DESIGN.md#private-operation-recovery)

| Boundary | Observed result |
| --- | --- |
| Abrupt controller exit | After the test observed admission, it terminated the controller. The reopened receipt reported cancellation before dispatch and zero scan and result charges. After a real 30-second HTTP wait and termination following dispatch authorization, lookup by the returned ID reported an unknown outcome with unsettled charges. |
| Return and restart | Completed success and failure receipts survived process restart. A return that arrived after the HTTP timeout was visible in the next process with its original ID, times and charges. A separate handler finished after its listener was stopped and reopened in the same process. The old receipt stayed unknown and the new listener's allowance stayed full. |
| Failed storage | A file handle prevented replacement of the journal during admission, dispatch and return. Each failure reached the client as `journal_unavailable`. The committed image stayed byte-identical. Reopening it recovered the last persisted phase. A second writer, wrong password, missing file, damaged file, hard-linked file and a sealed image copied into another private root all failed to open. |
| Privacy | An independent Python reader decrypted the owned fixture through Windows DPAPI, inspected its metadata and reproduced the request HMAC. Neither the original filter nor the password was present in the decrypted records. The ordinary audit's operation object contained only ID and state. |
| Retention | Three listener lifetimes admitted 257 successful operations. A fourth listener recovered the newest 256 by ID and reported the first as `not_retained`. Those lookups consumed zero engine admissions. The test checked that every fixture port stopped accepting connections and its temporary directory was removed. |

The standalone Release ledger passed 40 checks, including storage exceptions
at admission, cancellation, dispatch and completion. The Python oracle checked
12 serialized records. MSVC AddressSanitizer stopped at
`interception_win.cpp:193` before the ledger harness entered `main`.
Instrumented execution remains unverified on this host. The product linker
also emitted the existing C4744 warning for `KmonHuntIndex::NextQueryEpoch`.

The full product self-test passed, including 3,050 command checks across
261 registered commands. The MCP tool, observe HTTP, legacy HTTP and timeline
suites passed 150, 98, 29 and 28 checks respectively. Restricted launch
passed 70 CLI results. The capability inventory passed 53 contracts and its
support matrix matched. From 11:31 to 12:09 KST the boot timestamp, monitored
services and firewall profiles matched the baseline. There were zero new
bugcheck or unexpected-restart events and zero new crash dumps. The final
host check found no test processes, loaded project drivers, owned temporary
fixtures or HTTP registrations on the regression port.

These tests exercised controller termination on one Windows host.
Physical power loss, hostile restoration of an older file,
separate remote principals and live driver effects require other evidence.

## Cumulative MCP observe budgets, 2026-11-18

On Windows **28000.3501 x64**, the Release `KnLiveDbg.exe` had SHA-256
`9bc72b570cba8b98e4f0ab3112c7f38c77d152a557eaad926326870494cd6c14`.
The fixtures used retained events in memory and an authenticated HTTP.sys
listener on loopback port 51768. [Observe listener budget](MCP_SERVER_DESIGN.md#observe-listener-budget)

| Boundary | Observed result |
| --- | --- |
| Admission | Two concurrent requests asked for the last 64 event slots. One entered the queue. Cancelling it kept its admission charges and settled its scan and result costs at zero. Busy queues and a ledger full of unfinished jobs consumed no allowance. The fixture reached exactly 128 admitted calls. |
| Retained-event scans | Timeline, graph and status queries against a 4,097-event store consumed exactly 65,536 visits. Nonmatches and graph lookahead counted. An incomplete query returned a typed denial and withheld its data, including when the last query had only 4,095 visits left of its 4,096 maximum. |
| Result size | Multibyte UTF-8 fixtures exercised the 64 KiB result limit and the 1 MiB listener limit. An oversized result exposed no original payload and charged zero bytes. A subsequent result fitting the exact remaining balance succeeded. |
| Timeout and lookup | A running request outlived a two-second wait. Its first receipt reported unknown costs. When its oversized result arrived, `operations.get` reported one examined event, zero result bytes and a publication denial. A separate HTTP request finished after its 30-second wait and charged its 16 result bytes once. |
| Listener lifetime | A second `initialize` retained the first client's usage. At 1,024 requested event slots, the next timeline request received a denial before admission and earlier receipts remained readable. A job that finished after stop and restart left the new listener's four counters at zero. |

The MCP tool, observe HTTP and legacy HTTP suites passed 150, 98 and 29
checks respectively. The standalone Release operation ledger passed 35 checks,
and the Python oracle verified 12 serialized records. The MSVC AddressSanitizer
runtime stopped at `interception_win.cpp:193` before the ledger harness entered
`main`. Sanitized ledger execution on this host remains unverified. The Release
linker emitted the existing C4744 warning for `KmonHuntIndex::NextQueryEpoch`.

The full product self-test passed, including 3,048 command checks across
261 registered commands. The restricted-launch suite checked 70 CLI results
and the timeline suite passed 28 checks. The capability inventory passed
53 contracts across 261 command routes and matched the published support matrix.
Between 10:41 and 11:17 KST, the boot timestamp, three monitored services and
three firewall profiles matched the baseline. There were zero new bugcheck or
unexpected-restart events and zero new crash dumps. The final check found zero
listeners or HTTP registrations on port 51768, owned test processes, loaded
project drivers or leftover fixture files in the checked locations.

These checks cover listener accounting and retained queries. Live driver
or service status, kernel collection costs, per-principal authorization and
recovery of operation records across restarts require separate evidence.

## Loopback MCP observe sessions, 2026-11-18

On Windows **28000.3501 x64**, the Release `KnLiveDbg.exe` had SHA-256
`acb7cace985c0c3fcc96061353eb742a2487be5b0ae9711a932437e7229331fc`.
The HTTP fixtures used an authenticated HTTP.sys listener and a WinHTTP
client on loopback port 51768. [Observe session contract](MCP_SERVER_DESIGN.md#observe-sessions-on-current-main)

| Boundary | Observed result |
| --- | --- |
| Discovery and authorization | `--self-test mcp-observe` passed 55 checks. Discovery returned five tools, four resources and an empty prompt list. Requests for capture, export, collection control, unknown names and over-budget queries produced no queue work. The scope survived a repeated start and a stop request before the listener joined. |
| Retained reads | The loopback client received a timeline result and a completed operation receipt. In a separate 70-event store, `mcp-tools` checked default count, oldest/newest selection, filters, graph truncation and the 64-event limit. The event count and next ID stayed stable. The suite passed 139 checks. |
| Audit and transport | A stale session ID was refused. The request audit retained the policy decision and omitted the test argument marker, bearer password and protocol session ID. The legacy HTTP suite passed 29 checks, including its 68-tool and eight-resource discovery contracts. |
| Operation ledger | The standalone Release harness passed 25 checks. A Python oracle verified seven serialized states. The MSVC AddressSanitizer runtime stopped during interceptor initialization before the harness entered its tests. Sanitized execution on this host remains unverified. |
| Regression and cleanup | `--self-test all` passed, including 3,048 command checks across 261 registered commands. The restricted-launch regression checked 70 CLI results. After the tests, port 51768 had zero listeners and HTTP registrations. The owned fixture directories and audit files were gone. The boot timestamp and firewall profile settings matched the baseline. There were zero new bugcheck or unexpected-restart events and zero new crash dumps. |

The HTTP fixtures supplied synthetic engine jobs and used the real retained
timeline reader. Live driver and service status, per-principal isolation,
protected remote transport and cumulative collection budgets require separate
evidence. The Release linker also emitted the existing C4744 alignment warning
for `KmonHuntIndex::NextQueryEpoch`.

## Restricted offline and observe launches, 2026-11-18

On Windows **28000.3501 x64**, the Release `KnLiveDbg.exe` had SHA-256
`55001e7a92e9668d4905fcf99d0cef9be373e0b4178858824954e2e382bb51d2`.
The [launch regression](../tools/test-restricted-launch.py) checked 70 CLI
results through that executable.

| Boundary | Observed result |
| --- | --- |
| Dispatch before startup | Both modes refused the controller, collection, worker, mutation, MCP and remote requests tested. The two remote requests produced zero accepts at the loopback listener. The requested evidence store was absent. A misplaced selector returned a policy diagnostic before a legacy self-test could run. |
| Saved trace | The documented cmd.exe invocation and the inherited-handle query reproduced the legacy page, SHA-256 and cursor. A changed page limit invalidated the cursor. Replacing the pathname after opening the file preserved the original input. The parent's file position stayed at byte 7. |
| Input authority | A metadata-only handle, open writer, alternate stream, offline-marked file, NUL device and silent pipe were refused. A valid trace padded to exactly 2 MiB retained its digest. One extra byte made the same record unavailable. |
| Observe consent | The reported PID matched the launched process. The receipt charged one call for the 32 expected bytes and recorded possible residency effects. The native probe remained unattempted. Omitting consent, adding another argument or requesting the same read in offline mode was denied. |

The legacy trace oracle passed 93 controls. The standalone capability policy
passed 29 checks and reference blobs passed 26 checks plus their SHA-256 oracle.
The unprobed capability inventory reported 52 contracts and 261 command routes.
Its generated support matrix matched the checked-in copy. The full product
self-test passed, including 3,043 command checks across 261 registered routes.
At 09:46 KST the boot time and monitored services and firewall profiles matched
the 09:29 baseline. The system log showed no new bugcheck or unexpected restart.
There were no new dump files or remaining task processes, loaded drivers or
launch fixture directories in the checked locations.

These results cover the selected one-shot CLI operations on this host.
Kernel-side collection authority, authenticated remote sessions and durable
operation recovery remain open. The run used local NTFS fixtures and loopback
connection refusal. Deployment on network or cloud-backed storage and
system-wide egress isolation require separate evidence.

## Registered Windows acquisition attempts, 2026-11-18

On Windows **28000.3501 x64**, a pre-registered campaign reserved six slots.
The frozen snapshot contained five admissions, three job-bound workers and
four terminal outcomes. One admission had an unknown outcome and one slot
had never been admitted.

| Outcome in the frozen registry | Slots | Verified packages |
| --- | ---: | ---: |
| Published and passed | 1 | 1 |
| Executable unavailable before launch | 1 | 0 |
| Executable content differed from the plan | 1 | 0 |
| Supervisor and worker termination independently observed | 1 | 0 |
| Admitted with no terminal receipt or independent witness | 1 | 0 |
| Unadmitted | 1 | 0 |

Success was **1/5 per admission** and **1/6 per planned slot**. Evidence
survival was **1/1 acknowledged package**. That package reproduced 12/12
fixed and 20/22 changing process generations. A copy of the same snapshot
with its package missing still accounted for all six slots and five
admissions. It reported **0/1** evidence survival and withheld process metrics.

The successful run's job accounted for **42 processes**, with zero active
at the final query. It recorded 6.84375 seconds of user CPU, 2.625 seconds of
kernel CPU, 342,085,632 bytes of peak job memory, 99,298,082 bytes read and
1,412,265 bytes written. Admission to the terminal receipt took 19,844 ms.
These figures cover the assigned worker and descendants on this host.
Collector-only cost and incremental overhead require paired measurements.

The interruption controls waited for a live native observer and Python
subject in the worker's tree. Both supervisor terminations released the
pinned worker and descendants. The campaign credited owner loss only for
the slot whose independent observer recorded both original process handles
signaling. A separate 50 ms deadline terminated its job and recorded zero
active processes. An invalid executable retained Win32 **193** in the fixed
workload phase and the worker's OS exit code **3**.

The Release core validation passed. Campaign checks exercised concurrent
admission, a writer killed with an uncommitted SQLite transaction, frozen
snapshots before and after interruption, a valid package from another ticket,
and missing or altered evidence. Existing imported declarations, standalone
package replay and private publication checks passed. The [campaign contract](BENCHMARK_CORPUS.md#register-and-evaluate-repeated-acquisitions)
describes custody, outcome classification and measurement scope.

Core harness SHA-256 `229430912cc9021a9a6d75c234ab2e204b96475472fe6b5f6c11eccd7d744a7e`.
The **09:04 KST** host check found the same boot time as the pre-run baseline,
zero new BugCheck or unexpected restart events, zero new dumps and zero
remaining task processes or drivers. Monitored services and firewall profiles
matched the baseline. The temporary publication files and SQLite recovery
files had been cleaned up.
P16 remains open for calibrated overhead, externally grounded heldout
samples and independent tool comparisons.

## Offline replay of owned Windows module acquisitions, 2026-11-18

On Windows **28000.3501 x64**, a Release core observer recorded two owned
process workloads. After all children and the observer exited, the offline
evaluator opened the package using the pin returned at collection. It verified
the executable and controller bytes, reconciled each readiness witness with
its process handle and matched the two original observer streams to the
controller's request windows.

| Workload | In-scope generations | Admitted | Observed / all | Observed / observable | Unavailable | Missing | Successful walks / attempts |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Fixed | 12 | 12 | 12/12 | 12/12 | 0 | 0 | 128/128 |
| Changing | 22 | 21 | 20/22 | 20/20 | 1 | 1 | 127/128 |

The missing child exited before the first census. The unavailable child
exited between selection and dispatch. Both appear in the end-to-end
denominator. Each workload had one outside-job control, 16 censuses and zero
active job members after cleanup. Separately pinned observer and target
handles both signaled after abrupt controller termination. Repeated replay
of the final package produced byte-identical output.

The Release core validation passed, including the acquisition and replay
gate. Eight replay tests covered altered package contents, file sharing,
concurrent and interrupted writes, evidence ordering, generation fences,
failed attempts, terminal per-generation records and CLI error handling.
The original summary and private trace CLI modes also passed. The imported
evaluator passed 13 tests and the publication checker passed 14. A synthetic change to one fixed generation's
walks produced 11/12 end-to-end and 11/11 observable recall with one error.
The pre-revision JSON parser accepted 1,500 nesting levels on this Python
runtime. The shared decoder now enforces 128.

Core harness SHA-256 `1edbcab7993b61ed23ecead1262c1a302da63c3d45f51d362ff5d926d7be7b46`.
At **08:28 KST** the host retained its previous boot time, with zero new
BugCheck or unexpected restart events, new dumps, running task processes,
running task drivers or benchmark temporary files. The monitored services
and firewall profiles matched the pre-run baseline.
The recorded results cover one correlated owned development run. The
[replay contract](BENCHMARK_CORPUS.md#replay-an-owned-windows-acquisition)
defines the unit, evidence references and failure denominators. External
sample provenance, heldout evaluation, overhead measurements and independent
tool comparisons remain open under P16.

## Owned Windows process module workloads, 2026-11-18

On Windows **28000.3501**, an independent controller measured native Toolhelp
module observations for two private jobs. Each workload ran 16 inventories
with at least 25 ms between an admission and the next census. Child processes
reported their readiness, creation time, executable base and exit. The observer
used the shared module reader and scheduling code. A successful walk matched
the child's executable base and generation and reached normal enumeration end.
The [workload design](ARCHITECTURE.md#measuring-module-observation-intervals-on-windows)
defines the cohort, clock and censoring boundaries.

| Workload | Ready | Admitted | Observed at least once | Successful walks / attempts | Successful revisit intervals |
| --- | ---: | ---: | ---: | ---: | ---: |
| Fixed | 12 | 12 | 12 | 128 / 128 | 116 |
| Changing | 22 | 21 | 20 | 127 / 128 | 107 |

| Workload | Ready to first P99 (ms) | Admission to first P99 (ms) | Revisit P99 / maximum (ms) | Longest interval including lifetime boundaries (ms) |
| --- | ---: | ---: | ---: | ---: |
| Fixed | 3,718 | 63 | 156 / 156 | 3,718 |
| Changing | 5,734 | 875 | 1,375 / 1,375 | 5,734 |

The tables report one recorded run and use nearest-rank percentiles. Ready
time includes the wait while the controller starts the rest of the cohort.
The changing population included one exit before any census and one after
selection but before the scheduled read. Both lifetimes contributed to the
longest-interval calculation. Survivors contributed a right-censored tail
up to the workload cutoff. Three previously observed processes exited during
the changing workload and new processes joined. Each job had zero active
processes after cleanup. When the controller was forcibly terminated with a
cohort pending, an external supervisor confirmed termination of both the
observer and target using their original process handles.

The Release product's isolated `--self-test all` passed **3,043 command checks
across 261 routes**, with fixture cleanup and an empty working directory.
The `/W4 /WX` core suite passed the native workloads and the existing **817**
module-debt assertions. Public-content regression passed **13 tests**,
including renamed and partially written private workload transcripts.

Release product SHA-256 `c0dbb5a25db3c60ce1281ae56b6732409ada3f43470f8ed67072a0ad8679cf7f`. Core harness SHA-256 `601809e7d96200681ab83dd5dc7fb5e084f9c4b73289b83e01abdc6a762bdb24`.
Read-only host checks at **07:43 KST** found the previous boot time, no
new BugCheck or dump, and no running task process or driver. Service and
firewall state matched the baseline. The earlier ASan startup failure on this
host still limits sanitizer coverage.

P09 remains open for end-to-end discovery under host load, durable publication,
other sources and workload-specific SLOs. The observer ran in the core harness
with declared tiers and pacing. These measurements cover that workload.

## Process module observation debt, 2026-11-18

Current main schedules overdue Toolhelp module observations by process
generation. Successful observations require a complete module walk and a
matching generation before and after the walk. The census, acquisition and
retry rules are described in the [scheduler design](ARCHITECTURE.md#process-module-observation-debt).

On Windows **28000.3501**, the Release product and the `/W4 /WX` core harness
passed these checks.

- An independent model passed **817 assertions** on pending work, first
  observation, successful revisit, timing buckets, capacity loss and slot
  selection. It checked the production 12,288-generation ceiling, conflicting
  pins, PID reuse, access denial and cancellation. An unsupported generation
  stayed out of the extra slot after a later failure or invalid clock. A
  successful ordinary visit restored eligibility.
- Each synthetic workload ran **80 inventories and 640 visits**, including
  partial and capped inventories. All 16 offered slots in each run entered an
  inspection within the existing priority quotas. The model independently
  calculated the intervals below from acquisition times.

| Synthetic workload | First observations | Successful revisit intervals | Longest successful revisit (ms) |
| --- | ---: | ---: | ---: |
| Fixed | 24 | 536 | 59,990 |
| Growing | 92 | 481 | 170,000 |

- The product passed **25 native deep-inspection controls** and **21
  independent module-observation checks**. A real Toolhelp snapshot contained
  the test process's executable under the pinned creation time. A second
  acquisition produced one revisit. Mismatched inventory generations received
  no success, and cancellation preserved the prior receipt. Exceptions before
  and after acquisition produced
  the expected source outcomes, and the process handle count returned to its
  starting value.
- Inventory admission, deep scheduling and discovery passed their existing
  core checks. The Release binary passed the support-matrix check and isolated
  `--self-test all`, including **3,043 command checks across 261 routes**.
  The suite cleaned up its fixtures and left its working directory empty.
  Public-content regression passed **12 tests**.

Release product SHA-256 `b3fbcfda903509aa726a57425d8e5cdb0f92877e8cc6d022eb3ad71a26400c7b`. Core harness SHA-256 `8aefa91ae5910387cd5367a2385c584a4cbcb2a0dd907bcbb08a7f9fdef92fc5`.
Read-only host checks at **07:05 KST** found the previous boot time, no new
BugCheck or dump, and no running task driver or process. The service and
firewall settings matched the baseline. The previously recorded ASan startup
failure on this host still limits sanitizer coverage.

The native test covers the owned process. The scheduling intervals above use
a synthetic clock. P09 remains open for source-wide acquisition latency,
durable timing and the maximum unobserved interval on a measured host workload.

## Deep inspection above process inventory capacity, 2026-11-18

Current main reads the full process snapshot in bounded turns. On a complete
capped inventory, one PID from the snapshot, watch or suspect inputs receives
a deep slot within its existing priority quota. The first refused PID receives
that opportunity immediately. Later laps keep their initial upper PID so that
continued growth above it cannot postpone the return to lower PIDs. The cursor
advances when the reserved inspection passes its stop check. See the
[admission and inspection policy](ARCHITECTURE.md#deep-inspection-above-the-process-inventory-limits).

On Windows **28000.3501**, the Release product and the `/W4 /WX` core harness
passed the following checks.

- The independent full-population model passed **37,107 assertions in 12
  scenarios**. Fixed, growing and reordered populations ran for 96 inventories
  each with scaled limits of 8/14/18. The model checks the reserved PID, lap
  bound, eight-slot tier selection, ordinary cursors, PID reuse, partial walks,
  cancellation and faults. A displaced native row retained its pinned identity
  when a later watch or matching suspect admitted it.
- The inventory oracle passed **19,537 assertions**, including the production
  limits of **4,096 / 8,192 / 12,288**. It accounted for capacity events beyond
  the 32 recorded scopes and identified the displaced PID and generation after
  the sample filled. The existing deep and discovery core oracles passed
  **1,523 / 70,151** assertions.
- The product passed **13 native inventory / 17 deep dispatcher controls** and
  **6 / 28 independent checks**. A real Toolhelp walk with a single metadata
  slot returned the owned process with its pinned generation and image path.
  A deliberately rejected process generation spent its reservation on entry.
  An earlier callback and stop before entry preserved the previous position.
  Worker, analysis, reference, compiled-capability and support-matrix checks
  passed on the same binary.
- The isolated `--self-test all` passed, including **3,043 command checks /
  261 routes**. Its fixture cleanup passed and its working directory was empty.
  Public-content regression passed **12 tests**.

Release product SHA-256 `45f3af74edd5508835533bea488b3d0af0eaef72bd9d32ec71e10fa8f8ef7cea`. Core harness SHA-256 `20dd022a937f18422fcae4a1ec9e500c73e0a78a1d6076338ae482853d3d4c0f`.
Read-only host checks at **05:59 KST** found the previous boot time, no new
BugCheck or dump, and no running task driver or process. Service and firewall
settings matched the starting record. The previously recorded ASan startup
failure on this host still limits sanitizer coverage.

The 96-inventory runs used synthetic populations. A native inspection start or
generation rejection supplies an attempt time. Time to a successful observation
for each process generation and a maximum unobserved interval on a measured
host workload still require evidence. P09 remains open.

## Resumable deep process inspection checkpoint: 2026-11-18

After inventory and priority selection, user-hostility inspection now retains
the selected cohort and dispatches **one target per discovery turn**. The first
target waits for a new turn as well. Original selection time, target identities,
thread quotas and remaining work survive each return. Exceptions in a target
or its failure reporter cannot discard the tail. Returned, identity-rejected,
cancelled and faulted callbacks have separate counters and service samples;
none establishes target-qualified success. See
[resumable deep process inspections](ARCHITECTURE.md#resumable-deep-process-inspections).
This completes that implementation slice and does not complete P09 or the full
kernel-security design.

Review also moved layout-lead consumption after the process generation fence
following module enumeration. Rejected generations and earlier cancellation
retain their leads. Thread snapshot/process/thread handles now use automatic
cleanup on C++ exceptions. Stop, failed Start and restart release retained
cohort metadata after worker ownership ends. The existing attempt/cooldown
clock remains explicitly separate from successful target coverage.

Validation used Windows **28000.3501**, MSVC **14.44.35207** and SDK/WDK
**10.0.26100.0**, without loading a task driver or enabling Driver Verifier:

- The `/W4 /WX` shared-core build passed **13 deep-cohort scenarios** plus
  capacity/restart controls. The independent oracle passed **1,523 assertions**
  for exact per-target outcomes, original selection debt, one callback per
  turn, slow/faulting/rejected heads, failure-reporter exceptions, cancellation,
  reentrancy, clock reversal and outcome-specific timing distributions.
- The product passed **14 native controls / 25 independent assertions** using
  the actual discovery dispatcher. Two selected targets with deliberately
  wrong generations of the owned process are rejected in separate calls;
  the tail, original identities and layout leads remain intact between calls.
  Stop/restart and native thread snapshot/query paths leave the owned process's
  handle count unchanged. This checks generation rejection and thread-query
  ownership, not a complete successful deep inspection of a live target.
- Existing core inventory/discovery oracles passed **14,211 / 70,151
  assertions**, and the native inventory fixture passed **11 controls /
  4 independent assertions**. The worker fixture passed **15 controls /
  19 independent assertions**, including the separate native fixtures;
  its absent-binding worker still dispatches no native discovery phase.
  Product oracles passed **20 analysis / 968 image / 73 preparation /
  50 reference / 85 publication / 16 layout / 23 capture assertions** and
  **51 capability contracts / 261 command routes**. The support matrix matches
  compiled contracts. Public-content regression passed **12 tests**, including
  renamed UTF-8/UTF-16 private deep-cohort diagnostics.

The final isolated `--self-test all` passed **28 timeline / 102 MCP /
121 image-read / 319 image-scheduling / 39 preparation / 41 publication /
21 layout / 15 analysis-integration / 15 discovery-integration /
11 native inventory / 14 native deep-target / 564 console /
3,043 command-route / 68 remote / 4 connect-option checks**.
`owned_fixture_cleanup=passed` and the owned working directory was empty.
The final fixture scope field explicitly separates the worker's binding gate
from its nested native queries. Final review found no additional actionable
defects in the reviewed scope.

Final Release product SHA-256:
`06c783ef1c815da34f40d3851a375b0cfc50b3a9fe8c34819633b7ee14a16f8e`.
Shared KMON core harness SHA-256:
`dbc9e8a12e5011bc9efd3ac7860998865556cc645535188e1aa3667f174e8e5f`.
Existing C4244 conversion and C4744 alignment warnings remain. ASan remains
blocked by the previously recorded host startup interception failure; no new
ASan success is claimed.

Read-only host checks at **04:24 KST** found the same boot time and no new
reboot/BugCheck event, dump, task process, task driver, preparation/profile
receipt or owned writer/preparation temporary residue. The 33 completed parser
caches, BFE/mpssvc/EFS service states and firewall profiles match the preceding
checkpoint. No task driver was loaded and no Verifier, reboot or security
setting was changed during this stage.

These runtime diagnostics do not prove successful per-target debt, full native
inspection, individual native API latency, durable timing recovery or power
loss safety. A returned discovery phase can contain recorded target faults or
rejections. Native calls and within-target loops remain nonpreemptible. The
ordered user-group tail waits for its selected cohort, and snapshot admission
above the first 4,096 eligible targets is unchanged. Actual fixed/growing native
workload SLOs and whole-source maximum unobserved intervals remain open.

## Resumable user inventory checkpoint: 2026-11-18

The user-hostility inventory now resumes its owned Toolhelp snapshot, watched
PID queries and suspect merges across discovery turns, with a cooperative
**32-operation / 25 ms** allowance. `Continued` preserves the scanner phase and
original cycle due time while allowing other discovery groups to proceed;
continued service does not count as a returned scanner or completed cycle.
See [resumable user process inventory](ARCHITECTURE.md#resumable-user-process-inventory).
This completes the inventory slice and does not complete P09 or the full design.

Review retained the deep generation fence, pinned generation/path queries to
the same process handle, and prevented stale snapshot names from becoming
generation-bound image paths. It also fixed deletion of layout leads/page state
admitted while an older inventory was paused. Partial or unknown-generation
inventory results cannot retire pending layout leads. Stop, failed Start,
restart and exceptions close the retained snapshot. Truncation diagnostics now
state the actual deep-scan limit of eight targets.

On Windows **28000.3501**, MSVC **14.44.35207**, SDK/WDK **10.0.26100.0**:

- The `/W4 /WX` shared-core build passed, including **14 inventory scenarios**,
  **7 retirement controls** and the existing **369 discovery / 423 analysis /
  32,796 reference / 521 publication / 130 capture / 835 execution** controls.
- The independent inventory oracle passed **14,211 assertions** for exact
  target/generation contents, duplicate/excluded rows, all three capacity
  limits, fast/slow sources, partial walks, faults, cancellation, reversed
  clocks, operation bounds and handle ownership. The discovery oracle passed
  **70,151 assertions** across **17 scenarios**, including ordinary and
  overrunning continuations, exact distributions, original debt and peer work.
- The product passed **11 native inventory controls / 4 independent
  assertions**, using actual Toolhelp snapshots and read-only process queries.
  It verifies the current process's pinned path/generation, retained snapshot
  validity, cancellation, restart and actual Stop cleanup. Forced boundary
  clocks are synthetic; these controls do not establish a native latency SLO.
- The actual worker fixture passed **14 controls / 19 independent assertions**,
  including the separate native inventory fixture. Its absent-binding worker
  still dispatches none of the 26 native discovery phases. Product oracles
  passed **20 analysis / 968 image / 73 preparation / 50 reference /
  85 publication / 16 layout / 23 capture assertions** and **51 capability
  contracts / 261 command routes**. Public-content regression passed **12 tests**,
  including renamed UTF-8/UTF-16 private inventory diagnostics.

The isolated `--self-test all` passed **28 timeline / 102 MCP / 121 image-read /
319 image-scheduling / 39 preparation / 41 publication / 21 layout /
15 analysis-integration / 14 discovery-integration / 11 native inventory /
564 console / 3,043 command-route / 68 remote / 4 connect-option checks**,
with `owned_fixture_cleanup=passed` and an empty owned working directory.
Final review found no additional actionable defects in the reviewed scope.

Final Release product SHA-256:
`21ef24ad75785f674cf0d90ec36f0a22c75df375b69898386e4cd83e38334f02`.
Shared KMON core harness SHA-256:
`852a7c899022ce517dcbfcf3792396f3790409356f454129d6fce711d63be1fb`.
Existing C4244 conversion and C4744 alignment warnings remain. ASan remains
blocked by the previously recorded host startup interception failure; no new
ASan success is claimed.

Read-only host checks at **03:59 KST** found the same boot time and no new
reboot/BugCheck event, dump, task process, task driver, preparation/profile
receipt or owned writer/preparation temporary residue. The 33 completed parser
caches, BFE/mpssvc/EFS service states and firewall profiles match the preceding
checkpoint. No task driver was loaded and no Verifier, reboot or security
setting was changed during this stage.

Private inventory and discovery clocks are runtime diagnostics, not proof of
target-qualified success, individual native API latency, durable recovery or
power loss safety. Native calls and input copying can overrun. The ordered user
tail waits for inventory completion and up to eight synchronous deep scans.
Snapshot admission still favors its first 4,096 eligible targets; fairness above
that cap, finer deep-scan continuation, source-wide timing, fixed/growing native
workload SLOs and maximum unobserved intervals remain open.

## Resumable discovery scheduling checkpoint: 2026-11-18

The worker now rotates 26 scanner phases across ten discovery groups, preserving
each group's order and unfinished cursor. It gives discovery a cooperative
250 ms turn that includes interleaved analysis service, separately from the
initial analysis turn. Periodic due clocks and coalesced urgent requests remain
distinct. A request admitted during an active cycle survives completion, and a
repeatedly failing scanner cannot indefinitely restart its group's head. See
[resumable discovery scheduling](ARCHITECTURE.md#resumable-discovery-scheduling).
This completes that implementation slice; it does not complete P09 or the full
kernel-security design.

Review also isolated the initial analysis and discovery boundaries: a persistent
analysis exception previously prevented discovery from being called. Both
boundaries now run independently and retain the worker's idle delay after
exceptions. Cancellation between selection and actual scanner entry retains the
selected phase and its original cycle debt, instead of counting an unentered
scanner as returned. Clock reversal across turns cannot wrap partial-cycle
durations. Session reset clears the new state after worker join.

Private `kn.discovery_scheduling.v1` runtime diagnostics separate phase
attempts/returns/faults/cancellations, unfinished cycles, requests, due-to-first
dispatch, due-to-cycle return/failure and actual overruns. These are scheduler
clocks, not successful target revisits, native API latency or a durable timing
journal. A scanner can return with unavailable or partial source evidence.
Scanner-internal loops, nested analysis and native calls remain nonpreemptible;
the policy does not enforce a hard deadline or a whole-worker 250 ms bound.

Validation used Windows build **28000.3501**, MSVC **14.44.35207** and SDK/WDK
**10.0.26100.0**, without loading a task driver or enabling Driver Verifier.
The core harness built under `/W4 /WX` and passed **369 discovery checks**.
The independent discovery oracle passed **34,098 assertions** across 15 synthetic
rotation/flood/churn/binding, mid-cycle request, repeated-head-fault, slow-call,
analysis-yield-fault, stop/cancel, reentrant, clock-reversal, final-phase-overrun
and depletion scenarios. It independently reconstructs group/phase queues,
request retention, clocks, exact counters and ordered-sample histograms.

The product's actual worker passed **13 controls** and **19 independent
assertions** with an unopened device and owned mapper/user requests. The fixture
observes an actual completed worker turn before requesting stop and joining;
all 26 native discovery phases remain undispatched at the binding gate. The
actual scanner entry also rejects a raced stop before setup. This validates the
worker/gate boundary, not loaded-native scanner workloads or measured SLOs.
Affected product oracles passed **20 analysis / 968 image / 73 preparation /
50 reference / 85 publication / 16 layout / 23 capture assertions**.

The final isolated `--self-test all` passed **28 timeline / 102 MCP /
121 KMON image-read / 319 image-scheduling / 39 image-preparation /
41 publication-writer / 21 layout-scheduler / 15 analysis-integration /
13 discovery-integration / 564 console / 3,043 command-route / 68 remote /
4 connect-option checks**, with `owned_fixture_cleanup=passed`.
Existing shared-core controls passed, including independent **6,722 analysis /
12,989 reference / 2,394 publication / 10 execution assertions**. Compiled
capabilities passed **51 contracts / 261 command routes** and the support matrix
was refreshed. The public-content scanner regression passed **12 tests**,
including renamed UTF-8/UTF-16 discovery diagnostics.
Final review found no additional actionable defects in the reviewed scope.

Final Release product SHA-256:
`3cd2acad15230eca6acb8846dd1d72cff7686e77965a93292b91adcb44da97f9`.
Shared KMON core harness SHA-256:
`ab4d24e6d8770cc54cf0f65097e424facec3c8909914b84d925b6851b37ac8b7`.
Existing alignment warnings remain. ASan remains blocked by the previously
recorded host startup interception failure; no new ASan success is claimed.
Scanner-internal continuation, successful per-target debt, source-wide timing,
persisted timing recovery, native workloads, maximum unobserved intervals and
durability under media/power loss remain open.

At **03:30 KST**, boot time remained **12:49:00.5 KST on November 17**. No new
reboot/BugCheck events, dump files, task processes/drivers or owned temporary
writer/preparation fixtures remained after validation. The 33 completed parser
caches, firewall profiles and BFE/mpssvc automatic-running and EFS manual-running
service states matched the preceding shared-analysis checkpoint.

## Shared analysis scheduling checkpoint: 2026-11-18

Nine analysis stages now share a cooperative 250 ms turn, at most 100 ms per
requested slice, and a cursor that survives budget exhaustion, exceptions and
slow native calls. Persistent reference/event pressure no longer vetoes image
continuation. Ingestion consumes one item at a time; pipeline events and captured
regions have separate turns. Original target identity/content fences, per-item
debt, source gates and explicit shutdown drains remain in place. See
[shared analysis scheduling](ARCHITECTURE.md#shared-analysis-scheduling).
This completes that implementation slice; it does not complete P09 or the full
kernel-security design.

Private `kn.analysis_scheduling.v1` diagnostics distinguish backlog/dependency,
dispatch/return/fault, service/gap distributions, ready-work deferrals and actual
stage/turn overruns. Backlog age starts at the first scheduler observation of a
continuous backlog. Counts describe service opportunities, not successful target
observations or source-wide freshness. They are runtime diagnostics, not a
durable timing journal. Native calls, individual handlers, final fences, bulk
scanners outside safe boundaries and shutdown can exceed or bypass these normal
cooperative allowances. No hard deadline or native workload SLO is claimed.

Review preserved minimum image progress when native setup has already consumed
the caller's allowance. Otherwise slow setup could repeatedly skip the verifier.
An actual prepared comparison with an expired caller clock still reads its
minimum page, preserves final reference fences and records the original overrun.
Invalid clock order stops later stage dispatch without fabricating a duration;
last-stage overruns are retained even when no further selection occurs.

Validation used Windows build **28000.3501**, MSVC **14.44.35207** and SDK/WDK
**10.0.26100.0**, without loading a task driver or enabling Driver Verifier.
The core harness built under `/W4 /WX` and passed **423 analysis checks**.
The independent analysis oracle passed **6,722 assertions** across 12 synthetic
fixed/growing, churn, blocked/rejoining, due-clock, slow/fault/stop/reentrant,
clock-reversal, final-stage-overrun and depletion scenarios. It checks dispatch
opportunities, remaining allowances, exact counters and independently computed
histograms. These clocks do not represent measured native workload latency.

The product's actual dispatcher passed **15 owned controls** and **20 independent
assertions**: 1,600 live and 1,600 TI records, zero/count-limited allowances,
remaining queue preservation, guard-preserving mapping qualification, unavailable
source gates, actual coverage diagnostics, stop and reset. Product oracles also
passed **968 image / 73 preparation / 50 reference / 85 publication / 16 layout /
23 capture assertions**. Compiled capabilities passed **50 contracts / 261
command routes** and the generated support matrix was refreshed.

The final isolated `--self-test all` passed **28 timeline / 102 MCP /
121 KMON image-read / 319 image-scheduling / 39 image-preparation /
41 publication-writer / 21 layout-scheduler / 15 analysis-integration /
564 console / 3,043 command-route / 68 remote / 4 connect-option checks**, with
`owned_fixture_cleanup=passed`. The shared core also passed the existing capture,
reference, publication, execution, hunting, page, ordering, false-positive and
native image/handle controls, including independent **12,989 reference / 2,394
publication / 10 execution assertions**. The public-content scanner regression
passed **12 tests**, including renamed UTF-8/UTF-16 analysis diagnostics.
Final review found no additional actionable defects in the reviewed scope.

Final Release product SHA-256:
`3ea9efd5144db495af1feb308a4efd9c95c566975b1354c11905b56bdec46b12`.
Shared KMON core harness SHA-256:
`65c5ac537b5811f7b80ac1dba492f5cb64485e6651c0535412b7f82b5bc2be0b`.
Existing alignment warnings remain. ASan remains blocked by the previously
recorded host startup interception failure; no new ASan success is claimed.
Source-wide collection timing, persisted timing recovery, deeper dependency
propagation, native API latency, workload-specific maximum unobserved intervals
and durability under media/power loss remain open.

At **02:52 KST**, boot time remained **12:49:00.5 KST on November 17**. No new
reboot/BugCheck events, dump files, task processes/drivers or owned temporary
writer/preparation fixtures remained after validation. The 33 completed parser
caches, firewall profiles and BFE/mpssvc automatic-running and EFS manual-running
service states matched the preceding collection-timing checkpoint.

## Collection publication timing checkpoint: 2026-11-18

The capture writer now links known local acquisition windows to actual
sweep-flush, evidence-ledger, IRP-ledger and image-journal closing operations.
It distinguishes incomplete, empty, complete, partial and failed collections,
without turning unknown origins or successful closure after failed work into
successful acquisition latency. See
[collection publication timing](ARCHITECTURE.md#collection-publication-timing).
This completes that implementation slice; it does not complete P09 or the full
kernel-security design.

The private `kn.collection_timing.v1` report is a runtime diagnostic, not a new
journal member. Original ledgers, journal recovery, file formats and hashes
retain their contracts. Captured pages still have no collection ledger, and
event loss or a crash can lose timing diagnostics. Source-wide observation
coverage, other stage budgets/dependencies, measured native workload SLOs and
durability under media/power loss remain open.

Validation used Windows build **28000.3501**, MSVC **14.44.35207** and SDK/WDK
**10.0.26100.0**, without loading a task driver or enabling Driver Verifier.
The core harness built under `/W4 /WX`; the independent publication oracle
passed **2,394 assertions**, including 19 collection scenarios. Controls cover
unknown/invalid clocks, zero ticks, out-of-order acquisition, unprocessed or
late admissions, rejection, optional IRP, auxiliary loss and duplicate closure.
The shared suite also passed **521 publication / 32,796 reference / 130 capture /
835 execution / 11,345 hunting checks**, native image/handle/relocation controls,
and independent **12,989 reference / 10 execution assertions**.

Review separated previous job artifacts from closing artifacts, so failed
closure cannot become partial closure merely because an earlier file exists.
Reference/recipe/sweep-only preservation now keeps the whole publication result
partial even when primary files and all closing writes fail. A full-suite run
also exposed a pre-existing preparation-test race: a fast result could be
consumed in its first scan, leaving the test waiting on ticket zero. Per-load
gates now require observed admission before releasing native work; the original
lease, observation, failure and shutdown assertions remain intact.

The final product's publication oracle passed **85 assertions** and the actual
writer passed **41 checks**. Owned controls compare timing with offline journal
recovery, observe completed jobs before writer stop, and exercise empty
collections, successful closure after a failed page, file-only failed closure,
no saved files, and reference-only preservation. The preparation oracle passed
**73 assertions** after the synchronization fix.

The final isolated `--self-test all` passed **28 timeline / 102 MCP /
121 KMON image-read / 319 image-scheduling / 38 image-preparation /
41 publication-writer / 21 layout-scheduler / 564 console /
3,043 command-route / 68 remote / 4 connect-option checks**, with
`owned_fixture_cleanup=passed`. The public-content scanner regression passed
**12 tests**, including renamed UTF-8/UTF-16 collection diagnostics.
Final review found no additional actionable defects in the reviewed scope.

Final Release product SHA-256:
`a3915ff6677b51824b4d2b5064bc1d96d65af1e86a89a5afe8f859a3e72cd588`.
Shared KMON core harness SHA-256:
`47af763b444adb4fea86d8df60cb37962ac7d0cf166ce2dd90005f2f33652ef5`.
Existing alignment warnings remain. ASan remains blocked by the previously
recorded host startup interception failure; no new ASan success is claimed.

At **02:18 KST**, boot time remained **12:49:00.5 KST on November 17**. No new
reboot/BugCheck events, dump files, task processes/drivers or owned temporary
writer/preparation fixtures remained after validation. The 33 completed parser
caches, firewall profiles and BFE/mpssvc automatic-running and EFS manual-running
service states matched the preceding content-preparation checkpoint.

## Image reference content preparation checkpoint: 2026-11-18

Recorded image comparisons now prepare their exact-file lease, original bytes
and hash on dedicated content workers, separately from metadata preparation.
The consumer takes a matching ticket, keeps the original final content and
identity fences, and releases source handles before publication. Unused ready
leases expire cooperatively. See
[reference content preparation](ARCHITECTURE.md#asynchronous-image-reference-content-preparation).
This completes that implementation slice; it does not complete P09 or the full
kernel-security design.

Validation used Windows build **28000.3501**, MSVC **14.44.35207** and SDK/WDK
**10.0.26100.0**, without loading a task driver or enabling Driver Verifier:

- The preparation harness built under `/W4 /WX`; its independent Python oracle
  passed **74 assertions**. New controls cover exact-ticket consumption, native
  file write exclusion, source-handle release while immutable bytes survive,
  oversized unretained leases, cancellation and mode reset. Idle expiry is
  observed through file write availability before querying the engine again.
  Existing admission, dispatch, result-bound and shutdown controls also passed.
- The actual `--self-test image-preparation` passed **36 checks** and its oracle
  passed **73**. Content controls observe another subject's preparation and
  target comparison beside a held worker, original bytes reaching the writer
  queue after the final content fence, source deletion before publication,
  native open failure after success, stale episodes and two-running/six-queued
  shutdown. Metadata controls remain in the same suite.
- Reference blob validation passed **26 native checks** and its independent
  SHA-256/cleanup oracle, including three full read/hash chunks and a final tail.
  Shared-verifier slice controls passed **484 native / 385 slice / 270 sweep /
  1,414 graph / 699 scope-publication / 868 authorized-change checks**. The
  retained-byte assertions were preserved. The harness did not exercise its
  ancestor-switch control; no new claim is made for that race or journal mode.
- Shared KMON core validation passed its image/relocation/coverage, routing,
  scheduling and hunting checks under `/W4 /WX`, including **32,796 reference /
  521 publication / 11,345 hunting checks** and independent **12,989 reference /
  2,284 publication assertions**. Product image/reference/capture/publication/
  layout oracles passed **968 / 50 / 23 / 43 / 16 assertions**.
- The final isolated `--self-test all` passed **28 timeline / 102 MCP /
  121 KMON image-read / 319 image-scheduling / 36 image-preparation /
  30 publication-writer / 21 layout-scheduler / 564 console /
  3,043 command-route / 68 remote / 4 connect-option checks**, and reported
  successful owned pipeline-fixture cleanup. Compiled capabilities expose
  **49 contracts / 261 routes**; the generated support matrix matched.

Review fixed shutdown consumption that could rewrite a prior content success,
and kept tickets removed during stop out of expiry accounting. An initial
diagnostic expansion failed the existing 64-scope control; null content state
before admission restored it without increasing the size limit or weakening
assertions. The final host audit also found that an existing pipeline fixture
removed only top-level files. It now destroys its monitor/store leases before
removing its verified owned tree and fails if cleanup is incomplete. The
pre-fix owned corpus was retained privately for inspection; subsequent validation
removed its newly created temporary tree.

Final review found no additional actionable defects in the reviewed scope.
Final Release product SHA-256:
`744461ec74634f830ace6e60d74e1872f45dcaf601343300107ad5a032ff6e98`.
Preparation harness SHA-256:
`47d77f5434a5642bd145fba711e2ed0d993c3a1c32571fc7cb70a3a215c798e3`.
Reference blob harness SHA-256:
`b67d77f10da1c4fbd1d38635cfc46fa7de8f79913d80c6e587f0f7686f596571`.
Shared KMON core harness SHA-256:
`d413d7bd0a0f0450d4f2e27ea9015aa8ed5b306aff3634155029e465faac1625`.
Shared-verifier slice harness SHA-256:
`6863c95bce1ce5062fe333b7b15211f1af47c4bb75f8c66f80d240d6aebbbf0d`.
The product build retained existing fixture conversion/alignment warnings.
ASan remains blocked by the previously recorded host startup interception
failure; no new ASan success is claimed.

At **01:38 KST**, boot time remained **12:49:00.5 KST on November 17**. No new
reboot/BugCheck events or dump files appeared after the metadata checkpoint.
No task process/driver, owned temporary preparation/writer fixture or parser
preparation/profile residue remained. The 33 completed parser caches,
BFE/mpssvc, firewall profiles and EFS running/manual baseline were unchanged.

These results cover asynchronous content retention and per-comparison source
ownership, not a measured workload SLO. Alias/cache opens, page reads and final
file/content/target fences remain synchronous. Native calls and handle closure
have no hard deadline; blocked native-I/O cancellation latency and native
thread-creation exhaustion were not injected. Generic stage budgets/dependencies,
whole-collection timing and whole-source maximum unobserved intervals remain open.

## Image reference metadata preparation checkpoint: 2026-11-18

PE metadata parsing and executable sweep-range construction now run on two
dedicated workers. Admission includes queued, running and ready work, with
process quotas, fair dispatch and bounded completion slots. Results apply only
to their original ticket, process identity and work episode. See
[reference metadata preparation](ARCHITECTURE.md#asynchronous-image-reference-metadata-preparation).
This completes that implementation slice; it does not complete P09 or the full
kernel-security design.

Validation used Windows build **28000.3501**, MSVC **14.44.35207** and SDK/WDK
**10.0.26100.0**, without loading a task driver or enabling Driver Verifier:

- The preparation harness built under `/W4 /WX`; its independent Python oracle
  passed **56 assertions**. Controls cover 64 admitted owners, per-process
  limits, four completion slots, queued/ready abandonment, native metadata
  parsing, cancellation scope, loader exceptions and process-generation reuse.
  A deque model checks the observed fixed-cohort dispatch order. Shutdown begins
  after observing two active workers and 62 queued jobs, then joins every owner.
- The actual `--self-test image-preparation` passed **21 checks**; its JSON/CLI
  oracle passed **38**. Owned files, explicit worker gates and synthetic target
  bytes exercise progress beside a held worker, pending-path alias sharing,
  replacement after readiness but before a target read, stale episode rejection
  and failure after prior success. Actual monitor stop observes two running and
  six queued requests, then leaves no resident work or active image tickets.
- Review fixed duplicate pending preparation through different paths to the
  same full file ID, retained original admission clocks, and kept cancellation
  separate from the previous completed outcome and success. Allocation rollback
  preserves existing subject queues; reporting reads mutable worker output only
  after publication. Partial-start cleanup closes admission and joins started
  threads; native thread-creation exhaustion was not injected.
- Shared-parser layout validation passed **1,017 scheduling / 105,120 core /
  7,819 independent-model checks**. Existing image/reference/capture/publication/
  layout oracles passed **966 / 50 / 23 / 43 / 16 assertions**. The final isolated
  `--self-test all` passed **28 timeline / 102 MCP / 121 KMON image-read /
  319 image-scheduling / 21 image-preparation / 30 publication-writer /
  21 layout-scheduler / 564 console / 3,043 command-route / 68 remote /
  4 connect-option checks**. Compiled capabilities exposed **48 contracts /
  261 routes**; the generated support matrix matched. Public-content scanner
  tests passed **12**.

Final review found no additional actionable defects in the reviewed scope.
Release product SHA-256:
`d8c9801997e0b1c660e0a48a3176ebb2c79682bab51d9022ce6e32f857168b5a`.
Preparation harness SHA-256:
`b1a45f43b1243692115b8e190f1ffb81306d1c435f2accedc7fd858730009128`.
Shared-parser layout harness SHA-256:
`2fd49bdb573f7b1f508f8e68b5bea89213ed50edaea7bb6d5bba8f4a348a4226`.
The product build retained existing fixture conversion/alignment warnings.
ASan remains blocked by the previously recorded host startup interception
failure; no new ASan success is claimed.

At **00:50 KST**, boot time remained **12:49:00.5 KST on November 17**. No new
reboot/BugCheck events or dump files appeared after the layout checkpoint.
No task process/driver, owned writer fixture, or parser preparation/profile
residue remained. The 33 completed parser caches, BFE/mpssvc, firewall profiles
and EFS running/manual baseline were unchanged.

These results cover metadata preparation, not live byte qualification or
whole-source fairness. Reference content retention/hashing, alias/rescan opens
and final identity/content fences remain synchronous. The prepared-storage
estimate excludes parser intermediates and allocator overhead. Native calls can
still block both workers; cancellation requests have no hard completion bound.
Full asynchronous reference acquisition, generic stage budgets/dependencies,
whole-collection timing, native workload SLOs and maximum unobserved intervals
remain open.

## Layout scheduling checkpoint: 2026-11-17

Layout collection now rotates an explicit process ring with bounded oldest-work
loans. Verification preserves the original observation, queue time and expiry,
uses process/class quotas, and separates mapping qualification from byte reads
and handler completion. See
[layout scheduling](ARCHITECTURE.md#layout-collection-and-verification-scheduling).
This completes that implementation slice; it does not complete P09 or the full
kernel-security design.

Validation used Windows build **28000.3501**, MSVC **14.44.35207** and SDK/WDK
**10.0.26100.0**, without loading a task driver or enabling Driver Verifier:

- The layout harness built and ran under `/W4 /WX`: **1,017 scheduling checks**,
  **105,120 layout-core checks** and **7,819 independent Python assertions**
  passed. Fixed, growing, flooded and removed/reused populations exercise the
  production selectors. The model verifies that later arrivals do not extend
  existing waiters' bounds. Controls cover class/process limits, original
  clocks, observed concurrent reporting, bounded history and escaped details.
- A controlled 4,096-entry source population preserves the first deferred
  discovery until a slot becomes available. A failed collection retains its
  original due time and previous successful snapshot. This is a capacity
  control, not a 4,096-process native workload result.
- The actual `--self-test layout-scheduler` passed **21 checks** and its JSON/CLI
  oracle passed **16**. Owned native mappings exercise guard preservation,
  original expiry, stale identity, source-held fresh retry, normal/shutdown
  separation and a completed layout sweep. Metadata qualification performs no
  byte capture in these controls and does not consume the guard page.
- Adversarial review fixed duplicate replacement that renewed original clocks,
  and retained a newer source observation while its expired original awaits
  accounting. Busy originals also refuse replacement. Exact optional identity
  assertions prevent an unknown assertion from joining contradictory known
  identities. Allocation failure rollback keeps queue membership consistent.
- Existing image/reference/capture/publication scheduling oracles passed
  **966 / 50 / 23 / 43 assertions**. Isolated `--self-test all` reported
  **28 timeline / 102 MCP / 121 KMON image-read / 319 image-scheduling /
  30 publication-writer / 21 layout-scheduler / 564 console / 3,043 command-route /
  68 remote / 4 connect-option checks**, with no reported failures. Compiled
  capabilities exposed **47 contracts / 261 routes**; the generated support
  matrix matched. Public-content scanner tests passed **12**, and mapped-name
  regression tests passed **8**.

Final review found no additional actionable defects in the reviewed scope.
Release product SHA-256:
`e41e0e39d143a499699c1f30ac1dded079b53a7312baf7a075e4f81898df5706`.
Layout harness SHA-256:
`4d2caac93d679308f8510c95f37f6de1d4f9d09758839ec355b8973a01de0274`.
The product build retained existing fixture conversion/alignment warnings.
ASan remains blocked by the previously recorded host startup interception
failure; no new ASan success is claimed.

At **23:42 KST**, boot time remained **12:49:00.5 KST**. No new
reboot/BugCheck events or dump files appeared after the publication checkpoint.
No task process/driver, owned writer fixture, or parser preparation/profile
residue remained. The 33 completed parser caches, BFE/mpssvc, firewall profiles
and EFS running/manual baseline were unchanged.

These results qualify completed non-atomic layout sweeps and mapping metadata,
not mapping lifetimes, unseen identical reuse or code integrity. Cooperative
slices can overrun inside synchronous native calls or callbacks. Asynchronous
reference preparation, generic stage budgets/dependencies, whole-collection
timing, native workload SLOs and whole-source maximum unobserved intervals remain
open. No shutdown source sweep or full P09 completion is claimed.

## Publication scheduling checkpoint: 2026-11-17

The writer now rotates image, evidence, IRP and byte-page families with bounded
oldest-queue loans. It retains original acquisition windows and distinguishes
queue/service time, primary file publication, journal commit, partial/failed
outcomes and shutdown samples. See
[publication scheduling](ARCHITECTURE.md#publication-scheduling-and-completion-timing).
This completes that implementation slice; it does not complete P09 or the full
kernel-security design.

Validation used Windows build **28000.3501**, MSVC **14.44.35207** and SDK/WDK
**10.0.26100.0**, without loading a task driver or enabling Driver Verifier:

- The core harness built and ran under `/W4 /WX`, including **521 publication
  checks** for bounded loans, fairness, unknown/invalid clocks, outcome
  separation, observed reader/writer overlap and reset. An independent Python
  deque model passed **2,284 assertions** over fixed, growing and cleared/reused
  queues. Existing core checks and execution/reference oracles passed. The
  wrapper's Python lookup initially hit the Windows alias; its three oracles
  then passed using the bundled interpreter explicitly, against the same binary.
- The actual `--self-test publication-scheduler` writer passed **30 checks**;
  its independent JSON/CLI oracle passed **43**. Owned native page/bundle reads
  and synthetic image/IRP inputs exercised all four production queues after
  original memory and the reference file were removed. A blocked journal left
  the original file as partial; a page budget failure stayed in the failed
  shutdown population. Completion was observed before normal writer stop.
- Adversarial review fixed a stale empty dispatch snapshot that could miss a
  final enqueue before the producer-stop signal. The writer now observes that
  signal before taking its final empty-queue snapshot. Controls cover pre-join,
  stale-empty and drained states. The partial-start failure path now joins
  producers before stopping the writer; that ordering was traced in code,
  without injecting native thread-creation exhaustion. Receipt ID formatting
  also stays inside guarded diagnostic construction after publication.
- Existing image scheduling passed **966 assertions**, reference scheduling
  **50** and capture scheduling **23**. The isolated product `--self-test all`
  passed **28 timeline / 102 MCP / 121 KMON image-read / 319 image-scheduling /
  30 publication-writer / 564 console / 3,043 command-route / 68 remote /
  4 connect-option checks**. Compiled capabilities exposed **46 contracts /
  261 routes**, the generated support matrix matched, and the public-content
  scanner's **12 tests** passed.

Final review found no additional actionable defects in the reviewed scope.
Release product SHA-256:
`007f139b30f02ea859c1aea8f6532cf7ce101b2c0110946bc2e9ce751575f751`.
Core harness SHA-256:
`c1019d6fbfebfda68829043c1ec6f87f0e67a187bc04d60d253fd05c5cf422c4`.
The product build retained existing fixture conversion/alignment warnings.
ASan remains blocked by the previously recorded host startup interception
failure; no new ASan success is claimed.

At **22:33 KST**, boot time remained **12:49:00.5 KST**. No new
reboot/BugCheck events or dump files appeared after the previous checkpoint.
No task process/driver, owned writer fixture, or parser preparation/profile
residue remained. The 33 completed parser caches, BFE/mpssvc, firewall profiles
and EFS running/manual baseline were unchanged.

These are collector acquisition-window and publication-API observations, not
individual native read latency or media/power-loss guarantees. Image/IRP primary
files and journal members remain distinct from final collection closure and
semantic claim qualification. Layout scheduling, asynchronous reference
preparation, generic pipeline budgets/dependencies, whole-collection timing,
native workloads, measured SLOs and whole-source maximum unobserved intervals
remain open.

## Image observation scheduling checkpoint: 2026-11-17

Image work now preserves discovery/pending ages, separates attempted and
successful slices from gap-free traversals, retries unavailable references after
the existing cooldown, and grants bounded debt-priority turns within ordinary
rotation. The cooperative 25 ms budget includes reference lookup; stage and
whole-turn distributions retain minimum-progress and final-fence overruns.
See [image observation scheduling](ARCHITECTURE.md#image-observation-scheduling).
This completes that implementation slice; it does not complete P09 or the full
kernel-security design.

Validation used Windows build **28000.3501**, MSVC **14.44.35207** and SDK/WDK
**10.0.26100.0**, without loading a task driver or enabling Driver Verifier:

- `tools/validate-kmon-core.ps1` passed under `/W4 /WX`, including new controls
  for an already-spent preparation budget, minimum one-page progress, retained
  content rechecks, cursor continuation and an invalid budget clock. Existing
  reference/capture, execution, image, branch-chain and hunting controls passed.
- `tools/test-image-scheduling.py --exe` passed **966 assertions** against the
  production `--self-test image-scheduler` entry. Its independent model checked
  actual selector sequences for fixed, growing and delete/reuse cohorts with a
  permanently failing oldest entry. Owned file/synthetic target controls covered
  partial progress, failed reads, reference replacement, discovery preservation,
  cooldown/recovery, bounded exact scope details and invalid clocks.
- An initial fixture incorrectly expected a stopped read to succeed. The
  existing router correctly cancelled it. Final controls explicitly require no
  target call or success renewal after cancellation, a reset partial cursor, and
  two newly acquired pages before the replacement episode can complete. The
  production cancellation gate was preserved.
- Existing product reference scheduling passed **50 checks** and capture
  scheduling passed **23**. The isolated final product `--self-test all` passed
  **28 timeline / 102 MCP / 121 KMON image-read / 319 image-scheduling /
  564 console / 3,043 command-route / 68 remote / 4 connect-option checks**.
  Compiled capabilities exposed **45 contracts / 261 routes**; the generated
  support matrix matched and the publication scanner's **12 tests** passed.

Adversarial review also guarded fault/invalid-clock paths against inheriting a
previous completed traversal, kept successful-slice and gap-free episode IDs
separate, and bounded debt loans without advancing the ordinary process cursor.
Timing histograms remain on the heap with a compile-time size bound. No further
actionable defects were found in the reviewed scope.

Final Release product SHA-256:
`f6ed66694f5cb21e96181101a3035b4eea3bae41da0ceb71007a94501f005529`.
Core harness SHA-256:
`d268502371fe38ab9cde0f286d385c71bbf05a5c76991470618f86b0c9240e15`.
The product build retained the existing C4244 fixture conversion and C4744
alignment warnings. ASan remains blocked by the previously recorded startup
interception failure on this host; no new ASan success is claimed.

At **21:46 KST**, boot time remained **12:49:00.5 KST**. There were no new
reboot/BugCheck events or dump files since the previous checkpoint, and no task
process/driver or parser preparation/profile residue. The 33 completed parser
caches, BFE/mpssvc, firewall profiles and EFS running/manual baseline were
unchanged. Native-driver workloads, asynchronous reference preparation, generic
pipeline budgets/dependencies, native first-read and durable publication latency,
measured SLOs and whole-source maximum unobserved intervals remain open. Resident
cache debt and successful comparisons do not establish those broader guarantees.

## Execution reference scheduling checkpoint: 2026-11-17

The analysis queue now enforces subject/role admission quotas, rotates admitted
subjects and roles, and preserves original pending times and anchors on
rediscovery. The private pipeline report separates attempts from successful
static observations, retains bounded deferred scopes and resident debt, and
separates normal/shutdown and successful/failed service timing. See
[execution reference scheduling](ARCHITECTURE.md#execution-reference-scheduling).
This completes that P09 implementation slice; it does not complete P09 or the
full kernel-security design.

Validation used Windows build **28000.3501**, MSVC **14.44.35207** and SDK/WDK
**10.0.26100.0**, without loading a task driver or enabling Driver Verifier:

- `tools/validate-kmon-core.ps1` passed under `/W4 /WX`: the new reference checks
  include pinned history through more than 16,384 completed keys, eviction,
  invalid clocks, bounded anchors, original-work preservation and success/failure
  timing. Its independent Python deque model passed **12,989 assertions** over
  fixed, growing/flooded and full/expired/PID-reused cohorts. All four admission
  limits, omitted deferred scopes and failed-success-revisit separation were
  checked. Existing core, branch-chain, image, capture and hunting checks passed.
- `tools/test-reference-scheduling.py --exe` passed **50 assertions** against
  `--self-test reference-scheduler`. The actual production drain classified
  owned readable, no-access, guard, slot/anchor mismatch, stale identity,
  unavailable mapping and partial indirect-path cases. The absent live source
  left work pending; shutdown samples stayed separate; a quiet role received its
  second turn despite a flood. Guard protection remained set.
- `tools/test-capture-scheduling-cli.py` passed **23 checks**. The isolated
  product `--self-test all` passed **28 timeline / 102 MCP / 121 KMON image-read /
  564 console / 3,043 command-route / 68 remote / 4 connect-option checks**.
  Compiled capabilities exposed **44 contracts / 261 routes**, the generated
  support matrix matched, and the publication scanner's **12 tests** passed.

Adversarial validation found and corrected an unclassified early anchor failure
and a failed exact reader retaining a resized buffer as apparent head bytes.
Full-suite validation also exposed `0xc00000fd` in the nested image-read fixture
path: added histogram storage enlarged already-large monitor stack frames.
Local-symbol debugger evidence identified the path through image publication
and path normalization. Histograms now use one scoped heap allocation, the queue
has a compile-time stack-size bound, and the owned image-read monitor fixtures
use scoped heap allocation. Final validation above includes these fixes. The
two interrupted synthetic fixture roots were verified and cleaned.

Final Release product SHA-256:
`dde3390f511373d7f3631d587798b5883e88a0a788e5ab9999a45fc0e16cab00`.
Core harness SHA-256:
`c61d401a434f514f84362fa7211ba2f16fd4596070d76be81e20804718085be4`.
The Release build retained the existing C4744 warning. Current-host ASan remains
blocked by its previously recorded startup interception failure; no new ASan
success is claimed.

At **21:04 KST**, boot time remained **12:49:00.5 KST**, with no new reboot or
BugCheck event since the preceding checkpoint, no task process/driver or parser
preparation/profile residue, and 33 completed parser caches. BFE/mpssvc, firewall
profiles and the EFS running/manual baseline were unchanged. Native-driver
workloads, whole-source maximum unobserved intervals, other pipeline stages,
durable publication latency and measured workload SLOs remain open. Resident
history debt and dispatch fairness are not whole-pipeline coverage guarantees.

## Process mapping observation checkpoint: 2026-11-17

The live process CLI now publishes v3 recipes with original `VirtualQueryEx`
observations before/after byte reads and at the end of acquisition. Conflicting
or unavailable mapping evidence lowers comparison qualification, original
claims and exact approved-change decisions. Original/current replay and direct
private archives use the retained observations. V1/v2 results and claim policies
remain unchanged. See [mapping observations](ARCHITECTURE.md#process-mapping-observations)
and the [live command](COMMAND_REFERENCE.md).

The Release `/W4 /WX` harness passed **103 native mapping controls**. Owned,
nonexecuting buffers exercised protection changes, final rechecks, free/reserved
regions, same-address private-to-section remapping, equal-attribute ABA, changes
outside queried intersections, two-region reads, cancellation and process exit.
Mutations ran synchronously at observed query boundaries. No scheduling delay
was used to infer that a transition occurred. A retained handle preserved the
exited process identity while its address-space query failed. A handle without
either query right received native access denial and failed source identity
admission. This host allowed limited-query handles; the controls do not assume
that `PROCESS_QUERY_LIMITED_INFORMATION` always denies `VirtualQueryEx`.

An independent Python oracle passed **526 harness / 526 product** checks over
12 native cases. It recomputed queried intersections, native error/null fields,
timing/order, coverage and conflict counts, claim requirements and original
evidence pointers. Rehashed malformed mappings were rejected; valid failure,
partial, cancellation and conflicting observations could not reproduce a stored
success or authorize changed bytes. Original-policy, missing-requirement and
wrong-pointer mutations were rejected. Bare v3 recipes and original claim roots
retained exact query bytes through private collections, original input removal,
historical approval replay and explicit current-policy evaluation.

The final product passed **181 live capture** controls with three owned children
and **77 LoadLibrary/MEM_IMAGE** controls with two children, including relocation,
copy-on-write differences, archive and post-exit replay. All children exited.
The DLL SHA-256 was `694979d629483a1b65e261e96081bc0dbb62ed866ffe189704764c4a3dbb997a`.
Release disclosure checks passed **575 controls / 14 owned-loopback requests**,
including v3 stable/conflicting/exited and bare-recipe inputs. Minimized output
retained failed/unknown counts without publishing raw mapping records.

Compatibility passed **121 C++ recipe**, **34 claim**, **59 publication** and
**448 approval** controls plus v1/v2 interrupted publication. The final product
also passed **59 publication/replay controls on the prior producer's artifacts**.
Slice/sweep regression passed **484 C++**, **385 slice**, **270 sweep**, **1,414
graph**, **699 original-publication** and **868 scoped approval** checks. The
isolated product `--self-test all` passed timeline **28**, MCP **102**, KMON image
integration **121**, console **564**, command audit **3,043 / 261 routes**, remote
**68** and four connection-option controls. Capabilities passed **43 contracts /
261 routes**, the support matrix matched, and public-content tests passed **12**.
No additional actionable defects were found in the reviewed scope.

Artifacts were built with MSVC **14.44.35207**, SDK/WDK **10.0.26100.0**, on
Windows **10.0.28000.3501**. Product SHA-256:
`1877b74b43b4522f7dfdf282cea210694b77773e016643725e5ed4d0209b97b2`.
Recipe/native-mapping harness:
`db8a459370ad7122064665b9120b760fef3687b1ad72711459a6f0d75c306b99`.
Slice harness: `9d828aa09eecb2cb82b39b5d9fbd47dac069913413875fc58ae25ce4b11bd9dd`.
Disclosure harness: `a711f060dba2c69e8185ca6a06685d41ce1c2f108031b354e5d0eb17711550be`.
The product retained the existing C4744 link warning. The post-update ASan
startup interception failure and earlier real-kernel-PDB resource gate remain
open; these Release results do not renew earlier sanitizer evidence.

At **20:11 KST**, the boot remained **12:49 KST**, with no new reboot/BugCheck
events since the prior checkpoint, task processes/drivers, parser receipts,
preparations or AppContainer profile residue. The 33 completed code caches and
BFE/mpssvc/firewall/EFS state matched the prior baseline. No driver was loaded,
Verifier enabled or reboot requested for this stage. The prior EFS stop denial
remains recorded; no bypass was attempted.

This is a bounded P03 step, **not completion of VS1**. Equal mapping queries do
not exclude unobserved ABA, pin mapping lifetime or identify original/physical
backing; `MEM_IMAGE` can remain reported after copy-on-write. Native kernel
mapping/object providers, signed distribution provisioning, cross-bundle
lifetime joins, other architectures and the remaining design packages stay open.

## Scoped approval collection checkpoint: 2026-11-17

Scoped assessments now retain the exact original slice/sweep root, child
recipes, declared raw archives, reference PE, caller policy and manifest.
Content-addressed inputs and an explicit logical-path catalog preserve the
original dependency closure without collisions between source collection names.
The dedicated journal policy requires every declared input before closure;
semantic replay separately requires the original assessment to reproduce at its
recorded time. See [scoped collections](ARCHITECTURE.md#scoped-approved-image-collections)
and the [command contract](COMMAND_REFERENCE.md).

Release validation passed **1,712 harness / 1,723 product** scoped archive checks.
An independent PE/returned-receipt oracle covered bare and original-claim roots,
direct/secondary slices, continuation, unstable/unreadable ranges, partial and
interrupted sweeps, raw-publication loss and a two-byte rule spanning slices.
Original sources, policies and manifests could be removed before replay. Exact
managed retries retained an expired historical assessment; explicit current-time
evaluation rejected its expiry. Another collection could reuse the original
inputs while evaluating its own separately supplied policy.

Observed termination at **11 publication boundaries** retained only complete
journal transactions. Retries preserved the first published assessment time and
report, including a derived-index collision after commit. Controls also covered
concurrent writers, full input/output leases, private ACL admission and default
EFS, conflicting files, caller policy replacement, source-junction retargeting,
catalog order/duplicates/schema/length/path mutations, missing dependencies and
ambient files with original names. Rehashed missing/extra journal members were
rejected. A rehashed false assessment could retain valid physical membership
but failed semantic replay with `recorded_assessment_mismatch`. Explicit GC
removed an eligible uncommitted CAS file while protecting committed inputs,
assessment roots and final ledgers. All observed child processes were drained.
No additional actionable defects were found in the reviewed scope.

Affected slice/sweep compatibility passed **484 C++**, **385 slice**, **270
sweep**, **1,414 graph**, **699 original-publication** and **868 scoped approval**
checks. Direct recipe compatibility passed **120 C++**, **34 claim**, **59
publication** and **448 approval** checks, plus v1/v2 interrupted publication.
Journal regression passed **71 C++**, **1,952 journal**, **476 store**, **892 GC**
and **400 IRP collection** checks. The final product passed **597 direct approval
collection** controls with the prior producer, including expired historical
report equality. The direct approval schema and assessment bytes remain unchanged.

The product's isolated `--self-test all` passed: timeline **28**, MCP **102**,
KMON image integration **121**, console **564**, command audit **3,043 / 261
routes**, remote **68** and four connection-option controls. Capabilities passed
**43 contracts / 261 routes**, the generated support matrix matched, and the
public-content classifier passed **12 tests**, including the new private archive
extensions and renamed JSON schemas.

The product SHA-256 was
`d4caced58781e9c2ac8403ecc78194415508befeb0257a3956ce8ec07c7aebf8`;
the scope-archive harness was
`50e9a3f8d9a7a273058201a366f01a2bd4a7651246bf4f12b0568210533a50c4`;
the journal harness was
`600ebae5385b3269d3ca1ab8687995531a1f08fcb64f19b0e5adb555db07ac96`;
the slice harness was
`a185ede739498cb15c84ae85296818b5ec288f2a85b2667dfadc4a49c6a19417`.
Toolchain/host: MSVC 14.44.35207, SDK/WDK 10.0.26100.0, Windows
10.0.28000.3501. Standalone builds passed `/W4 /WX`; existing product warnings
remain. The updated-host ASan startup failure and earlier real-kernel-PDB ASan
resource gate remain unresolved, without an unchanged retry or bypass.

At **19:12 KST**, boot time remained **12:49**, with no new reboot/BugCheck
events, task processes, loaded task drivers, parser receipts, preparation
directories or AppContainer profiles. The 33 completed parser caches,
BFE/mpssvc, enabled firewall profiles and Running/Manual EFS matched the stage
baseline. The earlier EFS stop-denial limit remains unchanged.

[validate-image-scope-approval-journal.ps1](../tools/validate-image-scope-approval-journal.ps1)
runs the [archive oracle](../tools/test-image-scope-approval-journal.py). Supply
`-ImageHarness` from `validate-image-recipe.ps1`, `-JournalHarness` from
`validate-evidence-journal.ps1`, and `-ScopeFixtures` from a completed
`validate-image-slice.ps1`. Add `-Product` for the offline CLI controls;
`-Mode harness` or `-Mode product` selects one side. The recorded archive tests
used the preceding checkpoint's retained scope fixtures to exercise expired
historical policy windows. No task driver, Driver Verifier or reboot was used.

This increment is not completion of VS1 or P01-P16. Signed distribution and
revocation, native mapping/object lifetimes, cross-bundle associations, broader
native corpora and media power-loss validation remain open. Policy, time and
collector authentication, execution and atomic/current-state claims are not
established by archived comparison or physical journal membership.

## Scoped approved image changes checkpoint: 2026-11-17

`assess-image` now accepts original direct/secondary KMON slices and temporal
sweeps under the caller's separate policy digest. The new
`kn.image_scope_change_assessment.v1` preserves the original replay and records
each approved range's contributing recipe, RVA and capture time. Comparison
holes, missing slices, raw-publication loss and remaining differences stay
visible. Cross-slice assembly does not establish an atomic snapshot. See
[approved image changes](ARCHITECTURE.md#approved-image-changes) and the
[command contract](COMMAND_REFERENCE.md).

Release scoped-approval validation passed **868 harness / 815 product** checks.
The independent oracle reconstructed expected PE bytes and bound observations
to original returned receipts. Controls covered direct and actual local
`SEC_IMAGE_NO_EXECUTE` secondary views, partial/unstable/unreadable observations,
original claim publications, missing and interrupted sweeps, raw-publication
loss, one-byte exceptions, two-byte page/slice seams, a 4,096-byte cross-slice
rule, unexplained extra changes, normalization overlap, policy/scope/issuer/epoch
mismatches, invalid UTF-8 and field sets, 128-entry limits, half-open validity
windows and a future-dated later child. Unicode paths, input preservation,
write-denying leases, CLI grammar and stdout failure were included.

An observed junction-retarget control retained the originally opened modified
capture and its exact approved byte. The root now also binds replayed semantic
and original-claim hashes to the opened bytes. The ancestor-directory
replacement control encountered a filesystem denial while the root lease was
held; its replacement-and-restoration branch was not exercised on this host.
Review kept per-range target qualification distinct from the aggregate slice
identity flag, so a good retained part does not erase unrelated incomplete
coverage. No additional actionable defects were found in the reviewed scope.

The final slice validator passed **484 C++**, **385 slice**, **270 sweep**,
**1,414 graph** and **699 original-publication** checks. Direct recipe
compatibility passed **120 C++**, **34 claim**, **59 publication** and **448
approval** checks, plus v1/v2 interrupted publication. The final product passed
**597 approval-collection** controls using the prior committed image harness as
producer, including exact reproduction and retry of its expired historical
assessment. The direct v1 assessment function and JSON format remain unchanged.

The product's isolated `--self-test all` passed: timeline **28**, MCP **102**,
KMON image integration **121**, console **564**, command audit **3,039 / 261
routes**, remote **68** and four connection-option controls. Capabilities passed
**41 contracts / 261 routes**, the generated support matrix matched, and the
public-content classifier passed **12 tests**, including renamed scoped reports.

The product SHA-256 was
`4d215c9f2ca27139e9b92447a9a679ff6433946775010757fd8d8970b266c982`;
the final slice harness was
`aab0b364434b66804966459c2c7d793d6b7b4737e634a0467449028c668a9a10`;
the direct recipe compatibility harness was
`f1a09c62b08070bb1e0439ca7ca9513fd042760daf1b15ade276e411d1d24ab8`.
The prior producer hash is recorded in the next checkpoint. Toolchain/host:
MSVC 14.44.35207, SDK/WDK 10.0.26100.0, Windows 10.0.28000.3501. Standalone
harnesses passed `/W4 /WX`; existing product link warnings remain. The
updated-host ASan startup failure and earlier real-kernel-PDB ASan resource gate
remain unresolved, without an unchanged retry or interceptor bypass.

At **18:09 KST**, boot time remained **12:49**, with no new reboot/BugCheck
events, task processes, loaded task drivers, parser receipts, preparation
directories or AppContainer profiles. The 33 completed parser caches,
BFE/mpssvc, enabled firewall profiles and Running/Manual EFS matched the stage
baseline. The earlier EFS stop-denial limit remains unchanged.

[validate-image-slice.ps1](../tools/validate-image-slice.ps1) now runs the
[scoped approval oracle](../tools/test-image-scope-authorized-changes.py) after
the original-publication checks. To check a product, pass `--exe`, `--fixtures`
from that completed validator and `--product` to the oracle. These are owned
retained-input controls; no task driver, Driver Verifier or reboot was used.

This increment is not completion of VS1 or P01-P16. Durable scoped-approval
archival, signed distribution/revocation, native mapping/object lifetimes,
cross-bundle associations and larger native corpora remain open. Approval does
not authenticate timestamps, issuers or collectors and makes no execution or
current-state claim. The existing direct approval journal does not yet archive
these new scoped assessments.

## Approved image collection checkpoint: 2026-11-17

Direct assessments now retain the exact capture, reference PE, caller-pinned
policy, manifest and original assessment in one private journal transaction.
Closure requires all five originals. `journal-image-approval` preserves the
first published assessment time/result on exact retries; `replay-image-approval`
requires the caller's policy digest again and distinguishes historical
reproduction from explicit current-time evaluation of the retained policy.
See [approved image collections](ARCHITECTURE.md#approved-image-collections) and
the [command contract](COMMAND_REFERENCE.md).

Final Release approval-collection validation passed **583 harness / 597 product**
checks. An independent PE/read and physical journal oracle checked the five
originals, hash chain, dependent closure, exact original-report reproduction,
shared inputs, bare v1/v2 compatibility, logical byte counts and source removal.
Nine observed writer termination boundaries recovered **0 / 0 / 0 / 0 / 0 / 0 / 1 / 1 / 2** committed
segments; only the final boundary was closed. Retrying each prefix preserved any
already published assessment and completed closure. Expired approval remained
historically reproducible while current evaluation failed.

Controls also covered wrong caller pins, oversized/held inputs, output directory
and original-input leases, uninitialized stores, public-read ACEs on matching
policy/manifest/assessment files, output/index collisions, different closed-input
bindings, malformed roots, missing originals, old-policy rejection and rehashed
invalid transactions/dependencies. Rehashing a forged report can preserve physical
journal membership but cannot reproduce that report semantically. Inventory and
explicit GC removed an eligible owned orphan policy while preserving committed
originals and final ledgers. Product controls included default EFS, a complete
private-root audit, CLI grammar and stdout-delivery failure. Review corrected the
test's reference-PE retention expectation to the existing reference-specific
class and ensured its stdout-failure child is cleaned up on timeout. It also
fixed the archive result so a closed collection's commit/closure flags cannot
be attributed to a different input rejected by that collection.
An observed directory-junction switch exposed a second defect: the original
capture was retained while assessment reopened the caller alias and evaluated a
different capture. The writer and replay now use the opened capture's concrete
path and verify recipe/original-claim hashes. The regression switches the junction
only after source acquisition and requires the archived result to reproduce.

Existing direct-collection compatibility passed **574 harness / 597 product**
checks after sharing the immutable-file publication helper. The owned
`LoadLibrary`/ASLR `MEM_IMAGE` control passed **73 checks** for clean and one-byte
mutation cases. After observed target unload/exit and original DLL/case removal,
it archived approval from the managed capture, removed the external policy and
manifest, and reproduced the historical assessment from the private store. The
independent oracle retained the exact original byte result and separate journal
membership. No probe code was executed; this does not establish native lifetime
or production hotpatch coverage.

Recipe compatibility passed **120 C++**, **34 claim**, **59 publication** and
**448 approval** controls, plus v1/v2 interrupted publication. Journal compatibility
passed **71 C++**, **1,952 journal**, **476 store**, **892 GC** and **400 IRP** checks.
The product's isolated `--self-test all` passed: timeline **28**, MCP **102**,
KMON image integration **121**, console **564**, command audit **3,037 / 261
routes**, remote **68** and four connection-option controls. Compiled capabilities
passed **40 contracts / 261 routes**, generated support documentation matched,
and the public-content classifier passed **12 tests**, including approval
publications, ledgers and renamed result schemas. No additional actionable
defects were found in the reviewed scope.

The product SHA-256 was
`9b458b9d6468f266430bd1734146f0b2054133f449a3d0f4262e86496d999b2a`;
the image harness was
`16adedcc2bc9a89e243ac0172df675666023e96367a97e55c10b9728b11fded5`;
the journal harness was
`3903fe0fc020016fbe9a1ecd32589302a7b355414858e04416e747f23be0d8bb`;
the owned DLL was
`694979d629483a1b65e261e96081bc0dbb62ed866ffe189704764c4a3dbb997a`.
Toolchain/host: MSVC 14.44.35207, SDK/WDK 10.0.26100.0, Windows
10.0.28000.3501. Existing product link warnings remain; standalone harnesses
passed `/W4 /WX`. The updated-host ASan startup failure and prior real-kernel-PDB
ASan resource gate remain open; no interceptor bypass or unchanged failing rerun
was used.

At 17:23 KST the boot time was unchanged, with no new reboot/BugCheck events or
remaining task processes, loaded task drivers, parser profile receipts,
preparation directories or AppContainer profiles. The 33 completed parser caches,
BFE/mpssvc, enabled firewall profiles and Running/Manual EFS matched the stage
baseline. The earlier EFS stop-denial limit remains unchanged.

The [approval collection validator](../tools/validate-image-approval-journal.ps1)
accepts `-ImageHarness`, `-JournalHarness` and `-Fixtures` from the Release
recipe/journal validators, plus `-Product` for the built application. `-Mode
harness` and `-Mode product` select either scope. The
[direct collection validator](../tools/validate-image-capture-journal.ps1) also
runs the extended [mapped-image test](../tools/test-mapped-image-journal.py).

The mapped-image check reads the probe export directly from
`owned-image-journal.dll`. A successful run keeps the DLL and its rebuild
command, `compile.cmd`. In older run directories, `probe.obj`, `probe.lib`
and `probe.exp` are disposable once the DLL has linked. On 2026-11-25 the
development validator passed 614 collection checks and 77 mapped-image
checks in each of Windows PowerShell 5.1 and PowerShell 7. A forced link
failure left only the rebuild command after the compiler wrote the object.

This P03/P06 increment is not completion of VS1 or P01-P16. Historical
reproduction does not assert current approval, live state, authenticated clocks,
collector identity, signatures or power-loss durability. Signed distribution
provisioning/revocation, secondary/sweep approval, cross-bundle associations,
native lifetimes, committed-root retirement and larger corpora remain open.

## Approved image changes checkpoint: 2026-11-17

`assess-image` now checks exact authorized changes in direct recipes and managed
captures under a separately caller-pinned policy. The policy binds image and
manifest hashes, issuer and epoch; both validity windows must cover capture and
evaluation. Original replay, claims, differences and gaps remain unchanged.
Approval applies to observed non-fixup spans with exact before/after hashes.
See [approved image changes](ARCHITECTURE.md#approved-image-changes) and the
[command contract](COMMAND_REFERENCE.md).

Release approval validation passed **448 harness / 424 product** checks against
original PE bytes and retained reads. Controls include exact approval, unchanged
spans, extra unexplained differences, bad before/after hashes, fixup/exclusion
overlap, gaps and unstable reads, bare v1/v2 inputs, forged original claims,
policy/manifest/image/issuer/epoch substitution, validity boundaries, future
capture timestamps, malformed/duplicate/overflow fields, 128/129-entry bounds,
Unicode paths and issuers, observed input write-exclusion leases, CLI grammar
and stdout failure. A forged retained reference matching the observed bytes
successfully replays its compared local range but is rejected by the original
approval policy. That control does not assert complete coverage or authenticated
capture. Review also fixed truncated Unicode output in the new test harness;
the final tests exercise UTF-8 output in both harness and product.

The owned real `LoadLibrary`/ASLR `MEM_IMAGE` path passed **59 checks** for clean
and one-byte-change cases. After child unload/exit and original DLL/case removal,
managed replay and approval identify precisely the allowed byte, preserve the
original replay, and retain separate journal membership and redaction results.
No probe code was executed. This is an owned byte-observation control, not a
production hotpatch corpus or lifetime validation.

Affected recipe compatibility passed **120 C++**, **34 claim**, **59 publication**
controls and v1/v2 interrupted publication. The final product's isolated
`--self-test all` passed: timeline **28**, MCP **102**, KMON image integration
**121**, console **564**, command audit **3,025 / 261 routes**, remote **68** and
four connection-option controls. Compiled capability validation passed **38
contracts / 261 routes** and the generated matrix matched. The public-content
classifier passed **12 tests**, including the new private formats. No additional
actionable defects were found in the reviewed scope.

The product SHA-256 was
`0046b47e7c1b9ca754ec7138adeb577e311b4a50ca5a00379d8eb5f22459f41d`;
the image harness was
`81bdc0a7a902fbb32d8a20ff5833a63bb41e5db61f53091e16aa2e01fc870373`.
The unchanged owned DLL was
`0fd5aea0ae3ce3619adc5e2d0b43c3911f972084f964162c4869379aeb6774bb`.
Toolchain/host: MSVC 14.44.35207, SDK/WDK 10.0.26100.0, Windows
10.0.28000.3501. Existing product link warnings remain; the standalone harness
passed `/W4 /WX`. The updated-host ASan startup failure and prior real-kernel-PDB
ASan resource gate remain open; no interceptor bypass or unchanged failing
ASan rerun was used.

The 16:17 KST cleanup snapshot found the same boot time, no new reboot/BugCheck
events, and no task processes, loaded task drivers, parser profile receipts,
preparation directories or AppContainer profiles. The 33 completed parser caches,
BFE/mpssvc, enabled firewall profiles and Running/Manual EFS matched the stage
baseline. The prior EFS stop-denial limit remains unchanged.

[validate-image-recipe.ps1](../tools/validate-image-recipe.ps1) includes the
[approval oracle](../tools/test-image-authorized-changes.py). To exercise the
product against its resulting fixtures, run
`python tools/test-image-authorized-changes.py --exe x64/Release/KnLiveDbg.exe --fixtures <fixture-directory> --product`.
The [mapped-image test](../tools/test-mapped-image-journal.py), also called by the
direct-collection validator, covers managed post-exit approval.

This is a P03/VS1 increment, not completion of VS1 or P01-P16. Approval is relative
to the caller-pinned policy; issuer signatures, collector timestamps and the host
clock are not authenticated. Signed distribution provisioning/revocation,
journaled approval inputs, secondary/sweep approval, cross-bundle associations,
native lifetimes and broader hotpatch/instrumentation corpora remain open.

## Direct image collection checkpoint: 2026-11-17

Direct dump/process cases can now be archived into initialized private stores
with `journal-image`, retaining the exact recipe/claim root and shared reference.
The dedicated direct-image journal policy supports exact retries, dependent
closure, managed `.kncapture` replay, inventory and conservative GC. Managed
roots also support original-policy count redaction after the source case is
removed. See [direct capture collections](ARCHITECTURE.md#direct-image-capture-collections).

Final Release validation passed **574 harness / 597 product** direct-collection
checks. Independent hashes and final ledgers cover original claims, bare v1/v2
imports, shared-reference reuse, Unicode paths, source removal, malformed or
forged claims, missing/corrupt references, privacy admission and immutable
collisions. Six observed writer-termination boundaries recover **0 / 0 / 0 / 1 /
1 / 2** committed segments, with closure only at the last boundary. Exact retries
close each interrupted collection. Old journal v1-v4 policies reject direct
members; rehashed invalid transactions/dependencies fail, and indexes cannot
substitute for original membership. Open collections protect unattributed files;
explicit GC removes only an eligible owned orphan and preserves committed roots
and ledgers. Product controls also verify default EFS inheritance, complete
private-root auditing, CLI grammar and stdout-delivery failure.

An owned DLL with no entry point supplied a real `LoadLibrary` executable
`MEM_IMAGE` mapping. A self-pointer in its unused probe bytes required DIR64
relocation; reserving the preferred base forced actual relocation. The clean
control and one-byte mutation control passed **49 checks**, including independent
PE normalization, live handle identity/read receipts, original claim reproduction,
private archival, observed child unload/exit, removal of the original DLL/case,
managed replay and original-linked minimized counts. The mutation restored the
page's protection before capture. This is byte-observation evidence; it does not
establish execution or page sharing. Windows continues to report a modified
copy-on-write image page as `MEM_IMAGE`; see
[VirtualQuery](https://learn.microsoft.com/en-us/windows/win32/api/memoryapi/nf-memoryapi-virtualquery).

Review corrected a premature `original_claim_recorded` flag on invalid input,
an ineffective metadata-only pin for an empty output directory, and direct JSON
output bypassing the interactive transcript. The regression controls exercise
these boundaries. Product runs also exposed `private_store_publication_failed_5`
during existing private-root initialization. A separate control reproduced that
error by holding a read handle to the policy after its publication. The external
process responsible for the original host occurrence was not identified.
Initialization now uses a two-second retry budget for access-denied/sharing
failures, holding the same root and parent pins, rechecking protection and never
replacing a destination or relaxing permissions. Observed reader release permits
publication; persistent contention preserves private staging and fails closed.
Privacy validation passed **787 harness / 797 product** checks, including EFS,
four interruption boundaries, late collisions and both contention outcomes.

Direct image compatibility passed **120 C++**, **34 claim** and **59 publication**
controls plus v1/v2 interrupted publication. Journal compatibility passed **71
C++**, **1,952 journal**, **476 store**, **892 GC** and **400 IRP** checks. Compiled
capabilities passed **37 contracts / 261 routes**, generated support documentation
matched, and the public classifier passed **12 tests**. The final Release build
and isolated `--self-test all` passed: timeline **28**, MCP **102**, KMON image
integration **121**, console **564**, command audit **3,018 / 261 routes**, and
remote **68** plus four connection-option controls. No additional actionable
defects were found in the reviewed scope.

The product SHA-256 was
`e88d381a0277fb18bf578c31ecf00a57656b9834e554856d06ccd0f9fa6ab880`.
The image harness was
`3efb3d16a5a05735d385635cdb5e46e43d05d88fe40f679abe5cbee41a3f6507`;
the journal harness was
`d7c3f02ce8b90fca819da619ec7c4324f530fb11a27ed13f00bb74199a1d82a8`;
the privacy harness was
`73b5bbb093c75454486329f6006500926675fc6609f627dc288b016c05a917eb`.
The owned DLL was
`0fd5aea0ae3ce3619adc5e2d0b43c3911f972084f964162c4869379aeb6774bb`.
These checks used MSVC 14.44.35207 and SDK/WDK 10.0.26100.0 on Windows
10.0.28000.3501. The existing updated-host ASan startup failure remains unresolved;
no interceptor bypass or unchanged failing ASan rerun was used. See the
[IRP checkpoint](#original-irp-claim-checkpoint-2026-11-17) for its minimal control.
The prior real-kernel-PDB ASan resource gate also remains open.

At 15:43 KST, the boot time was unchanged and no new reboot/BugCheck events or
task processes, drivers, parser profile receipts, preparation directories or
AppContainer profiles remained. The 33 completed parser code caches were
unchanged. BFE/mpssvc and firewall profiles remained enabled. EFS remained
Running/Manual, matching this stage's baseline; the earlier stop-denial limitation
was not bypassed or relabeled as restored.

The [collection validator](../tools/validate-image-capture-journal.ps1) accepts
`-ImageHarness`, `-JournalHarness` and `-Fixtures` from the Release recipe/journal
validators, plus `-Product` for the built application and real mapped-image
controls. `-Mode harness` and `-Mode product` run those scopes independently.
The [privacy validator](../tools/validate-evidence-privacy.ps1) covers initialization
and the observed contention controls.

This stage does not complete VS1 or the wider P01-P16 design. Native mapping and
object lifetime, approved changes, committed-root retirement, large-store
continuation and physical media/power-loss behavior still require their own
evidence. Original case directories retain their existing access controls.

## Original IRP claim checkpoint: 2026-11-17

The KMON writer now preserves an unchanged v2 capture and its original
Capture-mode claim report in `kn.irp_claim_publication.v1`. Default replay
requires exact original report reproduction; `/current` explicitly requests
current claims without asserting original claim reproduction. Journal v4 binds
the whole physical publication. Bare captures, byte-budget fallbacks and missing
reference outcomes remain explicit. See the
[publication contract](ARCHITECTURE.md#original-irp-claim-publication).

Release IRP validation passed **151 C++ controls**, an independent **32-field /
29-read** capture oracle and claim truth/evidence-pointer checks across **21
captures**. Legacy replay controls passed **53 harness / 57 product checks**.
New publication checks passed **730 harness / 738 product checks**, including
independent inner/outer hashes, exact equality with reports saved at capture
time, current-policy field oracles, report/registry/policy mutations, missing
references, duplicate keys, foreign or empty capture hashes, report limits,
immutable collisions and the exact whole-publication budget boundary.
Explicit current evaluation cannot bypass the publication envelope or raw
capture validation.

Observed writer termination at four publication boundaries recovered exactly
**0 / 1 / 2 / 3** committed segments with the expected closure state. Independent
physical hashes matched the journal chain; rehashed report substitution failed
membership verification, and v1/v2/v3 policies rejected the new schema. These
are sampled process-interruption controls, not power-loss or every-instruction
coverage. The actual KMON writer also passed normal original-report publication,
raw fallback when only the capture fits, and reference-retention budget failure.
Its final ledgers, physical filenames, byte counts, membership and owned-file
cleanup matched those outcomes. No target reads or driver load were required.

Release journal compatibility passed **71 C++**, **1,952 journal**, **476 store**,
**892 GC** and **400 IRP** checks. Capability validation passed **36 contracts /
261 routes**, generated support documentation matched, and the public classifier
passed **12 tests**, including the new private schema. Final review fixed empty
digest handling before publication and updated the old `/current` rejection
assertion to cover valid offline routing and duplicate-option rejection.
The final Release build and isolated `--self-test all` passed: timeline **28**,
MCP **102**, KMON image integration **121**, console **564**, command audit
**3,012 / 261 routes**, and remote **68** plus four connection-option controls.
The final product also passed the 738 publication checks. No additional
actionable defects were found in the reviewed scope.

**ASan execution is unresolved on the updated host.** Both IRP and journal ASan
binaries stopped before their test bodies at `interception_win.cpp:193`. A
separate minimal `puts`/`main` program exited 0 normally, while its ASan build
exited 1 with the same interceptor error and no `main` output. No interception
bypass was used: Microsoft documents that continuing past interception failure
can miss reports for that function. See the
[ASan runtime documentation](https://learn.microsoft.com/en-us/cpp/sanitizers/asan-runtime?view=msvc-170).
This stage therefore has Release validation, not a successful ASan run. Earlier
dated ASan evidence and the separate real-kernel PDB resource failure do not
close this gap.

Final host checks found unchanged boot time, zero new reboot/BugCheck events,
and no task process, driver, parser-profile receipt, temporary preparation or
AppContainer profile residue. The 33 completed code caches were retained, up
from 31 at the fresh baseline. BFE, firewall service and profiles were unchanged.
EFS changed from stopped/manual to running/manual during validation and remains
there: it reports `CanStop:false`; the earlier stop attempt was denied with
Win32 5 / `NOT_STOPPABLE`. No permission bypass or service configuration change
was attempted. This is a remaining host-cleanup limitation.

| Checked artifact | SHA-256 |
| --- | --- |
| Final Release product | `eb0f6bab5da2e2a48cfd0402dbae13b31681fa96b0b84cf469401e6a98d18654` |
| IRP binding/publication, Release | `d2bc965f2644b51d7b901dd939f35b4b6ff12b0248c9077ae87a453590408b73` |
| Journal/store, Release | `23e11362267f8984099cff87ac015f02fa415b4a45bb25636a7116cbe88757c9` |

Reproduce with `tools/validate-irp-binding.ps1` and
`tools/validate-evidence-journal.ps1`. Add journal interruption checks with
`tools/test-irp-claim-publication.py --exe <irp-test> --publisher <irp-test>
--fixtures <irp-fixtures> --journal-exe <journal-test>`; use `--exe <product>
--product` for the product path, including the actual KMON writer self-test.
Run the full self-test alone. The host was Windows 11 10.0.28000 / kernel
10.0.28000.3501, MSVC 14.44.35207 and SDK/WDK 10.0.26100.0. Existing C4744
warnings remain. The owned corpus does not establish native IRP lifetime,
completion execution or broader build coverage. Other scanner adapters,
direct-capture journal integration and qualified cross-capture lifetime joins
remain open. This checkpoint does not complete P08 or P01-P16/VS1-VS4.

## Original slice/sweep claim checkpoint: 2026-11-17

Eligible KMON slice/sweep files now retain an unchanged original artifact and
its evaluated claim report in `kn.image_scope_claim_publication.v1`. Original
replay requires the known recorded policy and exact report equality. Journal v3
binds the physical publication and prior dependencies; reproducing a file alone
does not establish collection membership. Legacy inputs and publication-budget
fallbacks remain explicit `not_recorded` cases. See the
[publication contract](ARCHITECTURE.md#original-slice-and-sweep-claim-publication).

The ASan scope harness passed **423 C++ controls**, followed by **385 slice**,
**270 sweep** and **1,414 graph** oracle checks. New original-publication checks
passed **829 ASan / 669 Release checks across 22 cases**; the ASan count includes
creation and collision checks. Both runs independently checked inner/outer
hashes, PE/DIR64/read-receipt evidence, exact stored reports, legacy imports,
changed claims/witnesses/ledgers, unknown registry/policy versions, foreign
bindings, malformed/oversized/pending roots and missing references. An altered
child claim also invalidated the parent replay.

The new tests observed four publication boundaries before terminating the owned
journal writer: files only, committed reads, committed sweep, and closure.
Recovery reported exactly **0 / 2 / 3 / 4** committed segments with the expected
closure state. Independent physical-file hashes and dependency order matched
the verified prefix. Rehashed claim substitution failed journal recovery;
legacy v1/v2 policies rejected the new publication schema. These are sampled
process-interruption controls, not power-loss or every-instruction coverage.

Journal/store compatibility passed **71 C++**, **1,952 journal**, **476 store**,
**892 GC** and **400 IRP** ASan checks. Release compatibility passed **34 direct
claim**, **59 direct publication**, **440 slice**, **312 sweep** and **1,414 graph**
checks. Capability checks passed **36 contracts / 261 routes**, and generated
support documentation matched. The rebuilt disclosure harness passed **506
checks**, including new scope roots and product handlers, **14 owned endpoint
requests** and **zero remaining children**. The public classifier passed **12
tests**, including the new private schema.

Final review fixed a persistence-budget path that replayed retained inputs even
when the original root could no longer fit. The final Release build passed.
KMON integration passed **121 checks**, including original claim reproduction
after source/reference removal, no additional target reads, preservation of a
legacy recipe when the claim exceeds its remaining budget, and a retained
manifest with explicitly unavailable claims when child evidence is missing.
The isolated final `--self-test all` also passed: timeline **28**, MCP **102**,
console **564**, command audit **3,011 / 261 routes**, and remote **68** plus four
connection-option controls. Final review found no additional actionable defects
in the reviewed scope.
Offline replay checks cover unchanged replay code across the final writer-budget
fix; the final KMON/full-suite run checked that changed publication path.

Final host checks found no task process/driver, parser-profile receipt, temporary
preparation directory or AppContainer profile residue. The 31 completed code
caches were retained. Boot time, services and firewall settings match this
stage's baseline. EFS was already running/manual at that baseline; the previous
stage's Win32 5 / `NOT_STOPPABLE` cleanup limitation remains, without another stop
attempt or service configuration change. No driver was loaded by these tests.

| Checked artifact | SHA-256 |
| --- | --- |
| Final Release product | `7df3d0c384338c34278af324f7136a4499850840c486e283363b8075d93436d8` |
| Slice/sweep publication, ASan | `d1559aa9960a90d97fb75e7b467ce290eedce6e835e084235139f1a1d49e56e6` |
| Journal/store, ASan | `a50624ce44abe718beaec2a1edab8cae185d634e59d9f9b7766a8eb224d6b79f` |
| Disclosure, ASan | `7664594f05a3b22b3c0f7c655dcddf2cc667be9229c8e0f97e16f18795f32038` |

Reproduce with `tools/validate-image-slice.ps1 -Sanitize` and
`tools/validate-evidence-journal.ps1 -Sanitize`. The former creates a unique
fixture directory with `scope-claim-publications`. To add the observed journal
interruption checks, run `tools/test-image-scope-publication.py --exe <slice-test>
--fixtures <slice-fixtures> --journal-exe <journal-test>` against that directory;
use `--exe <product> --cli` for the Release replay/recovery paths. Run the full
self-test alone. The host was Windows 11 10.0.28000 / kernel 10.0.28000.3231,
MSVC 14.44.35207 and SDK/WDK 10.0.26100.0. Existing C4744 warnings remain.

The owned/synthetic corpus does not establish native loaded-image or driver
mapping lifetimes. Original IRP/other-adapter claims, direct-capture journal
integration and qualified cross-capture lifetime joins remain open. The earlier
real-kernel PDB ASan resource failure remains unresolved. This checkpoint does
not complete P08, native VS1 or the full P01-P16/VS1-VS4 design.

## Original direct-image claim checkpoint: 2026-11-17

New direct dump/process captures retain an unchanged v1/v2 recipe and the claim
evaluated from its original reads in one `kn.image_claim_publication.v1` root.
Offline original-policy replay recomputes the comparison and complete claim
report, then requires equality with the retained evaluation. Legacy input remains
`not_recorded`; `/current` reports `not_requested` for original claim replay.
See the [publication contract](ARCHITECTURE.md#original-direct-image-claim-publication)
for the two digest scopes, prepublication report fields and remaining limits.

The final ASan harness passed **120 C++ controls**, **34 independent PE/read claim
replays** and **59 publication controls**. The independent oracle checks both
canonical payload hashes, original read/byte evidence, exact report equality and
the distinction between original and current evaluation. Rehashed verdict,
range, ledger and injected-claim changes fail original replay; unknown claim
registry/policy versions require explicit current reanalysis. Foreign recipe or
reference bindings, corrupt inner/outer hashes, missing/oversized reports,
additional root fields, truncated roots and absent references fail explicitly.
Legacy v1/v2 imports remain covered. Mutation cleanup restores the exact original
publication bytes instead of replacing the root with a legacy recipe.

Twelve sampled process interruptions left no final root (**zero committed,
twelve absent**). Separate controls reject an abandoned pending root and partial
final files. These samples do not establish power-loss durability or interruption
at every publication instruction. Normal completed roots reproduce their claims.

The Release product passed the same **34 claim** and **59 publication** controls,
**123 offline CLI checks**, and **34 historical v1/v2 compatibility replays**.
The live runner passed **181 checks** with three owned, nonexecuting PE-buffer
children: clean, changed and unreadable ranges. Each child exited and released its
mapping, then the original reference path was replaced/removed before replay.
The recorded claims remained reproducible and **zero children** remained.
This does not validate real loaded-image or native-driver mapping lifetimes.

Product slice/sweep/graph compatibility passed **440 / 312 / 1,414 checks**.
The rebuilt ASan disclosure harness passed **506 checks**, including the product's
offline/HTTP handler paths, with **14 owned endpoint requests** and **zero child
processes**. Redaction binds the entire new publication root and withholds facts
when original-policy replay fails. The public-content classifier passed **12
tests**, including the new private publication schema.

The Release build and isolated `--self-test all` passed: timeline **28**, MCP
**102**, KMON image integration **119**, console **564**, command audit **3,011 /
261 routes**, and remote **68** plus four connection-option controls. Capability
checks passed **36 contracts / 261 routes** and the generated support matrix
matches the product. Final review found no additional actionable defects in the
reviewed scope.

| Checked artifact | SHA-256 |
| --- | --- |
| Release product | `865d80213de9b1025c72e110b6b45deaaf3447516af5b0ecd9804c2e728d2b50` |
| Direct recipe/claim publication, ASan | `b66e0bb01909e31b3634f120874d5fa5863fac60e13ef330c50b3a681211032e` |
| Disclosure compatibility, ASan | `a0f4e2e6f9813475ba070c44fe147959f05e4c6c2f24ef8042ce736d1543792e` |

Reproduce with `tools/validate-image-recipe.ps1 -Sanitize`, which prints its unique
binary/fixture directory. `test-image-claims.py` and
`test-image-claim-publication.py` accept `--exe <product> --fixtures <directory>
--product`; `test-image-recipe-cli.py` and `test-live-image-recipe.py` use the same
arguments without `--product`. The host was Windows 11 10.0.28000 / kernel
10.0.28000.3231 with MSBuild 17.14.60, MSVC 14.44.35207 and SDK/WDK 10.0.26100.0.
Existing C4744 link warnings remain. Run the full self-test alone.

Final checks found no task process or running task-driver residue. Boot time and
firewall settings match this run's baseline. EFS changed from stopped to running
during validation; service-stop attempts failed with Win32 5 under the current
non-administrator token, and the service reports `NOT_STOPPABLE`. Its running
state remains a cleanup limitation; service configuration was unchanged.

Other adapters' original claim publication, collection-journal membership,
qualified cross-capture lifetime joins and native validation remain open. The
earlier real-kernel PDB ASan resource failure remains unresolved. This checkpoint
does not complete P08, native VS1 validation or the full P01-P16/VS1-VS4 goal.

## Slice and sweep claim checkpoint: 2026-11-07

This P08 step adds common claim adapters for original-policy image slice and
sweep replay. The slice and sweep policy identifiers select their report
variants under `kn.image_claim_report.v1`. Typed range partitions, original
selected target receipts and exact manifest membership qualify the claims.
The [scope claim contract](ARCHITECTURE.md#slice-and-sweep-claim-policies) describes
the temporal scope, first stable difference witness and remaining limits.
Original artifacts, existing proof output and native ABI remain unchanged.

The ASan slice harness passed **423 C++ controls**. Independent Python oracles
passed **385 slice checks / 11 cases**, **270 sweep checks / 11 cases** and
**1,414 graph checks / 8 cases**. The claim oracle reconstructs AMD64 PE/DIR64
expected bytes from the retained reference, resolves original accepted parser
calls and distinct returned receipts, and checks the full range partition,
membership links, exact witness and all seven ledgers. Retained prefixes from
failed primary reads do not count as accepted target observations. Secondary-view inputs
remain separately referenced and do not replace target confirmation reads.

Additional controls preserve a stable changed range when the final slice is
missing, an earlier manifest entry is missing, or a different page is unstable.
The full-match claim is contradicted while the difference remains supported;
missing membership requirements and failed/unvisited address partitions remain
visible. Separate raw-archive publication loss remains explicit even when all
original comparison inputs survive inside the recipes. Empty/rejected slices,
loader exclusions, unconfirmed reads and changed identities cannot become full
matches. Unit controls also reject altered comparison counters/bytes, foreign
recipe digests and substituted child target namespaces/acquisition intervals.

The final product passed **440 slice checks**, **312 sweep checks** and **1,414
graph checks** on the same owned fixtures. Direct-image compatibility passed
the existing **34 claim replay controls** and **122 CLI checks**. The updated
disclosure harness compiled with ASan and passed **506 checks**, including the
product's offline and real handler paths through an owned test endpoint;
**14 requests** were observed and **zero child processes** remained. These are
bounded controls, not native-platform coverage or a detection-accuracy estimate.

The Release build and isolated `--self-test all` passed: timeline **28**, MCP
**102**, KMON image integration **119**, console **564**, command audit **3,011 /
261 routes**, and remote **68** plus four connection-option controls. Capability
checks passed **36 contracts / 261 routes**, the generated support matrix matches
the binary, and the public-content classifier passed **12 tests**. Target
availability remains unprobed. Final review found no additional actionable
defects in the reviewed scope.

| Checked artifact | SHA-256 |
| --- | --- |
| Release product | `c28065e83ffa0c889b10f13552bf5bb391b533cffcce8b8473327f31973bab33` |
| Slice/sweep/graph, ASan | `136ec01c7988c2e8174cd4e29fa5c74a3fb8327ea4977703605c1eb9d1425871` |
| Disclosure compatibility, ASan | `bda8b936468dd3c1cb5f636da1756d39036afa203fa17bfac2d9959ac60c2158` |

Reproduce with `tools/validate-image-slice.ps1 -Sanitize`; the runner emits unique
binary and fixture directories, preserving previous run binaries. The three
`test-image-slice.py`, `test-image-sweep.py` and `test-image-sweep-graph.py` scripts
accept `--exe <product> --fixtures <directory> --cli` for product checks.
`tools/validate-evidence-disclosure.ps1 -Sanitize` takes `-ImageSliceFixtures`,
`-ImageRecipeFixtures` and optional `-Cli` paths. Run `KnLiveDbg.exe --self-test all`
alone. The Windows 11 10.0.28000 / kernel 10.0.28000.3231 host, VS 17.14.60,
MSVC 14.44.35207 and SDK/WDK 10.0.26100.0 environment is unchanged from the
direct-image checkpoint. Existing C4744 link warnings remain.

Final cleanup found no test process, parser profile/receipt/preparation or
running task-driver residue. Services, firewall settings and boot time match
the baseline; no driver was loaded or reboot performed. Completed code caches
and owned fixtures remain. Claim-report persistence, original claim-policy
reproduction, generic cross-capture lifetime joins, other object adapters and
native validation remain open. The earlier real-kernel PDB ASan resource failure
is still unresolved. This does not complete P08 or the full P01-P16/VS1-VS4 goal.

## Direct image claim checkpoint: 2026-11-07

This P08 step connects direct image recipe v1/v2 replay to the common claim
evaluator under `kn.image_claim_policy.direct.v1`. The two policies assess a
complete requested-range match or a stable difference within compared bytes.
Reports retain original SHA/JSON-pointer references, exact support/counterexample
ranges, missing requirements, next-observation suggestions and seven ledgers.
The [direct-image claim contract](ARCHITECTURE.md#common-direct-image-claim-policies)
separates the current claim policy from original comparison replay or explicit
current reanalysis. Original capture bytes and native ABI remain unchanged.

The ASan recipe harness passed **103 controls**. The independent claim runner
passed **34 replay controls**, with **13 supported / 13 contradicted / 30
unfulfilled** assessments across accepted replays. These are test-case counts,
not detection accuracy. The oracle reads the retained AMD64 PE sections and
DIR64 relocations to reconstruct expected compared bytes independently, then
checks original reads, confirmation, exact address partitions, every evidence
pointer and all seven ledgers. It does not accept the emitted claim or legacy
proof verdict as its oracle.

Controls include clean and modified v1/v2 captures, 2,048 separate changed-byte
ranges within the report bound, missing confirmation, sparse and unstable reads,
wrong mapped identity, changed header bases, denied residency consent and zero
acquisition budget. Rehashed unknown policies, substituted normalization, stored
result replacement and injected claim/trust assertions cannot authorize an
original-policy claim. Explicit current reanalysis recomputes its own comparison
without asserting that the original normalization or claim policy was reproduced.
V1 and v2 interruption checks each passed six cases: two complete publications
replayed and four had no final recipe.

The final product passed the same **34** claim replay controls and **122** offline
CLI checks. The live handle-reader test passed **178 checks**, with **three owned
child processes** and zero remaining children. Their nonexecuting PE buffers were
read through the process handle; after process exit and removal of the original
reference path, both replay modes passed the same claim oracle using retained
inputs. This does not exercise native kernel reads or execution tracing.
Slice compatibility passed **440 checks / 11 cases** and eight sweep envelopes
preserved their original proofs with `claim_assessment=null`.

The Release build and isolated `--self-test all` passed: timeline **28**, MCP
**102**, KMON image integration **119**, console **564**, command audit **3,011 /
261 routes**, and remote **68** plus four connection-option controls. Capability
checks passed **36 contracts / 261 routes**, the generated support matrix matches
the binary, and the public-content classifier passed **12 tests**. Target
availability remains unprobed. Final review found no additional actionable
defects in the reviewed scope.

| Checked artifact | SHA-256 |
| --- | --- |
| Release product | `97a2fbe69c413362139cab440b91623787dbbadbe3939320c8474c5abd4be863` |
| Direct recipe/claims, ASan | `efcfc350b09b46dc56270f43a9982befa7065784cabbaf6b0595125e5101a7f7` |

Reproduce with `tools/validate-image-recipe.ps1 -Sanitize`; this now also requires
Python and invokes `tools/test-image-claims.py` with its generated fixture
directory. For the product, run that script with `--exe <product> --fixtures
<directory> --product`, and run `tools/test-image-recipe-cli.py` and
`tools/test-live-image-recipe.py` with the same `--exe` and `--fixtures` options.
Run `KnLiveDbg.exe --self-test all` alone. This host uses the bundled Python
runtime, Windows 11 Pro 10.0.28000, kernel 10.0.28000.3231, VS 17.14.60,
MSVC 14.44.35207 and SDK/WDK 10.0.26100.0. Existing C4744 link warnings remain.

No driver was loaded, service/firewall policy changed or reboot performed.
Final host checks found no test process, parser profile/receipt/preparation or
running task-driver residue; completed code caches and owned fixtures remain.
The policies do not establish execution, writer, maliciousness, authorized
changes, whole-image integrity or continuous observation. Slice/sweep claim
adapters, original claim publication/reproduction, qualified cross-capture joins,
other object/lifecycle providers and native validation remain open. The earlier
real-kernel PDB ASan resource failure is still unresolved. This does not complete
P08 or the full P01-P16/VS1-VS4 objective, which remains active.

## IRP object/state claim checkpoint: 2026-11-07

This P08/P13 step adds the deterministic `kn.irp_claim_policy.v1` registry and
an adapter for original bound IRP captures and canonical ordered-read replay.
Reports distinguish supported, contradicted, unfulfilled and not-applicable
claims, with original evidence references, unmet requirements, next-observation
suggestions and seven separate ledgers. The
[claim contract](ARCHITECTURE.md#irp-claim-policies) defines the bounded meanings.
The existing `replay-irp` command exposes current-policy assessments separately
from the original capture policy. Capture v1/v2 bytes and native ABI are unchanged.

The final ASan binding harness passed **151 controls**. Independent capture
checks passed **32 fields / 29 original reads** and reconstructed the retention
state signature. The claim oracle checked **21 original captures**, including
**25 supported / 31 contradicted / 34 unfulfilled / 65 not-applicable** emitted
assessments. It derives expected results from the original packet/stack fields,
checks the required policy definitions and resolves every evidence hash/JSON
pointer. An independent boundary sweep verifies requested, accepted and
failed-only address unions without counting repeated traffic as new coverage.
These counts describe owned synthetic controls, not detection accuracy.

Controls cover disabled completion flags, null completion targets, cancellation
and status samples without lifecycle events, null versus unavailable device
fields, empty inventories, missing retained images, source/image/owner changes,
partial pages and a 64-stack report that reaches the output bound. Omitted
assessments retain their exact denominator. Evaluator checks reject absent
evidence, mixed captures, duplicate or unknown facts and duplicate requirements;
an unqualified scope cannot yield a negative or not-applicable conclusion.
The ASan replay runner passed **52 controls** and the final product passed
**56 CLI controls**. Invalid or mutated captures expose no partial claim result.

Review found a runtime integration defect: `io.request_observation` was emitted
by the producer but had no retaining branch in `KmonWatchMatches`; the new claim
event would also have been dropped and classified as a lead. Both now enter
the ring/log as kernel observations independently of process-watch filters.
Routine live printing remains suppressed. Actual `RecordEvent` controls verify
retention, exact payload preservation, observation category and unchanged
`maliciousness:not_established`. No additional actionable defects were found
in the reviewed scope after the fix and affected rechecks.

The final Release build and isolated `--self-test all` passed: timeline **28**,
MCP **102**, KMON image integration **119**, console **564**, command audit
**3,011 / 261 routes**, and remote **68** plus four connection-option controls.
Capability checks passed **36 contracts / 261 routes**, the generated matrix
matches the binary, and the expanded public-content classifier passed **12
tests**. Target availability remains unprobed.

| Checked artifact | SHA-256 |
| --- | --- |
| Release product | `eb03296e3b4086de813dc8967caf3b0164fc03361b0cfff8e32c3c5c5f4e6b23` |
| IRP binding/claims/replay, ASan | `e5b12f882b45c6b117327d06d22ef92fd396dd73b5eff7a2fc474c93201c59b2` |

Reproduce with `tools/validate-irp-binding.ps1 -Sanitize`; the runner preserves
owned capture-time claim reports and runs both independent oracles. Its emitted
fixture directory also supports `tools/test-irp-binding-capture.py <directory>`
and `tools/test-irp-replay.py <product-exe> <directory> --product`. Run
`KnLiveDbg.exe --self-test all` alone. This host uses the bundled Python runtime,
Windows 11 Pro 10.0.28000, kernel 10.0.28000.3231, VS 17.14.60, MSVC 14.44.35207
and SDK/WDK 10.0.26100.0. Existing C4744 link warnings remain. No driver was
loaded, service/firewall policy changed or reboot performed. Final cleanup
checks found no test process, parser profile/receipt/preparation or running
task-driver residue; completed code caches and owned fixtures remain deliberately.

The policy supports only captured recorded-state invariants. It does not prove
an approved Windows build, IRP allocation lifetime, completion/cancellation,
execution, device-driver ownership or authenticated collector identity. Original
claim-report persistence and original-policy claim reproduction are not inferred
from raw capture replay. Other scanner/image-change adapters, qualified
cross-capture joins, lifecycle providers and native validation remain open,
along with the earlier real-kernel PDB ASan resource failure. This does not
complete P08/P13 or the full P01-P16/VS1-VS4 objective.

## IRP retention priority checkpoint: 2026-11-07

This P06/P13 step separates first recorded IRP states, observation gaps and
repeated/empty observations in the KMON queue and writer. Four shared in-flight
slots have independent 80 MiB class budgets: 240 MiB total. Separate capture
64/32/32 MiB and reference 64/64/64 MiB budgets allow at most 320 MiB of new raw
files per session. These replace the previous combined 128 MiB allowances;
producer artifacts and journal/event metadata are separate. No physical disk
reservation is claimed. See the [priority contract](ARCHITECTURE.md#irp-retention-priority).

The state signature binds the captured source contract, exact schema packages
and typed request fields. It is a retention key, not an object-lifetime join or
maliciousness verdict. A key becomes saved only after capture/reference/journal
publication succeeds. Missing encoded captures now contribute to a protected
final ledger even when no raw capture enters the queue. Legacy capture v1/v2
bytes, replay policy and native ABI are unchanged.

The ASan retention harness passed **28 controls** and an independent accounting
oracle passed **101 checks**, including **9,000 attempts from nine concurrent
threads**. Controls cover round-robin selection, writer-held reservations,
separate maximum-size artifact capacity, failed-publication retry, pending and
saved repeats, key bounds, abandoned tickets and final zero reservations.
The ASan binding harness passed **101 controls**; the independent oracle checked
**32 fields / 29 original reads** and reconstructed the signature directly from
the saved source/schema/request data. Typed-field, source-epoch and schema
changes produce new keys; time, pagination and coverage counters do not.
Replay passed **46 harness controls** and **50 product CLI controls**, including
original failure outcomes, modified inputs and command usage rejection.

The final Release product passed an isolated `--self-test all`: timeline **28**,
MCP **102**, KMON image integration **119**, console **564**, command audit
**3,011 / 261 routes**, and remote **68** plus four connection-option controls.
Actual KMON writer checks exhaust the repeat file budget, then retain first-state
and gap captures. A first-state reference-budget failure leaves its state
eligible for first priority; the gap class retains the reference, and the retry
reuses it without charging new bytes. Only then does a later identical state
use the repeat class. Final physical hashes, committed journal counts, reference
creation/reuse/failures, embedded retention report and drained reservations agree.
An unavailable-only session also publishes its failure ledger and closes through
the journal. These writer controls use owned ACL-only roots without a driver.

Capability checks passed **35 contracts / 261 routes** and the generated support
matrix matches the binary, with target availability still unprobed. The expanded
public-content classifier passed **12 tests**. Review covered ticket ownership,
allocation rollback, concurrent admission, per-stream byte charging, missing
capture accounting, reference reuse and post-publication retry. No additional
actionable defects were found in the reviewed scope.

| Checked artifact | SHA-256 |
| --- | --- |
| Release product | `4a6420cc19f3e5bd9d9fde10723a96477bf607f12a680ed152ac4898d89dda66` |
| IRP retention, ASan | `4a61b1e3c20f9814ceaffff3cc927b843842d772f51d108254df4824c501ae2d` |
| IRP binding/replay, ASan | `0e8c475a8911c6dab6d8e2b870fada92d39448cac122b5a6a86fbe65ebf8f0de` |

Reproduce with `tools/validate-irp-retention.ps1 -Sanitize`,
`tools/validate-irp-binding.ps1 -Sanitize`, and `KnLiveDbg.exe --self-test all`.
Use the binding harness's emitted fixture directory for
`tools/test-irp-replay.py <product-exe> <owned-fixture-directory> --product`.
The bundled Python runtime is required on this host. Validation used Windows
11 Pro 10.0.28000, kernel 10.0.28000.3231, VS 17.14.60, MSVC 14.44.35207 and
SDK/WDK 10.0.26100.0. Existing C4744 link warnings remain. No driver was loaded,
service/firewall policy changed or reboot performed. Final checks found no
test process, parser profile/receipt/preparation or running task-driver residue;
completed code caches and owned fixtures remain deliberately.

These controls do not establish native request lifetime, address-reuse safety,
approved Windows build coverage or full P05/P06/P13 and VS2/VS3 completion.
Committed-root retirement, other-family priorities/redaction, large-store
continuation, power-loss recovery and the earlier real-kernel PDB ASan resource
failure remain open. The full P01-P16/VS1-VS4 objective remains active.

## IRP journal and retention checkpoint: 2026-11-07

This P06/P13 slice connects private IRP captures, retained references and the
final failure ledger to `kn.image_irp_collection_journal.v2`. Legacy image v1
sessions remain readable with their original policy. IRP transactions bind the
capture's physical hash, collection path, schema and optional retained reference;
the final collection closure requires the committed IRP ledger. Failed ledger
publication leaves an open collection. Store inventory and explicit uncommitted
GC now include the reserved IRP root namespace. Membership does not establish
replay, source authenticity, request lifetime or execution. See the
[journal contract](ARCHITECTURE.md#pending-irp-schema-and-runtime-binding).

The final ASan journal harness passed **71 controls**. Independent checks passed
**1,952 journal / 476 store / 892 GC / 400 IRP integration controls**. The journal
and GC suites include respectively **10** and **9** observed interruption stages;
the IRP suite adds **8** observed publication stages and **9** rehashed malformed
transactions. It independently derives mixed legacy/typed collection hashes,
reference multiplicity, global path/content byte counts and protected ledger
classification. It also checks explicit orphan deletion, idempotent GC receipts,
committed-file/ledger rejection, unknown root entries and recovery of the exact
committed prefix. Synthetic membership fixtures do not assert valid IRP replay.

The final Release product passed **400 IRP / 1,952 journal / 492 store / 898 GC
CLI controls**. An isolated `--self-test all` passed: timeline **28**, MCP **102**,
KMON image integration **119**, console **564**, command audit **3,011 / 261
routes**, and remote **68** plus four connection-option controls. Actual writer
checks use owned ACL-only roots and cover IRP-first publication, later IRP
admission into an image journal, repeated reference reuse, ledger collision,
private-policy rejection, immutable capture collision, bounded queue/byte
reservations and final drain. A ledger collision preserves the existing file
and prevents a closed collection result. Capability checks passed **34 entries /
261 routes**; the generated matrix matches the binary and remains unprobed.
The public-content classifier passed **12 tests**.

The first new interruption oracle omitted image failure ledgers from its expected
protected kinds; the implementation correctly protected them. The oracle now
requires protection for both image and IRP ledgers. Review also removed repeated
whole-journal ACL scans on every IRP capture: the existing-file admission happens
once when IRP joins, with the recovery deadline, while each new input/output
handle still passes the retained private-root check. Output admission occurs
before bytes are written; denied or throwing admission leaves no owned pending
file. Final review found no additional actionable defects in the changed scope.

| Checked artifact | SHA-256 |
| --- | --- |
| Release product | `e99760f4dca76472b11806fd942bd0d9e0a3b23120c87422b675f8afac663c95` |
| Journal/store/GC, ASan | `8223ed791e6f0dbe9b7a90046b29b2cfd0e3334f8b777b967c7f12f1030d0a02` |

This used Windows 11 Pro 10.0.28000, kernel 10.0.28000.3231, VS 17.14.60,
MSVC 14.44.35207 and SDK/WDK 10.0.26100.0. The build retained the existing C4744
link warnings. No driver was loaded, service/firewall policy changed or reboot
performed. Final cleanup checks found no test process, parser profile/receipt/
preparation or running task-driver residue; completed code caches and owned
fixture artifacts remain deliberately. EFS behavior uses the existing policy
and actual-handle validator; the new integrated writer tests used ACL-only roots.

Reproduce with `tools/validate-evidence-journal.ps1 -Sanitize`. Its emitted
fixture directory can be used with `tools/test-evidence-journal.py --cli` and
the product `--exe`, keeping the harness as `--producer`. Store/GC runners use
the same options; `tools/test-irp-journal.py` uses `--product`. All require an
owned `--fixtures` location and the bundled Python runtime on this host.

The native ABI and existing v1 image journal bytes are unchanged. At this
checkpoint, committed-root retirement, IRP-specific priority partitions,
other evidence families, large-store
continuation, power-loss recovery, native request lifetime/build qualification
and the prior real-kernel PDB ASan resource failure remain open. These checks do
not complete P05/P06/P13 or VS2/VS3.

## Pending IRP offline replay checkpoint: 2026-11-07

The next P05/P13 slice adds `kn.irp_capture.v2`, an exact retained image and
`--offline !kmon replay-irp <capture.knirp> /json`. Replay rebuilds the layout
from the three saved packages, consumes ordered original calls, reruns the
image/object checks and compares the entire canonical capture. Its
`qualified_observation_reproduced` field additionally requires the matching
retained image. Missing images permit explicitly limited metadata replay;
conflicting images, forged summaries and incomplete traces cannot qualify.
The [architecture contract](ARCHITECTURE.md#pending-irp-schema-and-runtime-binding)
describes the storage bounds and remaining claims.

The final ASan IRP harness passed **75 controls**, the independent oracle checked
**32 fields and 29 original reads**, and the ASan replay mutation runner passed
**46 controls**. These include two IRPs continued through a nonzero cursor,
mid-read cancellation, owner/source churn, missing optional state and a 3.8 MiB
trace with 2,048 source calls. The generic importer's 2 MiB default remains
enforced; only the bounded IRP path opts into the larger limit. Duplicate keys,
unknown policy/fields, altered counters/graphs/acceptance flags, reordered or
missing calls, schema corruption and reference collision/missing/restoration
are covered. These are owned synthetic observations, not native kernel reads.

Review found excessive repeated JSON validation in the large ASan case. The
initial owned test process was stopped and the importer changed to index each
bounded object once. Complete canonical comparisons and all rejection checks
remain. The final mutation runner passed with its unchanged 60-second
per-process timeout, including the large trace. This is not a latency guarantee
for every 16 MiB capture or host. A subsequent integrated test exposed output
bypassing the interactive transcript; the new command now uses the transcript
stream interactively and the UTF-8 writer at the standalone offline entry.

Common parser regression passed **307 image-slice ASan controls** plus the
independent **369 slice / 233 sweep / 1,414 graph checks**. The legacy image
recipe ASan suite passed **92 controls**; interrupted v1 and v2 publications
each produced two valid complete recipes and four absent recipes across six
termination points. Existing product image CLI checks passed **101 controls**.
The public-content classifier passed **12 tests**, including renamed v2 captures
and replay results. Capability inventory remains explicitly unprobed.

The final Release product passed **50 IRP CLI controls** and an isolated
`--self-test all`: timeline **28**, MCP **102**, KMON image integration **119**,
console **564**, command audit **3,011 / 261 routes**, and remote **68** plus four
connection-option controls. Actual writer tests cover reference creation/reuse,
immutable capture collisions, four-entry and weighted-byte pressure, private
store rejection, reservation refunds, final ledger and privacy audit. Review of
the final changed scope found no additional actionable defects.

| Checked artifact | SHA-256 |
| --- | --- |
| Release product | `11d4ba91e47debf09578ad12cea470a899121672940ad5c30b8bce52e252e6a3` |
| IRP binding/replay, ASan | `4ef1b29d77aad6ccad686a46a854b95dc767342c62d17048c51102072849f6c5` |
| Image slice, ASan | `d15ff113a8decf5b5c2c38d9388d1aa8b280ec7726c7c023ba7eaeca8ac8faeb` |
| Image recipe, ASan | `53526f92c3f399a8622d4356d7add1052ee78316d0e37346059349f8f52b3116` |

This used Windows 11 Pro 10.0.28000, kernel 10.0.28000.3231, VS 17.14.60,
MSVC 14.44.35207 and SDK/WDK 10.0.26100.0. Final checks found no remaining
test processes, parser profile directories/receipts/preparations or running
task drivers. Completed content-addressed code caches and private fixture
artifacts are retained deliberately. No driver was loaded, service/policy
changed or reboot performed; BFE/MpsSvc remained running/automatic, EFS
running/manual and all firewall profiles enabled.

Reproduction commands use `tools/validate-irp-binding.ps1 -Sanitize`,
`tools/validate-image-slice.ps1 -Sanitize`,
`tools/validate-image-recipe.ps1 -Sanitize`, and
`tools/test-irp-replay.py <exe> <owned-fixture-directory> --product`.
Use the bundled Python runtime on this host; the Windows Store `python` alias
does not run these oracles. The fixture directory is emitted by the IRP script.

The native IOCTL ABI and request observation v1 remain unchanged. Legacy
capture v1 lacks the recorded source/final-state inputs and receives an explicit
unavailable result. PDB files, source initialization, collector authentication,
external final-state authentication, whole-image integrity, execution,
referenced lifetimes and Windows-build approval are not established. At this
checkpoint, root IRP captures and images lay outside the image journal/store
inventory; the subsequent typed-journal checkpoint above extends that scope. Broader
P05/P06/P13 and VS2/VS3 completion, native lifecycle evidence and the earlier
real-kernel PDB ASan resource failure remain open.

## Pending IRP runtime binding checkpoint: 2026-11-07

P05 now connects the live pending-IRP consumer's retained schemas to loaded
PE/RSDS identity checks, object invariants and original ordered reads. KMON
admits completion targets only after those checks and separately reports capture
queue admission/publication. See the [bounded contract](ARCHITECTURE.md#pending-irp-schema-and-runtime-binding).
Native IOCTL ABI and existing report fields remain compatible; the report adds
qualification scope and capture references. Build approval remains explicitly
`not_established`, and referenced lifetime/execution remain false.

The owned fixture compiles its own `_ETHREAD`, `_IRP` and
`_IO_STACK_LOCATION` PDB types, obtains them through the actual AppContainer
broker, and maps an owned PE plus synthetic object bytes at declared kernel
addresses. Release and ASan each passed **39 controls**. Independent Python
`ctypes`/JSON/hash checks compared **32 fields and 29 original reads**, including
owner generations, reciprocal links, packet/stack values and both RSDS reads.
These are synthetic source observations, not native kernel reads.

Controls cover mixed image/PDB/provider identities, required-field loss,
ambiguous anonymous paths, missing optional cancellation, initial/final image
failure, owner/source replacement, non-kernel completion addresses, original
read failures, cancellation and the 2,048-call budget. Original candidate/read
evidence survives a final binding failure. Private writer integration exercises
actual file-handle admission before writing, immutable collision handling,
four-entry queue pressure, rejection without a private policy and final drain
counts. An output-admission exception leaves no owned pending file.

Review found that equal packet reads could still admit a non-kernel completion
pointer; the parser now rejects that reference. Final caller review also restored
native availability/cancellation checks before schema acquisition. The first full
linked run
exhausted the default 1 MiB stack. CDB traced the nested pipeline/image-writer
test into the journal reader's stack probe. Pipeline monitor fixtures now use
scoped heap ownership; the final full run passed with the default stack size.
The two interrupted synthetic fixtures were identified by their contents and
removed by exact file/empty-directory cleanup. No additional actionable defects
were found in the reviewed scope.

Final Release EXE SHA-256:
`4149d8090d352e01ec8f75866fe2d53dfe80caa99b6c2d026b217eb36c6220ab`.

| Harness | SHA-256 |
|---|---|
| IRP binding, Release | `33f8ca2bbfce7869954f896d0fe52808dabefaac794a12efe154c3c20525e35b` |
| IRP binding, ASan | `2db6a636dea15b05219457f6399574ea03bbb8efa0b2cda2353f1db5801330e5` |
| Existing IRP parser, ASan | `980b60858a34732deaea5f4b7dd570de8ca7628766cb500705cb13f81109eb22` |
| Image slice, ASan | `84fbc29b9aa7cb2713d15bc109b4479f2e9534dbc97ffc98046d74288258328f` |

The existing IRP harness passed **32 controls** and its six-report oracle. The
shared publication helper passed **307 image-slice controls**, followed by
independent slice/sweep/graph oracles (**369/233/1,414**). The first script reached
a missing Python launcher after the C++ pass; the bundled Python then completed
all three oracles against the same executable and fixtures without rebuilding.
The final isolated `--self-test all` passed timeline **28**, MCP **102**, KMON image
**119**, console **564**, command **3,006 / 261 routes**, and remote **68** plus
four connection-option checks. Compiled capabilities (**33 contracts**) and the
generated support matrix passed. Publication-classifier tests passed **12**.

The Release product also produced all three schemas from the retained kernel
PE/PDB fixture: root sizes **1,944/208/72**, fields **866/85/190**, no reported gaps;
the required consumer paths were present. This is a disk-artifact compatibility
check, not validation of a loaded target. The earlier ASan real-kernel PDB
512 MiB failure was not rerun or resolved here.

Reproduction uses `tools/validate-irp-binding.ps1` with and without `-Sanitize`,
`tools/validate-pending-irp.ps1 -Sanitize`, and
`tools/validate-image-slice.ps1 -Sanitize`, with Python 3 on `PATH`. Validation ran
on the same Windows/VS/SDK environment recorded below. Final checks found no
test processes, parser profile directories/receipts/preparations, running known
Kn drivers or interrupted owned fixture directories. BFE/MpsSvc/EFS states and
firewall profiles were unchanged; **26 completed code-cache directories** remain
intentionally. No driver was loaded and no reboot or service/policy change was
performed.

This closes the bounded IRP binding/capture implementation slice. It does not
close P05, P06, P13 or the full P01-P16/VS1-VS4 goal. Exact build approval and
schema-change gates, other typed consumers, native lifecycle/lifetime evidence,
original image/PDB retention, source-initialization receipts and product offline
IRP replay/journal/retention integration remain open.

## Parser AppContainer checkpoint: 2026-11-07

P05 schema, layout and symbol-index workers now use a unique zero-capability
AppContainer. The parent checks the actual suspended child's token, SID and job,
requires running BFE/Windows Firewall services and no loopback exemption, and
removes the native profile before resuming. Approved code is copied into a
checked content-addressed runtime; image/PDB inputs retain their read-only handle
boundary. See the [process boundary](ARCHITECTURE.md#schema-parser-process-boundary).
Native IOCTL ABI and public schema/index formats are unchanged.

Review found that interruption before worker entry could leave a native profile.
Durable private receipts now precede profile creation, and later launches recover
only proven-dead owners. Tests cover a completed profile, an interrupted receipt
and a partial code copy, while preserving live owners. A corrupted published
receipt rejects launch without deleting its profile; the owned byte is restored
before recovery. Code-copy controls independently establish a distinct file ID
and matching hash before testing altered bytes, extra DLLs and writable file or
directory ACLs. The original executable remains unchanged.

The network oracle checks delivery at owned parent listeners. UDP submission
can report success even when no packet arrives, so `sendto` success is not used
as a delivery result. IPv4/IPv6 TCP and UDP positive controls run before and after
the worker attempts. Lifecycle controls require observed worker entry before
timeout, cancellation or parent interruption. Final review also split process
access attempts into individual rights and changed runtime creation to request
write access alone; a denied combination cannot prove that each right is denied.
No additional actionable defects were found in the reviewed scope.

Final Release EXE SHA-256:
`a91f77833e3da839f3c0deb1f22377a13a820061232d39375be86bf3311a0a0d`.

| Harness | SHA-256 |
|---|---|
| Parser worker, Release | `7b427e5eed24b4775febbd9ca877b074e4fbd495653aadf2783d46a6beb806c5` |
| Parser worker, ASan | `dd8073a37fdd6c24be73a11a2d1a921c99856400a5fbb81202fa41c781d798fe` |
| Schema broker, ASan | `37b3309e30b28bf6707731261adea40f9684693014c17af26c05ee4166ec80f1` |
| Symbol index, ASan | `93760bfce458c9c7ee026d32de1427639aec7db384b69db18cd5358d16a5a0f0` |
| Live layouts, ASan | `2569a8bf716582170576dcc0cb79996c87bfd31bbf7f69326c14941a52b9af71` |

Checks used Windows 11 Pro x64 `10.0.28000`, NTFS, VS 2022 Build Tools 17.14.60,
MSVC 14.44.35207 and SDK/WDK 10.0.26100.0. The Release build passed with the
existing C4744 link warnings. Product sources stayed fixed during the applicable
checks; the final worker-only test strengthening did not change product code.
The worker harnesses ran sequentially. **Run these harnesses without concurrent
broker/product tests:** they deliberately corrupt owned recovery receipts and
code copies before restoring them. The final full self-test ran alone after all
builds and other executable tests finished.

| Check | Result and scope |
|---|---|
| `tools/validate-parser-worker.ps1`, with and without `-Sanitize` | 65 controls passed per mode: actual token/identity, five allowed environment names including Windows-added profile-local TEMP/TMP, argument and handle inheritance, job/memory/output limits, observed timeout/cancellation/parent death, individual parent mutation and peer read/duplicate denial, create-only runtime write denial, owned loopback delivery, interrupted-owner recovery and code-copy integrity |
| `tools/validate-schema-broker.ps1 -Sanitize` | 73 controls passed through the AppContainer worker |
| `tools/validate-symbol-index.ps1 -Sanitize` | 69 controls passed |
| Independent symbol-index oracle | Four PE exports, two private MAP addresses, 263 legacy type names and 131 known name/size pairs matched; 452 symbols and 298 types |
| `tools/validate-live-type-layout.ps1 -Sanitize` | 112 controls passed |
| Actual Release executable workers | Two owned symbol-index, two retained kernel-artifact symbol-index and two layout controls passed, including mismatched-PDB rejection |
| Offline schema CLI | 79 controls passed; one file-symlink case remained skipped |
| Capability/documentation contracts | 33 contracts / 261 routes passed; generated support matrix matched |
| Final `--self-test all` | Timeline 28, MCP 102, KMON image reads 119, console 564, command audit 3,006 over 261 routes, remote 68 and four connection-argument checks passed |

Final checks found no test processes, native profile directories, profile receipts
or unfinished runtime preparations. Completed code-only cache directories remain
for reuse by design. No driver/service load, reboot or firewall policy change was
performed. BFE and MpsSvc remained running/automatic, EFS running/manual, and all
three firewall profiles enabled. Original input and installed runtime ACLs were
not changed.

This is an ordinary AppContainer boundary, **not LPAC or a complete filesystem
allowlist**. The network observations cover owned loopback TCP/UDP on this host;
external routes and disabled or changing firewall policy were not exercised.
The earlier ASan kernel-PDB failure at the 512 MiB process limit remains unresolved
and was not rerun as an ASan kernel test here. Release disk-artifact success does
not establish loaded-image identity, runtime invariants, object lifetime or
approved distribution. Those P05 gates, the full design and the earlier
privacy/process-capture observations remain open.

## Approved inherited file reads checkpoint: 2026-11-07

This P05 prerequisite lets parser consumers read approved inherited file objects
when the child's token cannot reopen their path. Worker hash, PE identity and DIA
stream readers now take read-only, non-inheritable duplicates and use explicit
offsets. Default parent-facing APIs retain reopening and independent file cursors.
The original parent leases still exclude writers and deletion; duplication does
not itself approve an artifact or establish an immutable source. See the
[parser handle boundary](ARCHITECTURE.md#schema-parser-process-boundary).

The owned AppContainer reproducer returned access denied for both pathname open
and handle reopen. The new duplicate path read the same approved bytes without
granting access to the input file's path. Review also corrected the test's writer
coordination: the initial Release test could finish before the cursor-changing
thread ran again. The final test requires observed acknowledgements between read
batches while the writer continues changing the implicit cursor. A further
completion-port reproducer exposed notifications containing the reader's
stack-owned `OVERLAPPED` pointer after return. The private event now suppresses
those notifications; an ordinary-read positive control and the parent port check
cover the correction. No additional actionable defects were found in the
reviewed scope.

Final Release EXE SHA-256:
`00702d118471b8205d8b4ea5aa52d5cd06743b1c0d30353d8c4cfb147469e3c5`.

| Harness | SHA-256 |
|---|---|
| Approved file, ASan | `e5802bbe6cdd88261afbc6356e00acace1053d25ee06a7cdce20cd68ed4406fc` |
| Approved file, Release | `12c9af2f006aeb391f174a8d8fb7ae6d650de3aa73713c76b0fb185af0510397` |
| Schema broker, ASan | `8cb71f5da8cb482b37e2c5f359353d8bd8e6a2773bbbe277a428a0e114f56718` |
| Symbol index, ASan | `7c4b17d04f762a0bba4b7303e69de38ae9122b0b2fd91164a1fa4fe04fe56b63` |
| Live layouts, ASan | `591cb88a399e8cd0182f8c851123dcce64f20643c475e6114f527c5831ad5736` |
| KMON core, ASan | `c95c372fc4fdcd89addf3b1d6789f96d0319a7416bd1790718ad922ecb84f66c` |

Checks used Windows 11 Pro x64 `10.0.28000`, NTFS, VS 2022 Build Tools 17.14.60,
MSVC 14.44.35207 and SDK/WDK 10.0.26100.0. Product sources stayed fixed during
the applicable runs. The final Release build passed with existing C4744 link
warnings. The preceding header rebuild also reported C4244 warnings in unchanged
KernelMonitor code. The final full self-test ran
alone after builds and other executable tests finished.

| Check | Result and scope |
|---|---|
| `tools/validate-approved-file.ps1`, with and without `-Sanitize` | 35 controls passed per mode: 10 in each of two actual AppContainer children using synchronous/overlapped inherited files, plus 15 parent controls. Path/reopen denial, matching hashes and PE identity, read-only/non-inheritable duplicates, independent streams/clones under observed cursor changes, completion-port isolation, invalid handles, offset bounds and profile cleanup were checked |
| `tools/validate-schema-broker.ps1 -Sanitize` | 73 controls passed, including default parent cursor preservation and the actual schema worker path |
| `tools/validate-symbol-index.ps1 -Sanitize` | 69 controls passed through the updated worker readers |
| Independent symbol-index oracle | Four PE exports, two private MAP addresses, 263 legacy type names and 131 known name/size pairs matched; final fixture contained 452 symbols and 298 types |
| `tools/validate-live-type-layout.ps1 -Sanitize` | 112 controls passed |
| KMON core, ASan | PE/relocation/coverage and owned handle controls passed, together with execution 835, scheduling 130, hunting 11,345, ordering 77, pages 54 and false-positive 49 controls; the 10-case JSON oracle passed |
| Actual Release executable workers | Two owned symbol-index, two retained kernel-artifact symbol-index and two layout controls passed, including mismatched-PDB rejection |
| Offline schema CLI | 79 controls passed; one file-symlink case remained skipped |
| Capability/documentation contracts | 33 contracts / 261 routes passed; generated support matrix matched |
| Final `--self-test all` | Timeline 28, MCP 102, KMON image reads 119, console 564, command audit 3,006 over 261 routes, remote 68 and four connection-argument checks passed |

This validates the inherited-read prerequisite, **not a product AppContainer or
network-deny boundary**. Runtime DLL access, profile/environment lifecycle,
pre-resume token verification and network negative controls still need integration
before that claim is available. Provider pathname pinning remains unchanged.
The test grants read/execute access only to its fresh fixture's copied ASan DLL;
input files and installed runtime ACLs are unchanged. Temporary test profiles were
removed after the children exited. No driver/service load, reboot or firewall
policy change was performed; final checks found no test processes or profiles.
The earlier ASan kernel-PDB memory-limit failure remains unresolved and was not
rerun as an ASan kernel test in this checkpoint. Release disk-artifact checks do
not prove loaded-image identity, runtime invariants or object lifetime. The full
P05/design goals and the earlier privacy/process-capture observations remain open.

## Symbol index broker checkpoint: 2026-11-07

This P05/W04 step removes parent DbgHelp/DIA parsing from startup preload,
name/address lookup and symbol/type enumeration. Restricted workers return
bounded artifact-bound indexes; repeated queries use parent metadata caches.
The prior four layout APIs retain their separate schema broker. Native IOCTL ABI
and the existing bare symbol-name return format are unchanged. See the
[index boundary](ARCHITECTURE.md#live-symbol-and-type-index-broker).

Adversarial review fixed private function names being returned as full
prototypes, unsafe display of linker control prefixes, ambiguous overload/address
selection, loss of partial enumeration coverage and a full admission ledger
blocking reacquisition of an evicted existing module. A separate legacy-provider
comparison exposed missing enums, typedefs and six type names omitted by global
DIA enumeration. Bounded symbol-table traversal now includes those names; typedef
size lookup follows at most eight metadata aliases. No additional actionable
defects were found in the reviewed scope.

Final Release EXE SHA-256:
`b6cd0b435cc5ffee792a37dbaa9dc9fecce53136c127cda858683c1be96b5a56`.

| Harness | SHA-256 |
|---|---|
| Symbol index, ASan | `d440c05e86244fb77026b915893bdffc6c5545015881eccd7e6f5db710d0a53a` |
| Symbol index, Release | `96888d609ec6b501a1cf019779ab603cb4c93c6b687e3986702c484aecd25aea` |
| Live layouts, ASan | `3512b3af717aaeecb7593b16a9fb4d8fc9d768e4e7c16751e0f14b07d86d4dcb` |
| Parser worker, ASan | `bd50cea9f4d21110677eb25767fc940a26f0d63ed4bd90bcda3012addae1d535` |
| Schema broker, ASan | `67513e056d180d70c9640c2b74ad80b805a455d4921b23a9c422d2ac8bb5fe85` |

Validation used Windows 11 Pro x64 `10.0.28000`, NTFS, VS 2022 Build Tools
17.14.60, MSVC 14.44.35207 and SDK/WDK 10.0.26100.0. The final Release build
passed with the existing C4744 warnings. Sources and binaries were held fixed
for applicable runs. The final linked self-test ran alone after builds and other
oracles completed.

| Check | Result and scope |
|---|---|
| `tools/validate-symbol-index.ps1`, with and without `-Sanitize` | 69 controls passed in each mode: actual worker/API integration, static/private/exported/overloaded names, compiler enum/typedef/UDT sizes, strict framing and artifact mismatch rejection, parent provider isolation, LRU/reset/failure behavior, synthetic admission-ledger pressure with real reacquisition, partial results and unavailable-module ambiguity |
| `tools/symbol-index-oracle.py <fixture-directory>` | Independent PE/RSDS/hash/framing reader matched four PE exports and two private linker-MAP addresses. The separate owned-fixture DbgHelp oracle's 263 type names and 131 known name/size pairs were all present. Final fixture index contained 452 symbol rows and 298 type rows; seven raw linker control prefixes had escaped display names |
| Real kernel PDB, Release harness | 56,077 symbol rows and 2,669 type rows; six startup-preload, qualified/nearest lookup, type-list, repeated-query and parent-DIA controls passed. Initial acquisition was 4,219 ms and 10,000 cached lookups were 3,496 microseconds in this run; these observations are not a latency SLO |
| Actual Release executable workers | Two owned-fixture index controls, two kernel-artifact index controls and two layout controls passed, including mismatched-PDB rejection |
| `tools/validate-live-type-layout.ps1 -Sanitize` | 112 existing API/layout/read/cache controls passed against the final engine |
| `tools/validate-parser-worker.ps1 -Sanitize` | 22 controls passed, including explicit 3 MiB output, retained default 2 MiB rejection and rejection above the 32 MiB ceiling |
| `tools/validate-schema-broker.ps1 -Sanitize` | 73 approved-handle, identity, protocol and containment controls passed; its exercised code remained unchanged by the later index-only type-discovery fixes |
| Offline schema CLI | 79 controls passed; one file-symlink case skipped. This does not close that environment gate |
| Compiled contracts and documentation | 33 capability contracts / 261 routes passed; generated support matrix matched |
| Final `--self-test all` | Timeline 28, MCP 102, KMON image reads 119, console 564, command audit 3,006 over 261 routes, remote protocol 68 and four connection-argument checks passed |
| Publication classifier | 12 tests passed, including renamed binary symbol indexes |

The real artifact pair was Windows kernel `10.0.28000.3231`, image SHA-256
`0e04b67c16f05f14e046a275097769a29ca88692ce3278eebc39ad476d922a76`,
and the retained 12,136,448-byte PDB with GUID/age
`29542158dc36b6d41d7f2dd8cb7ce68a` / `1`, SHA-256
`c9521a2a2a98793e7165a053be53c3eb425d5379655b72146b24ab638fc5fa51`.
The installed provider SHA-256 was
`9c06a43a03b413fc885bf05faf7974b3bb8f8248507b3b51fda6d9376eb7768b`.
These checks bind disk artifacts, not the currently loaded kernel image.

**The ASan kernel-PDB run remains unavailable.** The final instrumented worker
exited 1 with no accepted rows. A diagnostic copy reported `Failed to mmap`
and peak process commit of 536,858,624 bytes against the unchanged 536,870,912-byte
job limit. Earlier diagnostics also reported failure to commit ASan shadow memory
at that limit. The job limit and sanitizer quarantine were not relaxed. The
successful Release kernel run and owned-fixture ASan checks do not turn this into
a passing ASan kernel test. MSVC ASan also preloaded DbgHelp before `main` in a
minimal independent probe; the ordinary Release probe did not. Parent tests
therefore compare initial DbgHelp state and require DIA to remain unloaded.
The final Release import table contains no DbgHelp symbol-parser imports, and
SymbolEngine source has no parent provider calls.

This completes the bounded SymbolEngine parser migration, not P05 or the full
integration design. Enforced worker egress denial, authenticated distribution,
loaded-image/anchor/runtime-invariant/lifetime binding, propagation into every
typed observation and isolation of other parser families remain open. Enumeration
is bounded metadata discovery, not a complete runtime-object inventory. Only this
host and artifact pair were exercised; the full Release program was not ASan-built.
Existing privacy-initialization and process-capture timing observations below remain
unresolved. No driver/service load, reboot or host security-policy change was
performed. Final targeted checks found no task processes or KnLiveDbg drivers;
EFS remained OS-managed Manual/Running.

## Live type layout broker checkpoint: 2026-11-07

This P05/W04 step migrates `GetTypeLayout`, `GetTypeLayoutById`, `GetTypeFields`
and `FindField` to the artifact broker. PDB acquisition uses the local image's
bounded RSDS identity and approved local/HTTPS search roots without parent PDB
parsing. Restricted workers provide layouts; parent checks bind the result to
the leased image/PDB/provider. Nested offsets, bit storage and coverage survive
conversion into bounded, expiring opaque type IDs. No worker failure triggers an
in-process layout fallback. See the [live layout boundary](ARCHITECTURE.md#live-type-layout-broker).

Adversarial review fixed pre-probe network/device path exposure, the gap between
temporary-file validation and cache publication, ambiguous case-folded field
selection and stale result outputs. A native empty-directory reproducer showed
that `FILE_READ_ATTRIBUTES` alone did not prevent rename; cache pins now include
`FILE_LIST_DIRECTORY`. The regression tests that directory before any child file
exists, separately from file-lease protection. Publication copies from the held
verified lease into an exclusive create-new file, and temporary cleanup checks
the original file ID. Review also prevented oversized bitfields from reaching a
64-bit display shift and made unknown field coverage visible. No additional
actionable defects were found in the reviewed scope.

Final Release EXE SHA-256:
`3312115f0938e202a0bba5283583d167366b18c81342639ce97fc551183d989f`.
Final helper hashes:

| ASan harness | SHA-256 |
|---|---|
| Live type layouts | `917f852bd1be969cbc63894dbbd4b8d23cca75cb9a5c9000ba200bfbb324ea7b` |
| Schema broker | `53c0f538d08ebf601b64722c01e95d6eb4fddd10ae31acdca5540225da6b09dc` |
| PDB identity | `6a62dd5f42cad205e78c315ffff0e26d7d8b8957dcd386339650299481c11a3e` |
| Shared KMON/PE core | `366fab5da16e9e1ad7df67989ae1c1855061bc6c1e2b16275732708b651e3124` |

Validation used Windows 11 Pro x64 `10.0.28000`, NTFS, VS 2022 Build Tools
17.14.60, MSVC 14.44.35207 and SDK/WDK 10.0.26100.0. The final Release build
passed with the existing C4744 warnings. Sources/binaries were frozen during
applicable runs, and the final linked self-test ran alone after builds and other
oracles completed.

| Check | Result and scope |
|---|---|
| `tools/validate-live-type-layout.ps1 -Sanitize` | 112 controls passed through the actual SymbolEngine APIs: compiler `sizeof`/`offsetof`, owned `ReadProcessMemory`, nested and bitfield semantics, unique/ambiguous aliases, pointer/array/depth/inheritance limits, cache eviction and nonreused IDs, concurrent lookup/reset, wrong PDB/module size, missing provider, cleared failure output, parent DIA remaining unloaded, cache collision/copy/cleanup and empty/reparse-directory pins |
| Final Release worker integration | Two controls passed using the actual `KnLiveDbg.exe` live-worker dispatcher: a normalized type alias was accepted, and a mismatched PDB was rejected |
| Direct HTTPS acquisition | A fresh cache received the 12,136,448-byte kernel PDB from the Microsoft public symbol server. An independent Python oracle checked canonical package hash, image/PDB hashes, SDK `_LIST_ENTRY` offsets and absence of pending files |
| Real cached kernel PDB | Ten controls passed: `_LIST_ENTRY`, `_EPROCESS`, `_ETHREAD`, `_IRP`, `_IO_STACK_LOCATION`, `_DRIVER_OBJECT`, `_DEVICE_OBJECT`, SDK list layout, an embedded process field and no parent DIA load. These are artifact-layout checks, not kernel-object observations |
| Existing schema/PDB regressions | 73 broker and 52 PDB identity/layout/package ASan controls passed. Final Release schema CLI passed 79 independent Python checks |
| `tools/validate-kmon-core.ps1 -Sanitize` | Shared PE/relocation controls, 835 execution, 130 scheduling, 11,345 hunting, 77 ordering, 54 page, 49 false-positive controls and ten execution-JSON oracle checks passed |
| Final Release `--self-test all` | Timeline 28, MCP 102, KMON image/read 119, console 564, commands 3,006 across 261 routes, remote 68 and four connection-argument controls passed. Console coverage includes oversized-bitfield rejection and unknown field-coverage display |
| Contracts/publication | 33 compiled capability contracts and 261 routes passed; generated support matrix matched; publication classifier tests passed 11 controls |

The real artifact pair was `ntoskrnl.exe` version `10.0.28000.3231`, image SHA-256
`0e04b67c16f05f14e046a275097769a29ca88692ce3278eebc39ad476d922a76`, with PDB GUID
`29542158dc36b6d41d7f2dd8cb7ce68a`, age 1 and SHA-256
`c9521a2a2a98793e7165a053be53c3eb425d5379655b72146b24ab638fc5fa51`.
The downloaded PDB remains a local validation artifact, not a published package.
The separate CLI file-symlink fixture was skipped by host permissions; the cache
directory-junction rejection case ran successfully. No security policy was
changed to enable either test.

This is a bounded live-layout migration, not completion of P05 or the full design.
Startup symbol preloading, symbol resolution and type enumeration still parse in
the parent. Enforced worker network denial, approved distribution, exact loaded
target image binding, runtime object/anchor invariants, lifetime binding and
propagation into every typed observation remain open. Helpers were ASan-built;
the full Release program was not. Only this host/artifact pair was exercised;
authenticated/proxy/compressed symbol stores, transport interruption, media/power
failure and other filesystems were not validated. HTTPS acquisition and file
hashing have cooperative limits, not a whole-operation hard deadline. Existing
privacy-initialization and process-capture timing observations below remain
unresolved. No driver/service load, reboot or host security-policy change was
performed; final targeted cleanup checks found no task processes or KnLiveDbg
drivers. EFS remained the OS-managed Manual/Running service.

## Schema artifact broker checkpoint: 2026-11-07

This P05/W04 step binds offline schema creation to parent-owned artifact leases.
The parent verifies returned image/PDB/provider hashes, PE machine/image size,
RSDS GUID/age and requested type against its own inputs. The restricted child
receives three read-only file handles; DIA reads a PDB stream rather than opening
its supplied pathname. Provider loading pins its ancestor directories and file
identity. The existing public CLI and `kn.type_schema.v1` format remain unchanged.
See [schema parser boundaries](ARCHITECTURE.md#schema-parser-process-boundary).

Review found that the previous parent accepted any internally consistent package
with the requested type and `parser_isolated=true`, without comparing its artifact
identities to the requested files. Actual hostile-worker controls now return
canonical, checksum-valid mismatches and are rejected. Review also added provider
directory pins and restricted the parent's PE decoder to bounded headers,
sections and RSDS identity. Omitted relocation facts remain incomplete; the parent
does not parse managed-image or relocation tables to obtain a schema identity.
The shared PE reader now closes its file on C++ exception unwinding as well.
No additional actionable defects were found in the reviewed scope.

Final Release EXE SHA-256:
`eb0e3c4d8d91518baf215b852c85ad3af789a8fac51356c6cb1c7fb142c2256e`.
Final ASan harness hashes:

| Harness | SHA-256 |
|---|---|
| Schema broker | `8f535567c0946f7dd945f770e3ee62c589b3c215fb662e74b736600c08e3062a` |
| PDB identity | `9f8ccfebc2f14da28da2d1bd2b06be4d2bef3f6b2b3649409e2cc2fcf1f01c2b` |
| Parser worker | `897b0060bb9a9024b8891be6eb44a3fbfea180eafb959e74565977553a700691` |
| Shared KMON/PE core | `de6bee5c70c44b9cc5a712385ae3914f92d58d3851291e7ecba56ede3221cbc9` |

Validation ran on Windows 11 Pro x64 `10.0.28000`, NTFS, using VS 2022 Build Tools
17.14.60, MSVC 14.44.35207 and SDK/WDK 10.0.26100.0. Sources and binaries were
frozen during each applicable run; the linked `--self-test all` ran after builds
and other oracles had completed.

| Check | Result and scope |
|---|---|
| `tools/validate-schema-broker.ps1 -Sanitize` | 73 controls passed: actual restricted worker, wrong artifact identities/type, unisolated/failed/flooding/hanging child, read-only handles, invalid handle allowlist, file bounds, provider directory pin, stream EOF/seek/overflow/clone concurrency, independent compiler `sizeof`/`offsetof` and owned `ReadProcessMemory` oracle |
| `tools/validate-pdb-identity.ps1 -Sanitize` | 52 existing PDB/layout/package controls passed with stream loading and the identity-only PE path; wrong-build PDB, bitfields, nested paths, inherited gaps and depth limits remain covered |
| `tools/validate-parser-worker.ps1 -Sanitize` | 19 controls passed, including crash/timeout/cancellation, memory/child-process limits, unrelated handle/environment exclusion and observed parent-death cleanup |
| `tools/test-type-schema-cli.py` against the final Release EXE | 79 checks passed: independent Python artifact/package hashes, canonical output, fresh-process inspection, legacy unisolated packages, wrong PDB/type, collisions, malformed metadata and Unicode/space paths |
| `tools/validate-kmon-core.ps1 -Sanitize` | Shared PE/relocation regressions passed; 835 execution, 130 scheduling, 11,345 hunting, 77 ordering, 54 page and 49 false-positive controls passed; independent execution JSON oracle passed 10 controls |
| Final Release `--self-test all` | Timeline 28, MCP 102, KMON image/read 119, console 558, commands 3,006 across 261 routes, remote 68 and four connection-argument controls passed |
| Contracts/publication | 33 compiled capability contracts and 261 routes passed; generated support matrix matched; the publication classifier's 11 controls passed |

The CLI oracle reported `symlink_skipped=1`: this host did not permit creating
the symlink fixture. Final-reparse rejection is implemented but that execution
case remains unvalidated here. No policy was changed to enable it. Final targeted
readbacks found no KnLiveDbg-family drivers or test processes. EFS remained the
OS-managed Manual/Running service observed before testing; it was not stopped.
No driver load, reboot, host clock or security-policy change was requested by
these tests. Existing C4244/C4744 build warnings remain.

This is the offline broker prerequisite, not completion of P05. Live SymbolEngine
consumers, target image/object/anchor binding, supported-build attestations,
runtime invariants and object lifetime remain open. The installed EXE/DLL are
trusted runtime inputs; hashes do not authenticate distribution or attest a
compromised parser's semantic output. The child has no enforced filesystem or
network deny policy. Parent hashing and synchronous I/O are not covered by a
whole-operation hard deadline. ASan covers the helper harnesses, not the complete
Release EXE; allocator fault injection and other OS/filesystem environments were
not validated. Earlier privacy initialization and process-capture timing
observations remain unresolved and are not closed by these passing runs.

## Local hunt ordering checkpoint: 2026-11-07

This F07/P07 step removes the current hunt view's global latest-event gate.
Independent delayed targets and paths can remain current within arrival freshness,
while per-path, mapping-label and process-generation guards prevent rollback of
retained state. The guards survive hot-row eviction and explicit retirement.
Query JSON and saved analyst snapshots report their bounded capacity, deferrals
and conservative transition floor. Receipt/bundle formats and the driver ABI are
unchanged. See [local current-view ordering](ARCHITECTURE.md#local-current-view-ordering).

The original defect was reproduced with PID 55 observed at tick 200 followed by
independent PID 56 observed at 150 and arriving at 210: the second observation
incorrectly became `historical_only`. Further review reproduced rejection of a
new generation with a smaller creation FILETIME and retention of stale current
rows when the new generation's guard could not be stored. The final rules use
observed generation transitions, retire known previous generations even under
guard pressure, and withdraw the affected process's current rows on that denial.
Page zero no longer aliases a retirement marker. The expiry index also prepares
allocating lookups before mutation and removes old entries by saved iterator.

Final Release EXE SHA-256:
`b701430a9c5b1c1ab4784733861d46ab2863b639efe9afeeece345b3bf9bab74`.
Final ASan harness hashes:

| Harness | SHA-256 |
|---|---|
| KMON core | `0afca301c5fb5fb88777ec375b527b6cec08a9fd455c14d6f0391666c70545f5` |
| Analyst features | `1ed6d7c826132cefbaca81e2a4ed2b5ee0c0008353e9ece8a4d4677def150800` |
| Hunting replay | `19c1f74aab074093ca2d88f56c37e94608d9c3de78689c8acee039437c909b78` |
| Evidence bundle | `13868490d808d29c11511154a4f67dff4107bde4068a743db859455e016b23fb` |
| Temporal facts | `23eee99be2aa5a591a7b6ff1ee17525add4b3e893b3b792fdb2354260e49a64b` |

The final core ASan run passed 77 ordering checks, including all 24 permutations
of four observations against independently specified current rows and exact
original histories. Controls cover independent paths, source-label bypasses,
slot retargeting, delayed retirement, eviction, unknown assertion bridges,
backward-valued generation keys, capacity denial, recovery, page zero and
`uint64` boundaries. Existing hunting 11,345, page 54, false-positive 49,
capture scheduling 130 and execution-evidence 835 checks also passed, with ten
independent execution JSON controls. The hunting runner repeated its shared
controls and rejected eight malformed inputs; its four owned process fixtures
(`clean`, `modified`, `text`, `jit`) passed. No external detector comparison ran.

The analyst ASan runner passed 6,612 checks, including preserving ordering limits
as snapshot coverage, legacy snapshots without that block, and rejection of false
clock/loss/capacity claims. The legacy evidence runner passed 522 controls and its
eight existing timed publication interruptions: three valid final files, five
absent final files, successful restart. This is not synchronized v2 publication
or power-loss validation. The temporal ASan oracle passed 147 checks including
the final Release CLI and original v1/v2 bundle compatibility.

```powershell
.\tools\validate-kmon-core.ps1 -Sanitize
.\tools\validate-analyst-features.ps1 -Sanitize
.\tools\validate-kmon-hunting.ps1 -Sanitize
.\tools\validate-evidence-bundle.ps1 -Sanitize
.\tools\validate-temporal-facts.ps1 -Sanitize -Cli .\x64\Release\KnLiveDbg.exe
.\x64\Release\KnLiveDbg.exe --self-test all
```

The final full suite ran after builds and standalone oracles had finished:
timeline 28, MCP 102, KMON image-read 119, console 558, commands 3,006 across
261 routes and remote 68 passed, plus four connection-argument controls. The
KMON pipeline fixture read two owned pointer slots, observed distinct collector
ticks, then delivered them in reverse capture order; both remained queryable.
Capability checks passed for 33 contracts, the generated support matrix matched,
and all 11 publication-classifier tests passed. Final targeted host readback found
zero KnLiveDbg-family drivers and zero task processes. EFS remained OS-managed
Manual/Running, as before the stage; no explicit driver load or service change ran.

Local diagnostic logs are `.build/p07-ordering-transition-{core-asan,build,
analyst-asan,hunting-asan,legacy-asan,temporal-asan,selftests}.log`. The initial
core build exposed a missing `ReferenceArtifact.cpp` dependency in older core,
hunting and analyst scripts; all three lists were repaired and the final runners
completed. VS 2022 BuildTools 17.14.60 / MSVC 14.44.35207 / SDK and WDK
10.0.26100.0 built on Windows 11 Pro x64 10.0.28000 / NTFS. Existing C4244 and
C4744 warnings remain. Earlier 70-check binaries and logs are superseded here.

This validates bounded local-clock reducer behavior and owned user-mode
integration. The Release EXE is not ASan-instrumented. Generation-key reversal
was synthetic; the host system clock was not changed. Foreign-clock adapters,
CPU-specific loss, source-restart correspondence, loaded native-controller
behavior, allocation-failure injection and general lifetime/temporal coverage
remain unvalidated. The earlier privacy-initialization and process-capture timing
observations remain unresolved. Full F07/P07 and P01-P16 / VS1-VS4 remain open.

## Local temporal candidate checkpoint: 2026-11-07

This P07 step adds origin-bound `kmon.bundle.v2` captures and offline
`!kmon relate` over explicit retained bundle membership. The versioned policy
keeps original observations separate, preserves every pair's requirements and
contradictions, and supports only local-collector temporal candidates. Legacy
v1 remains readable without acquiring missing identity or clock assertions.
See [cross-bundle temporal candidates](ARCHITECTURE.md#cross-bundle-temporal-candidates).
Full P07 and P01-P16 / VS1-VS4 completion remains open.

The checked host was Windows 11 Pro x64 **10.0.28000** on NTFS, with VS 2022
Build Tools **17.14.60**, MSVC **14.44.35207** and SDK/WDK **10.0.26100.0**.
The final Release build exited 0. Existing `NextQueryEpoch` C4744 link warnings
remain; the initial broader build also retained the existing C4244 warning in
`KernelMonitor.cpp`. Final SHA-256 values:

| Artifact | SHA-256 |
| --- | --- |
| Release `KnLiveDbg.exe` | `60b1a39947b4ca50540a99bf94b571fab915ba8106d64a6a635fd4cd513ab388` |
| ASan temporal harness | `a9ed0d8fedb86150def9a47c987f55df32207d9109b2f07d6790e06b1deeb168` |
| ASan legacy evidence harness | `ef0b831a602db4a6f4fe36f076dfaec2dcb92493ba723f2d531a815cebc999c8` |

`tools/validate-temporal-facts.ps1 -Sanitize -Cli x64/Release/KnLiveDbg.exe`
compiled the core with `/W4 /WX /fsanitize=address` and passed **147** independent
Python-oracle checks. They cover exact content/query identities, every pair and
source reference, recorded capture order despite late arrival, overlapping
intervals, gap boundaries, collector/boot/process-generation/native-epoch
separation, known/unknown EPROCESS and session assertions, address contracts,
legacy fallback, missing/corrupt/oversized/duplicate inputs, cancellation and
pagination. The 32-input boundary produced exactly **496** distinct pairs;
33 inputs were denied. The actual EXE covered grammar, Unicode paths, v1/v2
single-bundle graph compatibility and broken-output exit 3. Original input bytes
remained unchanged; no target acquisition was needed by the query.

Adversarial review reproduced a v2 file with its address descriptor removed
being accepted through the legacy fallback and producing a supported candidate.
The final parser requires an original descriptor in v2; the negative oracle
now denies that file. V1 fallback remains explicitly marked, and the report
labels its decoded reference representation `normalized_legacy_compatible`.
Invalid user-reader/kernel-origin combinations are also denied. Hash failure
does not create a valid empty-content identity or a partially published relation.
No additional actionable defects were found in the reviewed scope.

The final `tools/validate-evidence-bundle.ps1 -Sanitize` run passed **522**
existing evidence, inventory and graph controls. Its eight existing timed
publication-interruption controls yielded **3** valid final files and **5**
absent final files; fresh-process reconstruction passed. Those are legacy
publication controls, not newly synchronized v2 crash or power-loss tests.
`tools/test-evidence-graph-cli.py` passed **164** checks against the final EXE
and those final fixtures.

The isolated final `--self-test all` exited 0: timeline **28**, MCP **102**,
KMON image **119**, console **558**, command checks **3006** across **261** routes,
and remote protocol **68** passed. Its KMON pipeline fixture performed two actual
owned `ReadProcessMemory` observations, bound and queued both, freed the source
allocation, drained the writer, and required a supported candidate from the
reloaded files. A changed native-epoch binding was denied. This exercises the
user-mode publisher/helper path, not a loaded native driver. Compiled capability
validation passed **33** contracts / **261** routes; the generated support matrix
matched the final EXE, and all **11** public-content classifier tests passed.

Private evidence: `.build/p07-temporal-address-contract-build.log`,
`.build/p07-temporal-origin-gap-repro.log`, `.build/p07-temporal-final-asan.log`,
`.build/p07-temporal-final-legacy-asan.log`, `.build/p07-temporal-final-selftests.log`.
Final temporal fixtures are `run-15a1577268d145da9fbc5eaab584e0ca` under
`.build/temporal-facts/Release-asan`; legacy fixtures are
`run-adf436bf8c8b452cb1e1458adcbd6e0f` under `.build/evidence-bundle/Release-asan`.
Earlier 97/141-check temporal runs and earlier EXE/full-suite results are
superseded by these final observations. Retained synthetic originals remain
private. Targeted host readbacks found zero task processes and zero KnLiveDbg
driver instances. No driver or test service was explicitly loaded or started;
Windows EFS remained OS-managed Manual/Running.

This is core ASan and owned user-mode validation. Real cross-VM/provider
correspondence, calibrated clock conversion, live reducer freshness, native
driver lifetimes, other evidence families, persistent temporal indexing and
mapping-lifetime/execution/write/causal relations remain open. Collector fields
and hashes do not authenticate a collector or hostile evidence owner. The prior
unexplained privacy initialization failure and process-capture timing observation
also remain unresolved; these passes do not establish their causes.

## Minimized image disclosure checkpoint: 2026-11-07

This bounded P06/P15 step adds offline `redact-image`/`disclosure` and console-local
`ai share preview/send/cancel`. Original-policy replay produces closed-vocabulary
image counts in an EFS-default private package with an original/proof/hash linkage.
The provider requires an exact pending review and a committed private intent;
approval is consumed once and unknown outcomes never authorize an automatic retry.
Unclassified and captured raw output are denied, including external CLI requests.
Operator prompts omit hidden symbol paths and session-expanded targets. See
[minimized image disclosure](ARCHITECTURE.md#minimized-image-disclosure).
The full P06/P15 and P01-P16 / VS1-VS4 goals remain open.

The checked environment was Windows 11 Pro x64 **10.0.28000** on NTFS,
VS 2022 Build Tools **17.14.60**, MSVC **14.44.35207**, SDK/WDK **10.0.26100.0**.
The final Release build exited 0; the existing `NextQueryEpoch` C4744 link warnings
remain. Final binary SHA-256 values:

| Artifact | SHA-256 |
| --- | --- |
| Release `KnLiveDbg.exe` | `3ee7c73f2e6fc132b311e2e19d6910623d5ca92fdf0655ed38c5c28c7f4ec02b` |
| ASan disclosure/provider harness | `8407294ad180461da1212bbc98485076a82982d2093d6324d6efde05b9a354be` |

`tools/validate-evidence-disclosure.ps1 -Sanitize -ImageSliceFixtures <retained-slice-fixtures>
-ImageRecipeFixtures <retained-recipe-fixtures> -Cli x64/Release/KnLiveDbg.exe`
builds the core harness with `/W4 /WX /fsanitize=address` and runs the independent
Python oracle. Source fixtures come from `validate-image-slice.ps1` and
`validate-image-recipe.ps1`; this run reused their retained synthetic originals
read-only. The final oracle was also run directly against the final EXE and the
unchanged ASan harness. It passed **506 checks**, observed **14 loopback HTTP
requests**, and ended with **0 owned child processes** and a closed listener.

The final isolated `--self-test all` run exited 0: timeline **28**, MCP **102**,
KMON image **119**, console **558**, command checks **3006** across **261** routes,
and remote protocol **68** passed. The compiled-capability check passed **32**
contracts / **261** routes, the regenerated support matrix matched the final EXE,
and the public-content classifier's **11** tests passed. No additional actionable
defects were found in the reviewed scope.

The oracle checked exact original-file, semantic, fresh replay-proof and derivative
hash links; count partitions for recipe/slice/sweep scopes; null versus zero;
unchanged originals; EFS attributes; canonical field and bound rejection; malformed,
copied, partial and unreplayable packages; no overwrite; immutable reviewed files
and pinned roots. Three publication interruptions and one intent interruption were
synchronized on observed work, without sleep-based ordering. A manifest-last
package recovers only after the manifest is committed. An interrupted intent
remains unresolved and cannot restore an in-memory approval after restart.

Owned receivers verified exact reviewed facts/system/model, intent existence
before receiving the body, and absence of raw output and hidden session canaries.
Tests covered all three HTTP provider adapters with synthetic credentials, unknown
and raw origins, explicit operator text, CLI rejection before process resolution,
wrong/changed/revoked/reused approvals, configuration and credential changes,
header-control injection, redirects, implicit-auth challenges, HTTP failure and
post-send audit collision. The real EXE offline grammar, Unicode paths, output
failure exit 3, and actual preview/send/cancel/chat handlers were exercised before
controller startup. An actual provider-error response containing an ESC sequence
reproduced raw terminal output; the final handler escapes it, records the unknown
outcome and makes no automatic resend. Returned advice is never executed.

The review also corrected rejected zero-range slices being omitted from disclosure
and session-expanded PID/image/address/dump hints being classified as operator
text. Zero-range slices now retain an unqualified empty scope and unknown change
count. Local command interpretation retains its context, while provider requests
use the original operator text. Help checks were updated for the changed behavior.

Private evidence: `.build/p06-disclosure-error-escape-build.log`,
`.build/p06-disclosure-final-asan.log`, `.build/p06-disclosure-final-handler.log`,
`.build/p06-disclosure-complete-selftests.log`;
the final owned fixtures are `disclosure-c1d09f34f4c84b4384cf2cb0cd651790` under
`.build/evidence-disclosure/Release-asan`. Earlier core/CLI passes are superseded
by the final handler oracle where applicable. Packages and receipts were retained;
no real evidence was deleted or sent to an external service.

This is core ASan and owned-loopback validation, not full-EXE ASan, real provider
availability, production HTTPS/proxy configuration, OAuth refresh/retry, loaded
driver/controller startup, other filesystems or power-loss testing. The owner,
SYSTEM and administrators remain trusted. No driver or test service was explicitly
loaded or started. Windows EFS remains OS-managed Manual/Running, as recorded in
the prior privacy checkpoint. Its earlier unexplained initialization failure and
the historical process-capture timing observation remain unresolved observations;
these passing controls do not establish their root causes. General offline
inference/child confinement, MCP/remote egress controls, other evidence adapters,
key recovery and broader retention/native gates remain open.

## Private evidence root checkpoint: 2026-11-07

This P06 step adds offline `init-store`/`privacy` and opt-in KMON `/private-log`.
New roots require a protected current-principal/SYSTEM DACL and EFS by default;
ACL-only mode requires an explicit option. Root identity and canonical policy
admission preserve the existing plaintext hashes, original artifacts and replay
formats. See [private evidence roots](ARCHITECTURE.md#private-evidence-roots).
The rest of P06 and P01-P16 / VS1-VS4 remains open.

The final Release EXE SHA-256 is
`761af60a63fe8ef190ce2456c2d8bdd289940dd54e5c93d8d93f9fab1235b853`.
The standalone privacy ASan harness SHA-256 is
`542a3c41dbac0d060cd2066fb3052f6e50eccad889d3bfd21bc3331c92235ae9`.
`tools/build.ps1 -Configuration Release -WindowsTargetPlatformVersion 10.0.26100.0`
completed with VS 2022 Build Tools 17.14.60, MSVC 14.44.35207 and SDK/WDK
10.0.26100.0, using the existing test certificate. The final build log is
`.build/p06-privacy-utf8-build.log`; existing `NextQueryEpoch` C4744 link warnings
remain. The earlier broader build also reported the existing C4244 fill warning.

`tools/validate-evidence-privacy.ps1 -Sanitize` passed 770 independent Python
checks against the core (`.build/p06-privacy-path-asan.log`). The host was
Windows 11 Pro x64, OS version 10.0.28000, with an NTFS fixture volume. The final EXE
passed 780 CLI checks (`.build/p06-privacy-diagnostic-cli.log`), including Unicode
JSON and broken-output exit status. The independently inspected owned NTFS
fixtures established actual owner/DACL grants, full physical identity, exact
policy hashes, EFS attributes and new-file encryption inheritance. An owned
restricted token with disabled privileges and a World restricting SID was
actually denied the original bytes; no separate Windows account was created.
This is OS metadata/access testing, not a raw-media ciphertext examination.

Controls reject copied/noncanonical/malformed/oversize policies, wrong principal,
widened root/file ACLs, missing directory inheritance, policy hardlinks,
descendant/root junctions, plaintext children under EFS, ambiguous trailing
dot/space names, alternate streams and DOS device names. Unicode and spaced
paths pass. Observed guard lifetime excludes root deletion and policy overwrite;
a second rejected Open retains the first guard. A destination created after
policy publication is preserved when the actual final rename fails. Four
observed initialization interruptions distinguish private staging from a ready
published root. Every child and pipe reader was reaped. These fixtures and
interruption remnants stay private under `.build/evidence-privacy/Release-asan`.

Adversarial review fixed metadata-only directory handles that did not enforce
share exclusion, premature release of an active session guard after a rejected
Start, pre-validation Windows path normalization, Unicode CLI truncation and a
missing pending-policy public-content classification. Descendant inheritance,
single policy counting and guard reentry are also covered. No additional
actionable defects were found in the reviewed scope.

The isolated final `--self-test all` run passed timeline 28, MCP 102, KMON image
integration 119, console 558, command audit 3,006 across 261 routes and remote 66
(`.build/p06-privacy-final-selftests.log`). Actual KMON ACL and EFS roots exercised
JSONL writes/rotation, retained source bytes after the original disappeared,
reference/read/recipe publication, journal closure/recovery, original-policy
replay, stopped-store inventory and handle cleanup. The complete KMON fixture
tree was removed. The capability checks passed 31 contracts; the generated
support matrix matches the final EXE and retains `not_probed`. Public-content
classifier tests passed 11 controls, including renamed and pending privacy data.

One earlier final-binary CLI run stopped on an initialization failure before
publishing its target (`.build/p06-privacy-utf8-cli.log`). The test then did not
retain the exact returned issue, so its cause is unresolved. Inspection found
the retained staging directory and policy valid; a targeted new initialization
and the subsequent diagnostic suite passed. Diagnostics now include status/issue.
This observation is not relabeled as resolved or as an encryption downgrade.
The older concurrent-load process-capture deadline observation likewise remains
separate from this isolated suite pass.

No native driver load or reboot was requested. Windows automatically activated
its Manual-start EFS service; it remained OS-managed and running afterward.
No owned test processes remained. EFS recovery-agent/key backup, hostile owner
or administrator changes, atomic/continuous security monitoring, other filesystems,
large-tree exhaustion, transfer minimization/approval, linked redaction and
media/power-loss guarantees are not established by these checks. Committed-root
retirement, broader retention policies and the remaining architecture gates
remain required work.

## Image retention priority checkpoint: 2026-11-07

This P06 step connects retention priority to the actual KMON routed-image queue,
writer, journal and final failure ledger. First differences, observation gaps
and repeat/clean slices have separate 4/2/2 admission slots. Raw and recipe file
budgets are each partitioned 64/32/32 MiB; each class can retain one 64 MiB
reference. New-reference and outstanding-reference accounting therefore each
have an aggregate 192 MiB ceiling, replacing the previous shared 128 MiB limit.
This is an explicit reference-budget change, not a total process-RAM or reserved
disk-space guarantee. See the [policy contract](ARCHITECTURE.md#image-retention-priority).

Final Release EXE SHA-256:
`1f22327bc80c1ae9a141bc64e7f9614013a23a537c2e00566e4615cfefd74fff`.
ASan policy harness SHA-256:
`2d032c09d17742a81281d70094cb7540d1879d5d42fe182dca4c5a813a4f3970`.
Builds passed with VS 2022 Build Tools 17.14.60 / MSVC 14.44.35207 and
SDK/WDK 10.0.26100.0. Existing C4744 `NextQueryEpoch` warnings remain; the
initial broader rebuild also reproduced the unchanged `KernelMonitor.cpp`
C4244 fill conversion warning.

The ASan harness passed **34 controls** and the independent Python oracle
passed **109 accounting invariants**, including **9,000 concurrent admission
attempts** across the three classes. The oracle checks fixed external expected
byte/count totals, class limits, refusal/admission/finish denominators, zero
outstanding charges and bounded high-water values. Controls exercise queue
ordering, full lanes without eviction, final-owner release, failed-first retry,
pending/saved duplicates, key exhaustion, unknown identities and stream limits.
These are owned policy controls, not malware samples or measured production SLOs.

The final EXE passed **92 KMON image integration checks**. Owned original-read
fixtures fill routine and gap queues, exhaust routine file budgets and still
publish/replay the first changed image range through the real writer and journal.
The final protected ledger preserves both successful and failed class outcomes.
A collision leaves a partial journal batch; the next original attempt retains
first priority. Successful repeats demote, while changed bytes, process lifetime
assertions and a new collector work episode receive new first-priority keys.
All owned fixture files are cleaned by the harness after validation.

Review added collector work/requalification episodes and source IDs to the
fingerprint so a recycled work entry cannot inherit old priority decisions.
Unknown identity or failed hashing does not earn a reusable key. Saved-key
eligibility requires the complete raw/reference/recipe journal batch, and
allocation/preparation failure releases admission ownership. Review also found
that live hunt readers could overlap session policy replacement; replacement
now uses the hunt-reader lock. The final integration controls observe a reader
before performing 100 session resets and verify valid reports throughout.
This bounded overlap is not a race-detector or universal scheduling proof.

An isolated final `--self-test all` passed: timeline **28**, MCP **102**, KMON
image **92**, console **558**, commands **3,000 / 261 routes**, remote **66**.
Compiled capability contracts passed **30 / 261 routes**, the generated support
matrix matched, and the public-content classifier passed **11 tests**. The new
retention capability remains `not_probed`. No owned test processes remained.

No driver was loaded, service started, Verifier enabled, reboot performed or
security policy changed. The image fixtures use owned nonexecuting bytes; they
do not validate native loaded-image/mapping lifetimes or a live kernel support
matrix. Cross-session priority, other evidence families, committed-root retirement,
privacy, large-store continuation and full P01-P16 / VS1-VS4 acceptance remain
open. The historical concurrent-load process-capture deadline failure remains
unresolved separately; this isolated passing suite does not close it.

## Explicit image-artifact GC checkpoint: 2026-11-07

This P06 step adds offline `!kmon gc` preflight/apply/resume and a create-new
policy helper. Explicit canonical policies bind exact uncommitted member bytes,
reason, minimum age and byte ceiling. Current closed-root membership and all
original/selected file leases remain held under the store barrier. A durable
operation and per-file intent precede each handle-based deletion; separate
receipts preserve success, failure and uncertain outcomes. Committed originals,
references and failure ledgers cannot be selected. This does not retire committed
roots or implement automatic retention priorities.

Final Release EXE SHA-256:
`686e3f0d7981e8d9f27c894a1c2e0fc5fc27a8ec05037dea555af0780b663877`.
ASan journal/store/GC harness SHA-256:
`4c87e5643693568d78884bfbf82afea921bb8ead365fae350ae3097faf35b5ae`.
Release and ASan builds passed with VS 2022 Build Tools 17.14.60 / MSVC
14.44.35207 and SDK/WDK 10.0.26100.0. Existing C4744 `NextQueryEpoch` alignment
warnings remain; the initial broader rebuild also reproduced the existing C4244
fill conversion warning in unchanged `KernelMonitor.cpp`.

The final ASan validation passed **42 C++ controls**, **1,952 journal checks**,
**476 store checks** and **892 independent GC checks**. The final EXE passed
**898 GC CLI checks**, **1,952 journal CLI checks** and **492 store CLI checks**.
The GC oracle creates, verifies and deletes only files beneath its own resolved
fixture root. It independently recomputes canonical policy/operation/intent/
receipt hashes and exact selected bytes, checks original committed files remain
unchanged, and compares root/candidate identities with separate Win32
`FileIdInfo` and creation-time queries. The observed fixture volume is NTFS;
this is not a ReFS or filesystem compatibility matrix.

Nine GC interruption cases observe an owned harness child's exact stage before
termination/reaping. The final CLI resumes those recorded operations. They cover
preflight, operation publication, intent, deletion before receipt, completed
receipt, identical-byte replacement, corrupt intent, rehashed unbound receipt
and copied operation/root identity. All owned children were reaped. Absence after
intent remains actor-unknown; completed receipts are reused without deleting a
later replacement. Denied/partial roots, committed references, failure-ledger
policies, pending/unknown artifacts, policy/path/schema/byte errors, overflow,
minimum age, future timestamps, read-only files, hard links and output collisions
retain their explicit failure or preservation states. The policy helper is tested
against actual store output, existing-output collisions and malformed completeness
flags; six invalid CLI grammars return usage status without execution.

Review changed file identity from the legacy 64-bit index to the full 128-bit
identifier with volume and creation time, following the
[Windows identity contract](ARCHITECTURE.md#explicit-uncommitted-artifact-gc).
Unavailable identity/creation information is denied. A deadline check immediately
before disposition also covers a delayed progress callback. The deadline remains
cooperative, not an I/O cancellation or real-time guarantee.

An isolated final `--self-test all` passed: timeline **28**, MCP **102**, KMON
image **75**, console **558**, commands **3,000 / 261 routes**, remote **66**.
Capability contracts passed **29 / 261 routes**, the generated support matrix
matched, and the public-content classifier passed **11 tests**. GC capability
availability remains `not_probed`; the live controller/MCP does not expose apply.

No driver was loaded, service started, Verifier enabled, reboot performed or
security policy changed. No real user evidence was cleaned. These tests establish
bounded owned-file behavior and process-interruption recovery, not secure erasure,
disk reclamation, authenticated storage or media/power-loss durability. Full
uncommitted dependency-impact analysis, committed-root retirement, priority/privacy
policies, large-store continuation and the full P01-P16 / VS1-VS4 gates remain
open. The historical concurrent-load process-capture deadline failure remains
unresolved separately; an isolated suite pass does not close it.

## Coordinated image-store inventory checkpoint: 2026-11-07

This P06 step adds `!kmon store` for exact membership and dedup accounting across
the stopped image-collection namespace. Participating publishers hold a shared
store lease before any original-file publication; inventory holds the exclusive
lease while verifying every captured root and original member. Open or unresolved
roots protect unattributed files. Committed originals/references and session
failure ledgers remain protected, including a ledger whose journal was never
created. This is a retention classification receipt with no deletion authority.

Final Release EXE SHA-256:
`719ebbb424a758212218d4333c088fc930efb5e1a72308e4247cea20353017d0`.
ASan journal/store harness SHA-256:
`58e82ae379b022c84e9d811a685900105d24a2de28f94cce867abf609449b61a`.
Toolchain: VS 2022 Build Tools 17.14.60 / MSVC 14.44.35207, SDK/WDK
10.0.26100.0. Release builds passed with the existing C4744 `NextQueryEpoch`
alignment warning; the broader rebuild also reproduced the existing C4244 fill
conversion warning in unchanged `KernelMonitor.cpp`.

`tools/validate-evidence-journal.ps1 -Sanitize` passed **42 C++ controls**,
**1,952 journal checks** and **476 independent store checks**. The final EXE
passed **492 store CLI checks**, including summary/detail omission and five
invalid grammars. Store controls independently recompute physical hashes,
hash-linked membership, root/artifact receipt hashes, reference multiplicity,
per-collection paths, global named-file bytes, unique content and actual read
bytes. Repeated references within and across collections share one pinned
physical read; equal content at distinct paths remains separately verified.
The final EXE also passed the **1,952-check journal CLI oracle**, including ten
observed-stage interruptions and zero remaining owned children.

Controls cover unknown tails, corrupt shared references, malformed roots,
uncommitted failure ledgers, pending/unmanaged files, lock collisions, NUL input,
root/namespace/collection junctions, case-only filenames, long paths, catalog
limits and bounded detail output. Shared/exclusive publisher tests observe each
child's held-lease signal before making competing calls, then terminate/reap the
owned child and verify lock release. Reports are revalidated after original-byte
changes; a previous report never grants deletion permission. Fixture creation
initially hit Python's Windows path limit; extended syntax was applied only to
fixture creation, with the original unprefixed long path still sent to the product.

The final EXE's isolated `--self-test all` passed: timeline **28**, MCP **102**,
KMON image **75**, console **558**, commands **3,000 / 261 routes**, remote **66**.
KMON controls exercise denial before read/sweep/ledger publication, explicit
failure counts, release on closure and subsequent exact inventory. Review found
and fixed loss of the existing directory-failure reason and clearing of the
manifest budget reason during successful admission. The original failure label
is preserved; the store admission issue is an additional field. Compiled
capability checks passed **28 contracts / 261 routes**, and the public-content
classifier passed **11 tests**. Store availability remains `not_probed`.

All observations use owned storage fixtures and synthetic, nonexecuting image
inputs. No driver was loaded, service started, Verifier enabled, reboot performed
or security policy changed. The [inventory bounds and coordination](ARCHITECTURE.md#image-store-membership-inventory)
exclude legacy stores, nonparticipating publishers, disk allocation, authenticated
provenance, image-policy replay and power-loss durability. GC with deletion
receipts, retention priorities/privacy, large-store continuation and the broader
P01-P16 / VS1-VS4 gates remain open. The earlier concurrent-load process-capture
deadline failure remains unresolved; this isolated pass does not close that gate.

## Image collection journal and recovery checkpoint: 2026-11-07

This bounded P06 step adds a collection journal to the original KMON image
read/reference/recipe/sweep path. Exact physical file hashes and schemas precede
hash-linked commits; dependent sweep roots require earlier committed members.
The final read ledger has its own closure commit. File publication, collection
commit, derived-index readiness and target observation coverage remain distinct.
Recovery verifies the committed prefix and original files, excludes orphan and
pending files, and resumes derived index publication from exact completed chunks.

The final Release EXE SHA-256 is
`14353ae1555af41f6d57d17a22b1d88baef468c39c9f26cc7cf98a32bf72ff52`.
The ASan journal harness SHA-256 is
`5c6f83208bacd4abd61fbb4026df1555def01ca262b06fc3431f58c5fb258c8a`.
Builds used VS 2022 Build Tools 17.14.60 / MSVC 14.44.35207 and SDK/WDK
10.0.26100.0. Existing C4744 `NextQueryEpoch` alignment warnings remain; the
broader rebuild also reproduced C4244 in unchanged `KernelMonitor.cpp` fill code.

`tools/validate-evidence-journal.ps1 -Sanitize` passed **35 C++ controls** and
**1,952 independent Python checks**. The same Python oracle passed **1,952
checks through the final EXE's offline CLI**. Each run interrupted ten owned
children only after observing their exact publication-stage signal, reaped every
child, recovered the expected prefix and checked restart at the next sequence.
Controls cover raw-only orphans, missing/corrupt members and segments, rehashed
schema/sequence/path violations, unknown tails, extra records after closure,
writer exclusion, dependency admission, exact idempotent retries, collection
dedup denominators, corrupt/partial indexes, directory junctions, NUL input,
trailing separators and paths whose final index files exceed MAX_PATH.

The first actual CLI oracle exposed a long temporary-index path failure. The
journal now uses normalized local extended paths, including backslash separators;
the first extended-path revision's separator regression was corrected before
final validation. The original failing input rebuilt successfully without path
shortening or host policy changes. Additional review fixes pin verified index
chunks until head publication, prevent partial counter publication after an
exception and withhold closed status when records follow a closure. A corrupt
index remains a separate failure and is never silently replaced.

The final EXE passed an isolated `--self-test all`: timeline **28**, MCP **102**,
KMON image **70**, console **558**, commands **3,000 / 261 routes**, remote **66**.
KMON controls recover and replay the original comparison after source/reference
removal, retain incomplete sweep coverage inside a closed collection, account for
reference reuse across actual scheduling slices, and distinguish successful raw
files from a blocked journal/closure. Compatibility checks passed **1,414** sweep
graph checks across eight cases, **164** legacy graph checks, **101** legacy image
recipe checks, **27** capability contracts and **11** publication-classifier tests.
Compiled journal support remains `not_probed` for target availability.

These are owned storage fixtures and synthetic nonexecuting image observations.
No driver was loaded, service started, Verifier enabled, reboot performed or
security policy changed. Process termination does not establish media/power-loss
durability. Recovery bounds and whole-prefix revalidation are documented in the
[architecture](ARCHITECTURE.md#image-collection-publication-journal). Counts and
dedup bytes cover one verified collection prefix, not global retention or disk
allocation. Cross-collection retention/GC, large-store continuation, legacy
inventory-build recovery, native loaded-image lifetime, approved-change policy
and the full P01-P16 / VS1-VS4 gates remain open. The earlier load-sensitive
process-capture deadline failure remains separate; isolated passes do not resolve
or validate that concurrent-load timing condition.

## Replayed image sweep graph checkpoint: 2026-11-07

This P03 substep extends the offline graph command to `.knsweep`. Successful
original-policy replay supplies typed range comparisons; the graph connects the
sweep assessment to manifest, reference, recipe, published raw archive and slice
evidence. Each element retains an artifact digest, JSON pointer where applicable
and original observation interval. Failed comparison, excluded bytes, unobserved
ranges and raw publication loss remain separate.

Release x64 EXE SHA-256:
`5c86c9f84f0264feeae753ee384b6630a11493d631ed90a508324cc5a55e6a05`.
ASan slice/sweep/graph harness SHA-256:
`0f66faef0e0fe12ae233d9b991ddb08f48b33336f9236d59bb739f644caaf413`.
The full Release solution built with the P01 VS/MSVC/SDK/WDK configuration.
The existing C4744 `NextQueryEpoch` alignment warnings remain.

The ASan harness passed 307 C++ controls, including typed replay admission bound
to the expected manifest digest and clearing prior results on failure. Independent
slice and sweep oracles passed 369 and 233 checks. The final EXE passed 1,414
graph checks across eight sweep cases: matching, changed, excluded, missing first
slice, unknown tail, actual secondary reference view, unstable comparison and lost
raw archives. The oracle independently verifies provenance pointers, exact ranges
and byte counts, intervals, graph identities, fresh-process pagination and cursor
invalidation. Different boot/generation labels cannot share nodes even with the
same PID, VA and reference bytes. Missing/corrupt files, a rehashed false verdict
and an oversized projection produce no successful graph or assessment.

The existing evidence ASan harness passed 522 controls; eight interrupted
publications left three valid and five absent final files. The extracted graph
traversal function is unchanged. The final EXE also passed 164 legacy graph,
413 slice, 269 sweep, 101 legacy recipe and 168 live recipe CLI checks. All three
owned live PE-buffer children exited. Capability checks covered 26 contracts and
261 command routes without treating compiled support as target validation.
Public-content regressions passed 11 checks, including renamed graph evidence.

An isolated final `--self-test all` passed timeline 28, MCP 102, console 558,
command registry 3,000 and remote 66 checks. KMON integration passed 64 controls,
including changed-range and two-slice graphs from actual comparison/writer output
after the original target and reference were removed. This isolated run does not
resolve the concurrent host-load timeout observation in the earlier checkpoint.

Review bound the graph's manifest preflight to replay before leaf I/O, retained
original reference qualification separately from failed byte comparison, and
made detail-budget failure discard the projection. The independent oracle found
that the new unstable fixture initially matched and therefore never triggered
the candidate confirmation read. The fixture now starts with a difference and
changes during confirmation; the expected 4,096 failed bytes were retained.
No additional defects were found in the reviewed implementation scope.

Targets remain owned synthetic nonexecuting PE bytes, with actual local
`SEC_IMAGE_NO_EXECUTE` reference views. No driver load, service start, Verifier,
reboot or security-policy changes were made. Graph limits are 256 nodes, 512 edges
and 2 MiB of details; traversal time budgets exclude replay and reference I/O.
Cross-bundle mapping lifetimes and callback/dispatch joins, native loaded-image
validation, approved-change policy, reference caching/stage budgets and P06
journal/restart/global retention remain open. The full P01-P16 / VS1-VS4 goal
remains active.

## Temporal image sweep checkpoint: 2026-11-07

This P03 substep publishes bounded `kn.image_sweep.v1` manifests that bind the
original slice recipes, raw payloads, reference identity, target labels, range
indices and observation intervals. Slice ordinals advance before queue admission;
missing entries, missing terminal observations and entirely dropped sweeps stay
visible through manifests or final session denominators. Offline replay verifies
the declared artifacts and shared reference, then reruns each original slice
policy. It separates executable comparison, membership and publication completion.

Release x64 EXE SHA-256:
`b38967e0518269b13a4b1a5d1394f11a553d2ec867fa199bc8de391aa1f7a59e`.
ASan slice/sweep harness SHA-256:
`72c01c0a21bcfef28447f6dc716c2c52dc573db0afe5bcb1ce003ec2326032ae`.
The full Release solution built with the P01 VS/MSVC/SDK/WDK configuration.
The existing C4744 `NextQueryEpoch` alignment warnings remain; the broader
rebuild also emitted the existing C4244 conversion warnings.

`validate-image-slice.ps1 -Sanitize` passed 251 C++ controls, 369 independent
slice checks and 233 independent sweep checks. The six sweep cases cover
matching/modified/excluded ranges, a missing first slice, an unknown tail and
actual owned secondary reference views. All original targets are synthetic
nonexecuting bytes; reference views use `SEC_IMAGE_NO_EXECUTE`. Original reference
paths and target bytes are removed before publication/replay. Hash, temporal
membership and byte-total checks are independent of the C++ implementation.
Negative controls include conflicting process generations, duplicate leaves,
wrong schedules/targets, missing raw/recipe files, corrupt reference bytes,
contradictory terminal/time fields, path escape and bounded metadata loss.

The final EXE passed 269 sweep CLI, 413 slice CLI, 101 existing recipe CLI and
168 live CLI checks. All three owned live PE-buffer children exited.
`validate-image-recipe.ps1 -Sanitize` passed 92 compatibility controls; six
interrupted publications per v1/v2 format left three valid and three absent
final recipes. Public-content regressions passed 11 checks, including renamed
private manifest/replay/proof formats.

The final isolated `--self-test all` passed timeline 28, MCP 102, console 558,
command registry 3,000 and remote 66 checks. Actual KMON comparison/writer
integration passed 62 controls: two scheduling turns with one shared reference,
original raw/recipe/manifest binding, writer stop after only the first slice,
unknown-tail replay, manifest collision/byte limits, complete queue loss,
final session denominators and zero outstanding reference reservations.
An earlier concurrent full-suite run failed the existing bounded process-capture
test; its five-second boundary was inspected. The same binary passed when run
alone, and the final binary passed alone after the closure control was added.
The test was not relaxed. The precise cause of the concurrent failure was not
isolated; behavior under concurrent host load remains unvalidated.

Review tightened terminal/end-time consistency and secondary-observation interval
containment. The proof names executable ranges explicitly instead of implying a
comparison of every PE section. The independent oracle also caught an intentional
fixture byte change left behind when its IAT exclusion was removed; the fixture
was corrected without changing the expected byte totals. No additional defects
were found in the reviewed manifest implementation scope.

Manifests and replay remain temporal, unauthenticated observations. A replayable
subset is not a complete sweep; a completed comparison is not execution,
approved reference provenance or an atomic mapping lifetime. No driver-load,
service-start, Verifier, reboot or security-policy changes were made. Native
loaded-image lifetime, graph associations, approved-change policy, full-file
reference caching/stage budgets and P06 journal/restart/global retention remain
open. The full P01-P16 / VS1-VS4 goal remains active.

## Original KMON slice replay checkpoint: 2026-11-07

This P03 substep retains clean, changed and inconclusive original KMON slices.
Raw `kn.image_reads.v3` includes the original secondary-view inputs even when
recipe publication is unavailable. Eligible AMD64/PE64 slices publish direct
`kn.image_slice.v1` or secondary `kn.image_slice.v2` recipes beside the archive.
Offline replay consumes the original routed reads and retained reference,
recomputes normalization/results and reports executed-range proof and coverage.
It never substitutes a fresh target read or a newly mapped secondary view.
Raw archives, recipes and reference blobs have separate publication counters.

Release x64 EXE SHA-256:
`eb3bfbff4c68de09bfd769b887161ff6e9dfa4a4e435ed6b88f3172374aafab1`.
ASan slice harness SHA-256:
`5f76facf3d29d4239f345384193e43e6e70f14514a9040ea1e3a82a40c4bda1c`.
The full Release solution built with the P01 VS/MSVC/SDK/WDK configuration.
Existing C4744 `NextQueryEpoch` alignment warnings remain; the preceding broader
build also reported the existing C4244 conversion warnings.

`validate-image-slice.ps1 -Sanitize` passed 127 controls and 369 independent
Python checks across 11 cases. The final EXE passed 413 slice CLI/oracle checks.
Cases cover clean/modified/unstable/unreadable inputs, rejected guards, final
identity changes, continuation, ambiguous secondary basis and positive secondary
comparisons. Synthetic targets use two executable pages, a DIR64 relocation and
an explicit IAT exclusion. Secondary reference reads use actual owned
`SEC_IMAGE_NO_EXECUTE` mappings; no fixture code is executed. Original targets
and reference paths are removed before publication/replay. Independent checks
verify hashes, selected receipts, relocation values, matching/differing ranges
and byte denominators. Missing references, unlinked fallback, altered order,
unsupported architecture and rehashed input/normalization/result contradictions
cannot produce successful proof.

`--self-test all` passed timeline 28, MCP 102, console 558, command registry
3,000 and remote 66 checks. Its actual KMON comparison/writer integration passed
49 controls, including clean/modified replay after source removal, incomplete
secondary raw retention, independent recipe/reference byte limits, collisions,
queue drain and final failure ledgers with zero reference reservations.
`validate-image-recipe.ps1 -Sanitize` passed 92 compatibility controls and six
interrupted publications per v1/v2 format (three valid, three absent each).
The final EXE passed 101 existing recipe CLI and 168 live CLI checks; all three
owned nonexecuting PE-buffer children exited. Public-content regressions passed
11 checks, including renamed private slice inputs and proof formats.

Review fixes preserve raw secondary inputs when recipe eligibility fails,
distinguish slice replay schema/policy from single-page replay, and validate
disjoint coverage accounting before issuing proof. Test discovery uses the
published recipe path rather than assuming a capture ID. No additional defects
were found in the reviewed implementation scope.

These controls do not validate an OS-loaded target or native driver lifetime.
No driver-load, service-start, Verifier, reboot or security-policy changes were
made. A faithfully replayed inconclusive slice remains inconclusive; its proof
does not establish whole-sweep completion, approved provenance, atomic mapping
lifetime or execution. Sweep manifests/graph associations, source-initialization
receipts, full-file reference caching/stage budgets, journal recovery/global
retention and the full VS1/P01-P16 goal remain open.

## KMON exact reference retention checkpoint: 2026-11-07

This P03/minimal-P06 substep pins the comparison reference before target reads,
retains bytes from that exact file object, and rechecks content before releasing
the source lease. Changed/inconclusive KMON slices use `kn.image_reads.v2` with
separate capture and publication status. The writer verifies or creates shared
content-addressed reference blobs before publishing the referring archive.
Queue reference reservations and newly published reference bytes each have a
128 MiB limit, separate from the existing raw archive budget. Failed or missing
references remain explicit while original raw reads can still be preserved.

Release x64 EXE SHA-256:
`7c59bf0b0ca56f8996a71e52b9e59f323c614ed50a47ce346966a81f7315794d`.
ASan reference-blob harness SHA-256:
`7d71cbb0711fa0e9c45206fd592c389d825e396dac78ea867e4e41a2df099a0b`.
The full Release solution built with the P01 VS/MSVC/SDK/WDK configuration.
Existing C4244 conversion and C4744 `NextQueryEpoch` alignment warnings remain.

`validate-reference-blobs.ps1 -Sanitize` passed 23 controls and the independent
Python SHA-256/JSON oracle. Real owned-file handles exercise rename/path
replacement, independent read position, write exclusion, source deletion before
publication, exact-byte reuse at zero new-byte budget, forged hashes, corrupt
existing blobs, size limits, invalid/device handles and cleanup. An existing
writable mapped view denied the read-only exclusion lease; this does not test
privileged mutation through an acquired lease.

`--self-test all` passed timeline 28, MCP 102, console 558, command registry
3,000 and remote 66 checks. Its actual KMON comparison/writer integration passed
36 controls, including source/reference removal before publication, unchanged
original routed bytes, exact shared reference, pressure/reservation release,
missing/corrupt/budget-denied references, reference rejection before target reads,
output collisions and final ledger balances with zero reference reservations.
`validate-image-recipe.ps1 -Sanitize` passed 92 v1/v2 controls; six interrupted
publications per format left three valid and three absent final recipes.
The final EXE passed 101 legacy CLI checks and 168 live CLI checks with three
owned nonexecuting PE-buffer children, all exited. Public-content regressions
passed 11 checks, including renamed private v2 read archives.

These are owned user-mode/synthetic comparisons, not OS-loaded module or native
driver lifecycle validation. No driver-load, service-start, Verifier, reboot or
security-policy changes were made. Full reference acquisition/rechecks and blob
verification still run per slice; the 25 ms sweep yield is not an end-to-end
latency guarantee. Caching/stage budgets, clean-only retention, normalization,
secondary-view inputs, complete slice recipes and sweep manifests, journal
restart/global retention and full VS1 remain open. No additional defects were
found in the reviewed implementation scope. The P01–P16 goal remains active.

## KMON original image read archive checkpoint: 2026-11-07

This P02/P03 substep connects KMON's initial user/kernel image comparisons and
background continuations to shared read operations. Failed primary reads,
explicit handle/native fallback and the receipt selected by each parser call
remain distinct. Changed/inconclusive slices publish bounded private `.knreads`
archives with separate queue/store counters and final `.knreadledger` files.
Cancellation/deadline checks also cover guard entry and completion. The archive
does not retain the full reference, secondary-view inputs or normalization and
cannot be replayed as an image recipe. Clean-only retention, complete background
reference/recipe and sweep manifests, native lifecycle and full VS1 remain open.
The P01–P16 design goal is not complete.

Release x64 EXE SHA-256:
`ce7f4e6e99670d74fe66121461f7e35b934cf50eb6237a2ec31819d4185cc411`.
ASan read-routing harness SHA-256:
`0e1afe76ab4d67d06133b7b92a60cf4bf44767fcb4b36da00c9e16976748272d`.
The full Release solution built with the P01 VS/MSVC/SDK/WDK configuration;
the existing C4744 `KmonHuntIndex::NextQueryEpoch` warnings remain.

`validate-read-routing.ps1 -Sanitize` passed 40 controls and an independent
Python oracle over 31 operation snapshots. They cover partial-prefix retention
without byte merging, fallback permission/source/descriptor binding, shared
budgets, source changes, unavailable primary, factory failures, guard rejection,
cancel/deadline before and during guards, parser capacity and abandoned reads.
`validate-read-receipts.ps1 -Sanitize` passed 48 controls and 13-operation/
14-snapshot JSON checks. `validate-native-read.ps1 -Sanitize` passed 139 controls
and 14 JSON observations; the native transport is synthetic and the device
qualification negative opens only NUL.

`--self-test all` passed timeline 28, MCP 102, console 558, command registry
3,000 and remote 66 checks. Its actual `ScanExecutableImage`/capture-writer
integration passed 26 additional checks using owned synthetic PE bytes:
modified/clean/unstable/unreadable comparisons, original header/page/confirmation
receipts and selected bytes, publication after source/reference removal, payload
hash, final ledger, queue pressure, session byte budget, filesystem failure,
create-new collision and fixture cleanup. These are not OS-loaded image or
native driver lifetime tests. The tests made no driver-load, service-start,
Verifier, reboot or security-policy changes. Public-content regression checks
passed 11 tests, including private archive/ledger extensions and renamed schemas.
No additional defects were found in the reviewed implementation scope; the
remaining architecture and native acceptance gates above remain unresolved.

## Handle-based live image transaction checkpoint: 2026-11-07

This P03 substep adds `--verify-process-image` and `kn.image_recipe.v2`.
The selected comparison records its original handle-source reads through one
shared operation, including qualification and confirmation, and retains the
exact reference artifact and normalization. V1 remains readable and the dump
capture command retains its v1 output. Background KMON/native fallback, secondary
image views, real loaded-module lifetime, durable journal integration and full
VS1 completion remain open. The P01–P16 design goal is not complete.

Release x64 EXE SHA-256:
`f4b301822fb886627e36b070a75924f2c3a9b3fc5aaa94dc80191988acd31ff7`.
ASan image-recipe harness SHA-256:
`cf006436464e7afbd6ccfadf0fcd51635cfce0485e6cb5ae10c71c5165e046fe`.
The full Release solution built with the P01 VS/MSVC/SDK/WDK configuration.
Existing C4744 warnings on `KmonHuntIndex::NextQueryEpoch` remain.

`validate-image-recipe.ps1 -Sanitize` passed 92 combined v1/v2 controls, including
original raw metadata, explicit consent, policy/budget denials, receipt gaps,
operation/source mismatch, projection tampering and unchanged replay policy.
Six interrupted publications per format each produced three valid final recipes
and three absent finals; fresh-process replay verified the valid finals.
`test-live-image-recipe.py` passed 168 checks through the actual EXE. Three owned
children held normal, changed and inaccessible PE-buffer ranges. Readiness and
exit were observed through IPC and process completion. After each child exited,
the original reference was replaced and removed; original-policy replay still
matched the actual comparison. Independently rehashed contradictory receipts
were rejected. Output collision preserved existing cases, and failed stdout
delivery returned an error while leaving the published case replayable.
All three children exited; none remained. Their buffers were private RW memory,
not OS-loaded or executed images. The legacy offline image CLI passed 101 checks.

The process-source ASan harness passed 25 controls/six JSON observations;
the recorder passed 48 controls and 13 operations/14 JSON snapshots. Translation
receipt ASan passed 65 controls/13 JSON observations, and the actual dump CLI
passed 227 checks with one symlink-privilege skip. Runtime policy passed 28
controls, and the actual runtime probe, 25 compiled contracts/261 routes,
generated support matrix and 11 publication-scanner regressions passed.
Linked self-tests passed: timeline 28, MCP 102, console 558, commands 3,000 and
remote 66.

Review prevents v1 from silently discarding new metadata and confines runtime
availability to the operation actually probed: a successful owned byte sample
does not advertise image-capture availability. V2 validates the entire receipt
projection, source contract, consent and accounting before it becomes replay
input. Final review found no additional actionable defects in this scope.
Reported copy counts and Win32 errors follow
[ReadProcessMemory](https://learn.microsoft.com/en-us/windows/win32/api/memoryapi/nf-memoryapi-readprocessmemory);
handle qualification uses the requested creation time from
[GetProcessTimes](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-getprocesstimes).
These checks do not prove atomicity, mapping lifetime, LA57, native acquisition,
collector authenticity, execution or maliciousness. No driver was loaded,
service started, Verifier enabled, reboot requested or security policy changed
for this substep.

## Saved dump initialization receipts on 2026-11-22

This P02 checkpoint covers the file reads that qualify a saved AMD64 full dump.
The direct `--offline !kmon dump-read` command exposes them through
`/init-receipts`. Both the regular and AddressSanitizer builds of
`tools/validate-dump-source.ps1` passed 160 checks each on owned synthetic files.
Run the CLI check against either harness's reported fixture directory:

```text
python tools/test-dump-initialization.py --executable x64/Release/KnLiveDbg.exe --fixtures <fixture-directory>
```

The CLI check compared file offsets, physical addresses, byte counts and
SHA-256 values to the fixture bytes. Unique four- and five-level probes required
17 and 19 file attempts. A fixture where both candidates matched took 34. A
list head split across two pages at both depths reached the full ceiling of
45 attempts and 8,544 requested bytes. Both ambiguous fixtures returned an
unavailable decision and a null requested range. A missing second page retained
the captured first span. Complete neighbor reads with disagreeing pointer
values recorded the comparison failure and stopped at that neighbor.

Windows returned sharing violation 32 when an existing writer prevented the
file from opening. A byte-range lock over the header or list data allowed
the file to open and produced read error 33 at the locked range. Tests also
covered 13 malformed or conflicting fixtures, stale report reuse, hard-linked
diagnostic sinks, read-only output and truncated private exports in UTF-8
and UTF-16. The Release x64 CLI passed its 227 legacy dump checks. One final
symlink check was skipped because the host lacked symlink creation privilege.

Shared read and translation harnesses passed 48 and 65 checks respectively.
Their JSON checks covered 14 read snapshots across 13 operations and 13
translation observations. Linked command and console self-tests passed 3,083
and 570 checks. The compiled matrix matched 61 source contracts and 261 routes.
The public-content scanner passed 30 regression tests. The Release link retained
the existing C4744 alignment warning for `KmonHuntIndex::NextQueryEpoch`. The
AddressSanitizer runtime reported an interceptor warning and ran with its
continue-on-interception-failure setting.

This checkpoint used saved synthetic inputs. Live root acquisition, real LA57
hardware validation, initialization in other collectors and replay from the
initialization hashes remain open.

## Typed dump translation checkpoint: 2026-11-07

This P02 substep adds a physical address domain, a typed page-table walker and
`--offline !kmon dump-read ... /receipts`. The selected command records the actual
table, recheck and payload reads under one budget. It preserves the original
dump-read schema when the option is absent. Native root acquisition, other
collectors, source-initialization receipts and durable translation replay remain
open; this checkpoint does not complete P02.

Release x64 EXE SHA-256:
`8cbf2a0d508333f4df3c21741c786f18a2993603c3493a52a7ac4a421588c82d`.
ASan translation harness SHA-256:
`061eae5f43123bf93f9d82d46083aa11a5895eec1bfe8711991d52b23b283184`.
ASan dump-source harness SHA-256:
`a019b32013e0fca1b7426a65720525b1eb3a0a0b9499fb4cebabbaa2db912b0d`.
The full Release solution built with the P01 VS/MSVC/SDK/WDK configuration.
Existing compiler/linker warnings remained, including C4744 on the unchanged
`KmonHuntIndex::NextQueryEpoch` atomic field. No driver code changed in this substep.

`validate-translation-receipts.ps1 -Sanitize` passed 65 controls; its independent
Python oracle checked 13 observations. Controls cover LA48/LA57, 4 KiB/2 MiB/1 GiB
leaves, upper RW/U/S/NX restrictions, reserved bits, MAXPHYADDR, unknown features,
root and epoch replacement during initial/recheck reads, conflicting entries,
partial PTE reads, shared budgets, cancellation and receipt exhaustion. No failed
walk returns a usable mapping or permission result. Physical addresses in the
virtual canonical hole are tested without pretending they are virtual addresses.

The dump-source ASan harness passed 139 controls using owned synthetic full-dump
files. The actual EXE passed 227 CLI checks, including original-byte equality,
physical read denominators/status, nonpresent versus uncaptured pages, invalid
grammar and read-only stdout failure. One final-symlink CLI check was skipped
because the host lacked symlink creation privilege. The fixtures also test
concurrent ordinary file reads, write/delete sharing restrictions and retaining
the original bytes after closing the source handle. These are file-source
controls, not a native driver or a real LA57 host validation.

Adversarial review corrected same-number cross-domain fallback, a changed source
address contract retaining the same ID, a range assembled across different
chunk contracts, and a root used with another operation's target labels. It also
prevents parser/fallback use after an observed deadline
overrun while preserving raw evidence, and distinguishes a caller-declared root
from a file-backed root. Virtual image capture rejects physical sources and
overruns instead of omitting those semantics from v1 recipes; capability sample
availability respects the same deadline/cancellation boundary. The final
reviewed scope had no additional actionable defects.

Shared recorder checks passed 48 controls and 13 operations/14 JSON snapshots;
native transport passed 139 controls/14 JSON observations; the owned process
source passed 23 controls/six JSON observations. Evidence-bundle ASan passed 522
controls and eight interrupted publications (three valid finals, five absent,
restart checks passed). Runtime policy passed 27 controls, with the actual CLI
probe also passing. All 24 contracts/261 routes, the generated matrix drift check,
11 publication-scanner regressions and full linked self-tests passed (timeline
28, MCP 102, console 558, commands 3,000, remote 66).

Image-recipe ASan passed 73 controls, including physical-domain rejection,
source-contract replacement and deadline overruns during header/payload reads.
Six interrupted publications produced two valid final recipes and four absent
finals. The final EXE passed 101 image capture/replay CLI checks using owned
fixtures; no live target participated in those tests.

The dump envelope explicitly excludes initialization header/probe reads. Its
52-bit physical admission ceiling is not measured target MAXPHYADDR. Missing
MAXPHYADDR/NXE/1 GiB context leaves permissions unknown; decoded addresses locate
captured file bytes, not verified live CPU mappings. Repeated reads do not pin
mappings or exclude ABA. Effective CPU access, encrypted-address profiles,
EPT/NPT, live root leases, execution and real LA57 remain unvalidated. No driver
was loaded, service started, Verifier enabled, reboot requested or security
policy changed for this checkpoint.

## Native read status transport checkpoint: 2026-11-07

This P02 substep adds an optional ABI 17 read-observation envelope without
changing the existing IOCTLs. The native observation source uses the advertised
contract to retain original NTSTATUS, copy count and outer Win32 transport
status. Qualified old drivers retain their legacy path with an explicitly
unavailable NTSTATUS. Existing direct collectors and typed page-table receipts
still require migration; this checkpoint does not complete P02.

Release x64 EXE SHA-256:
`53df0457247cd25e5da43636b0fc33cd24d0988c9b95bcd95b24613ee722c05f`.
Release x64 driver SHA-256:
`c1534013ffa8561f245579f860b85d3fcd38d5dabacdf0f53e195aff3bae2d3c`.
ASan native-read harness SHA-256:
`b45e59b884a4399f980d0aedbe20e8978146f35cc2c844b4ad12f7edbb23d22a`.
The full Release solution built with the P01 VS/MSVC/SDK/WDK configuration.
The build emitted C4744 on the unchanged `KmonHuntIndex::NextQueryEpoch` atomic
field and C4244 on the unchanged byte-vector fill in `KernelMonitor.cpp`.

`tools/validate-native-read.ps1 -Sanitize` passed 139 checks. An independent
Python JSON oracle checked 14 status/source observations. The controlled
responder exercises the production transport helper and decoder: all three
read kinds, request/response bounds, identity and epoch binding, partial and
failed copies, raw high-bit status values, legacy compatibility, contradictory
status/count pairs and refusal to retry legacy IOCTLs after an advertised
extension fails. The real `DeviceClient` checks open only `NUL`, reject its
version query and verify that closing it clears qualification.

Adversarial review found that process-identity mismatch could be flattened into
an ordinary failure and authorize fallback. Explicit mismatch/policy flags and
typed states now preserve those denials; recorder tests reject an explicit
alternate-source retry. Review also corrected an unqualified source's contract
label, unknown copy-attempt reporting and the direct converter's result state.
The final reviewed scope had no additional actionable defects.

The shared recorder passed 48 ASan checks and 13 operations/14 JSON snapshots;
the owned process source passed 23 checks and six JSON cases. Evidence-bundle
ASan passed 522 controls, with eight interrupted publications producing three
valid and five absent final files; restart checks passed. Runtime policy passed
22 controls. The final EXE passed the actual capability CLI checks, all 24
contracts/261 routes, support-matrix drift check and full linked self-tests
(timeline 28, MCP 102, console 558, commands 3,000, remote 66).

No driver was loaded or service started. Real kernel/process/physical reads,
process-exit overlap, close/reopen/stop overlap, old/new driver interoperability,
Verifier, signing trust and OS/security-state regression remain separate native
lab gates in the [manual checklist](MANUAL_TEST_CHECKLIST.md). Connection-epoch
checks do not supply a lifetime lease: callers must still serialize the native
source and `DeviceClient` lifecycle. The physical transport is not yet a typed
translation source, and these controls do not establish MMIO, LA57 or VTL1 access.

## Ordered read recorder checkpoint: 2026-11-07

The first P02 substep adds the shared recorder and operation-wide budgets to
the actual owned-process capability probe. The recorded bytes come from that
read, with no evidence-only reread. This does not complete P02: image/scanner
migration, native raw status DTOs and typed translation are still open.

Release x64 EXE SHA-256:
`1202859ac3a3ca7a7aa8532d14183870da934be00ab3955f3dcf016d95d67dac`.
ASan recorder harness SHA-256:
`91f6b56c43255b851ca95e7a35a6ef10adc8665217246df4f67e06b14c38e636`.
The full Release solution built with the P01 VS/MSVC/SDK/WDK configuration.
The unchanged `KmonHuntIndex::NextQueryEpoch` atomic field still emitted C4744
alignment warnings. Signing/deployment trust was not established.

`validate-read-receipts.ps1 -Sanitize` passed 48 controls. Its independent Python
oracle checked 13 operations and 14 snapshots, including a pending concurrent
read. Controls cover original partial/error data, denial and cancellation,
explicit fallback permission/source/range links, shared byte/call/span limits,
receipt overflow, elapsed-time overrun, source replacement, malformed spans,
exception unwinding and admission order differing from completion order. The
concurrency test waits for observed source work before releasing the other actor.
The owned Win32 control also compares direct API failure codes, closes the original
caller handle and frees the source allocation before checking retained bytes.

Review corrected three recording gaps: delegated empty denials lost their
specific state, rejecting malformed/replaced-source bytes erased raw status, and
pending/abandoned JSON lacked the requested range. It also added a separate sparse
metadata budget; a byte limit alone did not bound span storage. The final reviewed
scope had no additional actionable defects.

Existing owned process-source ASan checks passed 23 controls and six JSON cases.
Evidence-bundle ASan passed 522 synthetic controls, including the common source
admission/parser regressions; eight interrupted publications produced three valid
final files and five absent finals, with restart checks passing. The runtime
policy harness passed 22 controls, and the actual CLI probe passed the read-set,
Unicode/output-failure and matrix checks. All 24 compiled contracts/261 routes,
the generated support matrix, 11 public-content scanner regressions and full
linked self-tests passed (timeline 28, MCP 102, console 558, commands 3,000,
remote 66).

No driver was loaded. Native connection availability remained unavailable on
this host. Native NTSTATUS recovery, process fallback, page-table receipts,
protected-target access, real LA57, durable replay of this new JSON format and
OS/security-state regression are not established by these controls. Target and
address-space labels remain caller-declared. Budget charging counts delegated
source requests, not physical I/O; elapsed time includes parser/queue delays but
does not measure them separately. In-flight calls are not forcibly cancelled.

## Scoped runtime capability checkpoint: 2026-11-06

The selected P04 probe and generated source/address matrix extend the compiled
inventory. Default `--capabilities` still performs no target probe. The explicit
`--probe` path acquired a known 32-byte owned-process range through the real
Win32 source. Opening the default native device was unavailable on this host;
no driver was loaded or started. The native open/ABI/session success policy was
checked with synthetic inputs, not a successful live driver connection.

Release x64 EXE SHA-256:
`09a97bda2659e09944e9149b48f21002e0f289d3e9c785b832152babfe0a22e5`.
ASan policy harness SHA-256:
`a6a82694d41a3d6d11721d03601d2436d33ce4786b972a1cf40606c0757e24b0`.
The build used the same VS/MSVC/SDK/WDK configuration as the P01 checkpoint below.

`validate-runtime-capabilities.ps1 -Sanitize` passed 22 policy controls for
missing source/ABI/session, sample identity/control bytes, unsupported backends
and refusal to promote connection checks into scanner/environment support.
`test-source-capabilities.py` passed the existing 24 contracts and 261 routes
with the additive stage/scope/address metadata. `test-runtime-capabilities.py`
passed actual owned read, conservative native availability, strict arguments,
public-matrix rejection of runtime reports, atomic generation/stale-check
behavior, Unicode output and read-only stdout failure controls. The generated
[matrix](SUPPORT_MATRIX.md) passed `--check`. Publication scanner regression
tests passed all 11 cases, including renamed/inconsistent runtime reports.

The first runtime CLI test failed because localized Windows status text truncated
wide-stream JSON under the C locale. Explicit UTF-8 redirected writes and Unicode
console writes fixed it; Korean, a supplementary character, quotes/newlines and
output failure now have regression controls. The final reviewed scope had no
additional actionable defects. Full solution build and `--self-test all` passed
(timeline 28, MCP 102, console 558, commands 3,000, remote 66).

These checks do not qualify a native layout, a protected process, another target,
real LA57, VTL1, trace/VMI, or an OS/CPU/security-state support combination. The
probe's owned address shape is explicitly legacy LA48; active native width remains
unknown without the driver response. Other backend/layout probes and authenticated
environment regression evidence remain open P04 work. Runtime reports are private
evidence, and connection handles close before output. Native raw error domains
and operation-wide deadlines were outside this checkpoint; selected operation
budgets are covered above. Signing trust remains unvalidated.

## Hidden-process scheduling checkpoint: 2026-11-06

P01 of the [integration design](FEATURE_PLAN.md#full-kernel-integration-design-2026-11-06)
uses the same qualification orchestrator in native CLI/KMON and owned controls.
The pending queue lives beyond each scanner instance and resets on a changed
device connection epoch. Only scheduling hints persist; every comparison requires
fresh lifetime samples and fresh inventories in its own batch.

Release x64 EXE SHA-256:
`d084d488dcb63c7fabf0c696dd0328aa73b92ac5583cde00e46cd4c4f435db78`.
ASan hidden-process harness SHA-256:
`5114f1d31a3b6d9dfab3aaabfa8c8953d2cd902ce6c6d9ceb7b8f9227c32532e`.
Build inputs were VS 2022 Build Tools, MSVC 14.44.35207 and SDK/WDK
10.0.26100.0, Release x64 without a version bump.

`tools/validate-hidden-process.ps1 -Sanitize` passed 226 existing policy controls
and 1,367 scheduler controls. These execute the production batch selection and
boundary orchestration with an owned source and deterministic clock: all 257 and
1,025 fixed candidates receive service; continuous priority arrivals retain the
old cohort's minimum share; failing prefixes rotate; cost adaptation leaves time
for comparison/after reads. Cancellation, PID generation changes, zero budgets,
source replacement and departed candidates preserve exact unverified scope.
An independent Python JSON oracle checked seven original dispositions and all
257 candidates over three fresh scheduled batches, including no stale samples
on deferred records. These are synthetic acquisition controls, not 1,025 live
hidden processes or a measured host latency SLO.

The full `tools/build.ps1` solution build and `--self-test all` passed. The linked
tests reported timeline 28, MCP 102, console 558, command checks 3,000 and remote
protocol 66; startup/compiled capability validation also passed 24 contracts and
261 routes. The build emitted C4744 alignment warnings for the unchanged
`KmonHuntIndex::NextQueryEpoch` across existing translation units. Driver signing
metadata was present, while the local trust query returned `UnknownError`;
this checkpoint does not establish deployment trust or native load compatibility.

Review corrected queue insertion rollback on allocation failure and preservation
of the before-phase timeout reason. The final reviewed scope had no additional
actionable defects. Working-tree and prospective-index public-content scans passed; raw evidence,
private paths and credentials are excluded from publication inputs.

No driver was loaded, no Driver Verifier or reboot was run, and native candidate
churn, protected targets, live LA57 and multi-host workloads remain unvalidated.
The scheduler does not interrupt an in-flight API, bound initial discovery, retain
raw cross-view reads or measure successful lifetime revisit latency. These limits
remain distinct from the implemented fairness and fresh-batch contract.

## Process-handle observation source checkpoint: 2026-10-30

Release x64 EXE SHA-256:
`cd02b63efc70d9a1320efec8113d4d049e2baba0f6dfa0a4dce7855de8bf00ce`.
The actual Win32 source passed 23 ASan controls and six independent JSON
observations. Owned-page checks cover retained handle ownership after caller
closure, exact PID/creation identity, unchanged access rights, required residency
consent, cancellation, budgets, user-only admission, inaccessible/partial reads,
multi-chunk discard and 512 successful plus 512 rejected constructor lifetimes
without a handle-count increase. The source does not assert current liveness.

Shared-source regressions passed 522 ASan evidence controls and eight interrupted
publications (four valid final bundles, four absent), with restart reads.
The dump source passed 107 ASan controls and 102 public CLI assertions; one
symlink control was skipped by the environment. The additive native-status JSON
field remained compatible with these owned dump inputs. Release and native
suites passed timeline 28, MCP 102, console 558, commands 3,000, remote 66 and
connect arguments. Capabilities passed 24 selected contracts/261 routes.
Publication-scanner regression code and inputs are unchanged from the preceding
ten-test corpus checkpoint; the prospective index is scanned separately.

Review required RAII ownership even if constructor string allocation throws,
rejected kernel addresses before invoking the provider, preserved original
Win32 errors and cleared failed assembled bytes. A first multi-file patch used
a missing project-filter anchor and applied no changes; the corrected patch
was built and tested. No additional actionable defects were found in the
reviewed scope. Logs are under `.build/architecture/w03-process-*`, including
`-source-first`, `-bundle-regression`, `-dump-regression`, `-dump-cli`,
`-build-first`, `-native-all` and `-capabilities`. Existing compiler/LTCG warnings
remain. No driver or external target was used. The selected native image-reader
integration was compiled, but its live scanner/native-fallback behavior,
protected processes, real LA57 and full recipe publication remain unvalidated.

## Corpus evaluator checkpoint: 2026-10-30

The Python 3.11 evaluator passed 13 test groups with independently specified
synthetic denominators, missing/errored/unavailable cases, unknown truth,
correlated variants, family/group/artifact split leakage, exact corpus/scope
identity, duplicate assessments, strict JSON, closed schemas, unsigned latency,
8 MiB inputs, 4,096 cases and 512 comparison scopes. Public CLI success and
failure checks verify valid JSON output and empty stdout on rejected inputs.
The documented fixture example produced end-to-end recall 2/7 and observable
recall 2/4; these are synthetic arithmetic controls, not detection-rate results.

Publication-scanner regressions passed ten tests, including the three private
benchmark schemas. Document links and the executable example passed. No
additional actionable defects were found in the reviewed scope. Logs are
`.build/architecture/w15-corpus-tests-final.log` and
`.build/architecture/w15-corpus-public-tests.log`; the generated example report
remains private under `.build/architecture/`. This stage changed only Python
tooling, publication rules and documents; it did not rebuild or revalidate the
unchanged native binary. No collector, driver or external analysis tool ran.
Imported evidence hashes and ground truth are declarations, not authenticated
artifacts. Independent corpora, sampling uncertainty and live safety remain open.

## MCP operation outcome checkpoint: 2026-10-30

Final Release x64 EXE SHA-256:
`dfa3ea661359379ab8cdde71669af52860af03c6dd3608f45721e5db8729c024`.
The operation ledger passed 25 ASan controls, including 128 concurrent
timeout/completion schedules, with seven independently checked JSON state
records. Queued cancellation cannot dispatch; active unknown outcomes survive
retention pressure; duplicate completion cannot replace the first outcome.
Admission fails when all 256 metadata slots remain active.

The native suite passed timeline 28, MCP 102, console 558, commands 3,000,
remote 66 and connect arguments. This engine build's SHA-256 was
`79746f8f0ea280091054992d7a3ae98e11efd136796de816b8724cba2ad8a33d`;
the final build only extended HTTP resource tests. Final loopback HTTP controls
passed 25 checks, including the real 30-second response wait, lookup while a
fake engine remains blocked, late completion, argument rejection and operation
IDs in tool/resource success/error replies. The fixture executed no kernel
command and changed no URL ACL or firewall rule. It closed its owned listener.

Capabilities passed 23 selected contracts/261 routes; publication-scanner
regressions passed ten tests. The initial capability script invocation omitted
its required `--exe`; the corrected command passed. Document links and the
68 read/12 write catalog counts were checked. Logs are under
`.build/architecture/w14-operation-*`, including `-core-final`, `-native-all`,
`-http-final`, `-capabilities-final` and `-build-final`.

Review preserved the existing payload schema, serialized queue/ledger updates,
rechecked completion at the timeout boundary and separated cancelled operation
completion from actual engine completion. No additional actionable defects were
found in the reviewed scope. Existing compiler/LTCG warnings remain. These are
synthetic engine/transport controls, not driver execution or mutation-effect
validation. No VM or driver load was used. TLS, per-principal authorization,
durable/idempotent operations and the remote protocol adapter remain open.

## Saved ETL capability probes on 2026-11-22

The x64 Release binary scanned each pinned file once per capability invocation.
Windows `tracerpt` supplied independent counts for the two classic event
families. The existing CPU and switch commands supplied the first decoded
ordinal and payload fields. The checker reconstructed the little-endian payload
from those fields and compared its length and SHA-256 with the probe.

| Saved ETL | All records | CPU samples | First sample ordinal | Context switches | First switch ordinal |
| --- | ---: | ---: | ---: | ---: | ---: |
| PerfView x64 | 179,474 | 79,528 | 1,137 | 0 | — |
| PerfView x86 | 168,298 | 88,809 | 1,559 | 0 | — |
| SimpleAllocator | 418,378 | 5,496 | 19 | 0 | — |
| ETWAnalyzer scheduler | 877,318 | 18,556 | 527 | 168,474 | 610 |
| PerfView single-event control | 23 | 0 | — | 0 | — |

All five reported matching sequential buffer totals and zero loss indications.
The control produced a successful source scan and two `partial` rows with zero
records. Removing the last byte from copies of the four populated files left
fewer buffers than declared. Each scan returned exit 1, retained the counts
it could read and limited both families to `partial`.

```powershell
python tools/test-etl-capabilities.py --exe x64/Release/KnLiveDbg.exe --etl $etl --sha256 $pin --check-short-tail
```

The short-tail switch applies to the four populated fixtures. Separate controls
covered a wrong digest, a missing file, an invalid ETL, a read-only output
stream and hard-linked output on both valid and rejected command forms.
Repeated file selectors and mixed live/file probe flags protected every named
ETL from redirected diagnostics.
Six previously saved pages from the scheduler ETL reproduced byte for byte across
CPU profile v1–v3 and context-switch v1–v3 at offset 127, four rows each.
Each original page SHA-256 also matched through `--check-page`.
The public-content scanner detected the report and detached probe records.
The matrix generator accepted only the compiled inventory. The 44 native
capability policy checks passed in Release and ASan, including mixed event
layouts, all three loss counters and unqualified buffer totals. The Windows
ASan runtime emitted its existing interception warnings. This evidence covers
the saved files and decoders tested here. Capture authenticity, event semantics
and live platform compatibility require separate evidence.

## Saved ETL CPU profile validation on 2026-11-22

Windows `tracerpt -rts` decoded three public PerfView test files independently
of the application's PerfInfo payload reader. Both readers use Windows ETW for
file traversal. The test compared every supported sample in 128-row pages,
including its ordinal among all events, raw timestamp, CPU, payload IP and
TID, count, reserved value, header PID/TID and descriptor fields.
[Microsoft PerfView inputs at the tested revision](https://github.com/microsoft/perfview/tree/ea4e78e0e363a0838c963338619221f3e211ddb5/src/TraceEvent/TraceEvent.Tests/inputs)

| Original ETL | SHA-256 of extracted ETL | Event records | CPU samples | Buffers |
| --- | --- | ---: | ---: | ---: |
| `net.4.5.2.x64.etl` | `50da7f725f80f88a7622b37f9826844a790cb0c4f64e351fa1f38cf24916889a` | 179,474 | 79,528 | 360 |
| `net.4.5.2.x86.etl` | `18e62d477308bdc9b01ca6674cbbcbb7c350acf2bf68733ba6361976fac9538d` | 168,298 | 88,809 | 276 |
| `Regression/SelfDescribingSingleEvent.etl` | `4c312c63c7d366e12b908c49769943886c017497183733bc2c93b8d80e932c7c` | 23 | 0 | 3 |

Extract one of the pinned public inputs into a private local directory. Pass
the ETL path, its digest and the sample count from the table to the checker.

```powershell
python tools/test-etl-profile.py --exe x64/Release/KnLiveDbg.exe --etl $etl --sha256 $pin --expect-samples $count --all-pages --check-short-tail
```

Removing the last byte of the x64 ETL left Windows able to read 359 of 360
buffers and 179,022 events. The command returned `partial` and exit 1. The
suite also checks a zero-sample page, a missing or invalid file, incorrect
digest, page boundaries, a writable ancestor and a writable hard link to the input. Both positive
fixtures used 64-bit event pointers. In-memory layout checks cover both widths,
unaligned payloads, differing header and payload TIDs, stack extension counts,
wrong provider, opcode, version, flags, lengths and missing data. Run them with
`tools/validate-execution-trace.ps1`. The standard MSVC AddressSanitizer startup
stopped before the harness on this host. The process-scoped
`ASAN_WIN_CONTINUE_ON_INTERCEPTION_FAILURE=1` run passed the layout and
93 normalized controls with an interceptor warning. The ordinary Release
harness passed without that override. These saved traces provide sampled IPs.
Known owned execution, source authentication, thread/image lifetimes and
exact code-version binding remain open.

### Thread boundary comparison

Running `tools/test-etl-profile.py` on the same three files with
`--thread-evidence --all-pages --check-short-tail` checks each returned
boundary against the Windows `tracerpt` row. Validation includes the original
thread event ordinal, kind, raw timestamp, payload PID and payload TID.

| Source | Thread records | Samples between actual start/end | Samples bracketed using rundown | One boundary | Unusable TID |
| --- | ---: | ---: | ---: | ---: | ---: |
| x64 fixture | 1,358 | 5,126 | 1,075 | 14 | 73,313 |
| x86 fixture | 1,442 | 4,910 | 1,760 | 11 | 82,128 |
| Control | 0 | 0 | 0 | 0 | 0 |

The layout harness also checks pointer widths, unsupported versions, unrelated
opcodes, PID reuse, conflicts, equal or reversed timestamps, a supplied
capture-gap flag and the first event beyond the index limit. Context switches, independently
verified code and cross-file lifetime identity require additional evidence.

### Thread version 3 with a name suffix

The `SimpleAllocator-dotnet6.etl` file has SHA-256
`5876415dbc49e6b86bd96906e77a2237deced01a8841684644f3bd303a1cf812`.
Windows delivered 418,378 events, including 5,496 CPU samples and 8,966
thread boundaries. The native event headers and Windows `tracerpt` both
identified the boundaries as version 3. A comparison of the raw envelope
lengths with the fixed layout exposed the optional terminated name suffix.
[PerfView test archive](https://github.com/microsoft/perfview/blob/ea4e78e0e363a0838c963338619221f3e211ddb5/src/TraceEvent/TraceEvent.Tests/inputs/AutomatedAnalysis/SimpleAllocator-dotnet6.etl.zip)

Use `--expect-samples 5496 --thread-evidence --all-pages` for
this fixture. Windows XML supplied all 5,496 samples as named fields. It
returned `ProcessingErrorData` with the original payload for all 8,966
thread events. The checker decoded their two 32-bit IDs and compared every
sample's boundary ordinals, raw times and payload IDs. Actual start/end
records bracketed 25 samples. Rundown contributed to 4,487 sample brackets. Recorded names stay in the source ETL.
The native harness covers empty and nonempty names, supplementary characters,
missing and embedded terminators, odd lengths, unpaired surrogates and the
largest even payload representable by the ETW length field. Fourteen saved
v1/v2 pages from the earlier fixtures retained their exact UTF-8 contents.

### Image range comparison

On 2026-11-22, the public `--image-evidence` command and Windows
`tracerpt -rts` agreed on all 173,833 sample rows from the four pinned
files above. The checker used TDH's named Image fields and an independent
chronological history for each PID and base. For every referenced record it
compared the original ordinal, raw tick, opcode, version, pointer width,
payload PID, bases, size, PE fields, signature fields and exact file name.

| Source | Image records | Load/unload | With rundown | Identity conflict | No recorded range | No paired thread PID |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| x64 fixture | 3,596 | 0 | 422 | 506 | 5,273 | 73,327 |
| x86 fixture | 3,734 | 2 | 881 | 2,356 | 3,431 | 82,139 |
| SimpleAllocator | 44,895 | 0 | 2,831 | 0 | 1,681 | 984 |
| Control | 0 | 0 | 0 | 0 | 0 | 0 |

Run `tools/test-etl-profile.py` with `--image-evidence --all-pages
--check-short-tail` and the pinned digest and sample count for each file.
The x64 and x86 fixture names describe the workload. Both carried version-2
image events with 64-bit kernel pointers. SimpleAllocator carried version 3.
The two load/unload samples and 4,134 samples bracketed using rundown have a
source-reported RVA. These fixtures supply no independent process generation
or retained code bytes for those samples.

The native harness exercised both pointer widths, remapping at the same
base, overlapping ranges, name and signature disagreement, time ordering,
incomplete coverage, the last representable address and both index limits.
The ordinary Release run and the process-scoped ASan run passed the layout
checks and 93 normalized controls. The latter used the interceptor override
described above and emitted the startup warning. Fourteen saved v1/v2 pages
matched their earlier output byte for byte.

### Process generation and image containment

The `--process-evidence` comparison uses the public PerfView x64 and x86
workloads, the allocator trace above, and the ETWAnalyzer scheduler trace
identified below. Windows `tracerpt -rts` supplied the original process
record ordinals, ticks, opcodes and named fields. The checker reconstructs
each PID's history and checks the two process witnesses for each sampled
thread. With `--image-evidence` it also compares the loader records against
the process interval. It preserves the `ExitTime` field in version-5 defunct
records as an unsigned integer. All tested captures use one native logger
and 64-bit process event headers, including the x86 workload.

```powershell
python tools/test-etl-profile.py --exe x64/Release/KnLiveDbg.exe --etl $etl --sha256 $pin --expect-samples 18556 --process-evidence --image-evidence --all-pages --check-short-tail
```

| Pinned ETL | Samples compared | Process records, including defunct | Samples inside actual process start/end | Samples with image pair inside that process |
| --- | ---: | ---: | ---: | ---: |
| ETWAnalyzer scheduler | 18,556 | 358 | 4,675 | 2,112 |
| PerfView x64 workload | 79,528 | 68 | 5,126 | 0 |
| PerfView x86 workload | 88,809 | 74 | 4,897 | 0 |
| Allocator | 5,496 | 1,303 | 0 | 0 |
| 23-event control | 0 | 0 | 0 | 0 |

A separate callback comparison covered all 1,803 process records, including
798 defunct records. Digests of the reported numeric fields, source ordinals,
ticks and opaque-key presence and equality matched the Windows XML. After
the scheduler file was shortened by one byte, 17 previously qualified samples
on one page retained both original process witnesses. The reader withheld the
generation and process-bound RVA for those samples. Fifty distinct page
hashes from earlier profile and switch formats matched their original values.

The scheduler trace had 69 version-5 defunct records and 818 sample
associations supported by process rundown. All 4,512 process brackets in
the allocator trace used rundown. The checker also exercises a zero-row
page, flag ordering, truncated buffers, output aliases and pinned ancestor
directories. The scheduler export contains non-UTF-8 text from unrelated
providers. In combined mode the comparison requires every selected image
filename to decode without a replacement character.

Release and ASan native checks cover 32-bit and 64-bit event layouts,
WBEM SIDs, all supported opcode/version combinations, malformed strings,
the first process record beyond the retention limit, PID reuse, conflicting
keys and loggers, distinct raw clock conflicts, and process or image
boundaries outside an otherwise plausible pair. The Windows ASan run used
the process-local interception override described in the scheduler checks.
Public ETL process layouts observed here are v4 and v5. V2, v3 and 32-bit
process payload coverage comes from constructed records.
[Process evidence contract](TRACE_IMPORT.md#match-a-sample-to-a-recorded-process-generation)

### Compare a PE reference with original loader records

On 2026-11-22 the five pinned ETLs in the process table supplied 192,389
CPU samples. The ETWAnalyzer scheduler trace provided 18,556 of them. The
independent checker reads the original `tracerpt -rts` loader fields and
uses Python to parse the supplied PE section table and hash its raw bytes.
Microsoft's symbol store serves the tested `msvcrt.dll` with SHA-256
`dd7c8bc34cdbe30ef921395e874909bbf6be53803822164f75f7207e9f085650`.
All 152 samples whose recorded fields agreed with this file yielded the
expected offsets, lengths and window hashes. The trace had 1,960 other
process-bound image samples and 16,444 samples without a process-bound
image. Its `DefaultBase` for the accepted image matched the reported
load base. After a one-byte truncation, all 152 sample ordinals were still
present and every corresponding file window was withheld. None of the
other four ETLs had a process-bound image RVA to compare. [Microsoft reference DLL](https://msdl.microsoft.com/download/symbols/msvcrt.dll/564F9F399e000/msvcrt.dll)

```powershell
$pe = Get-Item .\reference\msvcrt.dll
$pePin = 'dd7c8bc34cdbe30ef921395e874909bbf6be53803822164f75f7207e9f085650'
python tools/test-etl-profile.py --exe x64/Release/KnLiveDbg.exe --etl $etl --sha256 $pin --expect-samples 18556 --reference-image $pe.FullName $pePin --all-pages --expect-reference-windows 152 --check-short-tail
```

A second run used `coreclr.dll` from the official .NET 6.0.0 win-x64
runtime ZIP. The ZIP matched the distribution SHA-512. The DLL's SHA-256
was `b33c50b90daa836a0c33a3a43b117af0c6c1502941d8b83d4029a15cc5e332a7`.
The loader name, size and stamp agreed for 1,252 samples. The recorded
checksum was 5,165,493 and the PE header checksum was 5,128,662. These
samples produced no file windows. Both runs kept the runtime code version
unqualified. [Microsoft .NET 6 release hashes](https://dotnetcli.blob.core.windows.net/dotnet/release-metadata/6.0/releases.json)

The native controls check one-byte section tails, raw padding, zero-fill,
nonexecutables, conflicting fields and missing build information. An owned
test PE contains a known marker in a declared executable section. Its RVA
is obtained inside that test process and compared with the independently
calculated file-window digest using constructed loader fields. The check
passed in PE32 and PE32+ processes and in the x64 ASan harness with the
process-local interception setting documented below. An overlapping read
confirmed that both input files denied write and delete access during the
comparison and released both handles afterwards. Their hashes stayed intact.
All 28 earlier profile and switch pages checked against the parent executable
had byte-identical output. Public ETLs and reference files stay outside
the repository.
[Reference input and report](TRACE_IMPORT.md#compare-a-recorded-image-with-a-pinned-pe)

### Compare merge-time build identity across saved ETLs

On 2026-11-22 the independent checker decoded the ImageID task's binary
payloads from Windows `tracerpt -rts` and compared its source ordinals with
`--build-evidence`. The checker compared all 192,389 CPU samples across the five ETLs in
the process-generation table. It counted 70,018 ImageID records, 69,086
native RSDS records and 846 no-debug-ID markers.
All observed marker layouts used 8-byte pointers, including the x86 workload.
The native harness also exercised 4-byte payloads. Markers and loaders often
had intervening events. Some loader stamps were zero although the corresponding
merge records had a stamp. The report preserves both.

The scheduler trace contained 18,556 samples. Both image endpoints reported
the same merge build for all 2,112 samples with a process-bound image.
Comparing the pinned Microsoft `msvcrt.dll` above gave 152 hash windows.
After removing one byte from an owned trace copy, all 152 sample ordinals
survived and none retained a file window. The .NET reference matched the
merge GUID, unsigned PDB age and merge timestamp for 1,252 same-name samples.
Their original loader checksum differed from the PE header checksum and the
reader withheld every window. These comparisons cover the file inspected by
the merger and the explicitly supplied PE. The memory bytes at sampling time
and the producer's authenticity remain unknown.

```powershell
python tools/test-etl-profile.py --exe x64/Release/KnLiveDbg.exe --etl $etl --sha256 $pin --expect-samples 18556 --build-evidence --reference-image $pe.FullName $pePin --all-pages --expect-reference-windows 152 --check-short-tail
```

The empty ETL control exercises 36 inert PE32 and PE32+ layout cases with a single
mapped or raw-only RSDS, missing or duplicate entries, conflicting offsets,
truncated data, padding and partial section extents. The native harness also
checks logger/PID collisions, record order, loss, index exhaustion, missing
boundaries and changed GUIDs or ages. The native record checks passed in
32-bit and 64-bit Release processes. The x64 ASan harness passed with the
previously documented process-local interceptor setting and startup warnings.
All 45 baseline pages from the older profile and switch schemas matched the
parent executable byte for byte. [Merge-time build report](TRACE_IMPORT.md#compare-merge-time-build-identifiers)

### Recorded capture settings in saved ETLs

On 2026-11-22 the capture-settings checker compared every CPU sample and
context switch in the five pinned ETLs below. Windows `tracerpt -rts`
supplied callback order, raw timestamps and payload fields. A separate
`OpenTraceW` reader checked the native logger ID, header flags, original
record ordinal, CPU and payload length of all 28 setting records.
Each file with settings used logger ID zero. The scheduler file held three
distinct group masks under that ID.

| Pinned ETL | Samples | Samples with matching group masks | Samples with a recorded 1 ms period | Switches | Switches with matching group masks |
| --- | ---: | ---: | ---: | ---: | ---: |
| ETWAnalyzer scheduler | 18,556 | 17,434 | 0 | 168,474 | 157,677 |
| PerfView x64 workload | 79,528 | 79,464 | 79,450 | 0 | 0 |
| PerfView x86 workload | 88,809 | 88,745 | 88,753 | 0 | 0 |
| SimpleAllocator | 5,496 | 4,822 | 4,694 | 0 | 0 |
| 23-event control | 0 | 0 | 0 | 0 | 0 |

The three PerfView workloads contained a timer CollectionStart and
CollectionEnd with source zero and a reported interval of 10,000 in
100-nanosecond units. The scheduler file contained only CollectionEnd.
Its 18,556 samples had no recorded period. All five log headers reported
a timer resolution of 156,250 in the same units. The files supplied
version-2 mask records and version-3 interval records with 64-bit headers.

```powershell
python tools/test-etl-capture-settings.py --exe x64/Release/KnLiveDbg.exe --etl $etl --sha256 $pin --all-pages --check-short-tail --expect-timed-samples 0
```

The command above uses the scheduler ETL. The PerfView x64 workload uses
`--expect-timed-samples 79450`. For each trace containing CPU samples, the
checker removed one byte from a copy. The tested pages still contained
1,075 previously qualified CPU samples and 365 previously qualified switches
at their original ordinals and raw timestamps. Every surviving row on
those pages reported unqualified coverage.

Native tests exercised 32-bit and 64-bit headers, changing intervals,
conflicting boundary records, loss markers, unsupported layouts and both
retention limits. The 32-bit and 64-bit Release checks passed. The x64
ASan run passed with the previously documented process-local interceptor
setting and startup warnings. All 60 baseline reports from the older
profile and switch schemas matched the parent executable byte for byte.
The public files supplied no loss-marker example and do not establish
recording privilege, original session identity or the memory bytes at
sampling time. [Capture settings and interpretation](TRACE_IMPORT.md#read-recorded-capture-settings)

### Normalize and replay saved ETL pages

The 2026-11-22 comparison used the five pinned ETLs in the capture-settings
table above. The trace query consumed saved native profile pages. Windows
`tracerpt -rts` supplied each sample's event ordinal, raw tick, CPU, payload
TID, instruction pointer, raw count and reserved values, header PID/TID and
descriptor fields. Separate comparisons checked the native page's logger,
header flags, pointer width and stack-extension count.

| Source | Original events | CPU samples checked through the normalized query |
| --- | ---: | ---: |
| ETWAnalyzer scheduler | 877,318 | 18,556 |
| PerfView x64 workload | 179,474 | 79,528 |
| PerfView x86 workload | 168,298 | 88,809 |
| SimpleAllocator | 418,378 | 5,496 |
| Empty sample control | 23 | 0 |

The checker used the named trace command and the restricted offline and
observe modes. It exercised all seven native profile schemas, including the
pinned reference PE on the scheduler trace. Its inner cursor advanced
within one saved report. The separate native continuation kept its original
ETL offset. Changing a sample while retaining the reported ETL digest
left the normalized sample unqualified and caused an exact replay mismatch.

```powershell
python tools/test-etl-trace-import.py --exe x64/Release/KnLiveDbg.exe --etl $etl --sha256 $pin --all-pages --adversarial --check-short-tail --reference-image $pe.FullName $pePin
```

This command uses the scheduler ETL and the pinned Microsoft PE above.
On the four traces with samples, a one-byte-short copy returned a partial
page. Replaying its native report reproduced its bytes and retained partial
status, including when the native `--after` offset exceeded the surviving
sample count.
Baseline comparisons covered 32 native profile pages, three scheduler
pages and six earlier normalized query outputs from the parent executable.
The 35 native pages were independently hashed and reproduced with their
original options. The empty sample file also produced an empty normalized
result. Reproduction establishes agreement with the pinned input bytes.
Recording privilege, collector identity and code in memory at sampling
time remain unverified. [Input and replay contract](TRACE_IMPORT.md#query-and-reproduce-a-saved-etl-profile-page)

The Release executable passed 93 existing trace controls and 82 restricted
launch checks. The Win32 and x64 AddressSanitizer trace harnesses each read
32 real sample rows and checked a reversed clock, the minimum signed tick
and an out-of-range tick. The ASan run used the process-local interception
workaround and emitted startup interceptor warnings. The CLI example also
ran under Windows PowerShell 5 and PowerShell 7 on the scheduler and empty
sample files.

### Signed ETL capture statements

On 2026-11-22 the owned recorder started a private in-process ETW session,
enabled its own provider, wrote one event and stopped the session by its
returned handle. Windows `tracerpt -rts` found that provider's event among
three original records. The test controller signed the resulting ETL
digest, size, session ID, capture flags and the queried state of its own
profile privilege. The CPU and context-switch readers verified the ES256
signature using Windows CNG. OpenSSL independently created and verified
each test signature. [Windows private ETW sessions](https://learn.microsoft.com/en-us/windows/win32/etw/configuring-and-starting-a-private-logger-session)

The archive-witness controls used the five pinned public ETLs above. They
checked CPU and switch pages, and the scheduler trace also exercised the
pinned reference PE. The four nonempty sample traces retained partial
status on one-byte-short copies. A different signer, a valid signature
for an unauthorized role, altered signing input, mismatched ETL length or
digest and a different page hash each retained their own failure evidence.
An unavailable or aliased statement, malformed JWS, alternate data stream
and unsigned role escalation also failed their applicable checks.

With the Release executable built, compile the recorder from an x64 Native
Tools Command Prompt in the repository root.

```cmd
cl /nologo /std:c++17 /EHsc /W4 /WX /DUNICODE /D_UNICODE tools\etl-statement-capture.cpp /Fo.build\etl-statement-capture.obj /Fe.build\etl-statement-capture.exe
```

In PowerShell, set `$openssl` to an OpenSSL 3 executable. The scheduler
ETL and reference PE variables come from the capture-settings validation
above.

```powershell
python tools/test-etl-capture-statement.py --exe x64/Release/KnLiveDbg.exe --capture-exe .build/etl-statement-capture.exe --openssl $openssl --etl $etl --sha256 $pin --reference-image $pe.FullName $pePin --check-short-tail
```

Compared with the parent executable, 41 native and normalized outputs and
35 complete unsigned replay receipts matched byte for byte. Win32, x64
Release and x64 AddressSanitizer harnesses exercised the shared KMON
signature controls, fresh controller and archive statements, and rejected
keys, roles, encodings and source identities. The ASan run used the
process-local interception workaround and emitted startup warnings.
Windows PowerShell 5 and PowerShell 7 both executed the CLI example.
These tests exercise the local cryptographic and replay contracts. Historical key
distribution, original authorship of the public ETLs and code executing
at sample time remain unverified. [Statement contract](TRACE_IMPORT.md#verify-a-signed-capture-statement)

### Context-switch trace comparison

The ETWAnalyzer test archive with SHA-256
`a9e12312f53036bfab01778fa0de183cbca80362376e2b46fbe525a3b233ed94`
contains a 94,896,128-byte ETL with SHA-256
`b4cf77219bacbe8b7ed9467e2b499962cc679373cf141eaae8c25c23bdc7fb23`.
Windows delivered 877,318 events in 181 sequential buffers, including 168,474
version-4 context switches. The event and buffer loss counters were zero.
[ETWAnalyzer test archives at the tested revision](https://github.com/Siemens-Healthineers/ETWAnalyzer/tree/959689ea85c8a0702add801336c00c3ee0e01052/ETWAnalyzer_uTest/TestData)

```powershell
python tools/test-etl-profile.py --exe x64/Release/KnLiveDbg.exe --etl $etl --sha256 $pin --expect-switches 168474 --all-pages --check-short-tail
```

The 2026-11-22 comparison uses the Windows `tracerpt -rts` named fields.
It checks the callback and switch ordinals, raw tick, CPU, header IDs and
descriptor, version and all 12 scheduler payload fields for each switch.
Some unrelated text in this Windows export used the local code page. For
switch comparisons the checker reads the ASCII identifiers and requires
numeric payloads to be ASCII, preserving the event order. The x64 PerfView
fixture and the 23-event control supply zero-switch comparisons. The native
harness covers all three schema versions, both pointer widths, unaligned
payloads, signed bytes, flags, stack extensions and malformed headers.

The raw switch evidence leaves thread generations, elapsed running or
waiting intervals and cause of a wait unresolved. The public trace comparison
covers version 4. Version 2 and 3 coverage uses constructed records.

### Scheduler interval comparison

The same public ETL contains 92,913 ReadyThread v2 records and 4,801 Thread
v3 start, end and rundown records. The checker reads the Windows XML in
record order, indexes transitions by CPU and TID, and locates ready records
between the original switch events. For each CLI row it compares the reported duration,
relation, original event ordinal, timestamp, CPU, payload fields and
references. Logger ID and the processor-index flag come from the native
envelope. All scheduler switches in this file used one logger and indexed
CPU numbers.

```powershell
python tools/test-etl-profile.py --exe x64/Release/KnLiveDbg.exe --etl $etl --sha256 $pin --expect-switches 168474 --intervals --all-pages --check-short-tail
```

| Result on the public ETL | Count |
| --- | ---: |
| Switches compared | 168,474 |
| Nonidle / idle CPU residency spans | 96,827 / 71,450 |
| CPU spans withheld at a thread start, end or rundown boundary | 189 |
| First switch on each CPU, with no earlier endpoint | 8 |
| Off-CPU spans / spans returning on another CPU | 95,963 / 50,418 |
| Waiting state followed by a qualified ready and switch-in | 80,728 |
| Other outgoing state followed by a qualified ready and switch-in | 892 |
| Off-CPU spans with no ready, unknown ready flags or ambiguous ready time | 5,109 / 9,196 / 38 |

The checker also exercises filtered and unfiltered page boundaries, both
switch roles, a zero-switch control and a shortened final buffer. The
shortened trace retains readable switch rows and suppresses elapsed values.
The 33 saved output hashes from the preceding raw switch and CPU profile
schemas cover default, thread-evidence and image-evidence modes.

The native harness covers ambiguous CPU numbering, mixed loggers, signed
tick extremes, same-row roles, late continuity conflicts, thread reuse,
multiple ready records and deferred readiness. Release and ASan each also
ran 93 normalized-import controls. The Windows ASan run used the
process-local `ASAN_WIN_CONTINUE_ON_INTERCEPTION_FAILURE=1` setting and
reported interception warnings. Public trace coverage is CSwitch v4,
ReadyThread v2 and Thread v3 on this QPC capture. The measured intervals
retain file-local numeric TIDs. Wait-object identity requires another source.

## CLR method range validation on 2026-11-22

The standalone check uses the same range reader as the live CLR tracker.
For every CLR event in the four saved ETLs it looks up the original Windows
TDH property `MethodStartAddress`. For a method declaration it checks the
action against the manifest opcode and compares the start, size, method
and module IDs, token, flags, CLR instance and ReJIT ID by property name.
The two .NET inputs below contain verbose v1 declarations. The x86 file
has ten declarations with the JIT flag clear.
[PerfView fixture revision and input hashes](#saved-etl-cpu-profile-validation-on-2026-11-22)

| Input | All events | Loads | Unloads | Inventory | Field mismatches |
| --- | ---: | ---: | ---: | ---: | ---: |
| .NET 4.5.2 x64 | 179,474 | 290 | 288 | 16,702 | 0 |
| .NET 4.5.2 x86 | 168,298 | 405 | 271 | 13,783 | 0 |
| Allocator trace | 418,378 | 0 | 0 | 0 | 0 |
| Self-describing control | 23 | 0 | 0 | 0 | 0 |

Constructed records cover all 28 published provider/ID/version combinations
with both x86 and x64 event-header flags. Windows TDH independently read
the method ID, token and optional suffix fields from those records. Controls
include compact and verbose inventory, empty and non-ASCII method text,
absent and explicit-zero IDs, a nonzero 64-bit ReJIT ID, every shorter
payload prefix, trailing bytes, an unknown version and unrelated markers.
The native x64 and Win32 checks passed. The x64 AddressSanitizer runs
used `ASAN_WIN_CONTINUE_ON_INTERCEPTION_FAILURE=1` for the host's two
interception warnings.

From a Visual Studio developer shell, supply the extracted x64 and x86
ETL paths in `$trace64` and `$trace86`. The expected count includes all
three actions. The console self-test exercises the tracker and hunt output.

```powershell
cl /nologo /std:c++17 /EHsc /W4 /WX tools/clr-method-event-selftest.cpp /Fo.build/clr-method-event-selftest.obj /Fe.build/clr-method-event-selftest.exe
.build/clr-method-event-selftest.exe $trace64 17280
.build/clr-method-event-selftest.exe $trace86 14459
x64/Release/KnLiveDbg.exe --self-test console
```

A fresh x64 .NET Framework process enabled the CLR JIT keyword in its own
private ETW file session. It prepared and invoked a small managed method
and supplied the method handle and metadata token through reflection. The
reader found the matching load in the same PID, event 143 v1, with a declared
size of 48 bytes and the JIT flag set. Both method loads in the six-record
ETL agreed with TDH. The private session stopped with zero
reported lost events and buffers. The ordinary system-wide tracker returned
`ERROR_ACCESS_DENIED` from `StartTraceW` on this host, so its live collection
path still needs verification with sufficient ETW session permissions.

The ordering controls cover an older unload after a newer ReJIT load, a
later conflicting unload, matching retirement, mismatched extent or flags,
absent versus zero generation fields, and a fresh rundown after the
retention fence. The JSON checks preserve the two observation sources and
64-bit identifiers. The x64 Release build retained 16 existing C4744 link
warnings. All 570 console checks passed in an isolated run. A separate AI
subprocess timeout check failed once while a link was running.

These tests cover runtime declarations. Historical
sample-to-byte correspondence, live ReJIT activation, V8, Wasm and
game-object lifetime validation remain open.

## CPU samples with recorded CLR methods on 2026-11-22

The v8 profile reader matched sampled instruction pointers against CLR method
declarations in two public .NET 4.5.2 ETLs. An independent checker read the
Windows `tracerpt -rts` XML by property name. It first reconstructed the
thread and process boundaries and the explicit CLR load/unload intervals,
then checked every CPU sample, candidate count, method offset and cited
declaration on every page. The two merged files reported logger ID zero for
the relevant events in `OpenTrace`. XML supplies the other method fields.
[Fixture revision and SHA-256 values](#saved-etl-cpu-profile-validation-on-2026-11-22)

| ETL | CPU samples | CLR records | Load/unload pair | Preceding declaration only | No covering declaration | Process generation unavailable |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| .NET x64 | 79,528 | 17,280 | 4,456 | 0 | 670 | 74,402 |
| .NET x86 | 88,809 | 14,459 | 2,440 | 62 | 2,395 | 83,912 |

For example, x64 sample 25,422 lies 0x64 bytes into the declared method.
Its process started at record 29,326, its method loaded at record 36,189 and
its method unloaded at record 120,923. The native page and all three query
modes retain those ordinals. Only the original ETL can establish whether a
saved page matches what the reader actually produced.

```powershell
$exe = 'x64/Release/KnLiveDbg.exe'
$pin64 = '50da7f725f80f88a7622b37f9826844a790cb0c4f64e351fa1f38cf24916889a'
$pin86 = '18e62d477308bdc9b01ca6674cbbcbb7c350acf2bf68733ba6361976fac9538d'
python tools/test-etl-clr-evidence.py --exe $exe --etl $trace64 --sha256 $pin64 --expect-methods 17280 --all-pages --expect-paired 4456 --expect-load-only 0 --check-import --check-short-tail
python tools/test-etl-clr-evidence.py --exe $exe --etl $trace86 --sha256 $pin86 --expect-methods 14459 --all-pages --expect-paired 2440 --expect-load-only 62 --check-import --check-short-tail
```

Constructed records exercise address and PID reuse, overlapping extents,
reversed or equal clocks, mismatched loggers, duplicate loads, multiple
runtime generations, malformed records and the 65,536-record limit. The
normalized page checks include absent, explicit-zero and full-width ReJIT
IDs. A fabricated but internally consistent module ID can still be imported
as a reported field. Exact replay against the original ETL detects the
changed page. A one-byte-short copy of each workload retained the original
sample ordinal and tick, reported partial coverage and withheld the method.

The allocator ETL yielded 5,496 CPU samples and zero CLR witnesses. The
23-record control yielded zero samples and zero CLR witnesses. Checks
against a saved earlier reader reproduced 28 v1–v7 pages and their 28
unsigned replay receipts byte for byte. The signed statement tests also
covered v8 with a private controller session and an archive witness.

The x64 Release build completed with 16 existing C4744 link warnings.
All 570 console checks passed. The native x64 and Win32 range tests and
the 93 execution trace controls passed. The x64 AddressSanitizer run used
`ASAN_WIN_CONTINUE_ON_INTERCEPTION_FAILURE=1` for this host's interceptor
warnings. The observed workload declarations were v1. Capture-time code
bytes, a live ReJIT transition and independently verified execution remain open.

## V8 CPU samples and recorded code bytes on 2026-11-22

On Windows x64, Node.js 24.22.3 (V8 13.6.233.17-node.63) ran a
single-isolate arithmetic workload with CPU profiling, low-level code logging
and disassembly enabled. The Release reader paged through all 274 ticks,
2,564 code creations and 2,564 binary records. It matched 59 sampled PCs
to the recorded bytes of JavaScript functions. Nine of those PCs were in the
workload's `profiledArithmetic` function.

The test compared each tick's PC and original line with the text log, and its
logger timestamp and VM state with Node's tick processor. For all 59 matched
PCs, the processor agreed on the native code kind, creation time and offset
within the function. A separate Python reader checked the complete body's
SHA-256 and the byte window at that offset against the x64 binary log.
All 59 windows also matched the instruction bytes printed by V8's disassembler.
These checks use different representations from the same producer. The tick's
timestamp comes from the logger when it drains its queue. The actual sampling
instant and the code bytes resident at that instant remain unknown.
[V8 log writer](https://github.com/nodejs/node/blob/v24.22.3/deps/v8/src/logging/log.cc) · [V8 tick processor](https://github.com/nodejs/node/blob/v24.22.3/deps/v8/tools/tickprocessor.mjs)

Pairing the text log with a valid binary log from a different Node process
preserved the raw ticks, reported a partial result and returned no code bytes.
Constructed cases covered address reuse, relocation, deoptimization,
interpreter ranges, missing history, truncated records, incorrect file
digests, paging and redirected source/output aliases. The named CLI and
the restricted single-file input route both ran. The two-file example in
the operator guide ran in Windows PowerShell 5.1 and PowerShell 7.
[Saved V8 CPU profiles](TRACE_IMPORT.md#saved-v8-cpu-profiles)

Separate runs of the owned workload exercised the Win32 reader and the x64
AddressSanitizer build. Win32 matched 91 of 239 ticks and the sanitizer build
matched 50 of 256. Every matched byte window in both runs agreed with the
disassembly. The sanitizer used `ASAN_WIN_CONTINUE_ON_INTERCEPTION_FAILURE=1`
for this host's interceptor warnings. The Release build emitted the 16 existing
C4744 link warnings. All 570 console checks, 93 execution trace controls
and the compiled capability inventory (60 contracts, 261 routes) passed.

```powershell
python tools/test-v8-profile.py --exe x64/Release/KnLiveDbg.exe --node node
powershell -NoProfile -ExecutionPolicy Bypass -File tools/validate-execution-trace.ps1
```

This adapter covers the pinned Windows V8 format and x64 binary layout.
Browser builds, other V8 versions, Wasm code identity, live JIT or CLR ReJIT
transitions and process-lifetime attribution remain open.

## Game object lifetime validation on 2026-11-22

The Windows x64 fixture contains a native MSVC object with two nonvirtual base
classes, a direct root and a pointer root. The generator used the fixture's PE
and exact private PDB. A separate invocation observed its own live objects
with the production verifier. The oracle compared the returned subobject
addresses with C++ base casts and checked both vptrs, both table entries and
the complete before/after registry fields.

In the same-address reuse case, a second thread waited until the reader had
read the table entry, then destroyed and reconstructed the object in place.
The reader continued only after the writer finished. The root and both
observed values for the selected vptr were identical. The generation changed
from 4,294,967,297 to 4,294,967,298 and the sequence advanced from 2 to 4.
The original rows retained both publications and produced zero structural
findings. Construction, destruction, GC, a vacant slot and the wrong registry
member each deferred the comparison before the first vptr read. Separate
stable controls detected a mismatched table or function range.

The linked KMON self-test exercises the event ring and reference queue. A
deferred rule queues zero target checks. Repeating a stable publication emits
one observation, and a new generation at the same address emits another.
During review, the generator accepted a different base's real vftable and
the watch filter dropped the healthy generation event. Both paths have
regression checks. The event records the digest of the exact manifest bytes
as well as the image digest.

For one PE/PDB and layout, the previous and current generators produced
all 2,938 bytes of the v1 manifest identically. A mixed v2 manifest kept its undeclared object on the v1
structural path. The file checks include an input held open for writing,
overlapping registry locations, a swapped base table, a wrong image or PDB,
a diagnostic stream hard-linked to an input, and concurrent attempts to
publish the same destination. The native and x64 AddressSanitizer fixtures
each exercised 23 lifecycle scenarios and both paths of a mixed manifest.
The sanitizer run used `ASAN_WIN_CONTINUE_ON_INTERCEPTION_FAILURE=1` for
this host's interceptor warnings. The shared publisher passed 151 IRP
binding checks, 53 replay checks and 641 claim publication checks.

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File tools/validate-kmon-manifest.ps1
.\x64\Release\KnLiveDbg.exe --game-manifest self-test
```

The owned workload covers the specified MSVC x64 layout and cooperating
writer. Production game-engine allocation and GC protocols, virtual bases,
independent lifetime evidence and live driver-backed collection remain open.
[Registry contract and field meanings](KMON_DETECTION_VERIFICATION.md#game-object-lifetime)

## Normalized trace import checkpoint: 2026-10-30

Release x64 EXE SHA-256:
`721f291d38edf9ab27b491d3bf15f0635ed0f7f92dccb861038c3716b8f83f9f`.
The actual importer and bounded file reader passed 93 independently generated
CLI controls under ASan, then the same 93 through the public native offline
entry. Controls cover source kinds, unknown context, LA48/LA57, loss/gap
consistency, code hashes/conflicts, immutable cross-process paging, integer
precision, Unicode, invalid schemas, collection limits and the 2 MiB boundary.
An already-cancelled library call clears stale output. The documented input
example also passed through the public native command.

Adversarial Unicode input reproduced truncated redirected JSON from wide-stream
output; explicit UTF-8 output fixed it. Review also rejects unpaired surrogate
identifiers and downgrades conflicting code contexts. No additional actionable
defects were found in the reviewed scope. The shared artifact reader's existing
image-recipe ASan suite passed 68 controls and six interrupted publications
(three valid, three absent). Its default 64 MiB limit is unchanged; the importer
requests a smaller limit before allocation.

Final Release/native gates passed timeline 28, MCP 89, console 558, commands
2,998, remote 66 and connect arguments. Capabilities passed 22 selected
contracts/261 routes; publication-scanner regressions passed ten tests. Logs
are under `.build/architecture/w13-trace-*`, with successful `-core-final`,
`-build-second`, `-native-all`, `-native-cli` and `-recipe-regression` gates.
Existing compiler/LTCG warnings remain. No driver was loaded or host security
policy changed. These tests import synthetic normalized records; they do not
validate a raw trace decoder, producer authenticity, live CPU/VTL collection,
runtime code mapping, execution completeness or writer attribution.

## Pending IRP observation checkpoint: 2026-10-30

Release x64 EXE SHA-256:
`f47a773ccd337c6af2c0d5c613f901bea420b14a186f928c7a9ce142b4d9c03f`.
The standalone ASan build of the actual reader passed 32 new LA48/LA57 snapshot
controls and the existing bounded pagination, churn, packet and owner-generation
controls. Six independently parsed JSON reports verify graph endpoints, absent
optional fields, requests without completions, invalid pointer targets, empty
stacks, export limits and unknown outcomes despite cancel/success fields.

Review preserved successful legacy completion observations when optional fields
are absent, discarded observations after owner/list changes, prevented pointer
shape from becoming object validation, and classified routine snapshots as
observations with quiet console display. The first integration build failed on
an incorrect KmonEvent field name; the field was corrected before the passing
build. No additional actionable defects were found in the reviewed scope.

Final Release/native gates passed timeline 28, MCP 89, console 558, commands
2,998, remote 66 and connect arguments. Capabilities passed 22 selected
contracts/261 routes; publication-scanner regressions passed ten tests. Logs are
under `.build/architecture/w12-irp-*`, using `-core-first`, `-build-second` and
`-native-first` for the successful gates. Existing compiler/LTCG warnings remain.
No driver was loaded or host security policy changed. Actual kernel layouts,
KMON acquisition under target churn, request lifetimes, dispatch/completion
latency and wait/lock diagnosis remain unvalidated; the graph records references
inside one non-atomic observation and does not infer missing lifecycle events.

## Native execution evidence checkpoint: 2026-10-30

Release x64 EXE SHA-256:
`bb26ce2627d29da476e1c7f86e4bb2cf7588beb479af2320d0083c9e090830ec`.
The core ASan harness passed 835 native-evidence controls and an independent
Python JSON oracle checked ten source/missing-context cases. Existing capture
scheduling 130, hunting 11,345, pages 54 and false-positive 49 controls passed.
Native command controls exercise the actual VAD finding producer for thread
starts, queued APCs and stack values, plus PSS metadata conversion, bounded
exports, PE32/PE32+ callback widths and rejection of contradictory machine/magic.

Review corrected references emitted as actual execution, lost PSS lifetime/time
metadata, thread-generation deduplication and unchecked PE architecture pairs.
No additional actionable defects were found in the reviewed scope. Final Release
build and the native suite passed timeline 28, MCP 89, console 558, commands
2,998, remote 66 and connect arguments. Capabilities passed 21 selected
contracts/261 routes. Publication-scanner regressions passed ten tests.

Logs are under `.build/architecture/w11-execution-*`; final build/native gates
use `-commit`, and the core ASan run uses `-core-final`. Existing compiler/LTCG
warnings remain. These are owned synthetic controls, not live PSS/APC execution
acceptance. No driver was loaded or host security policy changed. X2-X4,
CPU/code-version binding, trace/VMI sources and actual actor attribution remain
unsupported by these adapters.

## Process cross-view qualification checkpoint: 2026-10-30

Release x64 EXE SHA-256:
`2dad5f77553c46bb0c6a9925b4304ec0fd1ebc3b64e885dea97fb97fb5dab5f2`.
The standalone ASan harness passed 226 controls covering complete and incomplete
comparisons, PID/object/creation-time changes, unavailable lifecycle and auxiliary
fields, exit/delete/rundown transitions, failed/changed list reads, duplicate PIDs,
cycles, truncation, cooperative stops and LA48/LA57 address-shape separation.
An independent Python JSON oracle checked seven retained outcomes, null unknown
fields, discovery versus qualification scope and legacy object-address projection.

Review fixed escalation without readable lifetime state, loss of unverified
candidates, incomplete-list ambiguity, Toolhelp handle cleanup on allocation
failure, old discovery addresses in qualified reports and PID-only deduplication
of unbound KMON candidates. No additional actionable defects were found in the
reviewed scope. The full native suite passed timeline 28, MCP 89, console 558,
commands 2,998, remote 66 and connect arguments; capabilities passed 20 selected
contracts/261 routes. Publication-scanner regressions passed 10 tests.

Logs are under `.build/architecture/w10-hidden-*`; the final build/native gates
use the `-commit` suffix. Existing C4744 alignment warnings remain, with existing
C4244 conversions also reported when KernelMonitor was rebuilt. These controls
use owned synthetic data and do not execute a live kernel scanner. Target churn,
actual layouts, snapshot clones, the 128-candidate/elapsed-budget acquisition
path and live false-positive behavior remain unvalidated on a target. No driver
was loaded or host security policy changed. Raw-read replay and generic proof
ledgers for this scanner remain open.

## Schema parser containment checkpoint: 2026-10-30

Release x64 EXE SHA-256:
`fde987233571dab5ee623004d8fb9702507e9542ea280bb46adae84146e64fac`.
Actual owned child-process controls passed 19 in both Release and ASan builds.
They cover reduced-token/private-desktop entry, argument quoting, stripped
environment, excluded inheritable handles, denial of parent mutation access,
commit and descendant limits, bounded output, timeout/cancellation, child crash,
nonzero exit and cleanup after the owned supervisor is terminated. The native
crash exits with the access-violation status; ASan intercepts it and exits 1.
Both must discard child output and preserve the supervising test process.

Actual PE/PDB identity and schema controls passed 52 under ASan. The public
schema CLI passed 75 checks, including isolated generation, an independent
Python artifact hash/canonical encoding oracle, old `parser_isolated=false`
packages and rejection of an uncontained direct worker entry. One symbolic-link
control was skipped because this environment could not create that link.

The first restricted worker failed during DLL initialization until its logon
SID was retained in the restricting set. An attempted mandatory-policy change
required an unavailable privilege; the final code validates the inherited
no-write-up policy and fails closed if it is absent. A narrow-string privilege
constant in the non-Unicode harness was corrected to the explicit wide API
literal. These were diagnosed before the passing final controls.

Release build and driver-free timeline 28, MCP 89, console 558, commands 2,998,
remote 66, connect arguments and capabilities 19 contracts/261 routes passed.
Logs are under `.build/architecture/w04-worker-*`. Existing LTCG alignment
warnings remain. No driver was loaded or host security policy changed. This
validates the selected offline schema CLI on this host; live symbol consumers,
filesystem/network sandboxing, approved distribution and target compatibility
remain outside this checkpoint.

## Retained fact graph checkpoint: 2026-10-30

Release x64 EXE SHA-256:
`a6f36a083354fddedd3055e2d909317f861a476173aa5fc8e6b01205a8f939dd`.
The evidence ASan harness passed 521 controls, including 72 graph controls for
scope identity, changed input/query cursors, missing/conflicting reads, indirect
and cyclic references, LA57 qualification, maximum admitted spans, cancellation
and budgets. Eight interrupted publications left three valid final files and
five absent files; fresh-process reads passed.

The public graph CLI passed 164 checks, including cross-process pagination,
resolved evidence references, original coverage, PID reuse, legacy address
normalization, identical file aliases and failed input boundaries. Existing
evidence CLI checks passed 99, with one symbolic-link check skipped because the
environment could not create that link. No live evidence was replayed.

Release build, timeline 28, MCP 89, console 558, commands 2,998, remote 66 and
connect-argument checks passed. Capabilities expose 19 selected contracts/261
routes; publication-scanner regressions passed 10 tests. Full diagnostics are
under `.build/architecture/w09-graph-*`. The first harness compile exposed a
missing serializer include, which was corrected before successful validation.
Review also retained original comparison coverage/capture state in graph context
and made unavailable input report a null context instead of a default receipt.
Existing LTCG alignment warnings remain. No driver was loaded. These checks
cover one retained-bundle adapter, not cross-source joins, generic kernel object
graphs, execution attribution or live-target compatibility.

## Capture scheduling checkpoint: 2026-10-30

Release x64 EXE SHA-256:
`b2dcf028b9024f3a9c7ed5fb8e85a6bcf9d9bf70d716f8a960721ca475df15da`.
The core ASan harness passed 130 capture scheduling controls, including class
fairness, urgency selection, exact percentile bucket boundaries, clock reversal,
concurrent metrics, shutdown separation, completed fixed cohorts and incomplete
churning cohorts. Existing verifier/core controls and hunting 11,345, pages 54
and false-positive controls 49 also passed.

The public capture scheduler CLI passed 23 checks. Its actual worker uses owned
process memory with guard/no-access pages: two first dispatches, five continued
dispatches, seven page attempts and two protected-page failures. The guard
remained set. A separate shutdown attempt did not enter normal distributions.
With an explicitly absent device, two kernel requests retained their four-page
quantum: ten unavailable page attempts, four queue dispatches and six immediate
continuations. No kernel read succeeded and no driver was loaded.

Release build and driver-free checks passed: timeline 28, MCP 89, console 558,
commands 2,998, remote 66 and connect arguments; capabilities 18 selected
contracts/261 routes. Publication-scanner tests passed 10 tests. Logs are under
`.build/architecture/w08-capture-*`; existing compiler/LTCG warnings remain.
The 250/1,000 ms values are scheduling urgency thresholds, not measured SLOs.
Real fixed/churning workloads, current six/thirteen-control runs and other
image/reference/layout schedulers still need their own validation.

## Image proof checkpoint: 2026-10-30

Release x64 EXE SHA-256:
`bf67a2d22b9795cfda1654bb06f59c3c25d790bc4fa6f48c0a313bc8787f32bd`.
The image recipe/proof harness passed 68 ASan checks. Controls reject inflated
duplicate coverage, equal counts at different addresses, overlapping failed and
compared bytes, RVA/absolute-address confusion, excluded or missing difference
bytes, loss, wrong normalization bases, unsupported secondary views, cancelled
reads, missing confirmation and implicit original-policy substitution. Six
interrupted publications left three valid cases and three without a final recipe.

The public CLI passed 101 checks, including independent read-byte accounting,
resolving proof references, separate acquisition/target time, scoped claims,
explicit unmet requirements and `proof=null` after failed replay. Eight replays
of retained fixtures from the preceding W07 checkpoint passed in original and
current modes; original comparisons still matched their saved results. The
recipe format and direct comparison policy were not changed by this stage.

Release build and driver-free checks passed: timeline 28, MCP 89, console 558,
commands 2,998, remote 66 and connect arguments; capabilities 17 selected
contracts/261 routes. Publication-scanner tests passed 10 tests. Logs are under
`.build/architecture/w05-proof-*`. No driver or target image was launched, and
existing compiler/LTCG warnings remain. These controls validate selected offline
image claims, not live temporal coverage, collector trust, execution, writer
attribution or detection rates.

## Exact reference replay checkpoint: 2026-10-30

Release x64 EXE SHA-256:
`283aa3c96305049000405549785e0baf3e53021dc796fb7a5affa8cc56cf7184`.
The image recipe harness passed 49 ASan checks using an owned PE, mapped-byte
source and full-dump fixture. Controls cover cross-page relocation, loader
exclusions, stable modifications, unstable rereads, sparse bytes, wrong mapped
PDB identity, ambiguous or changing header bases, missing/corrupt artifacts,
changed original files, policy selection, canonical address bounds and
recomputed-hash tampering. Review reproduced partial reads accepting mismatched
source/consistency labels; retained bytes now require matching provenance in
either replay mode. Six
interrupted publications left three valid replayable cases and three without a
final recipe. No incomplete final recipe was accepted.

The public offline CLI passed 79 checks, including an independent Python digest
calculation and exact artifact-byte comparison. Shared verifier/core ASan checks
passed, including hunting 11,345, pages 54 and false-positive controls 49. Release
build and driver-free checks passed: timeline 28, MCP 89, console 558, commands
2,998, remote 66 and connect arguments. Capability checks passed with 16 selected
contracts/261 routes; publication-scanner regression tests passed 10 tests.
Logs are under `.build/architecture/w07-recipe-*`. The initial harness compile
failed on its `LARGE_INTEGER` fixture assignment. A later script formatting edit
also caused a PowerShell parameter error before compilation. Both were corrected;
the unchanged substantive assertions and new regression controls passed above.

This validates selected offline direct-mapping cases, not native monitor capture,
secondary image-view reproduction, signer approval, collector authenticity or
live execution. No driver or target image was launched. Existing compiler/LTCG
warnings remain recorded in the build log.

## Type schema checkpoint: 2026-10-30

Release x64 EXE SHA-256:
`a45fb23e4183ab0ec3c376b97e6050efed702c0fe58e2cad47f04d46873fe71d`.
The owned PE/PDB harness passed 52 ASan checks. It reproduces DIA `S_FALSE` for
an ordinary member's unavailable bit position, checks ordinary/bitfield/nested
sizes against compiler layout, and exercises exact image/PDB binding, schema
round trips, create-new collisions, corrupt hashes, invalid extents, inheritance
gaps and bounded recursive value expansion.

The public `--schema` CLI passed 72 checks in fresh processes, including an
independent Python payload/artifact hash calculation and malformed packages with
recomputed hashes. One symlink case was skipped because the host could not create
the test link. The Release build and driver-free suite passed: timeline 28,
MCP 89, console 558, commands 2,998, remote 66 and connect arguments. Capability
validation passed with 14 selected contracts and 261 routes. Publication-scanner
regressions passed 10 tests, including renamed private schema packages.
Logs are under `.build/architecture/w04-schema-*`.

No driver, target image or isolated parser worker was started. The assertions
cover local artifact identity and layout bounds, not live kernel layouts,
trusted distribution or the still-pending parser security boundary. Existing
LTCG alignment warnings and warnings in unchanged scanner code remain visible
in the full build log; the build is not represented as warning-free.

## PDB identity checkpoint: 2026-10-30

Release x64 EXE SHA-256:
`d62a8773b2b500e9e3a011bf91f1fe24ca0a0ce212cc3be5b82a831a8cdebe59`.
The actual installed DIA provider passed 28 ASan harness checks using two owned
PE/PDB pairs. The controls reproduce acceptance of an unrelated PDB through
the old unvalidated API, then verify signature/age rejection, a replaced cache
path, image-based load identity checks, unavailable identity and stale module
base/size checks. No target image was executed or driver loaded by the harness.

Release build and the driver-free suite passed: timeline 28, MCP 89, console 558,
commands 2,998, remote 66 and connect arguments. Capability validation passed
with 13 selected contracts and 261 command routes. Earlier dump/evidence gates
remain evidence for those unchanged components; they were not relabeled as new
runs. Logs are under `.build/architecture/w04-pdb-*`.

This validates the PDB identity boundary, not a live kernel layout, immutable
schema package, trusted symbol distribution or isolated parser process.

## Shared dump source checkpoint: 2026-10-30

Release x64 EXE SHA-256:
`d14a5e4e87a8d561919939b92ba28a04fac598dc8c1d1ee45a8834d67622f9ea`.
This code-only checkpoint adds the offline dump source and routes existing dump
translation/integer/string reads through it. The driver source did not change.

| Check | Observed result |
| --- | --- |
| ASan dump source | 107 checks passed: LA48/LA57, 4 KiB/2 MiB/1 GiB leaves, sparse/nonpresent pages, concurrent readers, file sharing, wrong source IDs, cancellation, malformed runs, paging ambiguity/contradiction and replacement fault injection |
| Public dump CLI | 102 fresh-process checks passed; one final-reparse-point control skipped because symlink creation required a privilege |
| Driver-free EXE | Timeline 28, MCP 89, console 558, commands 2,998, remote 66 and connect arguments passed; includes the existing dump paging controls; capabilities describe 13 selected contracts and 261 routes |
| Shared-source regression | Evidence ASan 449 checks and offline evidence CLI 99 checks passed; one symlink control skipped; no live evidence replayed |
| Publication controls | Eight interrupted bundle writes yielded three valid files and five absent files; completed publication and restart passed; ten publication-scanner regression tests passed |

All dump inputs were generated fixtures. A malformed-CR3 test initially cleared
the field to zero (an unavailable value); it was corrected to a different nonzero
root to test the intended contradiction. No actual LA57 target, crash dump from
a live kernel, driver load or host security change was used. A process-scoped
source ID and file metadata checks do not authenticate capture contents. Logs
are retained under `.build/architecture/w03-dump-*`.

## Inventory continuation checkpoint: 2026-10-30

Release x64 EXE SHA-256:
`bb1fcad6b14f1e90650162b9be9a280e7ddfa54baa5d00dd77281d696a64c951`.
The toolchain matches the architecture checkpoint below. The driver source did
not change in this step, and no driver was loaded.

| Check | Observed result |
| --- | --- |
| Driver-free EXE | Timeline 28, MCP 89, console 558, commands 2,993, remote 66 and connect arguments passed; capabilities remain 12 selected contracts and 261 routes |
| ASan evidence | 449 checks passed, including 4,101-file inventory traversal, distinct result/inventory cursors, byte-budget continuation, stale snapshots, missing members/chunks, resealed path traversal and interrupted construction |
| Fresh-process offline CLI | 99 checks passed, including snapshot creation, result continuation, inventory continuation and two interrupted snapshot builders; one symlink control skipped; no live replay |
| Existing publication controls | Eight interrupted bundle writes yielded four valid publications and four absent files; completed publication and fresh-process recovery passed |
| Publication scanner regression | Ten tests passed, including renamed inventory manifests/chunks and temporary files |

The initial ASan inventory test exceeded the 120-second construction deadline
while repeatedly parsing identical files. A bounded exact-content parse cache
resolved that fixture; each file is still reopened and reread. This is not a
performance claim for arbitrary unique million-file inventories. Construction
budgets remain enforced; resumable construction and global cross-window closure
remain open. Logs are retained locally under `.build/architecture/w06-*`.

## Architecture foundation checkpoint: 2026-10-29

The capability, address descriptor, bounded read-source and unique-coverage work
was followed by a native default-write-denied change. This is a development
checkpoint, with live kernel acceptance still pending. Release x64 was built
with MSVC 14.44 and Windows SDK/WDK 10.0.26100.0, using the process-local
`WDKBuildFolder=10.0.26100.0` workaround for the installed WDK task path.

The resulting EXE SHA-256 is
`a4d4690fe9e2c47935472ba78ab2a1445a9bb3b1dd7693c199f9f733a0e58c41`;
the SYS SHA-256 is
`b54aab7db6c4fe9f4dff87451844441e395bc433417e4d928360e4594ea4e1f9`.
The build signed and staged the lab binaries; it did not load them.

| Check | Observed result |
| --- | --- |
| Final EXE driver-free checks | Timeline 28, MCP 89, console 558, command 2,987 and remote 66 checks passed; compiled capabilities cover 12 selected contracts and 261 command routes |
| Final offline CLI | 56 checks passed; one symlink control skipped; no live evidence replayed |
| ASan core | Address/coverage bitmap controls and write-policy failure injection passed, along with hunting 11,345, page 54 and false-positive 49 controls |
| Evidence source and coverage | 412 checks passed before the write-policy-only change; same target parser on owned user memory and immutable evidence, sparse/conflicting spans, cancellation, source replacement and byte budgets |
| Persistence controls | Eight interrupted writes yielded two valid publications and six absent files; completed publication and fresh-process recovery passed |
| Image/layout integration | 105,120 ASan checks passed on the unique-coverage change, including reference/relocation controls |

Local logs are under `.build/architecture`. No new live driver load/unload,
Driver Verifier, LA57 machine test, security-policy change, external malware/game
corpus, trace/VMI backend or independent detection benchmark was performed.
Fault injection confirms the user-mode transition decision, not the kernel
integration contract. The new default-deny capability requires the matching SYS;
the earlier release's live results do not validate that change. Package-level
acceptance gaps remain in [the roadmap](FEATURE_PLAN.md#kernel-investigation-platform).

## Release candidate

The [v0.0.36 release notes](RELEASE_NOTES_0.0.36.md#validation-evidence) identify
the freshly versioned Release x64 tests on Windows **28000.3231**:

| Check | Recorded result |
| --- | --- |
| Build, PE versions, signing metadata | Matching 0.0.36 components; BYOVD metadata fixture intentionally 1.0.0.0 |
| Driver-free `--self-test all` | Timeline 28, MCP catalog 89, console 558, commands 2,961, remote protocol 66, connect arguments 4 |
| Standalone AddressSanitizer parser/completion | 275,002 / 25,954 checks |
| KMON component controls | Hunting 11,326, pages 54, false-positive controls 49; malformed replay inputs rejected |
| Evidence validators | Capture accounting, image names, vctip audit, image coverage and minifilter/research-ledger validator checks passed |
| Owned managed/pending/query fixture | 280 ordinary checks, 57 balanced final unload ledgers |
| Failure supervisor | 10 verified expected failure stages, including abrupt child exit |

The final audit covered **2026-10-25 22:00:57–22:09:36 KST**. Boot time was
unchanged and no new bugcheck/reboot events, dumps, or owned service/process
residue were observed in that interval. Raw release evidence was retained under
`.build/release-0.0.36-20261025`; it is local evidence, not a bundled artifact.
The released ZIP and manifest identify distributed files independently.

## Retained investigation path: 2026-10-29

The final Release x64 user executable had SHA-256
`da6481ec96c9f122869fd8153fb8643c109e5d245882daf6400b7075ee8cd014`.
It used the existing test-signed driver; this work did not change driver code
or publish a new release. Stage-specific controls and final integration results
were retained locally under `.build/design-implementation-20261029`.

| Check | Observed result |
| --- | --- |
| Scoped queries and identity | Hunting ASan 11,345, page controls 54 and analyst ASan 6,602 passed; targets beyond 256, cursor changes, delayed receipts and optional-identity conflicts covered |
| Durable query and replay | Evidence ASan 374 passed; expiry/eviction/restart, missing/corrupt spans, closure accounting and read-byte limits covered |
| Interrupted publication | Final run: eight writer interruptions, one valid final file and seven absent final files; completed full-size publication and fresh-process recovery passed |
| Final executable self-tests | Timeline 28, MCP catalog 89, console 558, commands 2,987, remote protocol 66 and connect arguments 4 passed |
| Public offline CLI | Non-admin fresh-process checks: 110 passed, including all six final live bundles; privileged symlink checks: 180 passed, including 14 bundles from an earlier run |
| Focused live controls | One 180-second run with four positive and two negative owned controls passed; all required positive kinds observed, no unexpected fixture findings, six of six evidence bundles published without failures or queue drops |

The live run ended with drained work, unchanged boot time and no owned services
remaining. Original emitted receipts were cross-checked against all 23 bundles
from three runs. Offline replay of 20 bundles from the last two runs reconstructed
their declared stored facts; it did not repeat image-reference verification or
establish execution, communication, collector trust or actor attribution.
The console self-test also covered native writer queue and session-byte limits,
and replayed an owned allocation's saved bytes after that allocation was freed.

Two earlier all-process runs on an intermediate build, lasting 60 and 180 seconds,
**failed the fixture coverage gate** because some reference scans had not run.
Their queue/drain checks passed, with three and 14 bundles respectively committed
without publication loss, and no unexpected fixture findings. These are not
complete all-process passes; the focused pass does not close that coverage gap.
The reference-service results below address the six-control observation gap.
One earlier whole-app self-test also failed an unchanged AI child-process capture
check; the isolated suite and a quiet whole-app rerun passed. Its exact cause was
not established.

The review corrected an offline integration defect: ordinary controller startup
required elevation and loaded a driver before reaching file-only commands.
`--offline !kmon` now returns before live initialization. Imports also enforce
their byte budget and file-reparse policy on the opened handle. The tests do not
cover every power-loss outcome, long-running workload, Windows build or external
malware corpus.

## All-process reference service: 2026-10-29

The final Release x64 executable had SHA-256
`a2c0aa5a30997b81d4c4b4139507a1700995934688224ac92d8eb450562e96f1`.
The baseline and both final runs used the same six owned controls and fixture
binary, with a 180-second observation window, `-AllProcessLayouts`,
`-RequireQueueHealth` and `-RequireCompletedWork`.

The baseline missed the read-only control's reference visit entirely. Reference
collection waited behind the deep process quota and memory/image work. A separate
watched rotation improved visitation, but two intermediate candidates still
failed the queue gate with 18 and 16 expired references. One recorded IAT walk
held the analysis thread between service boundaries for 32.7 seconds. The final
change services queued references before and after ingestion, increases their
bounded budget under pressure, and yields between IAT descriptors/thunks without
reducing the walk or extending the 30-second freshness limit.

| Observation | Baseline | Final run A | Final run B |
| --- | --- | --- | --- |
| Examined reference visits per control | 0–2 | 6 | 5–6 |
| Latest first visit | 178.9 s; one control unvisited | 26.9 s | 41.4 s |
| Largest reference gap, including window edges | About 180.6 s | 57.5 s | 70.0 s |
| Maximum queued-reference wait | Not recorded | 5.3 s | 13.1 s |
| Expired/dropped references | 0/0 | 0/0 | 0/0 |
| Required positive kinds / unexpected fixture findings | All observed / 0 | All observed / 0 | All observed / 0 |

The baseline gap uses the last fixture's creation time plus 180 seconds because
the old runner did not record the observation endpoint. Final runs record that
endpoint explicitly. An independent JSONL aggregation matched all final visit
counts, completed thread inventories, first-visit delays and maximum gaps.
Unavailable, failed, empty-thread, wrong-instance and out-of-window rows cannot
satisfy the updated fixture gate. Completed thread inventories do not establish
complete APC/callback coverage or execution.

Both final runs verified all-process layout collection, traversed the fixture,
KERNEL32, KERNELBASE and ntdll images for all six controls, passed the queue and
drain gates, kept the same boot and left no owned services. The whole host was
not fully verified: background image work remained at shutdown, layout/read
failures remained, and detection/visit latency varied between runs.

The final native suite passed: timeline 28, MCP catalog 89, console 558, commands
2,987, remote protocol 66 and connect arguments 4. The IAT regression compared
the exact baseline/serviced slot sequence and hit count, and checked cancellation
and exception cleanup with balanced process handle counts. Scheduling/burst
controls and KMON ASan passed, including hunting 11,345, pages 54 and false-positive
controls 49. PowerShell 5 and 7 coverage counterexamples passed. An earlier native
run again failed the unchanged AI process-capture test; isolated output/limit/
timeout diagnostics and subsequent whole-app tests passed without weakening its
assertions. The earlier failure's exact cause remains unestablished.

Raw evidence is retained locally under `.build/kmon-reference-fairness-20261029`.
These are bounded host/fixture observations, not a general miss/false-positive
rate or a completion guarantee for changing workloads.

## Reference watch and TI queue review: 2026-10-29

The follow-up Release x64 executable had SHA-256
`507e4618cc8cc2a71a97be31957569d6a59fcd94ade277f81d4cca0b855bae1b`.
Review found that the additional reference visits could inherit an old implicit
watch after PID reuse, before the deep scanner pruned promoted watches. Visits
now requalify the retained process handle against an explicit PID, a matching
child creation time, or its current image name. Extension wildcards retain their
suffix condition. Native controls seed stale/missing/matching watch identities;
they do not claim to force actual OS PID reuse.

An intermediate 180-second run examined all six controls and observed the four
positive kinds without unexpected fixture findings, but **failed the queue
gate** with 78 TI analysis drops at the 2,048-record capacity. The collector read
up to 512 source records regardless of queue room and advanced past rejected
records. It now reads only available capacity, retains excess work upstream,
and processes a frozen source generation/sequence tail at shutdown. Actual
source overwrite and work left at the shutdown deadline remain reported gaps.

Two final 180-second runs used the same six controls and fixture binary with
`-AllProcessLayouts -RequireQueueHealth -RequireCompletedWork`. One used the
default PID-and-name watches; the other added `-NameOnlyFixtures` so explicit
PIDs could not mask current-name qualification.

| Observation | PID and name | Name only |
| --- | --- | --- |
| Examined reference visits per control | 5–7 | 5–6 |
| Latest first visit | 29.1 s | 36.0 s |
| Largest reference gap, including window edges | 48.4 s | 54.6 s |
| Maximum queued-reference wait | 3.1 s | 8.2 s |
| TI analysis drops / reported event loss | 0 / 0 | 0 / 0 |
| Expired/dropped references / shutdown unanalyzed events | 0 / 0 / 0 | 0 / 0 / 0 |
| Required positive kinds / unexpected fixture findings | All observed / 0 | All observed / 0 |

Both runs passed the queue, drain and all-process scope gates, traversed the
fixture and three fixed system images for all six controls, kept the same boot,
and left no owned services. Independent JSONL aggregation matched the visit
metrics and confirmed an instance-matched additional scheduled visit for every
control within the observation window. The two final TI queue peaks were 556
and 546; deterministic native controls separately exercised full capacity and
one free slot, exact sequence order, frozen-tail clipping, generation changes,
source-eviction accounting and shutdown across multiple batches.

The final native suite passed: timeline 28, MCP catalog 89, console 558, commands
2,987, remote protocol 66 and connect arguments 4. No new System event 41, 1001
or 6008 was found during this review's live-test interval. Remaining background
image work, 562/619 layout failures and 13/9 capture failures prevent a claim of
complete host verification. These fixture results do not establish a general
miss/false-positive rate or a latency guarantee. Raw evidence remains local under
`.build/kmon-reference-fairness-20261029/review-64f23ef`.

## Earlier development evidence

- The final KMON series used repeated 600-second full-process runs with nine
  positive and four negative controls and the actual x86 vctip System.Data.dll
  image views. It improved observed coverage while retaining incomplete large
  background sweeps and run-to-run variation. Those runs used the binaries
  identified in their reports, not the later version-stamped release package.
- The latest query/runner-failure matrix recorded **1,034 ordinary checks**,
  **50 verified injected failures**, and **344 balanced final unload ledgers**.
  It is separate from the smaller release-candidate matrix; do not add their
  totals or describe them as the same run.
- Two development crashes were attributed to this work: an unloaded raw
  replacement callback (0xCE on 2026-10-24) and an unlocked pending READ buffer
  (0x1A/0x4477 on 2026-10-25). External callback replacement was blocked;
  asynchronous fixture READs gained buffer locking and lifetime fixes. The
  historical dumps/failures remain evidence rather than being reclassified as
  successful tests.

## Remaining scope

- No universal miss/false-positive rate, protected-game compatibility, or
  complete host-clean claim follows from owned controls or a quiet scan.
- Read failures, protected processes, unsupported layouts, dynamic-relocation
  exclusions, finite queues/indexes, large-image partials and observation gaps
  remain visible. Traversal completion is not verification of every byte.
- Raw `!kmon iotrace` has a separate unresolved publication/unload lifetime
  boundary. Managed fixture passes do not validate external dispatch mutation.
- Driver Verifier, reboot stress, arbitrary long schedules, full live LA57
  coverage, and independent real-sample comparisons require separate evidence.
- Earlier Fast I/O/process-read gaps and WinHTTP Event-handle retention are not
  closed by the release. Runner cleanup does not cover supervisor termination
  or an OS stop.

## Git history maintenance

On **2026-10-27**, repository branches and tags were rewritten to remove
developer-local path strings. The v0.0.36 source tag now resolves to
`6646461422125290ade00c74ce5e3e07d617e3a7`. Historical report titles and recorded
`base_commit` / `base_revision` values retain their original identifiers from
before the rewrite. Runtime results and binary hashes were not regenerated,
and published release assets are unchanged.

Use a fresh clone, or rebase local changes onto the rewritten history.
Merging the old history back would restore the removed content.

## Historical reports

The following original reports are pinned to **v0.0.36**. Their old protocols,
commands, hashes and counts describe those source snapshots. Current procedures
are in the manual checklist and fixture guides. Removing duplicated work logs
from the current tree does not erase their Git history or raw local artifacts.

| Report | Original record |
| --- | --- |
| Command audit: 2026-09-19 | [COMMAND_AUDIT_20260919.md](https://github.com/kernullist/kn-live-dbg/blob/v0.0.36/docs/COMMAND_AUDIT_20260919.md) |
| 2026-10-25 외부 필터 콜백 수명 검토 | [EXTERNAL_CALLBACK_LIFETIME_REVIEW_20261025.md](https://github.com/kernullist/kn-live-dbg/blob/v0.0.36/docs/EXTERNAL_CALLBACK_LIFETIME_REVIEW_20261025.md) |
| 도움말·자동완성 점검 — 2026-09-20 | [HELP_COMPLETION_AUDIT_20260920.md](https://github.com/kernullist/kn-live-dbg/blob/v0.0.36/docs/HELP_COMPLETION_AUDIT_20260920.md) |
| !kmon adversarial review, 2026-09-16 | [KMON_ADVERSARIAL_REVIEW.md](https://github.com/kernullist/kn-live-dbg/blob/v0.0.36/docs/KMON_ADVERSARIAL_REVIEW.md) |
| Kmon 적대적 코드 리뷰 — 2026-09-20 | [KMON_ADVERSARIAL_REVIEW_20260920.md](https://github.com/kernullist/kn-live-dbg/blob/v0.0.36/docs/KMON_ADVERSARIAL_REVIEW_20260920.md) |
| KMON 전체 프로세스 레이아웃 큐 검증 (2026-10-23) | [KMON_ALL_PROCESS_LAYOUT_VALIDATION_20261023.md](https://github.com/kernullist/kn-live-dbg/blob/v0.0.36/docs/KMON_ALL_PROCESS_LAYOUT_VALIDATION_20261023.md) |
| 분석가용 콜백 수집·스냅샷 기능 적대적 리뷰 — 2026-09-20 | [KMON_ANALYST_REVIEW_20260920.md](https://github.com/kernullist/kn-live-dbg/blob/v0.0.36/docs/KMON_ANALYST_REVIEW_20260920.md) |
| 분석가용 콜백 조사 기능 검증 — 2026-09-20 | [KMON_ANALYST_VALIDATION_20260920.md](https://github.com/kernullist/kn-live-dbg/blob/v0.0.36/docs/KMON_ANALYST_VALIDATION_20260920.md) |
| KMON 배경 이미지 완료와 이름 조회 재검증 | [KMON_BACKGROUND_COMPLETION_VALIDATION_20261024.md](https://github.com/kernullist/kn-live-dbg/blob/v0.0.36/docs/KMON_BACKGROUND_COMPLETION_VALIDATION_20261024.md) |
| KMON 커널 캡처와 레이아웃 단서의 검사 지연 검증 | [KMON_CAPTURE_LATENCY_VALIDATION_20261024.md](https://github.com/kernullist/kn-live-dbg/blob/v0.0.36/docs/KMON_CAPTURE_LATENCY_VALIDATION_20261024.md) |
| Kmon 은닉 코드 관측 범위 | [KMON_COVERAGE_MATRIX_20260919.md](https://github.com/kernullist/kn-live-dbg/blob/v0.0.36/docs/KMON_COVERAGE_MATRIX_20260919.md) |
| KMON 미완료 검사와 읽기 공백 개선 — 2026-10-23 | [KMON_COVERAGE_VALIDATION_20261023.md](https://github.com/kernullist/kn-live-dbg/blob/v0.0.36/docs/KMON_COVERAGE_VALIDATION_20261023.md) |
| kmon 오탐 검토와 증거 해석 | [KMON_FALSE_POSITIVE_AUDIT_20260920.md](https://github.com/kernullist/kn-live-dbg/blob/v0.0.36/docs/KMON_FALSE_POSITIVE_AUDIT_20260920.md) |
| 게임핵 헌팅 연구와 구현 기준 | [KMON_HUNTING_RESEARCH_20260919.md](https://github.com/kernullist/kn-live-dbg/blob/v0.0.36/docs/KMON_HUNTING_RESEARCH_20260919.md) |
| 동시 감시 이미지 순회 검증 (2026-10-24) | [KMON_IMAGE_SCHEDULING_VALIDATION_20261024.md](https://github.com/kernullist/kn-live-dbg/blob/v0.0.36/docs/KMON_IMAGE_SCHEDULING_VALIDATION_20261024.md) |
| KMON 전체 이미지 순회 검증 — 2026-10-23 | [KMON_IMAGE_SWEEP_VALIDATION_20261023.md](https://github.com/kernullist/kn-live-dbg/blob/v0.0.36/docs/KMON_IMAGE_SWEEP_VALIDATION_20261023.md) |
| !kmon: implementation of the September 16 gap review | [KMON_IMPLEMENTATION_2026-09-16.md](https://github.com/kernullist/kn-live-dbg/blob/v0.0.36/docs/KMON_IMPLEMENTATION_2026-09-16.md) |
| 대형 배경 이미지와 실행 간 검사 범위 검증 | [KMON_LARGE_BACKGROUND_VALIDATION_20261024.md](https://github.com/kernullist/kn-live-dbg/blob/v0.0.36/docs/KMON_LARGE_BACKGROUND_VALIDATION_20261024.md) |
| KMON 대형 이미지와 동적 재배치 검증 (2026-10-23) | [KMON_LARGE_IMAGE_VALIDATION_20261023.md](https://github.com/kernullist/kn-live-dbg/blob/v0.0.36/docs/KMON_LARGE_IMAGE_VALIDATION_20261023.md) |
| KMON 후보 유효기간·이미지 이름 수집 검증 (2026-10-23) | [KMON_LAYOUT_FRESHNESS_VALIDATION_20261023.md](https://github.com/kernullist/kn-live-dbg/blob/v0.0.36/docs/KMON_LAYOUT_FRESHNESS_VALIDATION_20261023.md) |
| 2026-10-23 KMON 실검증 | [KMON_LIVE_VALIDATION_20261023.md](https://github.com/kernullist/kn-live-dbg/blob/v0.0.36/docs/KMON_LIVE_VALIDATION_20261023.md) |
| Kmon 프로세스 배치 수집 검증 기록 | [KMON_PROCESS_LAYOUT_VALIDATION_20260920.md](https://github.com/kernullist/kn-live-dbg/blob/v0.0.36/docs/KMON_PROCESS_LAYOUT_VALIDATION_20260920.md) |
| 2026-10-23 KMON 큐 포화 및 손실 개선 | [KMON_QUEUE_VALIDATION_20261023.md](https://github.com/kernullist/kn-live-dbg/blob/v0.0.36/docs/KMON_QUEUE_VALIDATION_20261023.md) |
| !kmon 추가 은닉 탐지 공백 조사 | [KMON_REMAINING_GAPS_2026-09-16.md](https://github.com/kernullist/kn-live-dbg/blob/v0.0.36/docs/KMON_REMAINING_GAPS_2026-09-16.md) |
| kmon follow-up adversarial review | [KMON_REVIEW_FOLLOWUP_2026-09-16.md](https://github.com/kernullist/kn-live-dbg/blob/v0.0.36/docs/KMON_REVIEW_FOLLOWUP_2026-09-16.md) |
| KMON 보조 이미지 뷰 재배치 기준 검증 (2026-10-23) | [KMON_SECONDARY_IMAGE_VALIDATION_20261023.md](https://github.com/kernullist/kn-live-dbg/blob/v0.0.36/docs/KMON_SECONDARY_IMAGE_VALIDATION_20261023.md) |
| 실제 vctip의 System.Data 보조 뷰 검증 (2026-10-24) | [KMON_VCTIP_VALIDATION_20261024.md](https://github.com/kernullist/kn-live-dbg/blob/v0.0.36/docs/KMON_VCTIP_VALIDATION_20261024.md) |
| 2026-10-06 실기 검증과 수정 | [LIVE_HOST_VALIDATION_20261006.md](https://github.com/kernullist/kn-live-dbg/blob/v0.0.36/docs/LIVE_HOST_VALIDATION_20261006.md) |
| 2026-10-13 실호스트 검증 | [LIVE_HOST_VALIDATION_20261013.md](https://github.com/kernullist/kn-live-dbg/blob/v0.0.36/docs/LIVE_HOST_VALIDATION_20261013.md) |
| 2026-10-23 실호스트 검증 | [LIVE_HOST_VALIDATION_20261023.md](https://github.com/kernullist/kn-live-dbg/blob/v0.0.36/docs/LIVE_HOST_VALIDATION_20261023.md) |
| 2026-10-25 협력형 콜백 제어와 커널 수명 검증 | [MANAGED_CALLBACK_VALIDATION_20261025.md](https://github.com/kernullist/kn-live-dbg/blob/v0.0.36/docs/MANAGED_CALLBACK_VALIDATION_20261025.md) |
| 2026-10-24~25 네이티브 기능 실호스트 검증과 재부팅 분석 | [NATIVE_FEATURE_VALIDATION_20261024.md](https://github.com/kernullist/kn-live-dbg/blob/v0.0.36/docs/NATIVE_FEATURE_VALIDATION_20261024.md) |
| 2026-10-25 pending I/O와 completion context 수명 검증 | [PENDING_IO_LIFETIME_VALIDATION_20261025.md](https://github.com/kernullist/kn-live-dbg/blob/v0.0.36/docs/PENDING_IO_LIFETIME_VALIDATION_20261025.md) |
| 2026-10-25 pending I/O 경합 재현과 수정 | [PENDING_IO_RACE_REVIEW_20261025.md](https://github.com/kernullist/kn-live-dbg/blob/v0.0.36/docs/PENDING_IO_RACE_REVIEW_20261025.md) |
| 2026-10-25 f2202d7 다중 READ·인스턴스 분리 경합 리뷰 | [PENDING_MULTIREAD_REVIEW_20261025.md](https://github.com/kernullist/kn-live-dbg/blob/v0.0.36/docs/PENDING_MULTIREAD_REVIEW_20261025.md) |
| 2026-10-25 73e8947 부분 READ 배치·재연결 경합 리뷰 | [PENDING_PARTIAL_REVIEW_20261025.md](https://github.com/kernullist/kn-live-dbg/blob/v0.0.36/docs/PENDING_PARTIAL_REVIEW_20261025.md) |
| 2026-10-25 97a00cd 응답 버퍼·실행기 실패 경합 리뷰 | [PENDING_QUERY_FAULT_REVIEW_20261025.md](https://github.com/kernullist/kn-live-dbg/blob/v0.0.36/docs/PENDING_QUERY_FAULT_REVIEW_20261025.md) |
| 2026-10-25 7a210fa 동시 조회·포트 수명 리뷰 | [PENDING_QUERY_REVIEW_20261025.md](https://github.com/kernullist/kn-live-dbg/blob/v0.0.36/docs/PENDING_QUERY_REVIEW_20261025.md) |
| 2026-10-25 0de0043 새 ARM·요청자 종료 경합 리뷰 | [PENDING_REARM_REVIEW_20261025.md](https://github.com/kernullist/kn-live-dbg/blob/v0.0.36/docs/PENDING_REARM_REVIEW_20261025.md) |
| 2026-10-25 621d16e 대상 종료 감시 경합 리뷰 | [PENDING_WATCH_REVIEW_20261025.md](https://github.com/kernullist/kn-live-dbg/blob/v0.0.36/docs/PENDING_WATCH_REVIEW_20261025.md) |
| Evasion research ledger refresh - 2026-09-20 | [RESEARCH_REFRESH_20260920.md](https://github.com/kernullist/kn-live-dbg/blob/v0.0.36/docs/RESEARCH_REFRESH_20260920.md) |
| 2026-10-23 CI/HVCI 및 메모리 탐지 검토 | [RESEARCH_REFRESH_20261023.md](https://github.com/kernullist/kn-live-dbg/blob/v0.0.36/docs/RESEARCH_REFRESH_20261023.md) |
