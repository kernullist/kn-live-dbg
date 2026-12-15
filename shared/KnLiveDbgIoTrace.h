#pragma once

// Little-endian records from the cooperative pending-I/O fixture. The existing
// status/control connection keeps its independent v7 ABI.
namespace KnIoTrace
{
    using U32 = unsigned int;
    using U64 = unsigned __int64;
    constexpr U32 Magic = 0x54494E4Bu; // KNIT
    constexpr U32 Version = 1, WaitVersion = 2, QueueVersion = 3, SignalVersion = 4;
    constexpr U32 PageSize = 8;
    constexpr U32 Capacity = 128;
    constexpr U32 HasStatus = 1, HasBytes = 2;
    constexpr U32 LostSequence = 1, LostRequest = 2, LostInstance = 4;

    enum Kind : U32
    {
        DispatchObserved = 1, PrePending, PreForwardSelected, PreCompleteSelected,
        PostObserved, PostPending, PostResumeSelected, Draining, Retired, ContextUnavailable,
        CancelObserved, PreWaitEntered, PreWaitReturned, PreDequeued,
        FirstSignalEntered, FirstSignalReturned
    };
    enum Layer : U32 { Upper = 1, Lower = 2 };

    // v4 kinds 15/16 bracket the first call to set a lower READ's Resume
    // event. Flags on entry identify the issuing path, independent of the
    // highest wake reason at the decision. Both have zero Status.
    enum SignalSource : U32
    {
        NoSignal = 0, ResumeCommand, OwnerRelease, WatchRetirement,
        TargetExit, FixtureStop, InstanceStop
    };

    // Lower READ kinds 12/13 (v2+) and 15/16 (v4) use Bytes for sampled QPC.
    // v3 adds 14 at work removal. Its Qpc is the sample, with no payload.
    // Qpc remains the locked publication time. Wait entry has zero Flags/Status.
    // Return has the effective WaitPre NTSTATUS and decision-time evidence.
    constexpr U32 WakeMask = 3, PolledCancel = 4, MissingMdl = 8,
        FixtureStopping = 16, InstanceStopping = 32;

    struct Epoch { U32 Words[4]; };
    struct Connect { U32 Magic, Version, Size, Reserved; };
    struct Query
    {
        U32 Magic, Version, Size, Reserved;
        Epoch Capture;
        U64 After;
    };
    struct Event
    {
        U64 Sequence, Request, Topology, Instance, Qpc, Bytes;
        U32 Kind, Major, Layer, Flags, Status, ReadLength;
    };
    struct Page
    {
        U32 Magic, Version, Size, Count;
        Epoch Capture;
        U64 Frequency, After, First, Last, LossFlags;
        Event Events[PageSize];
    };

    static_assert(sizeof(Connect) == 16 && sizeof(Query) == 40, "I/O trace request ABI");
    static_assert(sizeof(Event) == 72 && sizeof(Page) == 648, "I/O trace reply ABI");

    // Post-unregister registry evidence only. No change to the port protocol.
    constexpr U32 AuditMagic = 0x41504E4Bu; // KNPA
    constexpr U32 AuditVersion = 1, AuditLimit = 128;
    constexpr U32 HeaderBytes = sizeof(Page) - PageSize * sizeof(Event);
    enum class PageResult : U32
    {
        Empty, Returned, ForeignCaller, NoTrace, WrongVersion, WrongEpoch,
        BadQuery, MissingClient, BadBuffer, InputFault, OutputFault
    };
    struct PageReceipt
    {
        PageResult Reason;
        U32 Status, ReturnedBytes, RejectedVersion;
        unsigned char Header[HeaderBytes];
    };
    struct PageLedger
    {
        U32 Magic, Version, Size, Limit;
        U64 Started, Completed;
        PageReceipt Entries[AuditLimit];
    };
    static_assert(HeaderBytes == 72 && sizeof(PageReceipt) == 88 && sizeof(PageLedger) == 11296,
        "post-unregister page ledger ABI");
}
