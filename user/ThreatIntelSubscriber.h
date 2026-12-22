#pragma once

#include <Windows.h>
#include <evntrace.h>
#include <evntcons.h>
#include <bcrypt.h>
#include "TiSessionLoss.h"

#pragma comment(lib, "bcrypt.lib")

#include <atomic>
#include <array>
#include <cstdint>
#include <deque>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <map>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <vector>

struct TiPayloadField
{
    std::wstring Name;
    std::wstring Value;
    std::wstring TypeName;
};

struct TiEtwHeader
{
    GUID Provider{};
    uint64_t SubscriptionGeneration = 0;
    uint16_t EventId = 0, Flags = 0, Processor = 0, LoggerId = 0;
    uint8_t Version = 0;
    GUID RingEpoch{}; // Assigned only when the subscriber admits a native callback.

    bool UsesProcessorIndex() const { return (Flags & EVENT_HEADER_FLAG_PROCESSOR_INDEX) != 0; }
    static TiEtwHeader Capture(const EVENT_RECORD& row, uint64_t generation)
    {
        const auto& h = row.EventHeader;
        return {h.ProviderId, generation, h.EventDescriptor.Id, h.Flags,
            static_cast<uint16_t>(GetEventProcessorIndex(&row)), row.BufferContext.LoggerId, h.EventDescriptor.Version};
    }
};

struct TiEventRecord
{
    // Return addresses captured by ETW stack tracing (enabled via
    // TraceSetInformation on the session). User-mode VAs of the calling
    // thread; empty when stack tracing is not active or the event type
    // was not registered for stack capture.
    std::vector<uint64_t> CallstackAddresses;
    // Monotonic ring arrival id (assigned in RecordKeep). Used by timeline
    // recent-mode cursor so out-of-order ETW timestamps are not skipped.
    uint64_t Sequence = 0;
    uint64_t Timestamp = 0;       // FILETIME (100-ns ticks since 1601 UTC)
    uint32_t ProcessId = 0;
    uint64_t ProcessCreateTime = 0; // Same-handle image/generation validation; zero means unknown.
    uint32_t ThreadId = 0;
    uint16_t TaskId = 0;
    uint16_t Version = 0;
    uint8_t  Level = 0;
    uint8_t  Opcode = 0;
    uint8_t  Channel = 0;
    uint64_t Keyword = 0;
    std::wstring TaskName;        // resolved via TDH if available
    std::wstring OpcodeName;
    std::wstring ImagePath;       // Generation-validated process image path, or empty.
    std::vector<TiPayloadField> Payload;
    std::wstring RawPayloadHex;   // fallback when TDH/manifest can't decode
    bool DecodedByTdh = false;

    // First non-CallingProcessId target PID extracted from the payload and
    // its resolved image basename. Populated once during ingest so the
    // matcher and the printer don't have to walk the payload again.
    uint32_t TargetProcessId = 0;
    uint64_t TargetProcessCreateTime = 0;
    std::wstring TargetImageBase;
    // Captured with the header process generation. Raw payload fields and
    // imported timeline records cannot supply this binding.
    std::wstring ProcessBootId;
    std::optional<TiEtwHeader> EtwHeader;
};

std::wstring BuildTiEtwHeaderJson(const std::optional<TiEtwHeader>& header);

// The subscriber serializes assignment with the ring insertion. Copies of a
// retained record carry the same epoch and sequence across all its references.
class TiRingDeliveryEpoch
{
public:
    TiRingDeliveryEpoch() { Renew(); }
    TiRingDeliveryEpoch(const TiRingDeliveryEpoch&) = delete;
    TiRingDeliveryEpoch& operator=(const TiRingDeliveryEpoch&) = delete;
    void Renew()
    {
        GUID fresh{};
        Value = BCryptGenRandom(nullptr, reinterpret_cast<PUCHAR>(&fresh), sizeof(fresh),
            BCRYPT_USE_SYSTEM_PREFERRED_RNG) >= 0 ? fresh : GUID{};
    }
    bool Available() const
    {
        constexpr GUID empty{};
        return !IsEqualGUID(Value, empty);
    }
    void Assign(TiEventRecord& record, uint64_t& next, bool nativeCallback)
    {
        if (record.EtwHeader) { record.EtwHeader->RingEpoch = {}; }
        if (record.Sequence) { return; }
        record.Sequence = next++;
        if (nativeCallback && record.EtwHeader && record.EtwHeader->SubscriptionGeneration)
            { record.EtwHeader->RingEpoch = Value; }
        if (!next) { next = 1; Renew(); }
    }
private:
    GUID Value{};
};

struct TiTraceLifecycle
{
    uint64_t Generation = 0;
    uint64_t FirstSequence = 1;
    uint64_t ExitTickMs = 0;
    uint32_t ExitStatus = 0;
    uint32_t StartStatus = ERROR_IO_PENDING;
    bool ThreadRunning = false;
    bool ExitStatusKnown = false;
    bool StopRequested = false;
    bool ExitAfterStopRequest = false;
};

enum class TiObserverRequest { StartSession, EnableProvider, OpenConsumer, CloseConsumer, QuerySession, StopSession };

struct TiObserverAction
{
    uint64_t Sequence = 0;
    uint64_t Generation = 0;
    uint64_t StartedFileTime = 0;
    uint64_t ReturnedFileTime = 0;
    TiObserverRequest Request{};
    ULONG Status = 0;
    bool IdentityMismatch = false;
};

struct TiObserverSnapshot
{
    uint32_t ControllerPid = 0;
    uint64_t ControllerCreateTime = 0;
    uint64_t Total = 0;
    std::vector<TiObserverAction> Actions;
};

struct TiSequenceSnapshot
{
    std::vector<TiEventRecord> Records;
    uint64_t Generation = 0;
    uint64_t GenerationFirstSequence = 1;
    TiSessionLoss SessionLoss;
    TiExcludedCallbacks ExcludedCallbacks;
    uint64_t EarliestAvailableSequence = 0;
    uint64_t LatestAssignedSequence = 0;
    // A first read from zero establishes a baseline. An anchored reader
    // can measure a gap from zero, including removals after an empty poll.
    uint64_t MissingBeforeFirst = 0;
    std::optional<TiReaderGap> ReaderGap;
    bool CursorAhead = false;
    bool HasMore = false;
};

struct TiSubscriberStats
{
    uint64_t EventsReceived = 0;      // TI-provider deliveries, including self-excluded events
    TiExcludedCallbacks ExcludedCallbacks;
    uint64_t EventsKept = 0;
    uint64_t EventsDropped = 0;       // ring overflow (oldest evicted)
    uint64_t EventsSelfExcluded = 0;
    uint64_t EventsWatchMatched = 0;
    uint64_t EventsLogged = 0;
    uint64_t LogWriteFailures = 0;
    uint32_t LastLogError = 0;
    uint64_t LogBytesWritten = 0;
    uint32_t LogRotations = 0;
    uint64_t EventsLost = 0;          // Last sampled session count, zero when unavailable.
    TiSessionLoss SessionLoss;
    uint64_t MatchAnyKeyword = 0;
    uint64_t MatchAllKeyword = 0;
    uint64_t StartTickMs = 0;          // GetTickCount64 at Start
    uint64_t LastEventTickMs = 0;
    TiTraceLifecycle Trace;
    bool Active = false;
    uint64_t EarliestAvailableSequence = 0;
    uint64_t LatestAssignedSequence = 0;
};

// Internal atomic mirror to keep increments on the ETW callback thread
// race-free without paying for a mutex on every event.
struct TiSubscriberStatsAtomic
{
    std::atomic<uint64_t> EventsReceived{0};
    std::atomic<uint64_t> EventsKept{0};
    std::atomic<uint64_t> EventsDropped{0};
    std::atomic<uint64_t> EventsSelfExcluded{0};
    std::atomic<uint64_t> EventsWatchMatched{0};
    std::atomic<uint64_t> EventsLogged{0};
    std::atomic<uint64_t> LogWriteFailures{0};
    std::atomic<uint32_t> LastLogError{0};
    std::atomic<uint64_t> LogBytesWritten{0};
    std::atomic<uint32_t> LogRotations{0};
    std::atomic<uint64_t> StartTickMs{0};
    std::atomic<uint64_t> LastEventTickMs{0};
};

struct TiOptions
{
    bool EnableCallstacks = true;
    std::vector<uint32_t> WatchPids;
    std::vector<std::wstring> WatchNames; // case-insensitive basename match
    uint32_t ThrottlePerSecond = 50;
    uint32_t RingCapacity = 1u << 20;     // 1M events default
    std::wstring LogDirectory;            // empty = exe directory
    std::wstring LogBaseName;             // empty = "ti-events"
    uint64_t LogRotateBytes = 100ull * 1024ull * 1024ull;
    uint32_t LogRotateCount = 10;
    bool     ExcludeSelf = true;
    uint32_t SelfPid = 0;                 // set by handler
    bool     LiveOutputEnabled = false;   // start-time default
};

// A review owns only the identity of an immutable prefix, never the events.
// Execution uses a private copy with a shared scan allowance across all steps.
class TiReviewWindow
{
public:
    size_t Stored() const { return Rows; }
    uint64_t FirstSequence() const { return First; }
    uint64_t LastSequence() const { return Last; }
    uint64_t MaximumVisits() const { return static_cast<uint64_t>(Rows) * Scans; }
    uint32_t Reads() const { return Completed; }
    bool Failed() const { return Rejected; }
    bool Expired() const { return Stale; }

private:
    friend class TiSubscriber;
    struct Prefix {};
    std::shared_ptr<const Prefix> Identity;
    size_t Rows = 0;
    uint64_t First = 0, Last = 0;
    uint32_t Scans = 0, Completed = 0;
    bool Rejected = false, Stale = false;
};

class TiSubscriber
{
public:
    TiSubscriber();
    ~TiSubscriber();

    TiSubscriber(const TiSubscriber&) = delete;
    TiSubscriber& operator=(const TiSubscriber&) = delete;

    bool Start(const TiOptions& options, std::wstring* error);
    bool Stop(std::wstring* error);
    bool HasTraceResources() const;
    TiObserverSnapshot ObserverActions() const;
    bool IsActive() const;

    // Every log path this subscriber opened in the process lifetime,
    // including rotations (rotation filenames drop the pid suffix, so a
    // directory glob cannot reconstruct them reliably).
    std::vector<std::wstring> SessionLogPaths() const;

    bool AddWatchPid(uint32_t pid);
    bool RemoveWatchPid(uint32_t pid);
    bool AddWatchName(const std::wstring& imageBase);
    bool RemoveWatchName(const std::wstring& imageBase);

    void SetLiveOutput(bool enabled);
    bool IsLiveOutputEnabled() const;

    TiReviewWindow CaptureReviewWindow(uint32_t scans = 1) const;
    bool Retains(const TiReviewWindow& window) const;

    // Ring snapshot helpers. Copies under lock; returns newest-first when
    // newestFirst is true. maxCount == 0 means unlimited.
    std::vector<TiEventRecord> Recent(size_t maxCount, bool newestFirst, TiReviewWindow* review = nullptr) const;
    // Chronological events with Timestamp >= minTimestampInclusive.
    // maxCount == 0 means unlimited after the timestamp filter.
    std::vector<TiEventRecord> RecentSince(uint64_t minTimestampInclusive, size_t maxCount) const;
    // Chronological events with Sequence > minSequenceExclusive (preferred
    // for timeline recent ingest; avoids timestamp-reorder skips).
    std::vector<TiEventRecord> RecentAfterSequence(uint64_t minSequenceExclusive, size_t maxCount) const;
    // An established cursor can request removal receipts through an inclusive
    // fence (UINT64_MAX for an open-ended read). Records retain their normal page limit.
    TiSequenceSnapshot RecentAfterSequenceWithStatus(uint64_t minSequenceExclusive, size_t maxCount,
        bool includeSessionLoss = false, std::optional<uint64_t> gapThrough = std::nullopt) const;
    uint64_t PeekNextSequence() const;
    std::vector<TiEventRecord> FilterByPid(uint32_t pid, size_t maxCount, TiReviewWindow* review = nullptr) const;
    std::vector<TiEventRecord> FilterByTask(const std::wstring& taskName, size_t maxCount, TiReviewWindow* review = nullptr) const;
    std::vector<TiEventRecord> Grep(const std::wstring& pattern, size_t maxCount, TiReviewWindow* review = nullptr) const;
    bool SaveTo(const std::wstring& path, std::wstring* error) const;
    void Clear();

    // Non-copying histogram over the ring. Avoids materialising the entire
    // ring into a temporary vector just to count entries.
    void Histogram(
        std::map<std::wstring, uint64_t>* byTaskName,
        std::map<std::wstring, uint64_t>* byImageBase,
        size_t* totalCounted, TiReviewWindow* review = nullptr) const;

    TiSubscriberStats SnapshotStats(bool refreshSessionLoss = false) const;
    // A busy lock yields no snapshot. A native loss query can still block.
    std::optional<TiSubscriberStats> TrySnapshotStats() const;
    TiOptions CurrentOptions() const;

    // Drain the bounded print queue used by '!ti watch'. Caller polls this
    // and prints returned events. Already throttled to <=
    // ThrottlePerSecond. Returned events do not affect the ring.
    std::vector<TiEventRecord> DrainPrintQueue(size_t maxCount);

    // Read suppression counter for the "[suppressed N events]" line.
    uint64_t ConsumeThrottleSuppressedCount();

    // Public helper for the printer: returns the lowercased image basename
    // for the given PID, hitting the same cache the callback path uses.
    // Returns an empty string when the PID cannot be opened (process gone,
    // protection too tight, etc.).
    std::wstring ResolveImageBasename(uint32_t pid);

private:
    friend struct TiStatusLockTestAccess;
    friend struct TiReviewTestAccess;
    friend bool KmonPipelineSelfTest();
    friend bool TiObserverOwnershipSelfTest(bool native);
    friend int RunTimelineSelfTest();
    static VOID WINAPI EventRecordCallbackThunk(PEVENT_RECORD eventRecord);
    static ULONG WINAPI BufferCallbackThunk(PEVENT_TRACE_LOGFILEW buffer);
    void OnEventRecord(PEVENT_RECORD eventRecord);
    void ProcessTraceThread(TRACEHANDLE processHandle, uint64_t generation);
    bool StopLocked(std::wstring* error);
    bool ReleaseSessionLocked(std::wstring* error);
    std::optional<TiSubscriberStats> ReadStats(bool refreshSessionLoss, bool waitForLocks) const;
    void RefreshSessionLossLocked(bool force) const;
    void ObserveSessionLossLocked(TiLossRequest request, ULONG status, const EVENT_TRACE_PROPERTIES& properties) const;
    void RecordObserverAction(TiObserverRequest request, uint64_t started, ULONG status, bool mismatch = false);
    bool DecodeEvent(PEVENT_RECORD eventRecord, TiEventRecord* out);
    bool DecodePayloadViaTdh(PEVENT_RECORD eventRecord, TiEventRecord* out);
    void DecodePayloadAsRawHex(PEVENT_RECORD eventRecord, TiEventRecord* out);
    void RecordKeep(TiEventRecord&& record, bool nativeCallback = false);
    bool RetainsLocked(const TiReviewWindow& window) const;
    size_t ReadCountLocked(TiReviewWindow* review) const;
    void RememberRemovalsLocked(size_t count, bool cleared);
    // Name watches use generation-validated event names without PID promotion.
    bool MatchesWatch(const TiEventRecord& record);
    bool WriteLogLine(const TiEventRecord& record);
    void RotateLogLocked();
    void CloseLogLocked();
    bool EnsureLogOpenLocked();
    std::wstring BuildLogFilePath(int rotationIndex) const;
    void EnqueuePrint(TiEventRecord&& record);

    static std::wstring BasenameLower(const std::wstring& path);

    mutable std::mutex StateMutex;
    TiOptions Options;
    TiSubscriberStatsAtomic Stats;
    std::atomic<bool> Active{false};
    // Never held while joining ProcessThread. The worker does not take StateMutex.
    mutable std::mutex TraceMutex;
    TiTraceLifecycle TraceLifecycle;
    std::atomic<uint32_t> SelfPidSnapshot{0};
    std::atomic<bool> ExcludeSelfSnapshot{true};

    // ETW session handles.
    TRACEHANDLE SessionHandle = 0;          // from StartTraceW
    GUID SessionGuid{};                     // captured on successful acquisition
    mutable TiSessionLoss SessionLoss;      // protected by StateMutex across generations
    mutable uint64_t LastSessionLossTick = 0;
    TRACEHANDLE ProcessHandle = INVALID_PROCESSTRACE_HANDLE;  // from OpenTraceW
    std::wstring SessionName;
    // StateMutex serializes control calls and their bounded receipts. The
    // event callback and ProcessTrace worker never write this ledger.
    std::array<TiObserverAction, 64> ObserverLedger{};
    uint64_t ObserverTotal = 0;
    decltype(&::StartTraceW) StartSession = ::StartTraceW;
    decltype(&::ControlTraceW) ControlSession = ::ControlTraceW;
    decltype(&::EnableTraceEx2) EnableProvider = ::EnableTraceEx2;
    decltype(&::OpenTraceW) OpenConsumer = ::OpenTraceW;
    decltype(&::CloseTrace) CloseConsumer = ::CloseTrace;

    // Worker thread that drives ProcessTrace.
    std::thread ProcessThread;
    std::atomic<bool> ProcessTraceShouldExit{false};

    // Watch set (mutex-protected for hot path read).
    mutable std::mutex WatchMutex;
    std::unordered_set<uint32_t> WatchPids;
    std::vector<std::wstring> WatchNamesLower;

    // Ring buffer (mutex-protected; deque keeps insertion order).
    mutable std::mutex RingMutex;
    mutable std::shared_ptr<const TiReviewWindow::Prefix> ReviewPrefix;
    std::deque<TiEventRecord> Ring;
    struct RemovalReceipt
    {
        uint64_t Sequence = 0;
        TiRingProcessor Processor;
        bool HasHeader = false, Cleared = false;
    };
    static constexpr size_t RemovalHistoryCapacity = 256;
    std::vector<RemovalReceipt> RemovalHistory; // fixed at construction, indexed by sequence
    TiExcludedCallbacks ExcludedCallbacks;  // protected by RingMutex
    // Never reset on Clear(): timeline cursors remain valid across ring wipes.
    uint64_t NextRingSequence = 1;
    TiRingDeliveryEpoch RingDelivery;

    // Print queue (bounded, drained by '!ti watch' polling).
    mutable std::mutex PrintMutex;
    std::deque<TiEventRecord> PrintQueue;
    std::atomic<bool> LiveOutput{false};
    std::atomic<uint64_t> ThrottleWindowStartMs{0};
    std::atomic<uint32_t> ThrottleWindowCount{0};
    std::atomic<uint64_t> ThrottleSuppressed{0};

    // Log file state.
    mutable std::mutex LogMutex;
    HANDLE LogHandle = INVALID_HANDLE_VALUE;
    uint64_t LogCurrentBytes = 0;
    std::wstring LogActivePath;
    int LogActiveRotation = 0;
    std::vector<std::wstring> OpenedLogPaths;

    // Cached paths avoid repeat path queries; each use revalidates CreateTime.
    struct ImageCacheEntry
    {
        std::wstring Path;
        uint64_t TickMs = 0;
        uint64_t CreateTime = 0;
        bool Failed = false;
    };
    mutable std::mutex ImageCacheMutex;
    std::unordered_map<uint32_t, ImageCacheEntry> ImageCache;
    std::wstring GetCachedImageOrResolve(uint32_t pid, uint64_t eventTimestamp = 0,
        uint64_t* validatedCreateTime = nullptr);
    static bool PayloadBasenameMatchesWatch(
        const TiEventRecord& record,
        const std::vector<std::wstring>& watchNamesLower);
};

bool ThreatIntelSubscriberSelfTest();
bool TiObserverOwnershipSelfTest(bool native);
