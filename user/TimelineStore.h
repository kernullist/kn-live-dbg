#pragma once

#include "SnapshotModel.h"
#include "ThreatIntelSubscriber.h"
#include "TimelineControlObservation.h"
#include "ProcessHandleObservation.h"
#include "TimelineModel.h"
#include "ObservationModel.h"
#include "../shared/KnLiveDbgIoctl.h"

#include <array>
#include <atomic>
#include <cstdint>
#include <deque>
#include <functional>
#include <list>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <string>
#include <tuple>
#include <utility>
#include <vector>

struct SnapshotDiffResult;
struct TimelineLiveEvent;
struct TimelineLiveStatus;
struct TimelineDrainTiming;
struct ProcessLoggingSnapshot;

TimelineEvent BuildTimelineEventFromLiveEvent(const TimelineLiveEvent& live);

struct TimelineSourceRow
{
    static constexpr size_t MaxLabelUnits = 128;
    uint64_t TimestampFileTime;
    uint32_t ProcessId, ThreadId, TargetProcessId;
    std::optional<std::wstring> Domain, Action;
};

// A review describes a prefix of this store. It owns no rows, iterators or
// locks. Appending preserves the prefix. Clear and front eviction retire it,
// even when event IDs and counts are subsequently reused.
class TimelineReviewWindow
{
public:
    uint64_t Stored() const { return Stats.Stored; }
    uint64_t FirstId() const { return First; }
    uint64_t LastId() const { return Last; }
    uint64_t Dropped() const { return Stats.Dropped; }

private:
    friend class TimelineStore;
    struct Prefix {};
    std::shared_ptr<const Prefix> Identity;
    TimelineStats Stats;
    uint64_t First = 0, Last = 0;
};

// A retained query counts every predicate visit, including a nonmatch and a
// graph lookahead. Concurrent queries can share a listener's remaining count.
class TimelineScanBudget
{
public:
    TimelineScanBudget(uint32_t maximum, std::atomic<uint32_t>& remaining,
        std::function<bool()> cancellation = {}, std::shared_ptr<const TimelineReviewWindow> window = {})
        : Maximum(maximum), Remaining(remaining), Cancellation(std::move(cancellation)), Window(std::move(window)) {}
    TimelineScanBudget(const TimelineScanBudget&) = delete;
    TimelineScanBudget& operator=(const TimelineScanBudget&) = delete;

    // Only the scanning thread records an observed interruption. A request
    // arriving after its last checkpoint cannot rewrite a completed result.
    bool CheckCancellation()
    {
        if (!Interrupted && Cancellation && Cancellation()) { Interrupted = true; }
        return Interrupted;
    }
    bool WasInterrupted() const { return Interrupted; }
    bool HasCancellation() const { return static_cast<bool>(Cancellation); }

    bool Visit()
    {
        if (CheckCancellation()) { return false; }
        if (Examined < Maximum)
        {
            uint32_t available = Remaining.load(std::memory_order_relaxed);
            while (available != 0)
            {
                if (Remaining.compare_exchange_weak(available, available - 1, std::memory_order_relaxed))
                {
                    ++Examined;
                    return true;
                }
            }
        }
        Incomplete = true;
        return false;
    }
    bool IsIncomplete() const { return Incomplete; }
    const TimelineReviewWindow* ReviewWindow() const { return Window.get(); }
    bool WindowExpired() const { return Expired; }
    uint32_t WindowReads() const { return Reads; }
    uint32_t ExaminedCount() const { return Examined; }
    bool ReachedLocalLimit() const { return Examined == Maximum; }

private:
    friend struct TimelineScanBudgetTestAccess;
    friend class TimelineStore;
    const uint32_t Maximum;
    std::atomic<uint32_t>& Remaining;
    std::function<bool()> Cancellation;
    std::shared_ptr<const TimelineReviewWindow> Window;
    uint32_t Reads = 0;
    bool Expired = false;
    uint32_t Examined = 0;
    bool Incomplete = false;
    bool Interrupted = false;
};

class TimelineStore
{
public:
    TimelineStore();
    explicit TimelineStore(size_t capacity);

    TimelineStore(const TimelineStore&) = delete;
    TimelineStore& operator=(const TimelineStore&) = delete;

    void Clear();
    std::shared_ptr<const TimelineReviewWindow> CaptureReviewWindow() const;
    bool Retains(const TimelineReviewWindow& window) const;
    void SetCapacity(size_t capacity);
    size_t Capacity() const;
    uint64_t Dropped() const;

    // Compatibility input uses sequence or timestamp cursors. The subscriber
    // path below reads coverage and rows together from its local ring.
    // maxAdd: when non-zero, stop after adding this many new timeline events
    // and only advance the recent cursor over events considered so far so a
    // limited newest window cannot permanently skip older ring records.
    TimelineIngestResult IngestThreatIntel(
        const std::vector<TiEventRecord>& events,
        const std::wstring& mode,
        size_t maxAdd = 0);
    TimelineIngestResult IngestTiRing(TiSubscriber& subscriber, const std::wstring& mode, size_t maxAdd = 0);
    TimelineIngestResult IngestSnapshot(
        const SnapshotDocument& document,
        const std::wstring& sourceName);
    TimelineIngestResult IngestSnapshotDiff(
        const SnapshotDiffResult& diff,
        const std::wstring& sourceName);
    TimelineIngestResult IngestEvents(
        const std::vector<TimelineEvent>& events);
    TimelineIngestResult IngestKernelLive(const std::vector<TimelineLiveEvent>& events);
    TimelineIngestResult IngestTiObserverActions(const TiObserverSnapshot& snapshot);
    TimelineIngestResult IngestLiveObserverActions(const TimelineControlSnapshot& snapshot);
    TimelineIngestResult IngestProcessHandleActions(const ProcessHandleSnapshot& snapshot);
    TimelineIngestResult IngestProcessLoggingActions(const ProcessLoggingSnapshot& snapshot);

    std::vector<TimelineEvent> Query(const TimelineQueryOptions& options) const;
    std::vector<TimelineEvent> Query(const TimelineQueryOptions& options, uint64_t* totalStored) const;
    std::vector<TimelineEvent> Query(const TimelineQueryOptions& options, uint64_t* totalStored, TimelineScanBudget* budget) const;
    std::vector<TimelineSourceRow> QuerySource(const std::wstring& grantedSource, const TimelineQueryOptions& options,
        uint64_t& stored, TimelineScanBudget& budget, const ObservationIdentity* target = nullptr) const;
    std::vector<ObservationIdentity> RetainedTargets(const std::wstring& source, uint32_t pid, bool& more,
        const ObservationIdentity* after = nullptr) const;
    std::vector<TimelineEvent> AllEvents() const;
    // Chronological events with EventId > minExclusive. maxCount 0 = unlimited.
    std::vector<TimelineEvent> RecentAfterEventId(uint64_t minExclusive, size_t maxCount) const;
    // Fixed buckets follow the store-assigned origin. Reusing a source
    // label, a PID or a serialized origin never promotes an imported row.
    enum LiveKind : size_t
    {
        RingCreate, RingExit, RingOther,
        LabelCreate, LabelExit, LabelOther,
        OtherSource, LiveKindCount
    };
    using LiveCounts = std::array<uint64_t, LiveKindCount>;
    static LiveKind ClassifyLive(const TimelineEvent& event) noexcept;

    struct DrainSample
    {
        uint64_t Next = 0, Remaining = 0, Dropped = 0, Rows = 0;
        bool Valid = false;
        uint64_t Connection = 0;
        KNDBG_TIMELINE_DRAIN_COUNTERS Counters{};
    };
    struct LiveAdmission
    {
        LiveCounts Duplicates{};
        uint64_t Samples = 0, Failures = 0, Rows = 0;
        uint64_t Pending = 0, Abandoned = 0, Direct = 0;
        uint64_t Invalid = 0, Regressions = 0;
        uint64_t CounterSamples = 0, CounterBreaks = 0;
        DrainSample First, Last;
    };
    // Read under the controller's IO lock, then convert without holding
    // it. A batch can be overtaken by a clear, another reader or Stop.
    class LiveDrain
    {
    public:
        explicit LiveDrain(TimelineStore& owner);
        ~LiveDrain();
        LiveDrain(const LiveDrain&) = delete;
        LiveDrain& operator=(const LiveDrain&) = delete;
        using Reader = std::function<bool(std::vector<TimelineLiveEvent>*, TimelineLiveStatus*)>;
        bool Read(std::mutex& io, TimelineLiveStatus& status, const Reader& reader);
        TimelineIngestResult Ingest();
    private:
        TimelineStore& Store;
        std::vector<TimelineLiveEvent> Rows;
        uint64_t Pending = 0;
        bool Started = false, Ready = false;
    };

    // Positions are local to this store. The public EventId starts at 1
    // after Clear. Base counts all assigned IDs in earlier generations.
    struct LivePosition
    {
        uint64_t Generation = 0;
        uint64_t Base = 0;
        uint64_t EventId = 0;
        LiveCounts Counts{};
        // Only a LiveTail snapshot carries the admission boundary.
        // A row cursor cannot represent a drain that assigned no IDs.
        LiveAdmission Admission{};
        // Populated only at the same fence that freezes the admission counts.
        std::shared_ptr<const TimelineDrainTiming> Timing;

        LiveKind Advance(const TimelineEvent& event) noexcept
        {
            EventId = event.EventId;
            const auto kind = ClassifyLive(event);
            ++Counts[kind];
            return kind;
        }
        uint64_t Assigned() const { return Base + EventId; }
        bool At(const LivePosition& other) const
        {
            return Generation == other.Generation && EventId == other.EventId;
        }
    };
    struct LivePage
    {
        // Cursor just before the first retained row, or at the fence if
        // the requested suffix is gone. Its advance counts missing IDs.
        LivePosition Before;
        std::vector<TimelineEvent> Rows;
    };
    class DrainWatch
    {
        friend class TimelineStore;
        std::shared_ptr<TimelineDrainTiming> Window;
    public:
        DrainWatch() = default;
        DrainWatch(const DrainWatch&) = delete;
        DrainWatch& operator=(const DrainWatch&) = delete;
    };
    LivePosition BeginLive(DrainWatch& watch);
    LivePosition EndLive(DrainWatch& watch);
    LivePosition LiveTail() const;
    LivePage ReadLivePage(LivePosition after, size_t limit, const LivePosition* through = nullptr) const;
    // Current generation only. Neither this scalar nor a separate read
    // of RecentAfterEventId can distinguish equal IDs after a clear.
    uint64_t PeekNextEventId() const;
    TimelineGraphResult BuildGraph(const TimelineGraphQueryOptions& options) const;
    TimelineGraphResult BuildGraph(const TimelineGraphQueryOptions& options, TimelineScanBudget* budget) const;
    TimelineReconcileResult ReconcileSnapshot(
        const SnapshotDocument& document,
        const TimelineReconcileOptions& options,
        TimelineScanBudget* budget = nullptr) const;
    TimelineAnalysisResult AnalyzeLiveSignals(size_t limit) const;
    TimelineStats GetStats() const;
    TimelineStats GetStats(TimelineScanBudget* budget) const;
    bool ExportJsonl(const std::wstring& path, std::wstring* error) const;
    std::wstring SaveImageBackingReceipt(uint64_t eventId, const std::wstring& originalSha256, const std::wstring& newPath) const;

    // TI recent-mode cursor for callers that want to pull only unprocessed
    // ring records instead of cloning the entire TI ring every update.
    // Prefer GetTiRecentCursorSequence; timestamp is retained for display /
    // legacy unsequenced records.
    uint64_t GetTiRecentCursorTimestamp(bool* initialized) const;
    uint64_t GetTiRecentCursorSequence(bool* initialized) const;

private:
    bool AddTiRecordLocked(const TiEventRecord& item, const std::wstring& mode);
    bool AddEventLocked(TimelineEvent event, TimelineOrigin origin, const ObservationIdentity* target = nullptr);
    void DropOldestEventLocked();
    uint64_t NextEventIdLocked();
    bool RetainsLocked(const TimelineReviewWindow& window) const;
    size_t ReadCountLocked(TimelineScanBudget* budget) const;

    // Serializes subscriber page reads with each other and with timeline clear.
    // Other timeline readers only need Mutex.
    std::mutex TiReadMutex;
    mutable std::mutex Mutex;
    mutable std::shared_ptr<const TimelineReviewWindow::Prefix> ReviewPrefix;
    std::deque<TimelineEvent> Events;
    // Deque end insertion and front eviction preserve pointers to other rows.
    using GroupKey = std::tuple<std::wstring, uint32_t, std::wstring, uint64_t>; // source, PID, boot GUID, creation FILETIME
    using GroupIndex = std::map<GroupKey, std::list<const TimelineEvent*>>;
    GroupIndex Groups;
    struct RetainedKey { std::wstring Dedup; GroupIndex::iterator Source, Lifetime; };
    std::deque<RetainedKey> EventKeysInOrder;
    std::set<std::wstring> EventKeys;
    uint64_t NextEventId = 1;
    uint64_t LiveGeneration = 0;
    uint64_t LiveBase = 0;
    // Cumulative prefixes at the tail and just before the oldest row.
    LiveCounts LiveAssigned{}, LiveRemoved{};
    LiveAdmission Admission;
    std::vector<std::weak_ptr<TimelineDrainTiming>> DrainWindows;
    void TimeDrainLocked(uint64_t queued, uint64_t entered, uint64_t returned,
        bool success, bool usable, uint64_t rows) noexcept;
    LivePosition LiveTailLocked() const;
    TimelineIngestResult IngestKernelRows(const std::vector<TimelineLiveEvent>& events, uint64_t* pending);
    uint64_t TiObserverCursor = 0;
    uint64_t LiveObserverCursor = 0;
    uint64_t ProcessHandleCursor = 0;
    uint64_t ProcessLoggingCursor = 0;
    uint64_t DroppedEvents = 0;
    TimelineTiRingCoverage TiRing;
    uint64_t TiRingTimestamp = 0;
    bool TiRecentCursorInitialized = false;
    uint64_t TiRecentCursorSequence = 0; // last ingested ring Sequence
    uint64_t TiRecentCursorTimestamp = 0; // last ingested timestamp (display/legacy)
    std::set<std::wstring> TiRecentCursorBoundaryKeys; // legacy Timestamp==cursor keys
    size_t MaxEvents = 262144;
};
