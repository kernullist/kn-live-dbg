#pragma once

#include "KmonCaptureScheduling.h"
#include "KmonRecordCost.h"
#include "ObservationPublicationClock.h"
#include <optional>
#include <vector>

constexpr size_t KmonDiagnosticCapacity = 512;
constexpr size_t KmonDiagnosticThrottle = 384;

// Measure the local allowance on the same steady timeline as preparation
// and recording. Divide the difference so UINT64_MAX remains unlimited.
inline uint64_t KmonDiagnosticElapsedMs(uint64_t startUs, uint64_t checkUs) noexcept
{
    return checkUs >= startUs ? (checkUs - startUs) / 1000 : UINT64_MAX;
}

// Only touch this cursor under the diagnostic queue lock or after join.
// A removal number disambiguates events sharing one microsecond tick.
struct KmonDiagnosticCursor
{
    uint64_t Pops = 0, Crossings = 0, ReliefPop = 0, ReliefUs = 0;

    void Removed(size_t before, uint64_t now) noexcept
    {
        ++Pops;
        if (before == KmonDiagnosticThrottle)
        {
            ++Crossings;
            ReliefPop = Pops;
            ReliefUs = now;
        }
    }
};

struct KmonDiagnosticWait
{
    size_t InitialDepth = 0, ResumeDepth = 0;
    uint64_t InitialPops = 0, InitialCrossings = 0;
    std::optional<uint64_t> Resumed;
    KmonDiagnosticCursor End;

    void Start(const KmonDiagnosticCursor& cursor, size_t depth) noexcept
    {
        InitialDepth = depth;
        InitialPops = cursor.Pops;
        InitialCrossings = cursor.Crossings;
    }

    void Resume(const KmonDiagnosticCursor& cursor, size_t depth, uint64_t now) noexcept
    {
        ResumeDepth = depth;
        Resumed = now;
        End = cursor;
    }

    bool Valid(uint64_t start, uint64_t push, uint64_t sleep, size_t peak, bool stopped) const noexcept
    {
        if (InitialDepth < KmonDiagnosticThrottle || InitialDepth > peak || peak > KmonDiagnosticCapacity ||
            start > push || sleep > push - start) { return false; }
        if (stopped) { return !Resumed; }
        return Resumed && ResumeDepth < KmonDiagnosticThrottle && End.Crossings > InitialCrossings &&
            End.ReliefPop > InitialPops && End.ReliefPop <= End.Pops &&
            End.ReliefPop - InitialPops >= InitialDepth - KmonDiagnosticThrottle + 1 &&
            End.Pops - InitialPops >= InitialDepth - ResumeDepth &&
            start <= End.ReliefUs && End.ReliefUs <= *Resumed && *Resumed <= push && sleep <= *Resumed - start;
    }

    std::wstring Json() const
    {
        const auto n = [](uint64_t x) { return mcpjson::Quote(std::to_wstring(x)); };
        const auto seen = [&](uint64_t x) { return Resumed ? n(x) : L"null"; };
        return L"{\"wait_depth\":" + n(InitialDepth) + L",\"wait_pops\":" + n(InitialPops) +
            L",\"wait_crossings\":" + n(InitialCrossings) + L",\"resume_depth\":" + seen(ResumeDepth) +
            L",\"resume_pops\":" + seen(End.Pops) + L",\"resume_crossings\":" + seen(End.Crossings) +
            L",\"relief_pop\":" + seen(End.ReliefPop) + L",\"relief_us\":" + seen(End.ReliefUs) +
            L",\"resumed_us\":" + seen(Resumed.value_or(0)) + L"}";
    }
};

struct KmonDiagnosticPopLock
{
    uint64_t Requested = 0, Acquired = 0;

    bool Ordered(uint64_t check, uint64_t stop) const noexcept
    {
        return check <= Requested && Requested <= Acquired && Acquired <= stop;
    }
};

// Elapsed time around RecordEvent is separate from queue removal. Retain
// individual calls only in owned self-tests that request a trace.
struct KmonDiagnosticRemoval
{
    uint64_t Ordinal = 0, Removed = 0, Begin = 0, End = 0;
    size_t Before = 0;
    uint64_t CheckUs = 0;
    KmonDiagnosticPopLock PopLock;
    KmonRecordCost Cost;

    // Trace-only brackets. A pop can release at most one deferred notice.
    struct Handoff
    {
        enum class Notice { None, Pop, Entry, Completion };
        uint64_t Unlocked = 0, PopReturn = 0, EntryCheck = 0, CompletionCheck = 0, CompletionReturn = 0;
        bool DeferredCrossing = false;
        Notice Sent = Notice::None;
    } Wake;
};

// A status record cannot describe the time spent writing itself. Carry
// these endpoints forward to the next consumer call on the same thread.
struct KmonDiagnosticTail
{
    enum Stage : size_t
    {
        Accounting, StatusBuild, SnapshotLock, SnapshotCopy, StatusJson, StatusFinish,
        StatusRecord, Caller, Entry, Stages
    };
    inline static constexpr const wchar_t* Names[Stages] = {
        L"drain_accounting", L"status_build", L"snapshot_lock", L"snapshot_copy",
        L"status_json", L"status_finish", L"status_record", L"caller", L"entry"
    };
    std::array<std::optional<uint64_t>, Caller> End{};
    uint64_t Begin = 0, CheckedMs = 0, DueMs = 0;
    bool Final = false;

    bool Emits() const noexcept { return Final || CheckedMs >= DueMs; }
    void Mark(Stage s) noexcept { End[s] = ObservationPublicationNowUs(); }

    bool Ordered(uint64_t begin, uint64_t limit) const noexcept
    {
        if (Begin != begin) { return false; }
        for (size_t i = 0; i < Caller; ++i)
        {
            if (End[i].has_value() != (i == Accounting || Emits())) { return false; }
            if (!End[i]) { continue; }
            if (*End[i] < begin || *End[i] > limit) { return false; }
            begin = *End[i];
        }
        return true;
    }

    std::wstring Json(uint64_t entry) const
    {
        const auto n = [](uint64_t x) { return mcpjson::Quote(std::to_wstring(x)); };
        std::wstring result = L"{\"consumer_entry_us\":" + n(entry) + L",\"status_checked_ms\":" + n(CheckedMs) +
            L",\"status_due_ms\":" + n(DueMs) + L",\"post_drain_ends_us\":{";
        for (size_t i = 0; i < Caller; ++i)
        {
            if (!End[i]) { continue; }
            if (i) { result += L","; }
            result += mcpjson::Quote(Names[i]) + L":" + n(*End[i]);
        }
        return result + L"}}";
    }
};

struct KmonDiagnosticGaps
{
    using Tail = KmonDiagnosticTail;
    std::array<uint64_t, Tail::Stages> Samples{}, Elapsed{}, Maximum{};
    uint64_t Invalid = 0;

    void Add(uint64_t previous, const Tail* tail, uint64_t entry, uint64_t start)
    {
        if (!tail || entry > start || !tail->Ordered(previous, entry)) { ++Invalid; return; }
        const auto observe = [&](size_t i, uint64_t end)
        {
            ++Samples[i];
            Elapsed[i] += end - previous;
            Maximum[i] = (std::max)(Maximum[i], end - previous);
            previous = end;
        };
        for (size_t i = 0; i < Tail::Caller; ++i)
        {
            if (tail->End[i]) { observe(i, *tail->End[i]); }
        }
        observe(Tail::Caller, entry);
        observe(Tail::Entry, start);
    }

    std::wstring Json() const
    {
        const auto n = [](uint64_t x) { return mcpjson::Quote(std::to_wstring(x)); };
        std::wstring result = L"{\"schema\":\"kn.consumer_gaps.v1\",\"invalid_gaps\":" + n(Invalid) +
            L",\"gap_stages\":{";
        for (size_t i = 0; i < Tail::Stages; ++i)
        {
            if (i) { result += L","; }
            result += mcpjson::Quote(Tail::Names[i]) + L":{\"samples\":" + n(Samples[i]) +
                L",\"elapsed_us\":" + n(Elapsed[i]) + L",\"max_us\":" +
                (Samples[i] ? n(Maximum[i]) : L"null") + L"}";
        }
        return result + L"}}";
    }
};

struct KmonDiagnosticBatch
{
    uint64_t Entry = 0;
    KmonDiagnosticTail Tail;
    enum class Exit { Empty, Budget, Limit };
    Exit Reason = Exit::Empty;
    uint64_t Start = 0, Prepared = 0, End = 0, BudgetMs = 0;
    uint64_t FirstCheckUs = 0;
    uint64_t Count = 0, CrossingCount = 0, RecordUs = 0;
    bool Shutdown = false, Final = false, Invalid = false;
    std::optional<uint64_t> FirstPop, LastEnd, ExitCheckUs;
    bool ExitNotice = false;
    std::vector<KmonDiagnosticRemoval> Trace;
    std::optional<KmonDiagnosticPopLock> EmptyLock;
    KmonRecordTotals Records;

    bool AllowPop(uint64_t checkUs) noexcept
    {
        if (!Count) { FirstCheckUs = checkUs; }
        if (KmonDiagnosticElapsedMs(Start, checkUs) < BudgetMs) { return true; }
        ExitCheckUs = checkUs;
        Reason = Exit::Budget;
        return false;
    }

    void Add(const KmonDiagnosticRemoval& item, bool trace)
    {
        Invalid |= item.Before == 0 || item.Before > KmonDiagnosticCapacity ||
            (!Count && item.CheckUs != FirstCheckUs) || item.CheckUs < LastEnd.value_or(Prepared) ||
            KmonDiagnosticElapsedMs(Start, item.CheckUs) >= BudgetMs ||
            item.CheckUs > item.Removed || item.Removed > item.Begin || item.Begin > item.End;
        if (!Count) { FirstPop = item.Removed; }
        LastEnd = item.End;
        ++Count;
        CrossingCount += item.Before == KmonDiagnosticThrottle;
        if (item.Begin <= item.End) { RecordUs += item.End - item.Begin; }
        Records.Add(item.Cost, item.Begin, item.End);
        if (trace)
        {
            Invalid |= !item.PopLock.Ordered(item.CheckUs, item.Removed);
            Trace.push_back(item);
        }
    }

    bool Ordered(std::optional<uint64_t> previous) const noexcept
    {
        return !Invalid && (!previous || *previous <= Start) && Start <= Prepared &&
            Prepared <= FirstCheckUs && FirstCheckUs <= FirstPop.value_or(End) &&
            FirstPop.has_value() == (Count != 0) && LastEnd.has_value() == (Count != 0) &&
            FirstPop.value_or(End) <= LastEnd.value_or(End) && LastEnd.value_or(End) <= End &&
            RecordUs <= End - FirstCheckUs &&
            (Count ? KmonDiagnosticElapsedMs(Start, FirstCheckUs) < BudgetMs : ExitCheckUs == FirstCheckUs) &&
            Count <= KmonDiagnosticCapacity && (Count == KmonDiagnosticCapacity) == (Reason == Exit::Limit) &&
            (Reason == Exit::Limit ? !ExitCheckUs : ExitCheckUs &&
                LastEnd.value_or(FirstCheckUs) <= *ExitCheckUs && *ExitCheckUs <= End &&
                (KmonDiagnosticElapsedMs(Start, *ExitCheckUs) >= BudgetMs) == (Reason == Exit::Budget)) &&
            (!EmptyLock || (Reason == Exit::Empty && ExitCheckUs && EmptyLock->Ordered(*ExitCheckUs, End))) &&
            (!Final || Shutdown);
    }
};

struct KmonDiagnosticTrace
{
    // Non-owning, set only during a synchronous owned self-test call.
    struct Observer
    {
        virtual void Read(uint64_t pop, bool after) noexcept = 0;
    protected:
        ~Observer() = default;
    };
    std::vector<KmonDiagnosticBatch> Batches;
    Observer* RecordObserver = nullptr;
};


struct KmonDiagnosticDrainStats
{
    uint64_t Calls = 0, Events = 0, Crossings = 0, Final = 0, Invalid = 0;
    uint64_t Empty = 0, Budget = 0, FirstBudget = 0, Limit = 0, Peak = 0, RecordUs = 0;
    KmonLatencyHistogram Gap, Setup, ToFirstCheck, ToFirstPop, Recording, Duration;
    KmonRecordTotals Records;
    KmonDiagnosticGaps Gaps;

    void Record(const KmonDiagnosticBatch& b, std::optional<uint64_t> previous,
        const KmonDiagnosticTail* tail = nullptr)
    {
        ++Calls;
        Events += b.Count;
        Records.Merge(b.Records);
        Peak = (std::max)(Peak, b.Count);
        Crossings += b.CrossingCount;
        Final += b.Final;
        Empty += b.Reason == KmonDiagnosticBatch::Exit::Empty;
        Budget += b.Reason == KmonDiagnosticBatch::Exit::Budget;
        Limit += b.Reason == KmonDiagnosticBatch::Exit::Limit;
        if (!b.Ordered(previous)) { ++Invalid; return; }
        if (previous)
        {
            Gap.Add(b.Start - *previous);
            Gaps.Add(*previous, tail, b.Entry, b.Start);
        }
        FirstBudget += !b.Count && b.Reason == KmonDiagnosticBatch::Exit::Budget;
        Setup.Add(b.Prepared - b.Start);
        ToFirstCheck.Add(b.FirstCheckUs - b.Prepared);
        if (b.FirstPop) { ToFirstPop.Add(*b.FirstPop - b.Start); }
        RecordUs += b.RecordUs;
        Recording.Add(b.RecordUs);
        Duration.Add(b.End - b.Start);
    }

    std::wstring Json() const
    {
        const auto n = [](uint64_t x) { return mcpjson::Quote(std::to_wstring(x)); };
        const auto h = KmonHistogramUs;
        return L"{\"drain_calls\":" + n(Calls) + L",\"events_popped\":" + n(Events) +
            L",\"relief_crossings\":" + n(Crossings) + L",\"final_calls\":" + n(Final) +
            L",\"invalid_timelines\":" + n(Invalid) + L",\"empty_exits\":" + n(Empty) +
            L",\"budget_exits\":" + n(Budget) + L",\"limit_exits\":" + n(Limit) +
            L",\"peak_batch\":" + n(Peak) + L",\"record_elapsed_us\":" + n(RecordUs) +
            L",\"between_drains\":" + h(Gap) + L",\"drain_setup\":" + h(Setup) +
            L",\"first_budget_exits\":" + n(FirstBudget) + L",\"to_first_check\":" + h(ToFirstCheck) +
            L",\"to_first_pop\":" + h(ToFirstPop) + L",\"record_calls\":" + h(Recording) +
            L",\"drain_elapsed\":" + h(Duration) + L",\"record_cost\":" + Records.Json() +
            L",\"consumer_gaps\":" + Gaps.Json() + L"}";
    }
};
